"""Populate investigation.events and investigation.users.

events  : one normalized row per activity event. logon/device/file are stored in
          full; http/email are stored selectively (only forensically relevant
          rows), and the number dropped is reported -- never silently truncated.
users   : one row per employee from the latest LDAP snapshot + OCEAN + activity
          span. ever_insider is filled from the answer key for EVALUATION ONLY.
"""

import json
import re

import pandas as pd
import psycopg2.extras

from forensics import db as fdb
from forensics import read_csv
from forensics.config import DATA_ROOT

from . import aggregate, config, labels

# events columns, in insert order (id is serial)
EVENT_COLS = ["ts", "user_id", "pc", "source_type", "activity", "object",
              "category", "is_after_hours", "is_external", "size_bytes",
              "detail", "evidence_file_id"]

# Only the columns each source actually needs -- never read the multi-GB
# 'content' column here; that text is handled later by the extracted_text layer.
USECOLS = {
    "logon":  ["date", "user", "pc", "activity"],
    "device": ["date", "user", "pc", "activity"],
    "file":   ["date", "user", "pc", "filename"],
    "http":   ["date", "user", "pc", "url"],
    "email":  ["date", "user", "pc", "to", "cc", "bcc", "from", "size", "attachments"],
}


def _evidence_file_ids():
    with fdb.cursor() as cur:
        cur.execute("SELECT id, relative_path FROM evidence.evidence_files")
        return {r["relative_path"]: r["id"] for r in cur.fetchall()}


def _time_parts(df):
    """Add dt / day / after_hours to a chunk that has a 'date' column."""
    df = df.copy()
    df["dt"] = aggregate.parse_dt(df["date"])
    df = df.dropna(subset=["dt"])
    hour = df["dt"].dt.hour
    df["after_hours"] = (
        (hour < config.WORK_START_HOUR)
        | (hour >= config.WORK_END_HOUR)
        | (df["dt"].dt.dayofweek >= 5)
    )
    return df


# ---------------------------------------------------------------------------
# per-source normalisation -> list of event tuples
# ---------------------------------------------------------------------------
def _rows_logon(df, fid):
    df = _time_parts(df.rename(columns={"user": "user_id"}))
    for r in df.itertuples(index=False):
        yield (r.dt.to_pydatetime(), r.user_id, r.pc, "logon", r.activity,
               r.pc, None, bool(r.after_hours), None, None, "{}", fid)


def _rows_device(df, fid):
    df = _time_parts(df.rename(columns={"user": "user_id"}))
    for r in df.itertuples(index=False):
        yield (r.dt.to_pydatetime(), r.user_id, r.pc, "device", r.activity,
               r.pc, None, bool(r.after_hours), None, None, "{}", fid)


def _rows_file(df, fid):
    df = _time_parts(df.rename(columns={"user": "user_id"}))
    df["bucket"] = df["filename"].map(aggregate._ext_bucket)
    for r in df.itertuples(index=False):
        yield (r.dt.to_pydatetime(), r.user_id, r.pc, "file", "FileWrite",
               r.filename, r.bucket, bool(r.after_hours), None, None, "{}", fid)


def _rows_http(df, fid):
    """http is selective: keep only flagged categories or after-hours browsing."""
    df = _time_parts(df.rename(columns={"user": "user_id"}))
    df["domain"] = df["url"].map(aggregate.domain_of)

    def category(host):
        if aggregate._matches(host, config.LEAK_DOMAINS):
            return "leak_site"
        if aggregate._matches(host, config.CLOUD_STORAGE_DOMAINS):
            return "cloud_storage"
        if aggregate._matches(host, config.JOB_SEARCH_DOMAINS):
            return "job_search"
        return None

    df["category"] = df["domain"].map(category)
    keep = df[df["category"].notna() | df["after_hours"]]
    dropped = len(df) - len(keep)
    for r in keep.itertuples(index=False):
        yield (r.dt.to_pydatetime(), r.user_id, r.pc, "http", "Visit",
               r.domain, r.category, bool(r.after_hours), None, None,
               json.dumps({"url": r.url}), fid)
    _rows_http.dropped += dropped


def _rows_email(df, fid):
    """email is selective: keep external, attachment-bearing, or after-hours mail.

    The keep/external decision is vectorised over the whole chunk; only the
    surviving rows are iterated in Python, so a 2.6M-row file stays fast.
    """
    df = _time_parts(df.rename(columns={"user": "user_id", "from": "from_addr"}))
    for col in ("to", "cc", "bcc"):
        if col not in df:
            df[col] = ""
    combined = (df["to"].fillna("") + ";" + df["cc"].fillna("")
                + ";" + df["bcc"].fillna(""))
    company_at = "@" + config.COMPANY_DOMAIN
    # external if any recipient address is not on the company domain.
    # Helper column names must NOT start with '_' -- itertuples drops those.
    n_at = combined.str.count("@")
    n_company = combined.str.count(re.escape(company_at))
    df["ext"] = n_at > n_company
    df["attach"] = pd.to_numeric(df["attachments"], errors="coerce").fillna(0).astype(int)
    df["sz"] = pd.to_numeric(df["size"], errors="coerce").fillna(0).astype("int64")
    df["nrecip"] = combined.apply(lambda s: len([p for p in s.split(";") if p.strip()]))

    keep = df[df["ext"] | (df["attach"] > 0) | df["after_hours"]]
    _rows_email.dropped += len(df) - len(keep)
    for r in keep.itertuples(index=False):
        yield (r.dt.to_pydatetime(), r.user_id, r.pc, "email", "Send",
               "{} recipient(s)".format(r.nrecip), None,
               bool(r.after_hours), bool(r.ext), int(r.sz),
               json.dumps({"from": getattr(r, "from_addr", None),
                           "n_recipients": int(r.nrecip),
                           "attachments": int(r.attach)}), fid)


_ROWFUNC = {"logon": _rows_logon, "device": _rows_device, "file": _rows_file,
            "http": _rows_http, "email": _rows_email}
_STREAMED = {"http", "email"}


# ---------------------------------------------------------------------------
# users
# ---------------------------------------------------------------------------
def populate_users(sample_users=None, progress=print):
    """Build investigation.users from LDAP + OCEAN + the answer key (eval only)."""
    ldap = _latest_ldap()
    psycho = read_csv(config.PSYCHOMETRIC, purpose="users: OCEAN scores")
    windows = labels.load_insiders(read_csv)

    users = ldap.merge(psycho.rename(columns={
        "O": "o_score", "C": "c_score", "E": "e_score",
        "A": "a_score", "N": "n_score"}), on="user_id", how="outer")

    if sample_users is not None:
        users = users[users["user_id"].isin(sample_users)]

    rows = []
    for r in users.itertuples(index=False):
        uid = r.user_id
        rows.append((
            uid, getattr(r, "employee_name", None), getattr(r, "email", None),
            getattr(r, "role", None), getattr(r, "business_unit", None),
            getattr(r, "functional_unit", None), getattr(r, "department", None),
            getattr(r, "supervisor", None),
            _int(getattr(r, "o_score", None)), _int(getattr(r, "c_score", None)),
            _int(getattr(r, "e_score", None)), _int(getattr(r, "a_score", None)),
            _int(getattr(r, "n_score", None)),
            _date(getattr(r, "ldap_first_month", None)),
            _date(getattr(r, "ldap_last_month", None)),
            bool(getattr(r, "is_terminated", False)),
            uid in windows,
            int(windows[uid][0][2]) if uid in windows else None,
        ))

    with fdb.connection() as conn:
        with conn.cursor() as cur:
            cur.execute("TRUNCATE investigation.users CASCADE")
            psycopg2.extras.execute_values(cur, """
                INSERT INTO investigation.users
                    (user_id, employee_name, email, role, business_unit,
                     functional_unit, department, supervisor,
                     o_score, c_score, e_score, a_score, n_score,
                     ldap_first_month, ldap_last_month, is_terminated,
                     ever_insider, insider_scenario)
                VALUES %s
            """, rows, page_size=1000)
    progress("users inserted: {}".format(len(rows)))
    return len(rows)


def _latest_ldap():
    """Latest LDAP row per user + first/last month present + terminated flag."""
    frames = []
    for path in sorted((DATA_ROOT / config.LDAP_DIR).glob("*.csv")):
        rel = "{}/{}".format(config.LDAP_DIR, path.name)
        snap = read_csv(rel, purpose="users: LDAP snapshot")
        year, month = path.stem.split("-")
        snap["month"] = pd.Timestamp(int(year), int(month), 1)
        frames.append(snap)
    ldap = pd.concat(frames, ignore_index=True)
    max_month = ldap["month"].max()

    span = ldap.groupby("user_id")["month"].agg(["min", "max"]).rename(
        columns={"min": "ldap_first_month", "max": "ldap_last_month"})
    latest = (ldap.sort_values("month").groupby("user_id").tail(1)
                  .set_index("user_id"))
    out = latest.join(span)
    out["is_terminated"] = out["ldap_last_month"] < max_month
    return out.reset_index()


# ---------------------------------------------------------------------------
# events
# ---------------------------------------------------------------------------
def populate_events(sample_users=None, verify_mode="quick",
                    max_stream_rows=None, progress=print):
    """Normalize every source into investigation.events. Returns a summary dict."""
    fids = _evidence_file_ids()
    _rows_http.dropped = 0
    _rows_email.dropped = 0
    counts = {}

    with fdb.connection() as conn:
        with conn.cursor() as cur:
            cur.execute("TRUNCATE investigation.events")

        for key in ("logon", "device", "file", "http", "email"):
            rel = config.SOURCES[key]
            fid = fids.get(rel)
            rowfunc = _ROWFUNC[key]
            inserted = 0

            if key in _STREAMED:
                scanned = 0
                reader = read_csv(rel, purpose="events: normalize {}".format(key),
                                  verify_mode=verify_mode, usecols=USECOLS[key],
                                  chunksize=config.STREAM_ROWS)
                for chunk in reader:
                    scanned += len(chunk)          # raw count, before filtering
                    sub = _filter(chunk, sample_users)
                    inserted += _flush(conn, list(rowfunc(sub, fid)))
                    if max_stream_rows and scanned >= max_stream_rows:
                        break
            else:
                df = _filter(read_csv(rel, purpose="events: normalize {}".format(key),
                                      verify_mode=verify_mode, usecols=USECOLS[key]),
                             sample_users)
                inserted += _flush(conn, list(rowfunc(df, fid)))

            counts[key] = inserted
            progress("  {:<7}: {:>9,} events".format(key, inserted))

    # backfill each user's activity span from the events we just wrote
    _update_user_activity_span()

    summary = {"counts": counts,
               "http_dropped": _rows_http.dropped,
               "email_dropped": _rows_email.dropped,
               "total": sum(counts.values())}
    progress("http rows dropped (not relevant): {:,}".format(_rows_http.dropped))
    progress("email rows dropped (not relevant): {:,}".format(_rows_email.dropped))
    return summary


def _flush(conn, rows):
    if not rows:
        return 0
    with conn.cursor() as cur:
        psycopg2.extras.execute_values(cur,
            "INSERT INTO investigation.events ({}) VALUES %s".format(", ".join(EVENT_COLS)),
            rows, page_size=10_000)
    return len(rows)


def _update_user_activity_span():
    with fdb.connection() as conn:
        with conn.cursor() as cur:
            cur.execute("""
                UPDATE investigation.users u
                   SET first_seen = s.first_seen,
                       last_seen  = s.last_seen
                  FROM (SELECT user_id, min(ts)::date AS first_seen,
                                       max(ts)::date AS last_seen
                          FROM investigation.events GROUP BY user_id) s
                 WHERE s.user_id = u.user_id
            """)


# ---------------------------------------------------------------------------
# small helpers
# ---------------------------------------------------------------------------
def _filter(df, users):
    return df if users is None else df[df["user"].isin(users)]


def _int(v):
    return None if v is None or (isinstance(v, float) and pd.isna(v)) else int(v)


def _date(v):
    return None if v is None or pd.isna(v) else pd.Timestamp(v).date()
