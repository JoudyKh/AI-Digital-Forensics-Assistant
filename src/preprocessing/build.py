"""Orchestrate the user-day feature build: read -> aggregate -> merge -> label -> store.

Every raw read goes through the evidence-verified ``forensics.read_csv``, so a
feature build cannot silently consume tampered evidence. The run records the
SHA-256 of each source file it used, extending the chain of custody into the
derived matrix.
"""

import json
from pathlib import Path

import pandas as pd
import psycopg2.extras

from forensics import db as fdb
from forensics import read_csv, verify_file
from forensics.config import DATA_ROOT

from . import aggregate, config, labels

# Exact column order of analytics.user_day_features (minus build_run_id).
FEATURE_COLUMNS = [
    "user_id", "day", "is_weekend",
    "logon_count", "logoff_count", "n_distinct_pcs",
    "first_activity_sec", "last_activity_sec", "after_hours_logons", "logon_on_shared_pc",
    "device_connects", "device_disconnects", "after_hours_device",
    "http_count", "http_distinct_domains", "http_job_search",
    "http_cloud_storage", "http_leak_site", "http_after_hours",
    "email_sent", "email_external", "email_recipients", "email_attachments", "email_total_size",
    "file_count", "file_doc", "file_exe", "file_archive", "file_other",
    "role", "business_unit", "functional_unit", "department", "is_employed",
    "o_score", "c_score", "e_score", "a_score", "n_score",
    "is_malicious_day", "is_malicious_user", "scenario",
]

COUNT_COLUMNS = [
    "logon_count", "logoff_count", "n_distinct_pcs", "after_hours_logons",
    "logon_on_shared_pc", "device_connects", "device_disconnects", "after_hours_device",
    "http_count", "http_distinct_domains", "http_job_search", "http_cloud_storage",
    "http_leak_site", "http_after_hours", "email_sent", "email_external",
    "email_recipients", "email_attachments", "email_total_size",
    "file_count", "file_doc", "file_exe", "file_archive", "file_other",
]


# ---------------------------------------------------------------------------
# static attributes
# ---------------------------------------------------------------------------
def load_psychometric():
    df = read_csv(config.PSYCHOMETRIC, purpose="load OCEAN psychometric scores")
    return df.rename(columns={
        "user_id": "user_id", "O": "o_score", "C": "c_score",
        "E": "e_score", "A": "a_score", "N": "n_score",
    })[["user_id", "o_score", "c_score", "e_score", "a_score", "n_score"]]


def load_ldap_snapshots():
    """Concatenate every monthly LDAP snapshot with a 'month' key for joining."""
    frames = []
    for path in sorted((DATA_ROOT / config.LDAP_DIR).glob("*.csv")):
        rel = "{}/{}".format(config.LDAP_DIR, path.name)
        snap = read_csv(rel, purpose="load LDAP org snapshot")
        year, month = path.stem.split("-")
        snap["month"] = pd.Timestamp(int(year), int(month), 1)
        frames.append(snap.rename(columns={"user_id": "user_id"}))
    ldap = pd.concat(frames, ignore_index=True)
    return ldap[["user_id", "month", "role", "business_unit",
                 "functional_unit", "department"]]


def choose_sample_users(windows, all_users, n_insiders=20, n_normal=30):
    """Deterministic sample: some insiders (so malicious days exist) + some normals."""
    insiders = sorted(windows)[:n_insiders]
    normals = [u for u in sorted(all_users) if u not in windows][:n_normal]
    return set(insiders) | set(normals)


# ---------------------------------------------------------------------------
# per-source aggregation
# ---------------------------------------------------------------------------
def _filter_users(df, users):
    return df if users is None else df[df["user"].isin(users)]


def aggregate_small_sources(users, verify_mode, primary_pc):
    logon = _filter_users(
        read_csv(config.SOURCES["logon"], purpose="daily logon features",
                 verify_mode=verify_mode), users)
    device = _filter_users(
        read_csv(config.SOURCES["device"], purpose="daily device features",
                 verify_mode=verify_mode), users)
    file_ = _filter_users(
        read_csv(config.SOURCES["file"], purpose="daily file features",
                 verify_mode=verify_mode), users)
    return (aggregate.aggregate_logon(logon, primary_pc=primary_pc),
            aggregate.aggregate_device(device),
            aggregate.aggregate_file(file_))


def aggregate_stream(source_key, reducer, users, verify_mode, max_rows=None):
    """Stream one multi-GB source through *reducer*, filtering to *users*."""
    scanned = 0
    reader = read_csv(config.SOURCES[source_key],
                      purpose="daily {} features".format(source_key),
                      verify_mode=verify_mode, chunksize=config.STREAM_ROWS)
    for chunk in reader:
        reducer.add(_filter_users(chunk, users))
        scanned += len(chunk)
        if max_rows is not None and scanned >= max_rows:
            break
    return reducer.result(), scanned


# ---------------------------------------------------------------------------
# the full build
# ---------------------------------------------------------------------------
def build_features(sample=True, verify_mode="quick", max_stream_rows=None,
                   n_insiders=20, n_normal=30, progress=print):
    """Produce the (user, day) feature matrix. Returns (DataFrame, meta dict)."""
    windows = labels.load_insiders(read_csv)
    psycho = load_psychometric()
    ldap = load_ldap_snapshots()

    all_users = set(psycho["user_id"])
    users = choose_sample_users(windows, all_users, n_insiders, n_normal) if sample else None
    if sample and max_stream_rows is None:
        max_stream_rows = 2_000_000     # keep sample http/email fast during dev
    progress("Users in build: {}".format("ALL (1000)" if users is None else len(users)))

    # primary PC needs the full logon table (small), before user filtering
    logon_all = read_csv(config.SOURCES["logon"], purpose="primary-PC baseline",
                         verify_mode=verify_mode)
    primary_pc = aggregate.primary_pc_map(logon_all)

    progress("Aggregating logon / device / file ...")
    logon_f, device_f, file_f = aggregate_small_sources(users, verify_mode, primary_pc)

    progress("Streaming http ...")
    http_f, http_rows = aggregate_stream("http", aggregate.HttpReducer(), users,
                                         verify_mode, max_stream_rows)
    progress("  http rows scanned: {:,}".format(http_rows))

    progress("Streaming email ...")
    email_f, email_rows = aggregate_stream("email", aggregate.EmailReducer(), users,
                                           verify_mode, max_stream_rows)
    progress("  email rows scanned: {:,}".format(email_rows))

    # ---- merge every source on (user_id, day) ------------------------------
    progress("Merging sources ...")
    merged = logon_f
    for frame in (device_f, file_f, http_f, email_f):
        merged = merged.join(frame, how="outer")
    merged = merged.reset_index()

    for col in COUNT_COLUMNS:
        if col not in merged:
            merged[col] = 0
    merged[COUNT_COLUMNS] = merged[COUNT_COLUMNS].fillna(0)

    # calendar flag straight from the date (independent of any source)
    merged["is_weekend"] = merged["day"].dt.dayofweek >= 5

    # ---- static attributes -------------------------------------------------
    progress("Joining static attributes (LDAP, OCEAN) ...")
    merged["month"] = merged["day"].values.astype("datetime64[M]")
    merged = merged.merge(ldap, on=["user_id", "month"], how="left")
    merged["is_employed"] = merged["role"].notna()
    merged = merged.merge(psycho, on="user_id", how="left")

    # ---- labels ------------------------------------------------------------
    progress("Applying labels ...")
    merged = labels.apply_labels(merged, windows)

    merged["day"] = merged["day"].dt.date
    features = merged.reindex(columns=FEATURE_COLUMNS)

    # ---- lock down dtypes so the DB (integer / smallint columns) accepts them --
    # count columns never have nulls -> plain int; nullable columns -> pandas Int
    features[COUNT_COLUMNS] = features[COUNT_COLUMNS].fillna(0).astype("int64")
    for col in ("first_activity_sec", "last_activity_sec",
                "o_score", "c_score", "e_score", "a_score", "n_score", "scenario"):
        features[col] = features[col].astype("Int64")
    for col in ("is_weekend", "is_employed", "is_malicious_day", "is_malicious_user"):
        features[col] = features[col].astype(bool)

    meta = {
        "sample": sample,
        "n_rows": len(features),
        "n_users": features["user_id"].nunique(),
        "n_days": features["day"].nunique(),
        "n_malicious": int(features["is_malicious_day"].sum()),
        "http_rows_scanned": http_rows,
        "email_rows_scanned": email_rows,
        "params": {"work_start": config.WORK_START_HOUR, "work_end": config.WORK_END_HOUR,
                   "verify_mode": verify_mode, "max_stream_rows": max_stream_rows},
    }
    return features, meta


# ---------------------------------------------------------------------------
# persistence
# ---------------------------------------------------------------------------
def _source_hashes():
    """SHA-256 of every source file, straight from the sealed registry."""
    paths = list(config.SOURCES.values()) + [config.PSYCHOMETRIC, config.INSIDERS]
    with fdb.cursor() as cur:
        cur.execute(
            "SELECT relative_path, sha256 FROM evidence.evidence_files "
            "WHERE relative_path = ANY(%s)", (paths,))
        return {r["relative_path"]: r["sha256"] for r in cur.fetchall()}


def load_to_db(features, meta):
    """Insert a build run and its feature rows. Returns the build_run_id."""
    with fdb.connection() as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                INSERT INTO analytics.feature_build_runs
                    (granularity, is_sample, source_hashes, n_rows, n_users,
                     n_days, n_malicious, params, notes)
                VALUES ('user-day', %s, %s, %s, %s, %s, %s, %s, %s)
                RETURNING id
                """,
                (meta["sample"], json.dumps(_source_hashes()), meta["n_rows"],
                 meta["n_users"], meta["n_days"], meta["n_malicious"],
                 json.dumps(meta["params"]),
                 "sample build" if meta["sample"] else "full build"),
            )
            run_id = cur.fetchone()[0]

            # astype(object) turns numpy/pandas scalars into python natives;
            # .where then maps every NaN/NaT/<NA> to SQL NULL.
            obj = features.astype(object).where(features.notna(), None)
            cols = ["build_run_id"] + FEATURE_COLUMNS
            rows = [(run_id,) + tuple(rec) for rec in obj.itertuples(index=False, name=None)]
            psycopg2.extras.execute_values(
                cur,
                "INSERT INTO analytics.user_day_features ({}) VALUES %s".format(", ".join(cols)),
                rows, page_size=10_000,
            )
    return run_id


def export_parquet(features, run_id, out_dir=None):
    """Write the matrix to data/processed/ for fast model training."""
    out_dir = Path(out_dir) if out_dir else (DATA_ROOT / "processed")
    out_dir.mkdir(parents=True, exist_ok=True)
    path = out_dir / "user_day_features_run{}.parquet".format(run_id)
    features.to_parquet(path, index=False)
    return path
