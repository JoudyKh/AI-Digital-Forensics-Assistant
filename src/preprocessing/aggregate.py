"""Turn raw event logs into per-(user, day) behavioural counters.

Small sources (logon, device, file) are read whole and aggregated in one shot.
The multi-GB sources (http, email) are fed chunk-by-chunk into a reducer that
accumulates counters -- and, for distinct-domain counts, a small set per
(user, day) -- without ever holding the whole file in memory.
"""

from urllib.parse import urlparse

import numpy as np
import pandas as pd

from . import config


# ---------------------------------------------------------------------------
# shared datetime helpers
# ---------------------------------------------------------------------------
def parse_dt(series):
    """Parse the dataset's 'MM/DD/YYYY HH:MM:SS' timestamps into datetime64."""
    return pd.to_datetime(series, format="%m/%d/%Y %H:%M:%S", errors="coerce")


def _add_time_parts(df):
    """Attach day, seconds-since-midnight, weekend and after-hours columns."""
    dt = df["dt"]
    df["day"] = dt.dt.normalize()
    df["secs"] = dt.dt.hour * 3600 + dt.dt.minute * 60 + dt.dt.second
    df["is_weekend"] = dt.dt.dayofweek >= 5           # Sat=5, Sun=6
    df["after_hours"] = (
        (dt.dt.hour < config.WORK_START_HOUR)
        | (dt.dt.hour >= config.WORK_END_HOUR)
        | df["is_weekend"]
    )
    return df


def domain_of(url):
    """Extract a bare lower-case host from a URL, e.g. 'www.dropbox.com'."""
    if not isinstance(url, str):
        return ""
    host = urlparse(url).netloc.lower()
    return host[4:] if host.startswith("www.") else host


def _matches(host, needles):
    return any(n in host for n in needles)


def _ext_bucket(filename):
    name = filename.lower() if isinstance(filename, str) else ""
    dot = name.rfind(".")
    ext = name[dot:] if dot != -1 else ""
    if ext in config.DOC_EXTENSIONS:
        return "doc"
    if ext in config.EXE_EXTENSIONS:
        return "exe"
    if ext in config.ARCHIVE_EXTENSIONS:
        return "archive"
    return "other"


# ---------------------------------------------------------------------------
# one-shot aggregations for the small sources
# ---------------------------------------------------------------------------
def aggregate_logon(df, primary_pc=None):
    """logon.csv -> per (user, day): logon/logoff counts, PCs, timing, after-hours."""
    df = df.rename(columns={"user": "user_id"}).copy()
    df["dt"] = parse_dt(df["date"])
    df = df.dropna(subset=["dt"])
    df = _add_time_parts(df)

    is_logon = df["activity"].eq("Logon")
    df["is_logon"] = is_logon.astype("int32")
    df["is_logoff"] = (~is_logon).astype("int32")
    df["ah_logon"] = (is_logon & df["after_hours"]).astype("int32")
    if primary_pc is not None:
        usual = df["user_id"].map(primary_pc)
        df["shared_pc"] = (is_logon & df["pc"].ne(usual)).astype("int32")
    else:
        df["shared_pc"] = 0

    g = df.groupby(["user_id", "day"])
    return pd.DataFrame({
        "logon_count":        g["is_logon"].sum(),
        "logoff_count":       g["is_logoff"].sum(),
        "n_distinct_pcs":     g["pc"].nunique(),
        "first_activity_sec": g["secs"].min(),
        "last_activity_sec":  g["secs"].max(),
        "after_hours_logons": g["ah_logon"].sum(),
        "logon_on_shared_pc": g["shared_pc"].sum(),
        "is_weekend":         g["is_weekend"].first(),
    })


def aggregate_device(df):
    """device.csv -> per (user, day): connect/disconnect counts, after-hours use."""
    df = df.rename(columns={"user": "user_id"}).copy()
    df["dt"] = parse_dt(df["date"])
    df = df.dropna(subset=["dt"])
    df = _add_time_parts(df)

    is_connect = df["activity"].eq("Connect")
    df["is_connect"] = is_connect.astype("int32")
    df["is_disconnect"] = (~is_connect).astype("int32")
    df["ah_device"] = (is_connect & df["after_hours"]).astype("int32")

    g = df.groupby(["user_id", "day"])
    return pd.DataFrame({
        "device_connects":    g["is_connect"].sum(),
        "device_disconnects": g["is_disconnect"].sum(),
        "after_hours_device": g["ah_device"].sum(),
    }).astype("int32")


def aggregate_file(df):
    """file.csv -> per (user, day): file-op counts bucketed by extension."""
    df = df.rename(columns={"user": "user_id"}).copy()
    df["dt"] = parse_dt(df["date"])
    df = df.dropna(subset=["dt"])
    df["day"] = df["dt"].dt.normalize()
    df["bucket"] = df["filename"].map(_ext_bucket)

    counts = (df.groupby(["user_id", "day", "bucket"]).size()
                .unstack("bucket", fill_value=0))
    for col in ("doc", "exe", "archive", "other"):
        if col not in counts:
            counts[col] = 0
    counts["file_count"] = counts[["doc", "exe", "archive", "other"]].sum(axis=1)
    return counts.rename(columns={
        "doc": "file_doc", "exe": "file_exe",
        "archive": "file_archive", "other": "file_other",
    })[["file_count", "file_doc", "file_exe", "file_archive", "file_other"]].astype("int32")


# ---------------------------------------------------------------------------
# streaming reducers for the multi-GB sources
# ---------------------------------------------------------------------------
class HttpReducer:
    """Accumulate http.csv counters across streamed chunks.

    Distinct-domain counting can't be summed across chunks, so we keep one small
    set of domains per (user, day). Since http.csv is chronological, each day's
    keys stay live only briefly, keeping the dict bounded.
    """

    def __init__(self):
        self._counts = {}   # (user, day) -> [visits, job, cloud, leak, after_hours]
        self._domains = {}  # (user, day) -> set(domains)

    def add(self, df):
        df = df.rename(columns={"user": "user_id"}).copy()
        df["dt"] = parse_dt(df["date"])
        df = df.dropna(subset=["dt"])
        df = _add_time_parts(df)
        df["domain"] = df["url"].map(domain_of)
        df["job"]   = df["domain"].map(lambda h: _matches(h, config.JOB_SEARCH_DOMAINS))
        df["cloud"] = df["domain"].map(lambda h: _matches(h, config.CLOUD_STORAGE_DOMAINS))
        df["leak"]  = df["domain"].map(lambda h: _matches(h, config.LEAK_DOMAINS))

        for (user, day), grp in df.groupby(["user_id", "day"]):
            key = (user, day)
            c = self._counts.get(key)
            if c is None:
                c = [0, 0, 0, 0, 0]
                self._counts[key] = c
                self._domains[key] = set()
            c[0] += len(grp)
            c[1] += int(grp["job"].sum())
            c[2] += int(grp["cloud"].sum())
            c[3] += int(grp["leak"].sum())
            c[4] += int(grp["after_hours"].sum())
            self._domains[key].update(grp["domain"].unique())

    def result(self):
        if not self._counts:
            return pd.DataFrame(
                columns=["http_count", "http_job_search", "http_cloud_storage",
                         "http_leak_site", "http_after_hours", "http_distinct_domains"]
            ).rename_axis(["user_id", "day"])
        rows, index = [], []
        for key, c in self._counts.items():
            index.append(key)
            rows.append(c + [len(self._domains[key])])
        idx = pd.MultiIndex.from_tuples(index, names=["user_id", "day"])
        return pd.DataFrame(rows, index=idx, columns=[
            "http_count", "http_job_search", "http_cloud_storage",
            "http_leak_site", "http_after_hours", "http_distinct_domains",
        ]).astype("int32")


class EmailReducer:
    """Accumulate email.csv counters across streamed chunks."""

    def __init__(self):
        self._agg = {}  # (user, day) -> [sent, external, recipients, attachments, size]

    @staticmethod
    def _recipients(row):
        parts = []
        for field in ("to", "cc", "bcc"):
            val = row.get(field)
            if isinstance(val, str) and val:
                parts.extend(val.split(";"))
        return [p.strip() for p in parts if p.strip()]

    def add(self, df):
        df = df.rename(columns={"user": "user_id"}).copy()
        df["dt"] = parse_dt(df["date"])
        df = df.dropna(subset=["dt"])
        df["day"] = df["dt"].dt.normalize()

        for _, row in df.iterrows():
            key = (row["user_id"], row["day"])
            a = self._agg.get(key)
            if a is None:
                a = [0, 0, 0, 0, 0]
                self._agg[key] = a
            recips = self._recipients(row)
            external = sum(1 for r in recips
                           if "@" in r and not r.lower().endswith("@" + config.COMPANY_DOMAIN))
            a[0] += 1                                   # sent
            a[1] += 1 if external else 0                # message with an external recipient
            a[2] += len(recips)                         # total recipients
            a[3] += int(row.get("attachments") or 0)    # attachments
            a[4] += int(row.get("size") or 0)           # bytes
        return self

    def result(self):
        cols = ["email_sent", "email_external", "email_recipients",
                "email_attachments", "email_total_size"]
        if not self._agg:
            return pd.DataFrame(columns=cols).rename_axis(["user_id", "day"])
        idx = pd.MultiIndex.from_tuples(self._agg.keys(), names=["user_id", "day"])
        return pd.DataFrame(list(self._agg.values()), index=idx, columns=cols)


def primary_pc_map(logon_df):
    """Each user's most-frequently-used PC -- baseline for 'shared PC' detection."""
    df = logon_df.rename(columns={"user": "user_id"})
    df = df[df["activity"].eq("Logon")]
    modes = (df.groupby("user_id")["pc"]
               .agg(lambda s: s.value_counts().index[0] if len(s) else None))
    return modes.to_dict()
