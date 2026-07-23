"""Build the behavioural feature matrix (user_day_features) FROM the events table.

This is the aggregation layer: events (one row per action) -> features (one row
per user-day). It runs as a single SQL GROUP BY over the indexed events table --
seconds, not the minutes a raw re-read of the 14 GB sources would take -- so the
events table is the single source of truth for the feature layer.

Because events stores http/email selectively (the forensically relevant subset),
the http_/email_ counters here reflect that subset -- which is exactly the strong
insider signal (leak sites, job hunting, external mail), not benign volume.
"""

import pandas as pd

from forensics import db as fdb
from forensics import read_csv

from . import build, labels

# One GROUP BY produces every behavioural + static column except the labels.
_AGG_SQL = """
SELECT
    e.user_id,
    e.ts::date AS day,
    (extract(dow from e.ts::date) IN (0, 6))                                    AS is_weekend,

    count(*) FILTER (WHERE source_type='logon' AND activity='Logon')::int        AS logon_count,
    count(*) FILTER (WHERE source_type='logon' AND activity='Logoff')::int       AS logoff_count,
    count(DISTINCT pc) FILTER (WHERE source_type='logon')::int                   AS n_distinct_pcs,
    min(extract(hour from ts)*3600 + extract(minute from ts)*60
        + extract(second from ts))::int                                         AS first_activity_sec,
    max(extract(hour from ts)*3600 + extract(minute from ts)*60
        + extract(second from ts))::int                                         AS last_activity_sec,
    count(*) FILTER (WHERE source_type='logon' AND is_after_hours)::int          AS after_hours_logons,
    0                                                                           AS logon_on_shared_pc,

    count(*) FILTER (WHERE source_type='device' AND activity='Connect')::int     AS device_connects,
    count(*) FILTER (WHERE source_type='device' AND activity='Disconnect')::int  AS device_disconnects,
    count(*) FILTER (WHERE source_type='device' AND is_after_hours)::int         AS after_hours_device,

    count(*) FILTER (WHERE source_type='http')::int                             AS http_count,
    count(DISTINCT object) FILTER (WHERE source_type='http')::int               AS http_distinct_domains,
    count(*) FILTER (WHERE category='job_search')::int                          AS http_job_search,
    count(*) FILTER (WHERE category='cloud_storage')::int                       AS http_cloud_storage,
    count(*) FILTER (WHERE category='leak_site')::int                           AS http_leak_site,
    count(*) FILTER (WHERE source_type='http' AND is_after_hours)::int          AS http_after_hours,

    count(*) FILTER (WHERE source_type='email')::int                           AS email_sent,
    count(*) FILTER (WHERE source_type='email' AND is_external)::int            AS email_external,
    coalesce(sum((detail->>'n_recipients')::int)
             FILTER (WHERE source_type='email'), 0)::int                        AS email_recipients,
    coalesce(sum((detail->>'attachments')::int)
             FILTER (WHERE source_type='email'), 0)::int                        AS email_attachments,
    coalesce(sum(size_bytes) FILTER (WHERE source_type='email'), 0)::bigint     AS email_total_size,

    count(*) FILTER (WHERE source_type='file')::int                            AS file_count,
    count(*) FILTER (WHERE source_type='file' AND category='doc')::int          AS file_doc,
    count(*) FILTER (WHERE source_type='file' AND category='exe')::int          AS file_exe,
    count(*) FILTER (WHERE source_type='file' AND category='archive')::int      AS file_archive,
    count(*) FILTER (WHERE source_type='file' AND category='other')::int        AS file_other
FROM investigation.events e
GROUP BY e.user_id, e.ts::date
"""

# static attributes joined in Python (users is only 1000 rows)
_USERS_SQL = """
SELECT user_id, role, business_unit, functional_unit, department,
       (role IS NOT NULL) AS is_employed,
       o_score, c_score, e_score, a_score, n_score
  FROM investigation.users
"""


def build_from_events(progress=print):
    """Aggregate events -> the (user, day) feature matrix. Returns (df, meta)."""
    progress("Aggregating events -> user-day features (SQL) ...")
    with fdb.connection() as conn:
        feats = pd.read_sql_query(_AGG_SQL, conn)
        users = pd.read_sql_query(_USERS_SQL, conn)
    progress("  {:,} user-day rows".format(len(feats)))
    feats = feats.merge(users, on="user_id", how="left")

    # labels are added here (Python), never fed to the model -- evaluation only
    progress("Applying evaluation labels ...")
    feats["day"] = pd.to_datetime(feats["day"])
    windows = labels.load_insiders(read_csv)
    feats = labels.apply_labels(feats, windows)
    feats["day"] = feats["day"].dt.date

    feats = feats.reindex(columns=build.FEATURE_COLUMNS)
    feats[build.COUNT_COLUMNS] = feats[build.COUNT_COLUMNS].fillna(0).astype("int64")
    for col in ("first_activity_sec", "last_activity_sec",
                "o_score", "c_score", "e_score", "a_score", "n_score", "scenario"):
        feats[col] = feats[col].astype("Int64")
    for col in ("is_weekend", "is_employed", "is_malicious_day", "is_malicious_user"):
        feats[col] = feats[col].astype(bool)

    meta = {
        "sample": False,
        "n_rows": len(feats),
        "n_users": feats["user_id"].nunique(),
        "n_days": feats["day"].nunique(),
        "n_malicious": int(feats["is_malicious_day"].sum()),
        "params": {"source": "investigation.events", "http_email": "selective"},
    }
    return feats, meta
