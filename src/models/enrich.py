"""Feature-enrichment experiments aimed at higher recall at a smaller review budget.

Baseline uses per-user (self) normalisation. Here we add:
  * unused raw signals (activity timing, shared-PC logons),
  * peer-relative z-scores (deviation from same-role colleagues).

Each variant is trained, rolled up to the user by max daily anomaly, and judged
by user-level ROC and the recall@K curve. We adopt a variant only if it lifts
recall at the budgets that matter (K = 100-200).
"""

import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest
from sklearn.metrics import roc_auc_score
from sklearn.preprocessing import StandardScaler

from forensics import db as fdb
from .anomaly import FEATURES

# strong behavioural signals to also express relative to role peers
PEER_FEATURES = ["after_hours_logons", "device_connects", "http_leak_site",
                 "http_job_search", "http_cloud_storage", "email_external",
                 "file_exe", "logon_on_shared_pc", "http_after_hours"]

EXTRA_RAW = ["first_activity_sec", "last_activity_sec", "logon_on_shared_pc"]


def _load():
    with fdb.connection() as conn:
        return pd.read_sql_query("""
            SELECT f.*, u.ever_insider
              FROM analytics.user_day_features f
              JOIN investigation.users u ON u.user_id = f.user_id
             WHERE f.build_run_id = (SELECT max(id) FROM analytics.feature_build_runs)
        """, conn)


def _zscore(df, cols, by):
    g = df.groupby(by)[cols]
    means, stds = g.transform("mean"), g.transform("std").replace(0, np.nan)
    return ((df[cols] - means) / stds).fillna(0.0)


def _user_roc_recall(df, anomaly, y_col="ever_insider"):
    tmp = pd.DataFrame({"user_id": df["user_id"], "s": anomaly,
                        "y": df[y_col].astype(int)})
    u = tmp.groupby("user_id").agg(risk=("s", "max"), y=("y", "first")).reset_index()
    roc = roc_auc_score(u["y"], u["risk"])
    ranked = u.sort_values("risk", ascending=False)
    tot = int(u["y"].sum())
    recall = {K: int(ranked.head(K)["y"].sum()) for K in (100, 150, 200, 250, 300)}
    return roc, recall, tot


def _fit_score(X, seed=42):
    Xs = StandardScaler().fit_transform(X)
    m = IsolationForest(n_estimators=100, max_samples=512, max_features=0.8,
                        contamination=0.01, random_state=seed, n_jobs=-1)
    m.fit(Xs)
    return -m.score_samples(Xs)


def compare(progress=print):
    df = _load()
    base = df[FEATURES].copy()
    base["is_weekend"] = base["is_weekend"].astype(int)
    base = base.apply(pd.to_numeric, errors="coerce")
    base = base.fillna(base.median())

    # --- variant A: baseline (self z-score) ---
    self_z = _zscore(pd.concat([base, df[["user_id"]]], axis=1),
                     list(base.columns), "user_id")

    # --- variant B: self + extra raw timing/shared-pc, self-normalised ---
    extra = df[EXTRA_RAW].apply(pd.to_numeric, errors="coerce").fillna(0.0)
    extra_z = _zscore(pd.concat([extra, df[["user_id"]]], axis=1),
                      EXTRA_RAW, "user_id")

    # --- variant C: self + peer(role)-relative z-scores ---
    peer_src = df[PEER_FEATURES].apply(pd.to_numeric, errors="coerce").fillna(0.0)
    peer_src["role"] = df["role"].fillna("UNKNOWN")
    peer_z = _zscore(peer_src, PEER_FEATURES, "role").add_prefix("peer_")

    variants = {
        "A_self (baseline)": self_z,
        "B_self+timing":     pd.concat([self_z, extra_z], axis=1),
        "C_self+peer":       pd.concat([self_z, peer_z], axis=1),
        "D_self+timing+peer": pd.concat([self_z, extra_z, peer_z], axis=1),
    }

    progress("{:<20} {:>8}   recall@ 100/150/200/250/300".format("variant", "roc"))
    for name, X in variants.items():
        roc, rec, tot = _user_roc_recall(df, _fit_score(X.to_numpy()))
        progress("{:<20} {:>8.3f}   {}".format(
            name, roc, "  ".join("{}".format(rec[k]) for k in (100, 150, 200, 250, 300))))
    progress("(insiders total = {})".format(tot))
