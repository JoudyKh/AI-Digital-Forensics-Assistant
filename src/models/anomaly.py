"""Unsupervised behavioural anomaly detection with Isolation Forest.

The model learns what a normal user-day looks like from the feature matrix
WITHOUT any labels, then scores every day by how anomalous it is. The insider
labels are read only afterwards, to evaluate the scores -- they never enter
training, which mirrors a real deployment where no answer key exists.
"""

import json

import numpy as np
import pandas as pd
import psycopg2.extras
from sklearn.ensemble import IsolationForest
from sklearn.metrics import (average_precision_score, precision_recall_fscore_support,
                             roc_auc_score)
from sklearn.preprocessing import StandardScaler

from forensics import db as fdb

# Behavioural + personality features fed to the model. No identifiers, no labels.
FEATURES = [
    "logon_count", "logoff_count", "n_distinct_pcs", "after_hours_logons",
    "device_connects", "device_disconnects", "after_hours_device",
    "http_count", "http_distinct_domains", "http_job_search", "http_cloud_storage",
    "http_leak_site", "http_after_hours",
    "email_sent", "email_external", "email_recipients", "email_attachments",
    "email_total_size",
    "file_count", "file_doc", "file_exe", "file_archive", "file_other",
    "is_weekend",
    "o_score", "c_score", "e_score", "a_score", "n_score",
]


def load_features(build_run_id=None):
    """Load the latest (or a given) feature matrix from the database."""
    where = ("WHERE build_run_id = %(rid)s" if build_run_id else
             "WHERE build_run_id = (SELECT max(id) FROM analytics.feature_build_runs)")
    sql = "SELECT * FROM analytics.user_day_features {}".format(where)
    with fdb.connection() as conn:
        df = pd.read_sql_query(sql, conn, params={"rid": build_run_id})
    return df


def _per_user_zscore(df, X):
    """Rewrite each feature as a deviation from that user's own baseline.

    A malicious day then stands out relative to the user's normal behaviour,
    not relative to the whole company -- the key signal for insider threat.
    """
    Z = X.copy()
    Z["user_id"] = df["user_id"].to_numpy()
    grp = Z.groupby("user_id")
    means = grp.transform("mean")
    stds = grp.transform("std").replace(0, np.nan)
    Z = (Z.drop(columns="user_id") - means) / stds
    return Z.fillna(0.0)                    # users with a single day -> 0 deviation


def run_anomaly_detection(contamination=0.01, n_estimators=100, max_samples=512,
                          max_features=0.8, per_user=True,
                          build_run_id=None, seed=42, progress=print):
    """Train Isolation Forest, score every user-day, evaluate, and store results."""
    df = load_features(build_run_id)
    progress("Loaded {:,} user-day rows  (per_user={})".format(len(df), per_user))

    # ---- feature matrix (numbers only; labels kept aside) ------------------
    X = df[FEATURES].copy()
    X["is_weekend"] = X["is_weekend"].astype(int)
    X = X.apply(pd.to_numeric, errors="coerce")
    X = X.fillna(X.median())               # OCEAN gaps -> median; counts already 0
    y = df["is_malicious_day"].astype(int).to_numpy()

    if per_user:
        X = _per_user_zscore(df, X)
    Xs = StandardScaler().fit_transform(X)

    # ---- train UNSUPERVISED (y is never passed here) -----------------------
    progress("Training Isolation Forest (unsupervised) ...")
    model = IsolationForest(n_estimators=n_estimators, max_samples=max_samples,
                            max_features=max_features, contamination=contamination,
                            random_state=seed, n_jobs=-1)
    model.fit(Xs)

    # higher score = more anomalous
    scores = -model.score_samples(Xs)
    flagged = model.predict(Xs) == -1

    # ---- evaluate against the held-out labels ------------------------------
    roc = roc_auc_score(y, scores)
    pr_auc = average_precision_score(y, scores)
    prec, rec, f1, _ = precision_recall_fscore_support(
        y, flagged.astype(int), average="binary", zero_division=0)
    threshold = float(scores[flagged].min()) if flagged.any() else float("nan")

    metrics = {"roc_auc": float(roc), "pr_auc": float(pr_auc),
               "precision": float(prec), "recall": float(rec), "f1": float(f1),
               "n_flagged": int(flagged.sum()), "n_malicious": int(y.sum())}
    progress("ROC-AUC={roc_auc:.3f}  PR-AUC={pr_auc:.3f}  "
             "precision={precision:.3f}  recall={recall:.3f}  F1={f1:.3f}".format(**metrics))

    params = {"contamination": contamination, "n_estimators": n_estimators,
              "max_samples": max_samples, "max_features": max_features,
              "per_user": per_user}
    _store(df, scores, flagged, params, threshold, metrics)
    return metrics


def _store(df, scores, flagged, params, threshold, metrics):
    """Persist the model run and its per-day scores."""
    build_run_id = int(df["build_run_id"].iloc[0])
    with fdb.connection() as conn:
        with conn.cursor() as cur:
            cur.execute("""
                INSERT INTO analytics.model_runs
                    (model_name, build_run_id, params, roc_auc, pr_auc,
                     precision_val, recall_val, f1_val, threshold, notes)
                VALUES ('isolation_forest', %s, %s, %s, %s, %s, %s, %s, %s, %s)
                RETURNING id
            """, (build_run_id, json.dumps(params),
                  metrics["roc_auc"], metrics["pr_auc"], metrics["precision"],
                  metrics["recall"], metrics["f1"], threshold,
                  "unsupervised; tuned by time-split; labels for evaluation only"))
            model_run_id = cur.fetchone()[0]

            rows = list(zip([model_run_id] * len(df),
                            df["user_id"], df["day"],
                            scores.astype(float),
                            flagged.tolist(),
                            df["is_malicious_day"].astype(bool).tolist()))
            psycopg2.extras.execute_values(cur, """
                INSERT INTO analytics.anomaly_scores
                    (model_run_id, user_id, day, anomaly_score, is_flagged, is_malicious_day)
                VALUES %s
            """, rows, page_size=10_000)
    return model_run_id
