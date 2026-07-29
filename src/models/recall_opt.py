"""Recall-focused analysis of the user-level detector.

In insider-threat detection a missed insider (false negative) is far costlier
than a false alarm, so recall is the priority. Two levers:

  1. how per-day anomaly scores are rolled up to a per-user risk, and
  2. the operating point (how many users the analyst reviews).

This module compares roll-up strategies by user-level ROC and, above all, by the
recall@K curve -- how many of the 70 insiders are caught for a given review budget.
"""

import numpy as np
import pandas as pd
from sklearn.metrics import roc_auc_score

from forensics import db as fdb


def _load():
    with fdb.connection() as conn:
        scores = pd.read_sql_query("""
            SELECT s.user_id, s.anomaly_score, s.is_flagged, u.ever_insider
              FROM analytics.anomaly_scores s
              JOIN investigation.users u ON u.user_id = s.user_id
             WHERE s.model_run_id = (SELECT max(id) FROM analytics.model_runs
                                      WHERE model_name = 'isolation_forest')
        """, conn)
    return scores


def _rollups(scores):
    """One risk value per user under several aggregation strategies."""
    g = scores.groupby("user_id")
    out = pd.DataFrame({
        "ever_insider": g["ever_insider"].first(),
        "max":          g["anomaly_score"].max(),
        "mean_top3":    g["anomaly_score"].apply(lambda s: s.nlargest(3).mean()),
        "p95":          g["anomaly_score"].quantile(0.95),
        "anom_days":    g["is_flagged"].sum(),          # # of flagged days
        "mean":         g["anomaly_score"].mean(),
    }).reset_index()
    return out


def recall_curve(df, score_col, Ks=(50, 100, 150, 200, 250, 300)):
    ranked = df.sort_values(score_col, ascending=False)
    total_ins = int(df["ever_insider"].sum())
    row = {}
    for K in Ks:
        caught = int(ranked.head(K)["ever_insider"].sum())
        row[K] = "{}/{} ({:.0f}%)".format(caught, total_ins, 100 * caught / total_ins)
    return row


def compare(progress=print):
    scores = _load()
    df = _rollups(scores)
    y = df["ever_insider"].astype(int).to_numpy()

    strategies = ["max", "mean_top3", "p95", "anom_days", "mean"]
    progress("-- roll-up strategy: user-level ROC-AUC --")
    rocs = {}
    for s in strategies:
        rocs[s] = roc_auc_score(y, df[s])
        progress("  {:<10} roc_auc={:.3f}".format(s, rocs[s]))
    best = max(strategies, key=lambda s: rocs[s])
    progress("best roll-up: {}\n".format(best))

    progress("-- recall @ review budget K --")
    progress("  {:<10} {}".format("strategy",
             "  ".join("K={}".format(k) for k in (50, 100, 150, 200, 250, 300))))
    for s in strategies:
        row = recall_curve(df, s)
        progress("  {:<10} {}".format(s, "  ".join(row[k] for k in row)))
    return df, best, rocs
