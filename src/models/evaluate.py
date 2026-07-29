"""Evaluate the detector against ground truth.

Reports the metrics that actually matter for an imbalanced, human-in-the-loop
forensic assistant -- ROC-AUC / PR-AUC (threshold-free), the confusion matrix at
chosen review budgets, the minimum budget for a target recall, and a per-scenario
breakdown of which insider types are hard to catch. Plain accuracy is reported
too, with the caveat that it is misleading here (flagging nobody scores ~93%).
"""

import pandas as pd
from sklearn.metrics import average_precision_score, roc_auc_score

from forensics import db as fdb


def load(progress=None):
    """User-level risk + ground-truth label + insider scenario, ranked."""
    with fdb.connection() as conn:
        df = pd.read_sql_query("""
            SELECT r.user_id, r.risk_score, r.risk_tier,
                   r.ever_insider, u.insider_scenario AS scenario
              FROM analytics.user_risk r
              JOIN investigation.users u ON u.user_id = r.user_id
             WHERE r.model_run_id = (SELECT max(model_run_id) FROM analytics.user_risk)
        """, conn)
    df = df.sort_values("risk_score", ascending=False).reset_index(drop=True)
    df["rank"] = df.index + 1
    return df


def metrics_at_k(df, K):
    """Confusion matrix and metrics if the analyst reviews the top-K users."""
    n = len(df)
    p = int(df["ever_insider"].sum())
    flagged = df["rank"] <= K
    tp = int((flagged & df["ever_insider"]).sum())
    fp = int((flagged & ~df["ever_insider"]).sum())
    fn, tn = p - tp, (n - p) - fp
    rec = tp / p if p else 0.0
    prec = tp / (tp + fp) if tp + fp else 0.0
    return {"K": K, "TP": tp, "FP": fp, "FN": fn, "TN": tn,
            "recall": rec, "precision": prec,
            "accuracy": (tp + tn) / n,
            "f1": 2 * prec * rec / (prec + rec) if prec + rec else 0.0}


def min_k_for_recall(df, target=1.0):
    p = int(df["ever_insider"].sum())
    caught = df.sort_values("rank")["ever_insider"].cumsum()
    hit = caught[caught >= target * p]
    return int(df.loc[hit.index[0], "rank"]) if len(hit) else len(df)


def scenario_difficulty(df):
    """Average detection rank per insider scenario (higher rank = harder)."""
    ins = df[df["ever_insider"]]
    return (ins.groupby("scenario")
               .agg(insiders=("user_id", "count"),
                    avg_rank=("rank", "mean"),
                    worst_rank=("rank", "max"))
               .round(1).reset_index())


def evaluate(review_budgets=(70, 100, 150, 200, 300), progress=print):
    df = load()
    y = df["ever_insider"].astype(int)
    n, p = len(df), int(y.sum())

    roc = roc_auc_score(y, df["risk_score"])
    pr = average_precision_score(y, df["risk_score"])
    k100 = min_k_for_recall(df, 1.0)

    progress("== detector vs ground truth ==")
    progress("users={}  insiders={}  ({:.1%})".format(n, p, p / n))
    progress("ROC-AUC = {:.3f}   PR-AUC = {:.3f}   (PR baseline = {:.3f})"
             .format(roc, pr, p / n))
    progress("100% recall reached at top-{}  -> review {} users, ignore {}"
             .format(k100, k100, n - k100))

    progress("\noperating points:")
    progress("  {:<7} {:>4}{:>4}{:>4}{:>4}  {:>7}{:>7}{:>7}{:>6}".format(
        "top-K", "TP", "FP", "FN", "TN", "recall", "prec", "acc", "f1"))
    rows = [metrics_at_k(df, K) for K in review_budgets]
    for m in rows:
        progress("  {:<7} {:>4}{:>4}{:>4}{:>4}  {:>6.0%}{:>7.0%}{:>7.0%}{:>6.2f}".format(
            "top-{}".format(m["K"]), m["TP"], m["FP"], m["FN"], m["TN"],
            m["recall"], m["precision"], m["accuracy"], m["f1"]))

    progress("\nper-scenario difficulty (higher rank = harder to catch):")
    sc = scenario_difficulty(df)
    progress(sc.to_string(index=False))

    return {"roc_auc": roc, "pr_auc": pr, "k_for_100_recall": k100,
            "operating_points": pd.DataFrame(rows), "scenarios": sc}
