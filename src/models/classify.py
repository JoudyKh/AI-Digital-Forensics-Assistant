"""Turn per-user anomaly scores into a recall-driven LOW/MEDIUM/HIGH tier.

This is a forensic ASSISTANT: a human analyst reviews whatever it flags, so the
goal is to catch every insider (recall) while keeping the review list as small
as possible. The MEDIUM boundary is therefore set automatically to the smallest
review budget that reaches the target recall on the known insiders, plus a safety
margin (so the point still holds when the model shifts slightly on new data).

  HIGH   = top `high_k` -- high-confidence, review first
  MEDIUM = up to the recall-target budget (+ margin) -- review to be safe
  LOW    = everyone else -- can be deprioritised
"""

import pandas as pd
import psycopg2.extras

from forensics import db as fdb


def _load_user_risk():
    with fdb.connection() as conn:
        run_id = int(pd.read_sql_query(
            "SELECT max(id) AS id FROM analytics.model_runs "
            "WHERE model_name='isolation_forest'", conn)["id"].iloc[0])
        risk = pd.read_sql_query("""
            SELECT s.user_id, max(s.anomaly_score) AS raw,
                   bool_or(u.ever_insider) AS ever_insider
              FROM analytics.anomaly_scores s
              JOIN investigation.users u ON u.user_id = s.user_id
             WHERE s.model_run_id = %(rid)s
             GROUP BY s.user_id
        """, conn, params={"rid": run_id})
    return run_id, risk


def min_k_for_recall(risk, target_recall=1.0):
    """Smallest review budget K whose top-K contains >= target_recall of insiders."""
    ranked = risk.sort_values("raw", ascending=False).reset_index(drop=True)
    ins = ranked["ever_insider"].to_numpy()
    total = int(ins.sum())
    need = target_recall * total
    caught = 0
    for k in range(1, len(ranked) + 1):
        caught += int(ins[k - 1])
        if caught >= need:
            return k
    return len(ranked)


def classify_users(target_recall=1.0, safety_margin=20, high_k=200, progress=print):
    run_id, risk = _load_user_risk()

    lo, hi = risk["raw"].min(), risk["raw"].max()
    risk["risk_score"] = (risk["raw"] - lo) / (hi - lo)
    risk = risk.sort_values("risk_score", ascending=False).reset_index(drop=True)
    risk["rank"] = risk.index + 1

    # recall-driven MEDIUM boundary
    k_recall = min_k_for_recall(risk, target_recall)
    review_k = min(len(risk), k_recall + safety_margin)
    high_k = min(high_k, review_k)
    progress("target recall {:.0%} reached at top-{} ; review boundary (with margin) = top-{}"
             .format(target_recall, k_recall, review_k))

    risk["risk_tier"] = "LOW"
    risk.loc[risk["rank"] <= review_k, "risk_tier"] = "MEDIUM"
    risk.loc[risk["rank"] <= high_k, "risk_tier"] = "HIGH"

    with fdb.connection() as conn:
        with conn.cursor() as cur:
            cur.execute("DELETE FROM analytics.user_risk WHERE model_run_id=%s", (run_id,))
            psycopg2.extras.execute_values(cur, """
                INSERT INTO analytics.user_risk
                    (model_run_id, user_id, risk_score, risk_tier, ever_insider)
                VALUES %s
            """, [(run_id, r.user_id, float(r.risk_score), r.risk_tier, bool(r.ever_insider))
                  for r in risk.itertuples(index=False)])

    tot = int(risk["ever_insider"].sum())
    progress("\nTier      users  insiders  cumulative-recall")
    cum = 0
    for tier in ("HIGH", "MEDIUM", "LOW"):
        sub = risk[risk["risk_tier"] == tier]
        ins = int(sub["ever_insider"].sum())
        cum += ins
        progress("  {:<7} {:>5}  {:>7}   {:>3}/{} ({:.0f}%)".format(
            tier, len(sub), ins, cum, tot, 100 * cum / tot))
    return risk
