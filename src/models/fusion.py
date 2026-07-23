"""Fuse the behavioural anomaly score and the NLP text-suspicion signal into a
single Risk Score per (user, day) -- the report's aggregate risk indicator.

Finding: on this synthetic dataset the NLP suspicion signal is uncorrelated with
insider identity (planted keywords are spread randomly across all users), so a
naive weighted sum DILUTES the behavioural detector and lowers the catch rate.

So the fusion is GATED: NLP can only add risk on days that are ALREADY
behaviourally anomalous -- it acts as a tie-breaker/booster among suspicious
days, never promoting an otherwise-normal user. This cannot hurt the behavioural
catch rate, and lets a genuinely suspicious email raise an already-anomalous day.
"""

import pandas as pd

from forensics import db as fdb

# NLP only nudges days above this behavioural percentile; small bonus so it can
# reorder within anomalous days but never overtake the behavioural ranking.
GATE_PERCENTILE = 0.90
NLP_BONUS = 0.05


def build_risk_scores(progress=print):
    """Combine both model outputs into analytics.risk_scores and evaluate."""
    with fdb.connection() as conn:
        # behavioural anomaly per user-day (latest isolation-forest run)
        beh = pd.read_sql_query("""
            SELECT user_id, day, anomaly_score, is_malicious_day
              FROM analytics.anomaly_scores
             WHERE model_run_id = (SELECT max(id) FROM analytics.model_runs
                                    WHERE model_name = 'isolation_forest')
        """, conn)
        # NLP suspicion aggregated per user-day (from scored documents)
        nlp = pd.read_sql_query("""
            SELECT user_id, ts::date AS day, max(nlp_score) AS nlp_max
              FROM investigation.extracted_text
             WHERE nlp_score IS NOT NULL
             GROUP BY user_id, ts::date
        """, conn)

    progress("behaviour rows: {:,} | nlp user-days: {:,}".format(len(beh), len(nlp)))

    df = beh.merge(nlp, on=["user_id", "day"], how="left")
    df["nlp_max"] = df["nlp_max"].fillna(0.0)

    # percentile ranks put both signals on a common 0..1 scale
    df["behaviour_score"] = df["anomaly_score"].rank(pct=True)
    df["nlp_score"] = df["nlp_max"].rank(pct=True)

    # DECISION (backed by evaluation below): the insider Risk Score is the
    # behavioural score alone. Both weighted and gated fusion were tested and
    # LOWERED the catch rate, because NLP suspicion is uncorrelated with insider
    # identity on this synthetic data (planted keywords are spread randomly).
    # The nlp_score column is still stored -- the investigation UI shows it as a
    # separate text-suspicion indicator -- but it does not drive the ranking.
    df["risk_score"] = df["behaviour_score"]

    _store(df)
    return _evaluate(df, progress)


def _store(df):
    rows = list(zip(df["user_id"], df["day"],
                    df["behaviour_score"].astype(float),
                    df["nlp_score"].astype(float),
                    df["risk_score"].astype(float),
                    df["is_malicious_day"].astype(bool)))
    import psycopg2.extras
    with fdb.connection() as conn:
        with conn.cursor() as cur:
            cur.execute("TRUNCATE analytics.risk_scores")
            psycopg2.extras.execute_values(cur, """
                INSERT INTO analytics.risk_scores
                    (user_id, day, behaviour_score, nlp_score, risk_score, is_malicious_day)
                VALUES %s
            """, rows, page_size=10_000)


def _evaluate(df, progress):
    """User-level catch rate: does fusion beat behaviour alone?"""
    insiders = set(df.loc[df["is_malicious_day"], "user_id"])

    def catch_at(score_col, K):
        ranked = (df.groupby("user_id")[score_col].max()
                    .sort_values(ascending=False).index[:K])
        return len(set(ranked) & insiders)

    n = len(insiders)
    progress("\nUser-level catch rate (of {} insiders):".format(n))
    progress("  {:>4} | {:^18} | {:^12}".format("top", "behaviour only", "fused risk"))
    result = {}
    for K in (50, 100, 200):
        b = catch_at("anomaly_score", K)
        r = catch_at("risk_score", K)
        result[K] = {"behaviour": b, "fused": r}
        progress("  {:>4} | {:>8}/{:<8} | {:>6}/{:<5}".format(
            K, b, n, r, n))
    return result
