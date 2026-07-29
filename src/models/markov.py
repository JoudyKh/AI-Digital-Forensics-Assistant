"""Temporal behaviour modelling with a first-order Markov chain.

Isolation Forest sees *how much* a user did each day; it is blind to the *order*
of actions. This module models each user's event sequence and scores rare
transitions (e.g. a leak-site visit right after a USB connect) -- a complementary
signal that can catch gradual-escalation scenarios the daily aggregates miss.

The score is fused with the spatial IF score ONLY if it measurably helps.
"""

import math
from collections import defaultdict

import numpy as np
import pandas as pd
from sklearn.metrics import roc_auc_score

from forensics import db as fdb

# One activity token per event, built in SQL to avoid pulling extra columns.
TOKEN_SQL = """
SELECT user_id,
  CASE source_type
    WHEN 'logon'  THEN CASE WHEN is_after_hours THEN 'logon_ah' ELSE 'logon' END
    WHEN 'device' THEN CASE WHEN is_after_hours THEN 'usb_ah'   ELSE 'usb'   END
    WHEN 'http'   THEN CASE
         WHEN category = 'leak_site'     THEN 'http_leak'
         WHEN category = 'job_search'    THEN CASE WHEN is_after_hours THEN 'http_job_ah'   ELSE 'http_job'   END
         WHEN category = 'cloud_storage' THEN CASE WHEN is_after_hours THEN 'http_cloud_ah' ELSE 'http_cloud' END
         ELSE CASE WHEN is_after_hours THEN 'http_ah' ELSE 'http' END END
    WHEN 'email'  THEN CASE WHEN is_external
         THEN CASE WHEN is_after_hours THEN 'email_ext_ah' ELSE 'email_ext' END
         ELSE CASE WHEN is_after_hours THEN 'email_ah'     ELSE 'email'     END END
    WHEN 'file'   THEN 'file_' || coalesce(category, 'other')
                        || CASE WHEN is_after_hours THEN '_ah' ELSE '' END
  END AS token
FROM investigation.events
ORDER BY user_id, ts
"""


def build_markov_scores(progress=print):
    """One streaming pass over the event log -> per-user temporal anomaly (R3)."""
    global_trans = defaultdict(int)   # (a,b) -> count, over everyone (normal model)
    global_from = defaultdict(int)    # a -> count
    user_trans = defaultdict(lambda: defaultdict(int))  # user -> (a,b) -> count

    with fdb.connection() as conn:
        cur = conn.cursor(name="event_stream")   # server-side cursor, low memory
        cur.itersize = 100_000
        cur.execute(TOKEN_SQL)
        prev_user, prev_tok = None, None
        n = 0
        for user, tok in cur:
            n += 1
            if user != prev_user:
                prev_user, prev_tok = user, tok
                continue
            global_trans[(prev_tok, tok)] += 1
            global_from[prev_tok] += 1
            user_trans[user][(prev_tok, tok)] += 1
            prev_tok = tok
        cur.close()
    progress("streamed {:,} events".format(n))

    # transition probabilities of the "normal" model
    logp = {ab: math.log(c / global_from[ab[0]]) for ab, c in global_trans.items()}

    # Several temporal statistics per user -- we let the data pick the best one.
    rows = []
    for user, trans in user_trans.items():
        total = sum(trans.values())
        if not total:
            rows.append((user, 0.0, 0.0, 0.0, 0.0, 0))
            continue
        surprisals = [(-logp[ab], cnt) for ab, cnt in trans.items()]
        sum_s = sum(s * cnt for s, cnt in surprisals)
        mean_s = sum_s / total
        max_s = max(s for s, _ in surprisals)
        rare = sum(cnt for ab, cnt in trans.items() if math.exp(logp[ab]) < 0.01) / total
        rows.append((user, mean_s, max_s, sum_s, rare, total))
    return pd.DataFrame(rows, columns=[
        "user_id", "r3_mean", "r3_max", "r3_sum", "r3_rare", "n_transitions"])


def _user_level_r1():
    """Spatial IF score rolled up to the user: their most anomalous day."""
    with fdb.connection() as conn:
        return pd.read_sql_query("""
            SELECT user_id, max(anomaly_score) AS r1_if
              FROM analytics.anomaly_scores
             WHERE model_run_id = (SELECT max(id) FROM analytics.model_runs
                                    WHERE model_name = 'isolation_forest')
             GROUP BY user_id
        """, conn)


def _labels():
    with fdb.connection() as conn:
        return pd.read_sql_query(
            "SELECT user_id, ever_insider FROM investigation.users", conn)


def _norm(s):
    lo, hi = s.min(), s.max()
    return (s - lo) / (hi - lo) if hi > lo else s * 0.0


def _catch(df, score_col, K=200):
    top = df.sort_values(score_col, ascending=False).head(K)
    return int(top["ever_insider"].sum())


R3_VARIANTS = ["r3_mean", "r3_max", "r3_sum", "r3_rare"]


def evaluate_fusion(seed=42, progress=print):
    """Pick the best temporal statistic, then decide fusion on a HELD-OUT user split."""
    r3 = build_markov_scores(progress=progress)
    df = (_labels().merge(_user_level_r1(), on="user_id", how="left")
                   .merge(r3, on="user_id", how="left"))
    for col in ["r1_if"] + R3_VARIANTS:
        df[col] = df[col].fillna(df[col].median())
    y = df["ever_insider"].astype(int).to_numpy()

    # 1) how strong is each temporal statistic on its own?
    progress("\n-- temporal statistics alone --")
    for v in R3_VARIANTS:
        progress("  {:<9} roc_auc={:.3f}".format(v, roc_auc_score(y, df[v])))
    best_r3 = max(R3_VARIANTS, key=lambda v: roc_auc_score(y, df[v]))
    progress("best temporal statistic: {}".format(best_r3))

    # 2) fuse IF with the best R3 -- choose the weight on TRAIN users, judge on TEST
    rng = np.random.RandomState(seed)
    idx = rng.permutation(len(df))
    cut = int(len(df) * 0.6)
    tr, te = df.iloc[idx[:cut]], df.iloc[idx[cut:]]
    r1_tr, r3_tr = _norm(tr["r1_if"]), _norm(tr[best_r3])
    r1_te, r3_te = _norm(te["r1_if"]), _norm(te[best_r3])
    ytr, yte = tr["ever_insider"].astype(int), te["ever_insider"].astype(int)

    best_w, best_tr_roc = 0.0, 0.0
    for w in np.linspace(0, 0.6, 13):            # weight on the (weaker) temporal signal
        roc = roc_auc_score(ytr, (1 - w) * r1_tr + w * r3_tr)
        if roc > best_tr_roc:
            best_tr_roc, best_w = roc, w

    r1_only_te = roc_auc_score(yte, r1_te)
    fused_te = roc_auc_score(yte, (1 - best_w) * r1_te + best_w * r3_te)
    progress("\n-- held-out decision --")
    progress("  chosen fusion weight on temporal signal (from train): {:.2f}".format(best_w))
    progress("  TEST roc  IF-only = {:.3f}   fused = {:.3f}".format(r1_only_te, fused_te))
    verdict = "ADOPT fusion" if fused_te > r1_only_te + 0.002 else "KEEP IF alone (fusion adds nothing)"
    progress("  VERDICT: {}".format(verdict))
    return df, best_r3, best_w, verdict
