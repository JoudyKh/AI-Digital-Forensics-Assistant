"""Hyperparameter search for the primary detector (Isolation Forest).

The model is unsupervised, so tuning on the same labels we report on would leak.
Instead we split by TIME: configurations are ranked on a validation period, and
the winner is confirmed on a later test period whose labels never influenced the
choice -- exactly how you would tune on past incidents and detect future ones.

Isolation Forest is fit unsupervised (no labels), so fitting on all rows is fine;
labels enter only the ROC-AUC metric used to compare configurations.
"""

import itertools

import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest
from sklearn.metrics import roc_auc_score
from sklearn.preprocessing import StandardScaler

from .anomaly import FEATURES, _per_user_zscore, load_features

GRID = {
    "n_estimators": [100, 200, 300],
    "max_samples":  [256, 512, 1024],
    "max_features": [0.6, 0.8, 1.0],
}


def _build_matrix():
    df = load_features().reset_index(drop=True)
    X = df[FEATURES].copy()
    X["is_weekend"] = X["is_weekend"].astype(int)
    X = X.apply(pd.to_numeric, errors="coerce")
    X = X.fillna(X.median())
    X = _per_user_zscore(df, X)
    return df, StandardScaler().fit_transform(X)


def _catch(df_sub, scores, insiders, K=200):
    s = pd.Series(scores, index=df_sub.index)
    top = s.groupby(df_sub["user_id"]).max().sort_values(ascending=False).index[:K]
    return len(set(top) & insiders)


def tune_isolation_forest(seed=42, progress=print):
    df, Xs = _build_matrix()
    y = df["is_malicious_day"].astype(int).to_numpy()

    # time split: validation = early 60% of days, test = later 40%
    days = np.sort(df["day"].unique())
    cutoff = days[int(len(days) * 0.6)]
    val = (df["day"] <= cutoff).to_numpy()
    test = ~val
    ins_val = set(df.loc[val & (y == 1), "user_id"])
    ins_test = set(df.loc[test & (y == 1), "user_id"])
    progress("val insiders: {} | test insiders: {}".format(len(ins_val), len(ins_test)))

    rows = []
    combos = list(itertools.product(*GRID.values()))
    for i, (n_est, max_s, max_f) in enumerate(combos, 1):
        m = IsolationForest(n_estimators=n_est, max_samples=max_s, max_features=max_f,
                            contamination=0.01, random_state=seed, n_jobs=-1)
        m.fit(Xs)
        scores = -m.score_samples(Xs)
        rows.append({
            "n_estimators": n_est, "max_samples": max_s, "max_features": max_f,
            "val_roc": roc_auc_score(y[val], scores[val]),
            "test_roc": roc_auc_score(y[test], scores[test]),
            "test_catch@200": _catch(df[test].reset_index(drop=True), scores[test], ins_test),
        })
        progress("  [{}/{}] n={} s={} f={}  val_roc={:.3f}".format(
            i, len(combos), n_est, max_s, max_f, rows[-1]["val_roc"]))

    table = pd.DataFrame(rows).sort_values("val_roc", ascending=False).reset_index(drop=True)
    best = table.iloc[0]
    progress("\n=== ranked by VALIDATION roc (selection metric) ===")
    progress(table.head(10).to_string(index=False))
    progress("\nBEST config (chosen on validation):")
    progress("  n_estimators={}  max_samples={}  max_features={}".format(
        int(best.n_estimators), int(best.max_samples), best.max_features))
    progress("  validation ROC-AUC = {:.3f}".format(best.val_roc))
    progress("  -> HELD-OUT TEST ROC-AUC = {:.3f}   (test catch@200 = {})".format(
        best.test_roc, int(best["test_catch@200"])))
    # default config for reference
    default = table[(table.n_estimators == 200) & (table.max_samples == 256)]
    return table, best
