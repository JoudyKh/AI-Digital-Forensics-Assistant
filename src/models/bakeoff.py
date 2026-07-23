"""Empirical model comparison ("bake-off") for behavioural insider detection.

Runs several algorithms on the SAME per-user-normalised feature matrix and
scores them by the same yardsticks -- ROC-AUC and user-level catch rate -- so the
choice of detector is decided by evidence, not assumption.

Unsupervised models (the realistic setting: no answer key) score every user-day.
A supervised RandomForest is included as a reference only, with a strict
time-based split (train on the early period, test on the later one) so it cannot
peek at future attacks.
"""

import time

import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest, RandomForestClassifier
from sklearn.metrics import roc_auc_score
from sklearn.neighbors import LocalOutlierFactor
from sklearn.neural_network import MLPRegressor
from sklearn.preprocessing import StandardScaler
from sklearn.svm import OneClassSVM

from .anomaly import FEATURES, _per_user_zscore, load_features


def _catch_rate(df, scores, insiders, K=200):
    s = pd.Series(scores, index=df.index)
    top = (s.groupby(df["user_id"]).max().sort_values(ascending=False).index[:K])
    return len(set(top) & insiders)


def run_bakeoff(seed=42, progress=print):
    df = load_features().reset_index(drop=True)
    y = df["is_malicious_day"].astype(int).to_numpy()
    insiders = set(df.loc[df["is_malicious_day"], "user_id"])
    progress("Rows: {:,} | insiders: {} | malicious-days: {}".format(
        len(df), len(insiders), int(y.sum())))

    X = df[FEATURES].copy()
    X["is_weekend"] = X["is_weekend"].astype(int)
    X = X.apply(pd.to_numeric, errors="coerce")
    X = X.fillna(X.median())
    X = _per_user_zscore(df, X)               # the normalisation that mattered most
    Xs = StandardScaler().fit_transform(X)

    rng = np.random.RandomState(seed)
    results = []
    ranks = {}   # percentile-ranked scores per model, for ensembling

    def record(name, scores, note=""):
        results.append({"model": name, "roc_auc": roc_auc_score(y, scores),
                        "catch@200": _catch_rate(df, scores, insiders), "note": note})
        ranks[name] = pd.Series(scores).rank(pct=True).to_numpy()
        progress("  done: {}".format(name))

    # --- Isolation Forest ---------------------------------------------------
    t = time.time()
    m = IsolationForest(n_estimators=200, contamination=0.01, random_state=seed, n_jobs=-1)
    m.fit(Xs)
    record("IsolationForest", -m.score_samples(Xs), "unsupervised")

    # --- Local Outlier Factor ----------------------------------------------
    lof = LocalOutlierFactor(n_neighbors=20, n_jobs=-1)
    lof.fit_predict(Xs)
    record("LOF", -lof.negative_outlier_factor_, "unsupervised")

    # --- One-Class SVM (train on a sample; O(n^2) otherwise) ---------------
    sample = rng.choice(len(Xs), size=min(15000, len(Xs)), replace=False)
    ocsvm = OneClassSVM(nu=0.05, gamma="scale").fit(Xs[sample])
    record("OneClassSVM", -ocsvm.decision_function(Xs), "unsupervised, sampled train")

    # --- Autoencoder (reconstruction error) --------------------------------
    ae = MLPRegressor(hidden_layer_sizes=(16, 8, 16), activation="relu",
                      max_iter=40, random_state=seed)
    ae.fit(Xs, Xs)
    recon = ((Xs - ae.predict(Xs)) ** 2).mean(axis=1)
    record("Autoencoder", recon, "unsupervised")

    # --- RandomForest (SUPERVISED, time-split, reference only) --------------
    days = np.sort(df["day"].unique())
    cutoff = days[int(len(days) * 0.7)]
    tr = (df["day"] <= cutoff).to_numpy()
    te = ~tr
    rf = RandomForestClassifier(n_estimators=200, class_weight="balanced",
                                random_state=seed, n_jobs=-1)
    rf.fit(Xs[tr], y[tr])
    proba_te = rf.predict_proba(Xs[te])[:, 1]
    roc_te = roc_auc_score(y[te], proba_te)
    df_te = df[te].reset_index(drop=True)
    ins_te = set(df_te.loc[df_te["is_malicious_day"], "user_id"])
    catch_te = _catch_rate(df_te, proba_te, ins_te)
    results.append({"model": "RandomForest*", "roc_auc": roc_te,
                    "catch@200": catch_te,
                    "note": "SUPERVISED, time-split test only ({} insiders)".format(len(ins_te))})
    progress("  done: RandomForest* (supervised reference)")

    # --- ENSEMBLES of the unsupervised detectors (rank-average) -------------
    def ensemble(name, members, note):
        avg = np.mean([ranks[m] for m in members], axis=0)
        results.append({"model": name, "roc_auc": roc_auc_score(y, avg),
                        "catch@200": _catch_rate(df, avg, insiders), "note": note})
        progress("  done: {}".format(name))

    ensemble("Ensemble(IF+OCSVM+AE)", ["IsolationForest", "OneClassSVM", "Autoencoder"],
             "unsupervised, rank-average of 3 best")
    ensemble("Ensemble(all 4)",
             ["IsolationForest", "OneClassSVM", "Autoencoder", "LOF"],
             "unsupervised, rank-average of all")

    table = pd.DataFrame(results).sort_values("roc_auc", ascending=False)
    progress("\n" + table.to_string(index=False))
    return table
