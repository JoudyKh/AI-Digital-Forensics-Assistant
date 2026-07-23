"""Suspicious/Benign text classifier (TF-IDF + Logistic Regression).

Trains on the weakly-labelled corpus in investigation.extracted_text, evaluates
on a held-out split, then scores every document with a suspicion probability
(nlp_score) that later fuses with the behavioural anomaly score.

Caveat: the weak labels are keyword-derived, so high accuracy partly reflects
the model relearning those keywords. Its lasting value is the per-document
probability and its generalisation to related vocabulary.
"""

import json

import pandas as pd
import psycopg2.extras
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import precision_recall_fscore_support, roc_auc_score
from sklearn.model_selection import train_test_split

from forensics import db as fdb


def train_nlp(test_size=0.25, max_features=20000, seed=42, progress=print):
    """Train the classifier, evaluate, score every doc, and store results."""
    with fdb.connection() as conn:
        df = pd.read_sql_query(
            "SELECT id, content, weak_label FROM investigation.extracted_text", conn)
    progress("Loaded {:,} documents".format(len(df)))

    y = (df["weak_label"] == "suspicious").astype(int).to_numpy()
    idx = df.index.to_numpy()
    tr_idx, te_idx = train_test_split(idx, test_size=test_size,
                                      stratify=y, random_state=seed)

    vec = TfidfVectorizer(max_features=max_features, ngram_range=(1, 2),
                          stop_words="english", min_df=5)
    X_tr = vec.fit_transform(df.loc[tr_idx, "content"])
    X_te = vec.transform(df.loc[te_idx, "content"])

    progress("Training TF-IDF + Logistic Regression ...")
    clf = LogisticRegression(max_iter=1000, class_weight="balanced")
    clf.fit(X_tr, y[tr_idx])

    # ---- evaluate on the held-out split ------------------------------------
    proba_te = clf.predict_proba(X_te)[:, 1]
    pred_te = (proba_te >= 0.5).astype(int)
    prec, rec, f1, _ = precision_recall_fscore_support(
        y[te_idx], pred_te, average="binary", zero_division=0)
    roc = roc_auc_score(y[te_idx], proba_te)
    metrics = {"roc_auc": float(roc), "precision": float(prec),
               "recall": float(rec), "f1": float(f1),
               "n_train": len(tr_idx), "n_test": len(te_idx)}
    progress("TEST  ROC-AUC={roc_auc:.3f}  precision={precision:.3f}  "
             "recall={recall:.3f}  F1={f1:.3f}".format(**metrics))

    # ---- score every document and persist ----------------------------------
    proba_all = clf.predict_proba(vec.transform(df["content"]))[:, 1]
    df["nlp_score"] = proba_all
    df["nlp_label"] = ["suspicious" if p >= 0.5 else "benign" for p in proba_all]
    _store_predictions(df)
    _record_run(metrics, max_features)

    _top_terms(vec, clf, progress)
    return metrics


def _store_predictions(df):
    """Write nlp_score / nlp_label back onto extracted_text via a temp join."""
    with fdb.connection() as conn:
        with conn.cursor() as cur:
            cur.execute("CREATE TEMP TABLE _pred (id bigint, score real, label text) "
                        "ON COMMIT DROP")
            psycopg2.extras.execute_values(
                cur, "INSERT INTO _pred (id, score, label) VALUES %s",
                list(zip(df["id"].tolist(),
                         [float(s) for s in df["nlp_score"]],
                         df["nlp_label"].tolist())),
                page_size=10_000)
            cur.execute("""
                UPDATE investigation.extracted_text t
                   SET nlp_score = p.score, nlp_label = p.label
                  FROM _pred p WHERE p.id = t.id
            """)


def _record_run(metrics, max_features):
    with fdb.connection() as conn:
        with conn.cursor() as cur:
            cur.execute("""
                INSERT INTO analytics.model_runs
                    (model_name, params, roc_auc, precision_val, recall_val, f1_val, notes)
                VALUES ('nlp_tfidf_logreg', %s, %s, %s, %s, %s, %s)
            """, (json.dumps({"max_features": max_features, "vectorizer": "tfidf(1,2)"}),
                  metrics["roc_auc"], metrics["precision"], metrics["recall"],
                  metrics["f1"], "weak labels are keyword-derived; test split held out"))


def _top_terms(vec, clf, progress, k=12):
    """Show the terms the model weights most towards 'suspicious'."""
    names = vec.get_feature_names_out()
    coefs = clf.coef_[0]
    top = sorted(zip(coefs, names), reverse=True)[:k]
    progress("Top suspicious terms: " + ", ".join(t for _, t in top))
