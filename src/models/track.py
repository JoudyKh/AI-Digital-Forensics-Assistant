"""Log the model experiments to MLflow.

Records three experiments to a local ./mlruns store:
  * insider-threat-model-comparison : one run per algorithm from the bake-off
  * insider-threat-hpo              : one run per hyperparameter configuration
  * insider-threat-final-model      : the tuned production model + artifacts

Re-runs the bake-off and the search so every number in MLflow is reproduced from
scratch rather than copied.
"""

import os
import tempfile

import mlflow
import pandas as pd

from forensics import db
from forensics.config import PROJECT_ROOT

from .anomaly import FEATURES, run_anomaly_detection
from .bakeoff import run_bakeoff
from .tuning import tune_isolation_forest


def _silent(*_a, **_k):
    pass


def track_all(progress=print):
    mlflow.set_tracking_uri((PROJECT_ROOT / "mlruns").as_uri())

    # 1) model comparison ----------------------------------------------------
    progress("Logging model comparison ...")
    mlflow.set_experiment("insider-threat-model-comparison")
    comparison = run_bakeoff(progress=_silent)
    for _, r in comparison.iterrows():
        with mlflow.start_run(run_name=r["model"]):
            mlflow.log_param("supervised", "*" in r["model"])
            mlflow.log_param("family", r["model"].split("(")[0])
            mlflow.log_metric("roc_auc", float(r["roc_auc"]))
            mlflow.log_metric("catch_at_200", int(r["catch@200"]))
            mlflow.set_tag("note", r["note"])

    # 2) hyperparameter search ----------------------------------------------
    progress("Logging hyperparameter search ...")
    mlflow.set_experiment("insider-threat-hpo")
    hpo, best = tune_isolation_forest(progress=_silent)
    for _, r in hpo.iterrows():
        with mlflow.start_run():
            mlflow.log_params({"n_estimators": int(r.n_estimators),
                               "max_samples": int(r.max_samples),
                               "max_features": float(r.max_features)})
            mlflow.log_metric("val_roc", float(r.val_roc))
            mlflow.log_metric("test_roc", float(r.test_roc))
            mlflow.log_metric("test_catch_at_200", int(r["test_catch@200"]))

    # 3) final tuned model ---------------------------------------------------
    progress("Logging final tuned model ...")
    mlflow.set_experiment("insider-threat-final-model")
    params = {"n_estimators": int(best.n_estimators),
              "max_samples": int(best.max_samples),
              "max_features": float(best.max_features),
              "per_user": True, "contamination": 0.01}
    with mlflow.start_run(run_name="isolation_forest_tuned"):
        mlflow.log_params(params)
        metrics = run_anomaly_detection(
            n_estimators=params["n_estimators"], max_samples=params["max_samples"],
            max_features=params["max_features"], contamination=params["contamination"],
            progress=_silent)
        for k in ("roc_auc", "pr_auc", "precision", "recall", "f1"):
            mlflow.log_metric(k, float(metrics[k]))
        mlflow.set_tag("selection", "best config by time-split validation")

        tmp = tempfile.mkdtemp()
        with db.connection() as conn:
            alerts = pd.read_sql_query(
                "SELECT * FROM analytics.v_latest_alerts LIMIT 200", conn)
        alerts_path = os.path.join(tmp, "top_alerts.csv")
        alerts.to_csv(alerts_path, index=False)
        feat_path = os.path.join(tmp, "features.txt")
        with open(feat_path, "w", encoding="utf-8") as fh:
            fh.write("\n".join(FEATURES))
        mlflow.log_artifact(alerts_path)
        mlflow.log_artifact(feat_path)

    progress("Done. MLflow store: {}".format(PROJECT_ROOT / "mlruns"))
    progress("View with:  mlflow ui --backend-store-uri ./mlruns")
    return comparison, hpo, best
