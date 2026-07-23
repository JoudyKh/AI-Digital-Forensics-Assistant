"""Machine-learning models for insider-threat detection.

    from models.anomaly import run_anomaly_detection
    result = run_anomaly_detection()

anomaly : unsupervised behavioural anomaly detection (Isolation Forest) over
          analytics.user_day_features. Labels are used only to evaluate, never
          to train.
"""

from . import anomaly

__all__ = ["anomaly"]
