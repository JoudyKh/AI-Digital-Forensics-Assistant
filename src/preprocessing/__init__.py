"""Feature extraction for insider-threat detection.

Transforms the raw CERT r4.2 event logs (read only through the evidence-verified
``forensics`` layer) into a model-ready (user, day) feature matrix, and stores it
in the analytics schema plus a parquet export.

    from preprocessing.build import build_features, load_to_db, export_parquet

    features, meta = build_features(sample=True)
    run_id = load_to_db(features, meta)
    export_parquet(features, run_id)
"""

from . import aggregate, build, config, labels

__all__ = ["aggregate", "build", "config", "labels"]
