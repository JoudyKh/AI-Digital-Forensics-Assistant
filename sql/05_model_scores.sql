-- =============================================================================
--  Digital Forensics Assistant -- Model outputs (anomaly scores / risk)
--
--  Purpose:
--    One row per (user, day) per model run holding the model's anomaly score
--    and whether that day was flagged. Kept separate from the feature matrix so
--    several model runs can coexist and be compared, and so re-scoring never
--    touches the features.
--
--  Run with:
--    psql -h 127.0.0.1 -U postgres -d forensics_db -f sql/05_model_scores.sql
-- =============================================================================

CREATE SCHEMA IF NOT EXISTS analytics;

-- one row per model training/scoring run
CREATE TABLE IF NOT EXISTS analytics.model_runs (
    id             BIGSERIAL    PRIMARY KEY,
    created_at     TIMESTAMPTZ  NOT NULL DEFAULT now(),
    model_name     TEXT         NOT NULL,          -- e.g. 'isolation_forest'
    build_run_id   BIGINT       REFERENCES analytics.feature_build_runs (id),
    params         JSONB        NOT NULL DEFAULT '{}'::jsonb,
    -- evaluation metrics vs the (held-out) ground truth
    roc_auc        REAL,
    pr_auc         REAL,
    precision_val  REAL,
    recall_val     REAL,
    f1_val         REAL,
    threshold      REAL,
    notes          TEXT
);

COMMENT ON TABLE analytics.model_runs IS
    'One row per model run; metrics are computed against is_malicious_day, which the model never sees in training.';

-- per (user, day) anomaly score for a given run
CREATE TABLE IF NOT EXISTS analytics.anomaly_scores (
    model_run_id   BIGINT      NOT NULL REFERENCES analytics.model_runs (id) ON DELETE CASCADE,
    user_id        TEXT        NOT NULL,
    day            DATE        NOT NULL,
    anomaly_score  REAL        NOT NULL,           -- higher = more anomalous
    is_flagged     BOOLEAN     NOT NULL DEFAULT FALSE,
    is_malicious_day BOOLEAN   NOT NULL DEFAULT FALSE,  -- ground truth, for review
    PRIMARY KEY (model_run_id, user_id, day)
);

CREATE INDEX IF NOT EXISTS idx_anom_run_score
    ON analytics.anomaly_scores (model_run_id, anomaly_score DESC);
CREATE INDEX IF NOT EXISTS idx_anom_flagged
    ON analytics.anomaly_scores (model_run_id, user_id, day) WHERE is_flagged;

-- the flagged anomalies of the newest run, most anomalous first
CREATE OR REPLACE VIEW analytics.v_latest_alerts AS
SELECT s.user_id, s.day, s.anomaly_score, s.is_malicious_day,
       u.role, u.department, u.ever_insider
  FROM analytics.anomaly_scores s
  JOIN (SELECT max(id) AS id FROM analytics.model_runs) latest
    ON latest.id = s.model_run_id
  LEFT JOIN investigation.users u ON u.user_id = s.user_id
 WHERE s.is_flagged
 ORDER BY s.anomaly_score DESC;
