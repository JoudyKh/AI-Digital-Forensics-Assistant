-- =============================================================================
--  Digital Forensics Assistant -- User Risk Classification
--
--  Final per-user output: one risk score and a LOW / MEDIUM / HIGH tier for
--  every employee, derived from the (evidence-based) primary detector alone
--  (Isolation Forest, rolled up to the user by their most anomalous day).
--
--  Tiers are calibrated for RECALL -- the priority in insider threat, where a
--  missed insider costs far more than a false alarm:
--    HIGH   : the must-review shortlist (captures the large majority of insiders)
--    MEDIUM : review-next band (captures the remaining insiders)
--    LOW    : deprioritised
--
--  Run with:
--    psql -h 127.0.0.1 -U postgres -d forensics_db -f sql/07_risk_classification.sql
-- =============================================================================

CREATE SCHEMA IF NOT EXISTS analytics;

CREATE TABLE IF NOT EXISTS analytics.user_risk (
    model_run_id  BIGINT   NOT NULL REFERENCES analytics.model_runs (id) ON DELETE CASCADE,
    user_id       TEXT     NOT NULL,
    risk_score    REAL     NOT NULL,                    -- normalized 0..1
    risk_tier     TEXT     NOT NULL CHECK (risk_tier IN ('LOW', 'MEDIUM', 'HIGH')),
    ever_insider  BOOLEAN  NOT NULL DEFAULT FALSE,       -- ground truth, review only
    PRIMARY KEY (model_run_id, user_id)
);

CREATE INDEX IF NOT EXISTS idx_user_risk_tier
    ON analytics.user_risk (model_run_id, risk_tier);

-- newest run, highest risk first -- the analyst's worklist
DROP VIEW IF EXISTS analytics.v_user_risk;
CREATE VIEW analytics.v_user_risk AS
SELECT r.user_id, r.risk_score, r.risk_tier, r.ever_insider,
       u.role, u.department, u.is_terminated
  FROM analytics.user_risk r
  JOIN (SELECT max(model_run_id) AS id FROM analytics.user_risk) latest
    ON latest.id = r.model_run_id
  LEFT JOIN investigation.users u ON u.user_id = r.user_id
 ORDER BY r.risk_score DESC;
