-- =============================================================================
--  Digital Forensics Assistant -- Fused Risk Score
--
--  Combines the behavioural anomaly score with the NLP text-suspicion signal
--  into one risk score per (user, day). This is the report's aggregate Risk
--  Score -- the single number an analyst triages on.
--
--  Run with:
--    psql -h 127.0.0.1 -U postgres -d forensics_db -f sql/06_risk_scores.sql
-- =============================================================================

CREATE SCHEMA IF NOT EXISTS analytics;

CREATE TABLE IF NOT EXISTS analytics.risk_scores (
    user_id           TEXT     NOT NULL,
    day               DATE     NOT NULL,
    behaviour_score   REAL     NOT NULL DEFAULT 0,   -- normalized anomaly rank
    nlp_score         REAL     NOT NULL DEFAULT 0,   -- normalized text-suspicion rank
    risk_score        REAL     NOT NULL,             -- fused 0..1
    is_malicious_day  BOOLEAN  NOT NULL DEFAULT FALSE,
    PRIMARY KEY (user_id, day)
);

CREATE INDEX IF NOT EXISTS idx_risk_score ON analytics.risk_scores (risk_score DESC);

-- per-user risk: the peak risky day, for ranking who to investigate first
CREATE OR REPLACE VIEW analytics.v_user_risk AS
SELECT r.user_id,
       max(r.risk_score)                          AS risk,
       max(r.risk_score) FILTER (WHERE r.is_malicious_day) AS peak_malicious_risk,
       bool_or(r.is_malicious_day)                AS ever_malicious,
       u.role, u.department, u.ever_insider
  FROM analytics.risk_scores r
  LEFT JOIN investigation.users u ON u.user_id = r.user_id
 GROUP BY r.user_id, u.role, u.department, u.ever_insider
 ORDER BY risk DESC;
