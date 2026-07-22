-- =============================================================================
--  Digital Forensics Assistant -- Feature Store (analytics schema)
--
--  Purpose:
--    Derived, rebuildable data lives here -- NOT evidence. The raw logs under
--    data/ are aggregated into one row per (user, day) with behavioural
--    counters, merged with static attributes (LDAP role, OCEAN scores), and
--    labelled from answers/insiders.csv.
--
--    Every build records the SHA-256 of each evidence file it consumed, so a
--    feature row can always be traced back to the exact sealed evidence that
--    produced it -- the chain of custody continues into the derived data.
--
--  Run with:
--    psql -h 127.0.0.1 -U postgres -d forensics_db -f sql/02_feature_store.sql
-- =============================================================================

CREATE SCHEMA IF NOT EXISTS analytics;

-- -----------------------------------------------------------------------------
-- feature_build_runs : provenance -- one row per pipeline execution
-- -----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS analytics.feature_build_runs (
    id             BIGSERIAL    PRIMARY KEY,
    built_at       TIMESTAMPTZ  NOT NULL DEFAULT now(),
    built_by       TEXT         NOT NULL DEFAULT current_user,
    granularity    TEXT         NOT NULL DEFAULT 'user-day',
    is_sample      BOOLEAN      NOT NULL DEFAULT FALSE,

    -- which evidence fed this build: { "r4.2/logon.csv": "<sha256>", ... }
    source_hashes  JSONB        NOT NULL DEFAULT '{}'::jsonb,

    n_rows         INTEGER,
    n_users        INTEGER,
    n_days         INTEGER,
    n_malicious    INTEGER,
    params         JSONB        NOT NULL DEFAULT '{}'::jsonb,  -- after-hours cutoffs, etc.
    notes          TEXT
);

COMMENT ON TABLE analytics.feature_build_runs IS
    'One row per feature-extraction run; source_hashes ties the output back to sealed evidence.';

-- -----------------------------------------------------------------------------
-- user_day_features : the model-ready matrix, one row per (user, day)
-- -----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS analytics.user_day_features (
    build_run_id        BIGINT      NOT NULL
                                    REFERENCES analytics.feature_build_runs (id)
                                    ON DELETE CASCADE,
    user_id             TEXT        NOT NULL,
    day                 DATE        NOT NULL,

    -- ---- calendar context ---------------------------------------------------
    is_weekend          BOOLEAN     NOT NULL DEFAULT FALSE,

    -- ---- logon / logoff -----------------------------------------------------
    logon_count         INTEGER     NOT NULL DEFAULT 0,
    logoff_count        INTEGER     NOT NULL DEFAULT 0,
    n_distinct_pcs      INTEGER     NOT NULL DEFAULT 0,
    first_activity_sec  INTEGER,                 -- seconds since midnight of first event
    last_activity_sec   INTEGER,                 -- seconds since midnight of last event
    after_hours_logons  INTEGER     NOT NULL DEFAULT 0,
    logon_on_shared_pc  INTEGER     NOT NULL DEFAULT 0,  -- logon on a PC that isn't the user's usual

    -- ---- removable device ---------------------------------------------------
    device_connects     INTEGER     NOT NULL DEFAULT 0,
    device_disconnects  INTEGER     NOT NULL DEFAULT 0,
    after_hours_device  INTEGER     NOT NULL DEFAULT 0,

    -- ---- web browsing -------------------------------------------------------
    http_count          INTEGER     NOT NULL DEFAULT 0,
    http_distinct_domains INTEGER   NOT NULL DEFAULT 0,
    http_job_search     INTEGER     NOT NULL DEFAULT 0,   -- linkedin, monster, indeed...
    http_cloud_storage  INTEGER     NOT NULL DEFAULT 0,   -- dropbox, drive...
    http_leak_site      INTEGER     NOT NULL DEFAULT 0,   -- wikileaks...
    http_after_hours    INTEGER     NOT NULL DEFAULT 0,

    -- ---- email --------------------------------------------------------------
    email_sent          INTEGER     NOT NULL DEFAULT 0,
    email_external      INTEGER     NOT NULL DEFAULT 0,   -- to a non-company domain
    email_recipients    INTEGER     NOT NULL DEFAULT 0,
    email_attachments   INTEGER     NOT NULL DEFAULT 0,
    email_total_size    BIGINT      NOT NULL DEFAULT 0,

    -- ---- file operations ----------------------------------------------------
    file_count          INTEGER     NOT NULL DEFAULT 0,
    file_doc            INTEGER     NOT NULL DEFAULT 0,
    file_exe            INTEGER     NOT NULL DEFAULT 0,
    file_archive        INTEGER     NOT NULL DEFAULT 0,
    file_other          INTEGER     NOT NULL DEFAULT 0,

    -- ---- static attributes (as-of this day) --------------------------------
    role                TEXT,
    business_unit       TEXT,
    functional_unit     TEXT,
    department          TEXT,
    is_employed         BOOLEAN     NOT NULL DEFAULT TRUE,  -- present in LDAP that month
    o_score             SMALLINT,   -- OCEAN psychometric
    c_score             SMALLINT,
    e_score             SMALLINT,
    a_score             SMALLINT,
    n_score             SMALLINT,

    -- ---- labels -------------------------------------------------------------
    is_malicious_day    BOOLEAN     NOT NULL DEFAULT FALSE, -- day within an attack window
    is_malicious_user   BOOLEAN     NOT NULL DEFAULT FALSE, -- user is an insider at all
    scenario            SMALLINT,                           -- 1..5, NULL if benign

    PRIMARY KEY (build_run_id, user_id, day)
);

COMMENT ON TABLE analytics.user_day_features IS
    'Model-ready feature matrix: one row per user per day, with behaviour counters, static attributes, and insider-threat labels.';

CREATE INDEX IF NOT EXISTS idx_udf_user       ON analytics.user_day_features (build_run_id, user_id);
CREATE INDEX IF NOT EXISTS idx_udf_day        ON analytics.user_day_features (build_run_id, day);
CREATE INDEX IF NOT EXISTS idx_udf_malicious  ON analytics.user_day_features (build_run_id, is_malicious_day)
                                              WHERE is_malicious_day;

-- -----------------------------------------------------------------------------
-- Convenience view: always the newest build
-- -----------------------------------------------------------------------------
CREATE OR REPLACE VIEW analytics.v_latest_features AS
SELECT f.*
  FROM analytics.user_day_features f
  JOIN (SELECT max(id) AS id FROM analytics.feature_build_runs) latest
    ON latest.id = f.build_run_id;
