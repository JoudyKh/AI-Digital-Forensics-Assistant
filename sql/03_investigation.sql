-- =============================================================================
--  Digital Forensics Assistant -- Investigation layer (normalized events + users)
--
--  Purpose:
--    Two derived tables that feed the Timeline, the investigation UI, and NLP:
--
--      investigation.users   : one row per employee (LDAP + OCEAN + activity span)
--      investigation.events  : one normalized row per raw activity event, from all
--                              five sources, each linked back to its sealed
--                              evidence file (chain of custody down to the event).
--
--    Ground-truth columns (ever_insider / insider_scenario) are for EVALUATION
--    ONLY. The anomaly-detection model never receives them as input.
--
--  Run with:
--    psql -h 127.0.0.1 -U postgres -d forensics_db -f sql/03_investigation.sql
-- =============================================================================

CREATE SCHEMA IF NOT EXISTS investigation;

-- -----------------------------------------------------------------------------
-- users : one row per employee
-- -----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS investigation.users (
    user_id           TEXT     PRIMARY KEY,
    employee_name     TEXT,
    email             TEXT,

    -- organisational attributes (latest LDAP snapshot the user appears in)
    role              TEXT,
    business_unit     TEXT,
    functional_unit   TEXT,
    department        TEXT,
    supervisor        TEXT,

    -- OCEAN psychometric profile
    o_score           SMALLINT,
    c_score           SMALLINT,
    e_score           SMALLINT,
    a_score           SMALLINT,
    n_score           SMALLINT,

    -- activity span (from the event stream)
    first_seen        DATE,
    last_seen         DATE,

    -- employment span (from LDAP presence)
    ldap_first_month  DATE,
    ldap_last_month   DATE,
    is_terminated     BOOLEAN  NOT NULL DEFAULT FALSE,  -- left LDAP before data end

    -- >>> EVALUATION GROUND TRUTH ONLY -- never fed to the model <<<
    ever_insider      BOOLEAN  NOT NULL DEFAULT FALSE,
    insider_scenario  SMALLINT
);

COMMENT ON COLUMN investigation.users.ever_insider IS
    'GROUND TRUTH for evaluation only. Must never be used as a model input feature.';

-- -----------------------------------------------------------------------------
-- events : one normalized row per raw activity event
-- -----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS investigation.events (
    id                BIGSERIAL   PRIMARY KEY,
    ts                TIMESTAMPTZ NOT NULL,
    user_id           TEXT        NOT NULL,
    pc                TEXT,

    source_type       TEXT        NOT NULL
                                  CHECK (source_type IN ('logon','device','http','email','file')),
    activity          TEXT,          -- Logon/Logoff, Connect/Disconnect, Visit, Send, FileWrite...

    -- the thing acted on: domain (http), filename (file), recipients (email), pc (device)
    object            TEXT,
    -- coarse tag: http -> job_search/cloud_storage/leak_site; file -> doc/exe/archive
    category          TEXT,

    is_after_hours    BOOLEAN     NOT NULL DEFAULT FALSE,
    is_external       BOOLEAN,       -- email to a non-company domain
    size_bytes        BIGINT,        -- email size / attachment bytes where relevant

    -- everything source-specific that isn't promoted to a column
    detail            JSONB       NOT NULL DEFAULT '{}'::jsonb,

    -- chain of custody: which sealed evidence file this event came from
    evidence_file_id  BIGINT      REFERENCES evidence.evidence_files (id)
);

COMMENT ON TABLE investigation.events IS
    'Normalized activity events from all sources. http/email are stored selectively (forensically relevant only).';

-- indexes tuned for the Timeline and the investigation UI
CREATE INDEX IF NOT EXISTS idx_events_user_ts   ON investigation.events (user_id, ts);
CREATE INDEX IF NOT EXISTS idx_events_ts        ON investigation.events (ts);
CREATE INDEX IF NOT EXISTS idx_events_source    ON investigation.events (source_type);
CREATE INDEX IF NOT EXISTS idx_events_category  ON investigation.events (category)
                                                WHERE category IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_events_afterhours ON investigation.events (user_id, ts)
                                                 WHERE is_after_hours;

-- -----------------------------------------------------------------------------
-- Timeline view: events joined with who the user is
-- -----------------------------------------------------------------------------
CREATE OR REPLACE VIEW investigation.v_timeline AS
SELECT e.id,
       e.ts,
       e.user_id,
       u.role,
       u.department,
       e.source_type,
       e.activity,
       e.object,
       e.category,
       e.is_after_hours,
       e.is_external,
       u.ever_insider        -- for colouring the timeline during evaluation/demo
  FROM investigation.events e
  LEFT JOIN investigation.users u ON u.user_id = e.user_id;
