-- =============================================================================
--  Digital Forensics Assistant -- Evidence Registry
--  Schema: evidence
--
--  Purpose:
--    The raw dataset under data/ is EVIDENCE. It must never be modified.
--    This registry stores an immutable fingerprint (SHA-256 + size + metadata)
--    of every evidence file, plus a full chain-of-custody log of every
--    integrity check performed before the file is read.
--
--  Run with:
--    psql -h 127.0.0.1 -U postgres -d forensics_db -f sql/01_evidence_registry.sql
-- =============================================================================
-- =============================================================================
--  ملخص -- كيف بيشتغل هاد الـ schema
-- -----------------------------------------------------------------------------
--  ١. evidence_files
--     صف واحد ثابت لكل ملف دليل: المسار، الحجم، SHA-256 (و MD5 اختياري)،
--     ومين/إمتى سجّله. لما يصير is_sealed = TRUE، الـ trigger
--     (protect_sealed_evidence) بيمنع أي تعديل على أعمدة البصمة، وبيمنع
--     الحذف نهائياً -- الصف المختوم ما حدا يقدر يغيره أو يمسحه، حتى
--     الـ superuser، على مستوى قاعدة البيانات نفسها.
--
--  ٢. integrity_checks
--     سجل append-only (بس إضافة). كل محاولة فحص (نجحت أو فشلت) بيصير
--     إلها صف خاص فيها: الهاش/الحجم المتوقع مقابل المحسوب، مين عمل
--     الفحص وليش (purpose/case_ref). الـ trigger (forbid_log_mutation)
--     بيرفض أي تعديل أو حذف على هاد الجدول -- التاريخ ما بينحذف أو
--     ينعدل أبداً.
--
--  ٣. sync_last_check (trigger)
--     بعد ما ينضاف صف جديد بجدول integrity_checks، هاد الـ trigger
--     بيحدّث تلقائياً كاش "آخر فحص" (last_verified_at, last_status,
--     verify_count) بجدول evidence_files، عشان ما تضطر تعمل JOIN
--     بين الجدولين بس عشان تشوف الحالة الحالية.
--
--  ٤. v_evidence_status / v_incidents (views)
--     - v_evidence_status: صف واحد لكل ملف مع حالة واضحة
--       (NEVER VERIFIED / INTACT / COMPROMISED).
--     - v_incidents: كل فحص ما رجعت نتيجته OK، من الأحدث للأقدم --
--       يعني بث حي لأحداث التلاعب/الملفات المفقودة/اختلاف الحجم.
--
--  الخلاصة: مرة ما ينختم الملف، بصمته ثابتة للأبد وكل فحص عليه بينسجل
--  للأبد. ما حدا يقدر "يصلح" هاش بهدوء بعد فوات الأوان أو يمسح سجل
--  فحص فاشل من التاريخ.
-- =============================================================================
CREATE SCHEMA IF NOT EXISTS evidence;

-- -----------------------------------------------------------------------------
-- Result of an integrity check
-- -----------------------------------------------------------------------------
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_type t
                   JOIN pg_namespace n ON n.oid = t.typnamespace
                   WHERE t.typname = 'check_status' AND n.nspname = 'evidence') THEN
        CREATE TYPE evidence.check_status AS ENUM (
            'OK',              -- hash matches the sealed fingerprint
            'TAMPERED',        -- hash differs -> evidence is no longer trustworthy
            'SIZE_MISMATCH',   -- size differs (fast pre-check failure)
            'MISSING',         -- file no longer exists on disk
            'ERROR'            -- check could not be completed (I/O, permissions...)
        );
    END IF;
END $$;

-- -----------------------------------------------------------------------------
-- evidence_files : one immutable row per evidence file
-- -----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS evidence.evidence_files (
    id                BIGSERIAL    PRIMARY KEY,

    -- identity ---------------------------------------------------------------
    relative_path     TEXT         NOT NULL UNIQUE,   -- POSIX path relative to data/
    absolute_path     TEXT         NOT NULL,
    file_name         TEXT         NOT NULL,
    extension         TEXT,
    dataset           TEXT,                           -- r4.2 | answers | ...
    category          TEXT,                           -- LDAP | r4.2-1 | (root)

    -- fingerprint (the actual evidence seal) ---------------------------------
    size_bytes        BIGINT       NOT NULL CHECK (size_bytes >= 0),
    sha256            CHAR(64)     NOT NULL CHECK (sha256 ~ '^[0-9a-f]{64}$'),
    md5               CHAR(32)     CHECK (md5 IS NULL OR md5 ~ '^[0-9a-f]{32}$'),

    -- filesystem metadata captured at seal time ------------------------------
    fs_modified_at    TIMESTAMPTZ,
    fs_created_at     TIMESTAMPTZ,

    -- custody ----------------------------------------------------------------
    registered_at     TIMESTAMPTZ  NOT NULL DEFAULT now(),
    registered_by     TEXT         NOT NULL DEFAULT current_user,
    registered_host   TEXT,
    is_sealed         BOOLEAN      NOT NULL DEFAULT TRUE,

    -- denormalised cache of the latest check (kept current by trigger) -------
    last_verified_at  TIMESTAMPTZ,
    last_status       evidence.check_status,
    verify_count      INTEGER      NOT NULL DEFAULT 0,

    notes             TEXT
);

COMMENT ON TABLE  evidence.evidence_files IS
    'Immutable fingerprint of every raw evidence file. Sealed rows cannot be updated or deleted.';
COMMENT ON COLUMN evidence.evidence_files.relative_path IS
    'POSIX path relative to the data/ root - the stable identifier used by the application.';
COMMENT ON COLUMN evidence.evidence_files.is_sealed IS
    'TRUE = fingerprint is locked. Unsealing requires an explicit, audited admin action.';

CREATE INDEX IF NOT EXISTS idx_evidence_files_sha256   ON evidence.evidence_files (sha256);
CREATE INDEX IF NOT EXISTS idx_evidence_files_dataset  ON evidence.evidence_files (dataset, category);
CREATE INDEX IF NOT EXISTS idx_evidence_files_status   ON evidence.evidence_files (last_status);

-- -----------------------------------------------------------------------------
-- integrity_checks : append-only chain-of-custody log
-- -----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS evidence.integrity_checks (
    id                BIGSERIAL    PRIMARY KEY,
    file_id           BIGINT       NOT NULL
                                   REFERENCES evidence.evidence_files (id)
                                   ON DELETE RESTRICT,

    checked_at        TIMESTAMPTZ  NOT NULL DEFAULT now(),
    status            evidence.check_status NOT NULL,

    expected_sha256   CHAR(64),
    computed_sha256   CHAR(64),
    expected_size     BIGINT,
    observed_size     BIGINT,

    check_mode        TEXT         NOT NULL DEFAULT 'full'
                                   CHECK (check_mode IN ('full', 'quick')),
    duration_ms       INTEGER,

    -- why was this file touched?
    purpose           TEXT,
    case_ref          TEXT,
    checked_by        TEXT         NOT NULL DEFAULT current_user,
    checked_host      TEXT,
    details           TEXT
);

COMMENT ON TABLE evidence.integrity_checks IS
    'Append-only audit log: every verification performed before reading an evidence file.';

CREATE INDEX IF NOT EXISTS idx_integrity_checks_file    ON evidence.integrity_checks (file_id, checked_at DESC);
CREATE INDEX IF NOT EXISTS idx_integrity_checks_status  ON evidence.integrity_checks (status)
                                          WHERE status <> 'OK';
CREATE INDEX IF NOT EXISTS idx_integrity_checks_time    ON evidence.integrity_checks (checked_at DESC);

-- -----------------------------------------------------------------------------
-- Guard 1: a sealed fingerprint may never change, and rows may never be deleted
-- -----------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION evidence.protect_sealed_evidence()
RETURNS TRIGGER AS $$
BEGIN
    IF TG_OP = 'DELETE' THEN
        IF OLD.is_sealed THEN
            RAISE EXCEPTION
                'Evidence row % (%) is sealed and cannot be deleted.',
                OLD.id, OLD.relative_path
                USING ERRCODE = 'integrity_constraint_violation';
        END IF;
        RETURN OLD;
    END IF;

    -- UPDATE: only the audit-cache columns may move while the row is sealed.
    IF OLD.is_sealed THEN
        IF NEW.relative_path IS DISTINCT FROM OLD.relative_path
           OR NEW.absolute_path IS DISTINCT FROM OLD.absolute_path
           OR NEW.sha256        IS DISTINCT FROM OLD.sha256
           OR NEW.md5           IS DISTINCT FROM OLD.md5
           OR NEW.size_bytes    IS DISTINCT FROM OLD.size_bytes
           OR NEW.registered_at IS DISTINCT FROM OLD.registered_at
        THEN
            RAISE EXCEPTION
                'Evidence row % (%) is sealed: fingerprint columns are immutable.',
                OLD.id, OLD.relative_path
                USING ERRCODE = 'integrity_constraint_violation';
        END IF;
    END IF;

    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS trg_protect_sealed_evidence ON evidence.evidence_files;
CREATE TRIGGER trg_protect_sealed_evidence
    BEFORE UPDATE OR DELETE ON evidence.evidence_files
    FOR EACH ROW EXECUTE FUNCTION evidence.protect_sealed_evidence();

-- -----------------------------------------------------------------------------
-- Guard 2: the custody log is append-only
-- -----------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION evidence.forbid_log_mutation()
RETURNS TRIGGER AS $$
BEGIN
    RAISE EXCEPTION 'evidence.integrity_checks is append-only (attempted %).', TG_OP
        USING ERRCODE = 'integrity_constraint_violation';
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS trg_forbid_log_mutation ON evidence.integrity_checks;
CREATE TRIGGER trg_forbid_log_mutation
    BEFORE UPDATE OR DELETE ON evidence.integrity_checks
    FOR EACH ROW EXECUTE FUNCTION evidence.forbid_log_mutation();

-- -----------------------------------------------------------------------------
-- Keep the denormalised "last check" cache in sync
-- -----------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION evidence.sync_last_check()
RETURNS TRIGGER AS $$
BEGIN
    UPDATE evidence.evidence_files
       SET last_verified_at = NEW.checked_at,
           last_status      = NEW.status,
           verify_count     = verify_count + 1
     WHERE id = NEW.file_id;
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS trg_sync_last_check ON evidence.integrity_checks;
CREATE TRIGGER trg_sync_last_check
    AFTER INSERT ON evidence.integrity_checks
    FOR EACH ROW EXECUTE FUNCTION evidence.sync_last_check();

-- -----------------------------------------------------------------------------
-- Reporting views
-- -----------------------------------------------------------------------------
CREATE OR REPLACE VIEW evidence.v_evidence_status AS
SELECT f.id,
       f.relative_path,
       f.dataset,
       f.category,
       pg_size_pretty(f.size_bytes) AS size,
       f.size_bytes,
       f.sha256,
       f.registered_at,
       f.last_verified_at,
       f.last_status,
       f.verify_count,
       CASE
           WHEN f.last_status IS NULL              THEN 'NEVER VERIFIED'
           WHEN f.last_status = 'OK'               THEN 'INTACT'
           ELSE 'COMPROMISED'
       END AS integrity_state
  FROM evidence.evidence_files f
 ORDER BY f.dataset, f.category, f.file_name;

CREATE OR REPLACE VIEW evidence.v_incidents AS
SELECT c.id            AS check_id,
       c.checked_at,
       c.status,
       f.relative_path,
       c.expected_sha256,
       c.computed_sha256,
       c.expected_size,
       c.observed_size,
       c.purpose,
       c.case_ref,
       c.checked_by,
       c.checked_host,
       c.details
  FROM evidence.integrity_checks c
  JOIN evidence.evidence_files   f ON f.id = c.file_id
 WHERE c.status <> 'OK'
 ORDER BY c.checked_at DESC;
