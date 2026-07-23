-- =============================================================================
--  Digital Forensics Assistant -- Extracted text layer (NLP corpus)
--
--  Purpose:
--    A searchable, weakly-labelled corpus of email and file text for the NLP
--    Suspicious/Benign classifier and the investigation search UI.
--
--    CERT content is synthetic, so the genuine signal is planted keywords.
--    We store every keyword-bearing document plus a balanced random sample of
--    benign ones -- not the full 1.5 GB of random text -- and log the sampling.
--
--    weak_label / matched_keywords come from the keyword bootstrap (report's
--    method when no text labels exist). nlp_score / nlp_label are filled later
--    by the trained model.
--
--  Run with:
--    psql -h 127.0.0.1 -U postgres -d forensics_db -f sql/04_extracted_text.sql
-- =============================================================================

CREATE SCHEMA IF NOT EXISTS investigation;

CREATE TABLE IF NOT EXISTS investigation.extracted_text (
    id                BIGSERIAL   PRIMARY KEY,
    ts                TIMESTAMPTZ,
    user_id           TEXT        NOT NULL,
    source_type       TEXT        NOT NULL CHECK (source_type IN ('email', 'file')),
    object            TEXT,          -- filename or recipient summary

    content           TEXT        NOT NULL,
    n_chars           INTEGER,
    n_words           INTEGER,

    -- weak label from the keyword bootstrap
    matched_keywords  TEXT[]      NOT NULL DEFAULT '{}',
    weak_label        TEXT        NOT NULL DEFAULT 'benign'
                                  CHECK (weak_label IN ('suspicious', 'benign')),

    -- filled later by the trained NLP model
    nlp_score         REAL,
    nlp_label         TEXT,

    -- chain of custody + full-text search
    evidence_file_id  BIGINT      REFERENCES evidence.evidence_files (id),
    search_tsv        TSVECTOR
);

COMMENT ON TABLE investigation.extracted_text IS
    'Weakly-labelled email/file text corpus for NLP + full-text search. weak_label is keyword-derived; nlp_* is model output.';

CREATE INDEX IF NOT EXISTS idx_text_user_ts  ON investigation.extracted_text (user_id, ts);
CREATE INDEX IF NOT EXISTS idx_text_label    ON investigation.extracted_text (weak_label);
CREATE INDEX IF NOT EXISTS idx_text_search   ON investigation.extracted_text USING GIN (search_tsv);

-- Keep the search vector in sync with the content automatically.
CREATE OR REPLACE FUNCTION investigation.text_tsv_update()
RETURNS TRIGGER AS $$
BEGIN
    NEW.search_tsv := to_tsvector('english', coalesce(NEW.content, ''));
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS trg_text_tsv ON investigation.extracted_text;
CREATE TRIGGER trg_text_tsv
    BEFORE INSERT OR UPDATE ON investigation.extracted_text
    FOR EACH ROW EXECUTE FUNCTION investigation.text_tsv_update();
