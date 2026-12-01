-- ============================================================================
-- db/40_dpr_right_code_fk.sql
--
-- dpr_request.right_code is one of dpr_right_type. Idempotent; safe to re-run.
--
-- Nothing in the database stopped an unknown right_code: the request form's
-- API checks the code before it inserts, but a row written any other way was
-- taken as it came, and a code with no dpr_right_type row has no SLA. One such
-- row exists, written before the six codes were fixed ('ACCESS'); it is
-- corrected to the code it meant, then the foreign key is added.
-- ============================================================================

BEGIN;

UPDATE dpr_request
SET right_code = 'DATA_ACCESS_REQUEST', updated_at = CURRENT_TIMESTAMP
WHERE right_code = 'ACCESS';

DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conname = 'dpr_request_right_code_fkey' AND conrelid = 'public.dpr_request'::regclass
    ) THEN
        ALTER TABLE dpr_request
            ADD CONSTRAINT dpr_request_right_code_fkey
            FOREIGN KEY (right_code) REFERENCES dpr_right_type (code) NOT VALID;
    END IF;
    -- New rows are checked from here on. Rows already present are checked too,
    -- unless one still holds an unknown code: that is reported, not dropped and
    -- not guessed at, and the constraint stays in force for new rows.
    BEGIN
        ALTER TABLE dpr_request VALIDATE CONSTRAINT dpr_request_right_code_fkey;
    EXCEPTION WHEN foreign_key_violation THEN
        RAISE WARNING 'dpr_request holds a right_code that is not in dpr_right_type; '
                      'dpr_request_right_code_fkey checks new rows only until that row is corrected';
    END;
END
$$;

COMMIT;
