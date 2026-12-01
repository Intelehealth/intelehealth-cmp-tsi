-- ============================================================================
-- db/43_dpr_request_by_right.sql
--
-- A rights request is filed in the table of its right. Idempotent; safe to
-- re-run.
--
-- db/42 copied every request into grievances. From here a request is copied
-- to one table only, chosen by its right_code:
--
--   right_code            table                      row
--   COMPLAINT_REQUEST     grievances                 a grievance, as before
--   DATA_ACCESS_REQUEST   access_requests            the same fields as a grievance
--   ERASURE_REQUEST       erasure_requests           the same fields as a grievance
--   WITHDRAWAL_REQUEST    dpr_withdraw_requests      the same fields as a grievance
--   CORRECTION_REQUEST    data_correction_requests   status PENDING, placeholders (below)
--   NOMINATE_REQUEST      nominations                status PENDING (below)
--
-- The four ticket-shaped tables take reference_number = request_ref, type =
-- right_code, subject = the right's name, description = request_details, the
-- identifier encrypted and HMACed as db/34 does, status NEW and the due date
-- of the right's sla_days.
--
-- CORRECTION. dpr_request holds free text only, so the two columns the table
-- requires are placeholders: field_name = 'UNSPECIFIED' and requested_value =
-- request_details. A DPO reads the text and corrects the record.
--
-- NOMINATION. The row is PENDING, never ACTIVE: a request is not a nomination
-- until a DPO has reviewed it, and nothing in the application reads a PENDING
-- nomination as in force. The nominee is dpr_request.nominee_identifier (new
-- here, with nominee_relationship_code); a request that names none is filed
-- with the nominee 'UNSPECIFIED' for the DPO to complete.
--
-- data_correction_requests and nominations gain request_ref, which ties a row
-- to its request as reference_number does in the other four.
--
-- A request filed in grievances by db/42, whatever its right, stays there and
-- is not filed again.
--
-- Fiduciary, and "skip, never fail", are as in db/42: with no app.enc_key in
-- the session, no fiduciary or an unknown right_code nothing is filed, the
-- insert into dpr_request still succeeds, and the CMP worker (sweep
-- dpr_backfill) files the request with dpr_request_route().
--
-- DEPLOY WITH THE CODE. dpr_request_to_grievance() of db/42 is dropped, and
-- the worker of the release before this one calls it every cycle. Apply this
-- file with the application stopped, as install-helper/upgrade.sh does.
-- ============================================================================

BEGIN;

-- ---- the nominee at intake ---------------------------------------------------

ALTER TABLE dpr_request ADD COLUMN IF NOT EXISTS nominee_identifier VARCHAR(50);
ALTER TABLE dpr_request ADD COLUMN IF NOT EXISTS nominee_relationship_code VARCHAR(30);

DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conname = 'dpr_request_nominee_relationship_code_fkey' AND conrelid = 'public.dpr_request'::regclass
    ) THEN
        ALTER TABLE dpr_request
            ADD CONSTRAINT dpr_request_nominee_relationship_code_fkey
            FOREIGN KEY (nominee_relationship_code) REFERENCES dpr_nominee_relationship (code);
    END IF;
END
$$;

-- ---- the tie from a correction or a nomination back to its request -----------

ALTER TABLE data_correction_requests ADD COLUMN IF NOT EXISTS request_ref VARCHAR(20);
ALTER TABLE nominations ADD COLUMN IF NOT EXISTS request_ref VARCHAR(20);

CREATE UNIQUE INDEX IF NOT EXISTS idx_data_correction_request_ref
    ON data_correction_requests (request_ref) WHERE request_ref IS NOT NULL;
CREATE UNIQUE INDEX IF NOT EXISTS idx_nominations_request_ref
    ON nominations (request_ref) WHERE request_ref IS NOT NULL;

-- ---- helpers -----------------------------------------------------------------

-- The table a right is filed in; NULL for a right_code this file does not know.
CREATE OR REPLACE FUNCTION dpr_right_table(p_right_code TEXT) RETURNS TEXT
    LANGUAGE sql IMMUTABLE
    AS $$
    SELECT CASE p_right_code
               WHEN 'COMPLAINT_REQUEST'   THEN 'grievances'
               WHEN 'DATA_ACCESS_REQUEST' THEN 'access_requests'
               WHEN 'ERASURE_REQUEST'     THEN 'erasure_requests'
               WHEN 'WITHDRAWAL_REQUEST'  THEN 'dpr_withdraw_requests'
               WHEN 'CORRECTION_REQUEST'  THEN 'data_correction_requests'
               WHEN 'NOMINATE_REQUEST'    THEN 'nominations'
           END;
$$;

-- The fiduciary a request is filed under: the one the session names, else the
-- one this deployment serves.
CREATE OR REPLACE FUNCTION dpr_request_fiduciary_id() RETURNS UUID
    LANGUAGE sql STABLE SECURITY DEFINER
    SET search_path TO 'public', 'pg_temp'
    AS $$
    SELECT COALESCE(
        NULLIF(current_setting('app.dpr_fiduciary_id', true), '')::uuid,
        (SELECT id FROM fiduciaries WHERE lower(primary_domain) = 'intelehealth.org' ORDER BY created_at LIMIT 1)
    );
$$;

-- The row a request is filed as, in the table of its right; NULL when it has
-- not been filed. A grievance carrying the reference counts for any right:
-- that is where db/42 filed it.
CREATE OR REPLACE FUNCTION dpr_request_record_id(p_request_id BIGINT) RETURNS UUID
    LANGUAGE plpgsql STABLE SECURITY DEFINER
    SET search_path TO 'public', 'pg_temp'
    AS $$
DECLARE
    v_ref   TEXT;
    v_table TEXT;
    v_id    UUID;
BEGIN
    SELECT request_ref, dpr_right_table(right_code) INTO v_ref, v_table
    FROM dpr_request WHERE request_id = p_request_id;
    IF v_ref IS NULL THEN
        RETURN NULL;
    END IF;
    IF v_table IN ('data_correction_requests', 'nominations') THEN
        EXECUTE format('SELECT id FROM %I WHERE request_ref = $1 LIMIT 1', v_table) INTO v_id USING v_ref;
    ELSIF v_table IS NOT NULL AND v_table <> 'grievances' THEN
        EXECUTE format('SELECT id FROM %I WHERE reference_number = $1 LIMIT 1', v_table) INTO v_id USING v_ref;
    END IF;
    IF v_id IS NULL THEN
        SELECT id INTO v_id FROM grievances WHERE reference_number = v_ref ORDER BY submission_timestamp LIMIT 1;
    END IF;
    RETURN v_id;
END;
$$;

-- ---- dpr_request -> the table of its right -----------------------------------

-- Files one request and returns the row: the existing one, a new one, or NULL
-- when it cannot be filed yet. Safe to call again.
CREATE OR REPLACE FUNCTION dpr_request_route(p_request_id BIGINT) RETURNS UUID
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'public', 'pg_temp'
    AS $$
DECLARE
    r        dpr_request%ROWTYPE;
    v_key    TEXT := NULLIF(current_setting('app.enc_key', true), '');
    v_fid    UUID;
    v_table  TEXT;
    v_name   TEXT;
    v_sla    SMALLINT;
    v_enc    TEXT;
    v_hmac   TEXT;
    v_nominee TEXT;
    v_id     UUID;
BEGIN
    SELECT * INTO r FROM dpr_request WHERE request_id = p_request_id;
    IF NOT FOUND OR r.request_ref IS NULL THEN
        RETURN NULL;
    END IF;

    v_id := dpr_request_record_id(p_request_id);
    IF v_id IS NOT NULL THEN
        RETURN v_id;
    END IF;

    v_table := dpr_right_table(r.right_code);
    v_fid := dpr_request_fiduciary_id();
    SELECT display_value, sla_days INTO v_name, v_sla FROM dpr_right_type WHERE code = r.right_code;
    IF v_key IS NULL OR v_fid IS NULL OR v_table IS NULL OR v_sla IS NULL THEN
        RETURN NULL;
    END IF;

    v_enc  := encode(pgp_sym_encrypt(trim(r.identifier), v_key), 'base64');
    v_hmac := encode(hmac(trim(r.identifier), tsi_lookup_key(), 'sha256'), 'hex');

    IF v_table = 'data_correction_requests' THEN
        INSERT INTO data_correction_requests (
            id, fiduciary_id, field_name, requested_value, status, created_at, last_updated_at,
            user_id_enc, user_id_hmac, request_ref
        )
        VALUES (
            uuid_generate_v4(), v_fid, 'UNSPECIFIED', r.request_details, 'PENDING', r.submitted_at, now(),
            v_enc, v_hmac, r.request_ref
        )
        ON CONFLICT (request_ref) WHERE request_ref IS NOT NULL DO NOTHING
        RETURNING id INTO v_id;

    ELSIF v_table = 'nominations' THEN
        v_nominee := COALESCE(NULLIF(trim(r.nominee_identifier), ''), 'UNSPECIFIED');
        INSERT INTO nominations (
            id, fiduciary_id, relationship, valid_from, status, created_at, last_updated_at,
            nominating_principal_id_enc, nominating_principal_id_hmac,
            nominated_principal_id_enc, nominated_principal_id_hmac, request_ref
        )
        VALUES (
            uuid_generate_v4(), v_fid, r.nominee_relationship_code, r.submitted_at, 'PENDING', r.submitted_at, now(),
            v_enc, v_hmac,
            encode(pgp_sym_encrypt(v_nominee, v_key), 'base64'),
            encode(hmac(v_nominee, tsi_lookup_key(), 'sha256'), 'hex'),
            r.request_ref
        )
        ON CONFLICT (request_ref) WHERE request_ref IS NOT NULL DO NOTHING
        RETURNING id INTO v_id;

    ELSE
        -- grievances, access_requests, erasure_requests, dpr_withdraw_requests:
        -- one shape, and each has a unique index on (fiduciary_id, reference_number).
        EXECUTE format(
            'INSERT INTO %I (id, fiduciary_id, "type", subject, description, submission_timestamp, status,
                             communication_log, due_date, reference_number, user_id_enc, user_id_hmac)
             VALUES (uuid_generate_v4(), $1, $2, $3, $4, $5, ''NEW'', ''[]''::jsonb, $6, $7, $8, $9)
             ON CONFLICT (fiduciary_id, reference_number) DO NOTHING
             RETURNING id', v_table)
        INTO v_id
        USING v_fid, r.right_code, left(v_name, 255), r.request_details, r.submitted_at,
              r.submitted_at + make_interval(days => v_sla), r.request_ref, v_enc, v_hmac;
    END IF;

    IF v_id IS NULL THEN              -- another session filed it first
        v_id := dpr_request_record_id(p_request_id);
    END IF;
    RETURN v_id;
END;
$$;

REVOKE ALL ON FUNCTION dpr_request_route(BIGINT) FROM PUBLIC;
REVOKE ALL ON FUNCTION dpr_request_record_id(BIGINT) FROM PUBLIC;
REVOKE ALL ON FUNCTION dpr_request_fiduciary_id() FROM PUBLIC;

CREATE OR REPLACE FUNCTION fn_dpr_request_after_insert() RETURNS trigger
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'public', 'pg_temp'
    AS $$
BEGIN
    BEGIN
        IF dpr_request_route(NEW.request_id) IS NULL THEN
            RAISE WARNING 'dpr_request %: not filed at insert; the CMP dpr_backfill sweep files it',
                NEW.request_ref;
        END IF;
    EXCEPTION WHEN others THEN
        RAISE WARNING 'dpr_request %: not filed (%); the CMP dpr_backfill sweep retries',
            NEW.request_ref, SQLERRM;
    END;
    RETURN NULL;                      -- return value is ignored for AFTER row triggers
END;
$$;

REVOKE ALL ON FUNCTION fn_dpr_request_after_insert() FROM PUBLIC;

-- The trigger itself is db/42's; it now runs the function above.
DROP FUNCTION IF EXISTS dpr_request_to_grievance(BIGINT);

COMMIT;
