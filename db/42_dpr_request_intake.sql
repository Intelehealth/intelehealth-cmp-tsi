-- ============================================================================
-- db/42_dpr_request_intake.sql
--
-- A rights request is taken in dpr_request; its grievance is made from it.
-- Idempotent; safe to re-run.
--
-- The CMP's submit_grievance and the request form's API both insert into
-- dpr_request. The DPO console works a request as a grievance, so every
-- request needs a grievances row. Two triggers on dpr_request see to it:
--
--   trg_dpr_request_before_insert
--       request_ref   'DPR' + request_id on 8 digits (DPR00000001), unless the
--                     writer gave one. The request form's API sets the same
--                     value with an UPDATE after its insert; that still works.
--       due_date      submitted_at + the right's sla_days, unless given.
--
--   trg_dpr_request_after_insert
--       calls dpr_request_to_grievance(request_id), which makes the grievance:
--
--       grievances             from dpr_request
--       reference_number       request_ref        (what ties the two rows;
--                                                  db/41 syncs status on it)
--       type                   right_code
--       subject                dpr_right_type.display_value
--       description            request_details
--       user_id_enc/_hmac      identifier, encrypted and HMACed as db/34 does
--       submission_timestamp   submitted_at
--       due_date               submitted_at + dpr_right_type.sla_days
--       status                 NEW
--       channel                PORTAL (the column default)
--       language, consent_record_id   not set; attachments []
--
-- FIDUCIARY. dpr_request has no fiduciary_id. The grievance is stamped with
-- the fiduciary named by the session setting app.dpr_fiduciary_id (the CMP
-- sets it for its insert), else with the fiduciary whose primary_domain is
-- 'intelehealth.org'.
--
-- SKIP, NEVER FAIL. Encrypting the identifier needs app.enc_key, which the
-- CMP sets on its connections and the request form's API does not. With no
-- key, no fiduciary or an unknown right_code, dpr_request_to_grievance()
-- returns NULL and the request is inserted without a grievance; any error in
-- making the grievance is caught by the trigger and reported as a WARNING.
-- The CMP worker (sweep dpr_backfill) calls dpr_request_to_grievance() for
-- every request that has no grievance, with the key, and routes the result.
--
-- The CMP's database role must be able to execute dpr_request_to_grievance():
-- it can when it owns the function (it does where it applies these files).
-- Where another role applies them:
--     GRANT EXECUTE ON FUNCTION dpr_request_to_grievance(BIGINT) TO <cmp role>;
-- ============================================================================

BEGIN;

-- ---- reference and due date --------------------------------------------------

CREATE OR REPLACE FUNCTION fn_dpr_request_before_insert() RETURNS trigger
    LANGUAGE plpgsql
    SET search_path TO 'public', 'pg_temp'
    AS $$
DECLARE
    v_sla SMALLINT;
BEGIN
    IF NEW.request_ref IS NULL THEN
        NEW.request_ref := 'DPR' || lpad(NEW.request_id::text, 8, '0');
    END IF;
    IF NEW.due_date IS NULL THEN
        SELECT sla_days INTO v_sla FROM dpr_right_type WHERE code = NEW.right_code;
        IF v_sla IS NOT NULL THEN
            NEW.due_date := (NEW.submitted_at + make_interval(days => v_sla))::date;
        END IF;
    END IF;
    RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS trg_dpr_request_before_insert ON dpr_request;
CREATE TRIGGER trg_dpr_request_before_insert
    BEFORE INSERT ON dpr_request
    FOR EACH ROW
    EXECUTE FUNCTION fn_dpr_request_before_insert();

-- ---- dpr_request -> grievances -----------------------------------------------

-- The grievance of one request: the existing one, a new one, or NULL when it
-- cannot be made yet (see SKIP, NEVER FAIL above). Safe to call again.
CREATE OR REPLACE FUNCTION dpr_request_to_grievance(p_request_id BIGINT) RETURNS UUID
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'public', 'pg_temp'
    AS $$
DECLARE
    r        dpr_request%ROWTYPE;
    v_key    TEXT := NULLIF(current_setting('app.enc_key', true), '');
    v_fid    UUID := NULLIF(current_setting('app.dpr_fiduciary_id', true), '')::uuid;
    v_name   TEXT;
    v_sla    SMALLINT;
    v_id     UUID;
BEGIN
    SELECT * INTO r FROM dpr_request WHERE request_id = p_request_id;
    IF NOT FOUND OR r.request_ref IS NULL THEN
        RETURN NULL;
    END IF;

    SELECT id INTO v_id FROM grievances WHERE reference_number = r.request_ref ORDER BY submission_timestamp LIMIT 1;
    IF v_id IS NOT NULL THEN
        RETURN v_id;
    END IF;

    IF v_key IS NULL THEN
        RETURN NULL;
    END IF;
    IF v_fid IS NULL THEN
        SELECT id INTO v_fid FROM fiduciaries
        WHERE lower(primary_domain) = 'intelehealth.org' ORDER BY created_at LIMIT 1;
    END IF;
    SELECT display_value, sla_days INTO v_name, v_sla FROM dpr_right_type WHERE code = r.right_code;
    IF v_fid IS NULL OR v_sla IS NULL THEN
        RETURN NULL;
    END IF;

    INSERT INTO grievances (
        id, fiduciary_id, "type", subject, description, submission_timestamp, status,
        communication_log, attachments, due_date, reference_number, user_id_enc, user_id_hmac
    )
    VALUES (
        uuid_generate_v4(),
        v_fid,
        r.right_code,
        left(v_name, 255),
        r.request_details,
        r.submitted_at,
        'NEW',
        '[]'::jsonb,
        '[]'::jsonb,
        r.submitted_at + make_interval(days => v_sla),
        r.request_ref,
        encode(pgp_sym_encrypt(trim(r.identifier), v_key), 'base64'),
        encode(hmac(trim(r.identifier), tsi_lookup_key(), 'sha256'), 'hex')
    )
    ON CONFLICT (fiduciary_id, reference_number) DO NOTHING
    RETURNING id INTO v_id;

    IF v_id IS NULL THEN              -- another session made it first
        SELECT id INTO v_id FROM grievances WHERE reference_number = r.request_ref ORDER BY submission_timestamp LIMIT 1;
    END IF;
    RETURN v_id;
END;
$$;

REVOKE ALL ON FUNCTION dpr_request_to_grievance(BIGINT) FROM PUBLIC;

CREATE OR REPLACE FUNCTION fn_dpr_request_after_insert() RETURNS trigger
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'public', 'pg_temp'
    AS $$
BEGIN
    BEGIN
        IF dpr_request_to_grievance(NEW.request_id) IS NULL THEN
            RAISE WARNING 'dpr_request %: no grievance made at insert; the CMP dpr_backfill sweep makes it',
                NEW.request_ref;
        END IF;
    EXCEPTION WHEN others THEN
        RAISE WARNING 'dpr_request %: grievance not made (%); the CMP dpr_backfill sweep retries',
            NEW.request_ref, SQLERRM;
    END;
    RETURN NULL;                      -- return value is ignored for AFTER row triggers
END;
$$;

REVOKE ALL ON FUNCTION fn_dpr_request_after_insert() FROM PUBLIC;

DROP TRIGGER IF EXISTS trg_dpr_request_after_insert ON dpr_request;
CREATE TRIGGER trg_dpr_request_after_insert
    AFTER INSERT ON dpr_request
    FOR EACH ROW
    EXECUTE FUNCTION fn_dpr_request_after_insert();

COMMIT;
