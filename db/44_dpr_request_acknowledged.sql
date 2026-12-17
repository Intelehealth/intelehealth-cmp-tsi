-- ============================================================================
-- db/44_dpr_request_acknowledged.sql
--
-- A rights request is acknowledged when it is submitted. Idempotent; safe to
-- re-run.
--
-- The requester is shown the request's reference as soon as it is submitted
-- ("Request successfully submitted. Your request id is ..."): that is the
-- acknowledgement. dpr_request.acknowledged_at was set only when a DPO first
-- moved the request off NEW (db/41, update_dpr_request_status), so it stayed
-- empty on every request nobody had worked yet.
--
--   trg_dpr_request_before_insert (db/42) now also sets
--       acknowledged_at   submitted_at, unless the writer gave one.
--
-- It is set in the trigger so that both writers get it: the CMP's
-- submit_grievance and the request form's API. db/41 and the console set
-- acknowledged_at only where it is empty, so they leave this value alone.
--
-- BACKFILL. Requests already in the table with no acknowledged_at take their
-- submitted_at: each of them was shown its reference in the same way.
-- ============================================================================

BEGIN;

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
    IF NEW.acknowledged_at IS NULL THEN
        NEW.acknowledged_at := NEW.submitted_at;
    END IF;
    RETURN NEW;
END;
$$;

-- The trigger itself is db/42's; it now runs the function above.

UPDATE dpr_request SET acknowledged_at = submitted_at WHERE acknowledged_at IS NULL;

COMMIT;
