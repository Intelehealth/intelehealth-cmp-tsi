-- ============================================================================
-- db/41_dpr_status_sync.sql
--
-- dpr_request follows its grievance as the grievance is worked. Idempotent;
-- safe to re-run.
--
-- A request is worked in the CMP DPO console as a grievance: assigned, moved to
-- IN_PROGRESS, escalated, resolved. dpr_request is what the data principal
-- sees on the request form, and nothing wrote that progress back to it, so it
-- would have shown NEW for ever.
--
-- The two rows are tied by the reference: grievances.reference_number =
-- dpr_request.request_ref. A grievance whose reference names no request (every
-- one raised before requests were taken in dpr_request) changes nothing here.
--
--   grievances.status   dpr_request.status   also
--   NEW                 NEW
--   IN_PROGRESS         IN_PROGRESS          acknowledged_at, the first time
--   ESCALATED           IN_PROGRESS          acknowledged_at, the first time
--   RESOLVED            CLOSED               closed_at, responded_at, outcome
--                                            FULFILLED unless one is recorded,
--                                            outcome_reason = the resolution
--   CLOSED              CLOSED               closed_at
--
--   assigned_to is the assigned officer's name, else the department.
--   A grievance reopened after RESOLVED or CLOSED reopens the request:
--   closed_at, responded_at, outcome and outcome_reason are cleared.
--
-- dpr_request has statuses the console does not produce
-- (AWAITING_VERIFICATION, AWAITING_SYSTEM_OWNER, FORWARDED_TO_PARTNER). The
-- sync never sets them, and overwrites one the next time the grievance changes.
-- ============================================================================

BEGIN;

CREATE OR REPLACE FUNCTION fn_grievances_sync_to_dpr_request() RETURNS trigger
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'public', 'pg_temp'
    AS $$
DECLARE
    v_closed   BOOLEAN     := NEW.status IN ('RESOLVED', 'CLOSED');
    v_at       TIMESTAMPTZ := COALESCE(NEW.resolution_timestamp, now());
    v_assignee TEXT;
BEGIN
    IF NEW.assigned_dpo_user_id IS NOT NULL THEN
        SELECT name INTO v_assignee FROM operators WHERE id = NEW.assigned_dpo_user_id;
    END IF;
    v_assignee := left(COALESCE(v_assignee, NEW.department), 100);

    UPDATE dpr_request d
    SET status = CASE
                     WHEN v_closed THEN 'CLOSED'
                     WHEN NEW.status IN ('IN_PROGRESS', 'ESCALATED') THEN 'IN_PROGRESS'
                     WHEN NEW.status = 'NEW' THEN 'NEW'
                     ELSE d.status      -- a status this mapping does not know leaves the request as it is
                 END,
        assigned_to = v_assignee,
        acknowledged_at = CASE
                              WHEN d.acknowledged_at IS NULL AND NEW.status <> 'NEW' THEN now()
                              ELSE d.acknowledged_at
                          END,
        closed_at = CASE WHEN v_closed THEN COALESCE(d.closed_at, v_at) END,
        responded_at = CASE
                           WHEN NEW.status = 'RESOLVED' THEN COALESCE(d.responded_at, v_at)
                           WHEN v_closed THEN d.responded_at
                       END,
        outcome = CASE
                      WHEN NEW.status = 'RESOLVED' THEN COALESCE(d.outcome, 'FULFILLED')
                      WHEN v_closed THEN d.outcome
                  END,
        outcome_reason = CASE
                             WHEN NEW.status = 'RESOLVED'
                                 THEN COALESCE(left(NEW.resolution_details, 1000), d.outcome_reason)
                             WHEN v_closed THEN d.outcome_reason
                         END,
        updated_at = now()
    WHERE d.request_ref = NEW.reference_number;

    RETURN NULL;                      -- return value is ignored for AFTER row triggers
END;
$$;

REVOKE ALL ON FUNCTION fn_grievances_sync_to_dpr_request() FROM PUBLIC;

DROP TRIGGER IF EXISTS trg_grievances_sync_to_dpr_request ON grievances;
CREATE TRIGGER trg_grievances_sync_to_dpr_request
    AFTER UPDATE ON grievances
    FOR EACH ROW
    WHEN (
        NEW.reference_number IS NOT NULL
        AND (
            OLD.status IS DISTINCT FROM NEW.status
            OR OLD.assigned_dpo_user_id IS DISTINCT FROM NEW.assigned_dpo_user_id
            OR OLD.department IS DISTINCT FROM NEW.department
            OR OLD.resolution_details IS DISTINCT FROM NEW.resolution_details
        )
    )
    EXECUTE FUNCTION fn_grievances_sync_to_dpr_request();

COMMIT;
