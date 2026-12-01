-- ============================================================================
-- db/39_dpr_request_rls.sql
--
-- Row-level security on dpr_request. Idempotent; safe to re-run.
--
-- dpr_request holds a requester's name, identifier and e-mail address in plain
-- text, and was the one table with personal data that db/28's coverage did not
-- reach: that loop takes tables with a fiduciary_id column, and dpr_request has
-- none.
--
--   tsi_unrestricted   every role that is not a tenant reader keeps full
--                      access, exactly as on the other tables, so the CMP and
--                      the request form's API are unaffected.
--
-- There is no tsi_tenant_isolation policy and no grant to tsi_tenant_reader:
-- without a fiduciary_id there is nothing to scope a reader to, so a tenant
-- reader login reads no row of this table.
-- ============================================================================

BEGIN;

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'tsi_tenant_reader') THEN
        CREATE ROLE tsi_tenant_reader NOLOGIN;
    END IF;
END;
$$;

ALTER TABLE dpr_request ENABLE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS tsi_unrestricted ON dpr_request;
CREATE POLICY tsi_unrestricted ON dpr_request
    USING (NOT pg_has_role(current_user, 'tsi_tenant_reader', 'MEMBER'))
    WITH CHECK (NOT pg_has_role(current_user, 'tsi_tenant_reader', 'MEMBER'));

REVOKE ALL ON dpr_request FROM tsi_tenant_reader;

COMMIT;
