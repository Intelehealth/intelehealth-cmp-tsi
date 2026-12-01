-- ============================================================================
-- db/38_dpr_request.sql
--
-- Data principal rights (DPR) request schema. Idempotent; safe to re-run.
--
-- These objects were created by hand on the deployed database and were in no
-- migration, so a fresh install and the CI database did not have them. This
-- script records them as they stand on that database (schema dump of
-- 2026-11-25); it changes nothing where they already exist.
--
--   dpr_request               one row per rights request taken at intake
--   dpr_otp, dpr_otp_send_log e-mail OTP sessions for the public request form
--   dpr_right_type            the six rights a request can exercise, with SLA
--   dpr_requester_type        who is asking (patient, staff, partner ...)
--   dpr_requester_relation    the requester's relation to the data principal
--   dpr_nominee_relationship  relationship of a nominee to the principal
--   erasure_requests          copy of every ERASURE_REQUEST grievance, written
--                             by trg_grievances_after_insert_erasure
--   access_requests           same shape, for DATA_ACCESS_REQUEST (no writer yet)
--   dpr_withdraw_requests     same shape, for WITHDRAWAL_REQUEST (no writer yet)
--
-- Only the lookup tables are seeded. No request, OTP or grievance rows are
-- created here.
-- ============================================================================

BEGIN;

-- ---- lookup tables -----------------------------------------------------------

CREATE TABLE IF NOT EXISTS dpr_right_type (
    code          VARCHAR(30)  NOT NULL,
    display_value VARCHAR(100) NOT NULL,
    sla_days      SMALLINT     NOT NULL,
    sort_order    SMALLINT     NOT NULL DEFAULT 0,
    is_active     BOOLEAN      NOT NULL DEFAULT true,
    form_tab      VARCHAR(20)  NOT NULL DEFAULT 'OTHER_RIGHTS',
    CONSTRAINT dpr_right_type_pkey PRIMARY KEY (code),
    CONSTRAINT dpr_right_type_form_tab_check CHECK (form_tab IN ('OTHER_RIGHTS', 'CONSENT_WITHDRAWAL'))
);

CREATE TABLE IF NOT EXISTS dpr_requester_type (
    code          VARCHAR(30)  NOT NULL,
    display_value VARCHAR(100) NOT NULL,
    sort_order    SMALLINT     NOT NULL DEFAULT 0,
    is_active     BOOLEAN      NOT NULL DEFAULT true,
    CONSTRAINT dpr_requester_type_pkey PRIMARY KEY (code)
);

CREATE TABLE IF NOT EXISTS dpr_requester_relation (
    code          VARCHAR(30)  NOT NULL,
    display_value VARCHAR(100) NOT NULL,
    sort_order    SMALLINT     NOT NULL DEFAULT 0,
    is_active     BOOLEAN      NOT NULL DEFAULT true,
    CONSTRAINT dpr_requester_relation_pkey PRIMARY KEY (code)
);

CREATE TABLE IF NOT EXISTS dpr_nominee_relationship (
    code          VARCHAR(30)  NOT NULL,
    display_value VARCHAR(100) NOT NULL,
    sort_order    SMALLINT     NOT NULL DEFAULT 0,
    is_active     BOOLEAN      NOT NULL DEFAULT true,
    CONSTRAINT dpr_nominee_relationship_pkey PRIMARY KEY (code)
);

INSERT INTO dpr_right_type (code, display_value, sla_days, sort_order, is_active, form_tab) VALUES
    ('DATA_ACCESS_REQUEST', 'Right to Access Information',      30, 1, true, 'OTHER_RIGHTS'),
    ('CORRECTION_REQUEST',  'Right to Correction/Update',       30, 2, true, 'OTHER_RIGHTS'),
    ('ERASURE_REQUEST',     'Right to PD Erasure',              60, 3, true, 'OTHER_RIGHTS'),
    ('NOMINATE_REQUEST',    'Right to Nominate',                30, 4, true, 'OTHER_RIGHTS'),
    ('COMPLAINT_REQUEST',   'Right to raise Grievance Request', 60, 5, true, 'OTHER_RIGHTS'),
    ('WITHDRAWAL_REQUEST',  'Consent Withdrawal',                7, 6, true, 'CONSENT_WITHDRAWAL')
ON CONFLICT (code) DO NOTHING;

INSERT INTO dpr_requester_type (code, display_value, sort_order, is_active) VALUES
    ('PATIENT',  'Patient',  1, true),
    ('IH_STAFF', 'IH Staff', 2, true),
    ('DONOR',    'Donor',    3, true),
    ('PARTNER',  'Partner',  4, true),
    ('VENDOR',   'Vendor',   5, true)
ON CONFLICT (code) DO NOTHING;

INSERT INTO dpr_requester_relation (code, display_value, sort_order, is_active) VALUES
    ('SELF',          'Self',                                         1, true),
    ('NOMINEE',       'Nominee',                                      2, true),
    ('HEALTH_WORKER', 'Health Worker with DP''s consent',             3, true),
    ('GUARDIAN',      'Health Worker with Parent/Guardian''s consent', 4, true)
ON CONFLICT (code) DO NOTHING;

INSERT INTO dpr_nominee_relationship (code, display_value, sort_order, is_active) VALUES
    ('SPOUSE',         'Spouse',                          1, true),
    ('PARENT',         'Parent',                          2, true),
    ('CHILD',          'Child',                           3, true),
    ('SIBLING',        'Sibling',                         4, true),
    ('OTHER_RELATIVE', 'Other relative',                  5, true),
    ('OTHER',          'Other (e.g. friend, caregiver)',  6, true)
ON CONFLICT (code) DO NOTHING;

-- ---- OTP sessions for the public request form --------------------------------

CREATE TABLE IF NOT EXISTS dpr_otp (
    otp_id             BIGINT GENERATED ALWAYS AS IDENTITY,
    email              VARCHAR(254) NOT NULL,
    full_name          VARCHAR(100) NOT NULL,
    otp_hash           CHAR(64)     NOT NULL,
    status             VARCHAR(10)  NOT NULL DEFAULT 'ACTIVE',
    attempt_count      SMALLINT     NOT NULL DEFAULT 0,
    resend_count       SMALLINT     NOT NULL DEFAULT 0,
    last_sent_at       TIMESTAMPTZ  NOT NULL,
    expires_at         TIMESTAMPTZ  NOT NULL,
    verified_at        TIMESTAMPTZ,
    session_token_hash CHAR(64),
    client_ip          VARCHAR(45),
    created_at         TIMESTAMPTZ  NOT NULL DEFAULT CURRENT_TIMESTAMP,
    otp_request_id     UUID         NOT NULL DEFAULT gen_random_uuid(),
    locked_until       TIMESTAMPTZ,
    session_expires_at TIMESTAMPTZ,
    session_used_at    TIMESTAMPTZ,
    CONSTRAINT dpr_otp_pkey PRIMARY KEY (otp_id),
    CONSTRAINT uq_dpr_otp_request_id UNIQUE (otp_request_id),
    CONSTRAINT dpr_otp_status_check CHECK (status IN ('ACTIVE', 'VERIFIED', 'EXPIRED', 'LOCKED'))
);

-- The deployed database carries both of these names for the same index.
CREATE UNIQUE INDEX IF NOT EXISTS idx_dpr_otp_session ON dpr_otp (session_token_hash)
    WHERE session_token_hash IS NOT NULL;
CREATE UNIQUE INDEX IF NOT EXISTS idx_otp_session ON dpr_otp (session_token_hash)
    WHERE session_token_hash IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_otp_created_at ON dpr_otp (created_at);
CREATE INDEX IF NOT EXISTS idx_otp_email ON dpr_otp (email, created_at);
CREATE INDEX IF NOT EXISTS idx_otp_email_status ON dpr_otp (email, status);

CREATE TABLE IF NOT EXISTS dpr_otp_send_log (
    id        BIGSERIAL,
    email     VARCHAR(254) NOT NULL,
    client_ip VARCHAR(45),
    sent_at   TIMESTAMPTZ  NOT NULL DEFAULT now(),
    CONSTRAINT dpr_otp_send_log_pkey PRIMARY KEY (id)
);

CREATE INDEX IF NOT EXISTS idx_send_log_email ON dpr_otp_send_log (email, sent_at);
CREATE INDEX IF NOT EXISTS idx_send_log_ip ON dpr_otp_send_log (client_ip, sent_at);

-- ---- the request itself ------------------------------------------------------

CREATE TABLE IF NOT EXISTS dpr_request (
    request_id           BIGINT GENERATED ALWAYS AS IDENTITY,
    request_ref          VARCHAR(20),
    idempotency_key      VARCHAR(64)   NOT NULL,
    full_name            VARCHAR(100)  NOT NULL,
    identifier           VARCHAR(50)   NOT NULL,
    requester_type_code  VARCHAR(30)   NOT NULL,
    right_code           VARCHAR(30)   NOT NULL,
    request_details      VARCHAR(2000) NOT NULL,
    relation_code        VARCHAR(30)   NOT NULL,
    source               VARCHAR(3)    NOT NULL,
    verified_email       VARCHAR(254),
    otp_id               BIGINT,
    patient_uuid         CHAR(38),
    client_ip            VARCHAR(45),
    submitted_at         TIMESTAMPTZ   NOT NULL DEFAULT CURRENT_TIMESTAMP,
    status               VARCHAR(25)   NOT NULL DEFAULT 'NEW',
    acknowledged_at      TIMESTAMPTZ,
    identity_verified_at TIMESTAMPTZ,
    verification_method  VARCHAR(50),
    assigned_to          VARCHAR(100),
    partner_name         VARCHAR(150),
    due_date             DATE,
    sla_paused_days      SMALLINT      NOT NULL DEFAULT 0,
    grievance_hard_due   DATE,
    outcome              VARCHAR(20),
    outcome_reason       VARCHAR(1000),
    responded_at         TIMESTAMPTZ,
    closed_at            TIMESTAMPTZ,
    escalated_to_board   BOOLEAN       NOT NULL DEFAULT false,
    updated_at           TIMESTAMPTZ   NOT NULL DEFAULT CURRENT_TIMESTAMP,
    requester_details    VARCHAR(500),
    requester_contact    VARCHAR(254),
    CONSTRAINT dpr_request_pkey PRIMARY KEY (request_id),
    CONSTRAINT dpr_request_idempotency_key_key UNIQUE (idempotency_key),
    CONSTRAINT dpr_request_request_ref_key UNIQUE (request_ref),
    CONSTRAINT dpr_request_otp_id_fkey FOREIGN KEY (otp_id) REFERENCES dpr_otp (otp_id),
    CONSTRAINT chk_source_ctx CHECK (source = 'APP' OR verified_email IS NOT NULL),
    CONSTRAINT dpr_request_source_check CHECK (source IN ('APP', 'WEB')),
    CONSTRAINT dpr_request_outcome_check
        CHECK (outcome IN ('FULFILLED', 'PARTLY_FULFILLED', 'DECLINED', 'FORWARDED', 'WITHDRAWN')),
    CONSTRAINT dpr_request_status_check
        CHECK (status IN ('NEW', 'AWAITING_VERIFICATION', 'IN_PROGRESS', 'AWAITING_SYSTEM_OWNER',
                          'FORWARDED_TO_PARTNER', 'CLOSED'))
);

-- ---- per-right copies of a grievance -----------------------------------------
-- Three tables of one shape: a grievance without its attachments, consent link
-- and feedback. The channel check keeps the name it has on the deployed
-- database (grievances_channel_check) in each.

CREATE TABLE IF NOT EXISTS erasure_requests (
    id                   UUID         NOT NULL DEFAULT uuid_generate_v4(),
    fiduciary_id         UUID         NOT NULL,
    type                 VARCHAR(30)  NOT NULL DEFAULT 'ERASURE_REQUEST',
    subject              VARCHAR(255) NOT NULL DEFAULT 'Request for data erasure',
    description          TEXT         NOT NULL,
    submission_timestamp TIMESTAMPTZ  NOT NULL DEFAULT now(),
    status               VARCHAR(50)  NOT NULL DEFAULT 'NEW',
    assigned_dpo_user_id UUID,
    resolution_details   TEXT,
    resolution_timestamp TIMESTAMPTZ,
    communication_log    JSONB,
    last_updated_at      TIMESTAMPTZ  NOT NULL DEFAULT now(),
    due_date             TIMESTAMPTZ,
    reference_number     VARCHAR(32),
    escalated_at         TIMESTAMPTZ,
    department           VARCHAR(100),
    language             VARCHAR(16),
    channel              VARCHAR(20)  NOT NULL DEFAULT 'PORTAL',
    user_id_enc          TEXT         NOT NULL,
    user_id_hmac         TEXT         NOT NULL,
    CONSTRAINT erasure_pkey PRIMARY KEY (id),
    CONSTRAINT erasure_fiduciary_id_fkey FOREIGN KEY (fiduciary_id) REFERENCES fiduciaries (id),
    CONSTRAINT erasure_assigned_dpo_user_id_fkey FOREIGN KEY (assigned_dpo_user_id) REFERENCES operators (id),
    CONSTRAINT grievances_channel_check
        CHECK (channel IN ('PORTAL', 'EMAIL', 'PHONE', 'LETTER', 'IN_PERSON', 'OTHER'))
);

-- idx_eraure_fid_timestamp: spelt as on the deployed database.
CREATE INDEX IF NOT EXISTS idx_eraure_fid_timestamp ON erasure_requests (fiduciary_id, submission_timestamp DESC);
CREATE INDEX IF NOT EXISTS idx_erasure_fid_user_timestamp
    ON erasure_requests (fiduciary_id, user_id_hmac, submission_timestamp DESC);
CREATE INDEX IF NOT EXISTS idx_erasure_pending ON erasure_requests (status, due_date);
CREATE UNIQUE INDEX IF NOT EXISTS idx_erasure_ref ON erasure_requests (fiduciary_id, reference_number);
CREATE INDEX IF NOT EXISTS idx_erasure_timeline ON erasure_requests (submission_timestamp);

CREATE TABLE IF NOT EXISTS access_requests (
    id                   UUID         NOT NULL DEFAULT uuid_generate_v4(),
    fiduciary_id         UUID         NOT NULL,
    type                 VARCHAR(30)  NOT NULL DEFAULT 'DATA_ACCESS_REQUEST',
    subject              VARCHAR(255) NOT NULL DEFAULT 'Request for data access',
    description          TEXT         NOT NULL,
    submission_timestamp TIMESTAMPTZ  NOT NULL DEFAULT now(),
    status               VARCHAR(50)  NOT NULL DEFAULT 'NEW',
    assigned_dpo_user_id UUID,
    resolution_details   TEXT,
    resolution_timestamp TIMESTAMPTZ,
    communication_log    JSONB,
    last_updated_at      TIMESTAMPTZ  NOT NULL DEFAULT now(),
    due_date             TIMESTAMPTZ,
    reference_number     VARCHAR(32),
    escalated_at         TIMESTAMPTZ,
    department           VARCHAR(100),
    language             VARCHAR(16),
    channel              VARCHAR(20)  NOT NULL DEFAULT 'PORTAL',
    user_id_enc          TEXT         NOT NULL,
    user_id_hmac         TEXT         NOT NULL,
    CONSTRAINT access_pkey PRIMARY KEY (id),
    CONSTRAINT access_fiduciary_id_fkey FOREIGN KEY (fiduciary_id) REFERENCES fiduciaries (id),
    CONSTRAINT access_assigned_dpo_user_id_fkey FOREIGN KEY (assigned_dpo_user_id) REFERENCES operators (id),
    CONSTRAINT grievances_channel_check
        CHECK (channel IN ('PORTAL', 'EMAIL', 'PHONE', 'LETTER', 'IN_PERSON', 'OTHER'))
);

CREATE INDEX IF NOT EXISTS idx_access_fid_timestamp ON access_requests (fiduciary_id, submission_timestamp DESC);
CREATE INDEX IF NOT EXISTS idx_access_fid_user_timestamp
    ON access_requests (fiduciary_id, user_id_hmac, submission_timestamp DESC);
CREATE INDEX IF NOT EXISTS idx_access_pending ON access_requests (status, due_date);
CREATE UNIQUE INDEX IF NOT EXISTS idx_access_ref ON access_requests (fiduciary_id, reference_number);
CREATE INDEX IF NOT EXISTS idx_access_timeline ON access_requests (submission_timestamp);

CREATE TABLE IF NOT EXISTS dpr_withdraw_requests (
    id                   UUID         NOT NULL DEFAULT uuid_generate_v4(),
    fiduciary_id         UUID         NOT NULL,
    type                 VARCHAR(30)  NOT NULL DEFAULT 'WITHDRAWAL_REQUEST',
    subject              VARCHAR(255) NOT NULL DEFAULT 'Request for consent withdrawal',
    description          TEXT         NOT NULL,
    submission_timestamp TIMESTAMPTZ  NOT NULL DEFAULT now(),
    status               VARCHAR(50)  NOT NULL DEFAULT 'NEW',
    assigned_dpo_user_id UUID,
    resolution_details   TEXT,
    resolution_timestamp TIMESTAMPTZ,
    communication_log    JSONB,
    last_updated_at      TIMESTAMPTZ  NOT NULL DEFAULT now(),
    due_date             TIMESTAMPTZ,
    reference_number     VARCHAR(32),
    escalated_at         TIMESTAMPTZ,
    department           VARCHAR(100),
    language             VARCHAR(16),
    channel              VARCHAR(20)  NOT NULL DEFAULT 'PORTAL',
    user_id_enc          TEXT         NOT NULL,
    user_id_hmac         TEXT         NOT NULL,
    CONSTRAINT dpr_withdraw_pkey PRIMARY KEY (id),
    CONSTRAINT dpr_withdraw_fiduciary_id_fkey FOREIGN KEY (fiduciary_id) REFERENCES fiduciaries (id),
    CONSTRAINT withdraw_assigned_dpo_user_id_fkey FOREIGN KEY (assigned_dpo_user_id) REFERENCES operators (id),
    CONSTRAINT grievances_channel_check
        CHECK (channel IN ('PORTAL', 'EMAIL', 'PHONE', 'LETTER', 'IN_PERSON', 'OTHER'))
);

CREATE INDEX IF NOT EXISTS idx_withdraw_fid_timestamp
    ON dpr_withdraw_requests (fiduciary_id, submission_timestamp DESC);
CREATE INDEX IF NOT EXISTS idx_withdraw_fid_user_timestamp
    ON dpr_withdraw_requests (fiduciary_id, user_id_hmac, submission_timestamp DESC);
CREATE INDEX IF NOT EXISTS idx_withdraw_pending ON dpr_withdraw_requests (status, due_date);
CREATE UNIQUE INDEX IF NOT EXISTS idx_withdraw_ref ON dpr_withdraw_requests (fiduciary_id, reference_number);
CREATE INDEX IF NOT EXISTS idx_withdraw_timeline ON dpr_withdraw_requests (submission_timestamp);

-- Row-level security is on for the three copies, with no policy, as deployed:
-- only the table owner (and so the SECURITY DEFINER trigger below) reads or
-- writes them. dpr_request and the OTP and lookup tables have none.
ALTER TABLE erasure_requests ENABLE ROW LEVEL SECURITY;
ALTER TABLE access_requests ENABLE ROW LEVEL SECURITY;
ALTER TABLE dpr_withdraw_requests ENABLE ROW LEVEL SECURITY;

-- ---- grievances -> erasure_requests ------------------------------------------

CREATE OR REPLACE FUNCTION fn_grievances_copy_to_erasure_requests() RETURNS trigger
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'public', 'pg_temp'
    AS $$
BEGIN
    INSERT INTO public.erasure_requests (
        id,
        fiduciary_id,
        "type",
        subject,
        description,
        submission_timestamp,
        status,
        assigned_dpo_user_id,
        resolution_details,
        resolution_timestamp,
        communication_log,
        last_updated_at,
        due_date,
        reference_number,
        escalated_at,
        department,
        "language",
        channel,
        user_id_enc,
        user_id_hmac
    )
    VALUES (
        NEW.id,                       -- same id as the grievance, for traceability
        NEW.fiduciary_id,
        NEW."type",
        NEW.subject,
        NEW.description,
        NEW.submission_timestamp,
        NEW.status,
        NEW.assigned_dpo_user_id,
        NEW.resolution_details,
        NEW.resolution_timestamp,
        NEW.communication_log,
        NEW.last_updated_at,
        NEW.due_date,
        NEW.reference_number,
        NEW.escalated_at,
        NEW.department,
        NEW."language",
        NEW.channel,
        NEW.user_id_enc,
        NEW.user_id_hmac
    );

    RETURN NULL;                      -- return value is ignored for AFTER row triggers
END;
$$;

REVOKE ALL ON FUNCTION fn_grievances_copy_to_erasure_requests() FROM PUBLIC;

DROP TRIGGER IF EXISTS trg_grievances_after_insert_erasure ON grievances;
CREATE TRIGGER trg_grievances_after_insert_erasure
    AFTER INSERT ON grievances
    FOR EACH ROW WHEN (NEW.type = 'ERASURE_REQUEST')
    EXECUTE FUNCTION fn_grievances_copy_to_erasure_requests();

COMMIT;
