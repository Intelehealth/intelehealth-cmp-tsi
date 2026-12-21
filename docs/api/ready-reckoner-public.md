# API ready reckoner

Generated from the code by `python -m dpdpcms_py.openapi_gen`; do not edit by hand.

42 functions, grouped by BRD module and then by service. Call a function as `POST /api/v1/{category}/{service}/{function}` with a JSON body holding the parameters shown. A parameter marked `?` is optional. "also GET" means the function is a read and may be called with GET, its parameters in the query string. Parameter rules (lengths, patterns, long lists of allowed values) are in the OpenAPI file beside this one.

## Contents

- Consent Management Lifecycle: 19 functions (compliance, consent, policy, wallet)
- User Dashboard: 10 functions (principal, rights)
- Consent Notifications: 5 functions (alerts, notification)
- Grievance Redressal Mechanism: 8 functions (grievance)

## Consent Management Lifecycle

### compliance

#### client: `/api/v1/client/compliance/{function}`

- `confirm_purge_status(purge_request_id: string, status: string, records_affected_count: number, details: string, error_message: any, confirmed_by_entity_id: string)` — API key only, scope `PURGE`. The processor that executed a purge confirms it with evidence (records affected, who confirmed, any error), so completion is recorded as verified rather than assumed.
- `list_purge_requests(fiduciary_id?: string, limit?: number, page?: number, search?: string, status?: string, trigger_event?: string)` — API key only, scope `PURGE`; also GET.
- `update_purge_status(details: string, id: string, status: string, fiduciary_id?: string)` — API key only, scope `PURGE`.

### consent

#### client: `/api/v1/client/consent/{function}`

- `erasure_request(user_id: string, fiduciary_id?: string, policy_id?: string, purpose_id?: string, purpose_ids?: string[], reason?: string)` — API key or principal token, scope `WRITE`.
- `export_consent_history(format?: "csv" | "pdf" | "CSV" | "PDF", language?: string, user_id?: string)` — API key or principal token, scope `READ`; also GET. A principal downloads their consent history as CSV or PDF (format=pdf).
- `get_active_consent(user_id: string, language?: string)` — API key or principal token, scope `READ`; also GET.
- `get_consent_record_details(fiduciary_id?: string, policy_id?: string, record_id?: string, user_id?: string)` — API key or principal token, scope `READ`; also GET.
- `get_withdrawal_implications(user_id: string, fiduciary_id?: string, language?: string, policy_id?: string, purpose_ids?: string[])` — API key or principal token, scope `READ`; also GET. What withdrawing each consented purpose means, shown before the principal confirms — the service impact, and whether the law requires the data to be kept anyway.
- `link_user(anonymous_user_id: string, authenticated_user_id: string)` — API key or principal token, scope `WRITE`.
- `list_consent_history(end_date?: string, fiduciary_id?: string, limit?: number, page?: number, purpose_id?: string, start_date?: string, status?: string, user_id?: string, user_ref?: string)` — API key or principal token, scope `READ`; also GET.
- `record_consent(user_id: string, policy_id: string, data_point_consents: object[], consent_mechanism?: string, consent_status_general?: string, fiduciary_id?: string, ip_address?: string, jurisdiction?: string, language_selected?: string, policy_version?: string, timestamp?: string, user_agent?: string)` — API key or principal token, scope `WRITE`.
- `record_parent_consent(child_principal_id: string, guardian_principal_id: string, verification_mechanism: "EXISTING_ACCOUNT" | "DIGILOCKER" | "AADHAAR_VC" | "KYC_PROVIDER" | "OTP_LINKING", fiduciary_id?: string, proof_metadata?: object, provider_name?: string, verification_ref_id?: string)` — API key or principal token, scope `WRITE`. Record a guardian verification, verifying it where the CMS can.
- `validate_consent(user_id: string, required_purpose_id: string)` — API key or principal token, scope `READ`.
- `withdraw_consent(user_id: string, fiduciary_id?: string, policy_id?: string, purpose_id?: string, purpose_ids?: string[], reason?: string)` — API key or principal token, scope `WRITE`.

### policy

#### client: `/api/v1/client/policy/{function}`

- `get_active_policy(fiduciary_id: string, jurisdiction?: string, policy_id?: string)` — API key or principal token, scope `READ`; also GET.
- `get_policy(policy_id: string)` — API key or principal token, scope `READ`; also GET.
- `list_active_policies(fiduciary_id?: string)` — API key or principal token, scope `READ`; also GET.
- `request_reconsent(policy_id: string, user_id: string, data_point_consents: object[], jurisdiction?: string, language_selected?: string, policy_version?: string, version?: string)` — API key or principal token, scope `WRITE`. A principal confirms fresh affirmative consent on the new policy version.

### wallet

#### client: `/api/v1/client/wallet/{function}`

- `sync(action?: string, fiduciary_id?: string, user_id?: string)` — API key or principal token, scope `READ`; also GET. The `action` field selects the function that runs and whose schema and scope apply: `GET_CONSENT_DETAILS` runs `get_consent_record_details`; `GET_POLICY_PURPOSES` runs `get_active_policy`; `GLOBAL_ERASURE` runs `erasure_request`; `GRANT_CONSENT` runs `record_consent`; `REVOKE_PURPOSE` runs `erasure_request`.

## User Dashboard

### principal

#### client: `/api/v1/client/principal/{function}`

- `get_principal_identity(user_id?: string)` — API key or principal token, scope `READ`; also GET. Whose principal token is this, and how was that login verified?

#### public: `/api/v1/public/principal/{function}`

- `list_active_fiduciaries()` — no credential; also GET.
- `list_fiduciary_personas(fiduciary_id: string)` — no credential; also GET. Personas a principal can declare pre-login (Customer, Employee, Vendor...).
- `principal_login(fiduciary_id: string, user_id: string, otp: string, otp_request_id?: string, persona?: string)` — no credential.
- `request_principal_otp(fiduciary_id: string, user_id: string)` — no credential. Issue a one-time login code and send it to the principal out of band.

### rights

#### client: `/api/v1/client/rights/{function}`

- `create_nomination(nominating_principal_id: string, nominated_principal_id: string, fiduciary_id?: string, relationship?: string, valid_from?: string, valid_until?: string)` — API key or principal token, scope `WRITE`.
- `list_corrections(fiduciary_id?: string, limit?: integer, status?: string, user_id?: string)` — API key or principal token, scope `READ`; also GET.
- `list_nominations(fiduciary_id?: string, limit?: integer, nominating_principal_id?: string, status?: string)` — API key or principal token, scope `READ`; also GET.
- `revoke_nomination(nomination_id: string)` — API key or principal token, scope `WRITE`.
- `submit_correction(user_id: string, field_name: string, requested_value: string, current_value?: string, fiduciary_id?: string, reason?: string)` — API key or principal token, scope `WRITE`.

## Consent Notifications

### alerts

#### client: `/api/v1/client/alerts/{function}`

- `acknowledge_alert(alert_id: string, acknowledged_by?: string)` — API key or principal token, scope `WRITE`.
- `list_alerts(alert_type?: string, limit?: integer, recipient_id?: string, status?: "PENDING" | "ACKNOWLEDGED" | "ESCALATED")` — API key or principal token, scope `READ`; also GET.
- `notify_alert(recipient_type: "FIDUCIARY" | "PROCESSOR" | "PRINCIPAL", alert_type: string, event_ref_id?: string, payload?: object, recipient_id?: string, requires_action?: boolean)` — API key or principal token, scope `WRITE`.

### notification

#### client: `/api/v1/client/notification/{function}`

- `list_notifications(fiduciary_id?: string, limit?: number, page?: number, recipient_id?: string, recipient_type?: string, status?: string, unread_only?: boolean)` — API key or principal token, scope `READ`; also GET.
- `mark_notification_read(fiduciary_id?: string, id?: string, notification_id?: string)` — API key or principal token, scope `WRITE`.

## Grievance Redressal Mechanism

### grievance

#### client: `/api/v1/client/grievance/{function}`

- `add_grievance_communication(grievance_id: string, message: string, channel?: string, fiduciary_id?: string, kind?: string, sender?: string)` — API key or principal token, scope `WRITE`. Append a threaded entry (a message, a note, an action taken) to the grievance's action log without changing its status.
- `get_grievance(fiduciary_id?: string, grievance_id?: string, reference_number?: string)` — API key or principal token, scope `READ`; also GET.
- `get_grievance_attachment(attachment_id: string, fiduciary_id?: string)` — API key or principal token, scope `READ`; also GET. Read back an attachment, with the same ownership rules as upload.
- `list_user_dpr_requests(user_id: string, fiduciary_id?: string, limit?: number)` — API key or principal token, scope `READ`; also GET. One principal's own requests that are not closed, by status, newest first within one.
- `list_user_grievances(user_id: string)` — API key or principal token, scope `READ`; also GET.
- `submit_grievance(user_id: string, type: "DATA_ACCESS_REQUEST" | "CORRECTION_REQUEST" | "ERASURE_REQUEST" | "NOMINATE_REQUEST" | "COMPLAINT_REQUEST" | "WITHDRAWAL_REQUEST", subject: string, description: string, attachments?: any[], channel?: "PORTAL" | "EMAIL" | "PHONE" | "LETTER" | "IN_PERSON" | "OTHER", consent_record_id?: string, fiduciary_id?: string, full_name?: string, language?: string, nominee_id?: string, nominee_relationship?: string, reference_number?: string)` — API key or principal token, scope `WRITE`. Take a rights request in dpr_request; the database files it by right (db/42, db/43).
- `submit_grievance_feedback(grievance_id: string, rating: integer, comment?: string, fiduciary_id?: string, user_id?: string)` — API key or principal token, scope `WRITE`. The principal rates how their resolved grievance was handled.
- `upload_grievance_attachment(grievance_id: string, file_name: string, content_type: "application/pdf" | "image/png" | "image/jpeg" | "text/plain", content_base64: string, fiduciary_id?: string)` — API key or principal token, scope `WRITE`. Attach supporting evidence to a grievance.
