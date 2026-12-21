# API ready reckoner (internal)

Generated from the code by `python -m dpdpcms_py.openapi_gen`; do not edit by hand.

198 functions, grouped by BRD module and then by service. Call a function as `POST /api/v1/{category}/{service}/{function}` with a JSON body holding the parameters shown. A parameter marked `?` is optional. "also GET" means the function is a read and may be called with GET, its parameters in the query string. Parameter rules (lengths, patterns, long lists of allowed values) are in the OpenAPI file beside this one.

## Contents

- Consent Management Lifecycle: 52 functions (compliance, consent, policy, purpose, wallet)
- User Dashboard: 21 functions (principal, rights)
- Consent Notifications: 19 functions (alerts, notification)
- Grievance Redressal Mechanism: 26 functions (grievance)
- System Administration: 49 functions (admindash, apikey, app, fiduciary, operator, pii, retention, role, setup)
- Logging: 8 functions (audit)
- Extension: Personal data breach handling (DPDP Act s.8(6), Rule 7): 7 functions (breach)
- Extension: Record of processing activities: 9 functions (ropa)
- Extension: Evidence certificates: 4 functions (legal)
- Extension: Queued report and export jobs: 3 functions (job)

## Consent Management Lifecycle

### compliance

#### client: `/api/v1/client/compliance/{function}`

- `confirm_purge_status(purge_request_id: string, status: string, records_affected_count: number, details: string, error_message: any, confirmed_by_entity_id: string)` — API key only, scope `PURGE`. The processor that executed a purge confirms it with evidence (records affected, who confirmed, any error), so completion is recorded as verified rather than assumed.
- `list_purge_requests(fiduciary_id?: string, limit?: number, page?: number, search?: string, status?: string, trigger_event?: string)` — API key only, scope `PURGE`; also GET.
- `update_purge_status(details: string, id: string, status: string, fiduciary_id?: string)` — API key only, scope `PURGE`.

#### admin: `/api/v1/admin/compliance/{function}`

- `assign_purge_request(id: string, operator_id: string, fiduciary_id?: string)` — permission `purge:write`.
- `confirm_purge_status(purge_request_id: string, status: string, records_affected_count: number, details: string, error_message: any, confirmed_by_entity_id: string)` — permission `purge:write`. The processor that executed a purge confirms it with evidence (records affected, who confirmed, any error), so completion is recorded as verified rather than assumed.
- `get_purge_request(id: string, fiduciary_id: string)` — permission `purge:read`; also GET.
- `list_purge_requests(fiduciary_id?: string, limit?: number, page?: number, search?: string, status?: string, trigger_event?: string)` — permission `purge:read`; also GET.
- `update_purge_status(details: string, id: string, status: string, fiduciary_id?: string)` — permission `purge:write`.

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

#### admin: `/api/v1/admin/consent/{function}`

- `erasure_request(user_id: string, fiduciary_id?: string, policy_id?: string, purpose_id?: string, purpose_ids?: string[], reason?: string)` — permission `consent:write`.
- `export_consent_history(format?: "csv" | "pdf" | "CSV" | "PDF", language?: string, user_id?: string)` — permission `consent:read`; also GET. A principal downloads their consent history as CSV or PDF (format=pdf).
- `get_active_consent(user_id: string, language?: string)` — permission `consent:read`; also GET.
- `get_consent_audit_trail(consent_record_id: string, fiduciary_id: string)` — permission `consent:read`; also GET. Every ledger event about one consent record, grouped by purpose.
- `get_consent_record_details(fiduciary_id?: string, policy_id?: string, record_id?: string, user_id?: string)` — permission `consent:read`; also GET.
- `get_parental_verification(consent_record_id: string, fiduciary_id: string)` — permission `consent:read`; also GET. The guardian verification a minor's consent record rests on, masked.
- `get_withdrawal_implications(user_id: string, fiduciary_id?: string, language?: string, policy_id?: string, purpose_ids?: string[])` — permission `consent:read`; also GET. What withdrawing each consented purpose means, shown before the principal confirms — the service impact, and whether the law requires the data to be kept anyway.
- `link_user(anonymous_user_id: string, authenticated_user_id: string)` — permission `consent:write`.
- `list_consent_history(end_date?: string, fiduciary_id?: string, limit?: number, page?: number, purpose_id?: string, start_date?: string, status?: string, user_id?: string, user_ref?: string)` — permission `consent:read`; also GET.
- `list_consents(active_only?: boolean, end_date?: string, fiduciary_id?: string, limit?: integer, page?: integer, policy_id?: string, start_date?: string, status?: string, user_id?: string)` — permission `consent:read`; also GET. Cross-principal consent listing for the DPO console.
- `list_principals(fiduciary_id: string, limit?: number)` — permission `consent:read`; also GET.
- `record_consent(user_id: string, policy_id: string, data_point_consents: object[], consent_mechanism?: string, consent_status_general?: string, fiduciary_id?: string, ip_address?: string, jurisdiction?: string, language_selected?: string, policy_version?: string, timestamp?: string, user_agent?: string)` — permission `consent:write`.
- `record_parent_consent(child_principal_id: string, guardian_principal_id: string, verification_mechanism: "EXISTING_ACCOUNT" | "DIGILOCKER" | "AADHAAR_VC" | "KYC_PROVIDER" | "OTP_LINKING", fiduciary_id?: string, proof_metadata?: object, provider_name?: string, verification_ref_id?: string)` — permission `consent:write`. Record a guardian verification, verifying it where the CMS can.
- `validate_consent(user_id: string, required_purpose_id: string)` — permission `consent:write`.
- `withdraw_consent(user_id: string, fiduciary_id?: string, policy_id?: string, purpose_id?: string, purpose_ids?: string[], reason?: string)` — permission `consent:write`.

### policy

#### client: `/api/v1/client/policy/{function}`

- `get_active_policy(fiduciary_id: string, jurisdiction?: string, policy_id?: string)` — API key or principal token, scope `READ`; also GET.
- `get_policy(policy_id: string)` — API key or principal token, scope `READ`; also GET.
- `list_active_policies(fiduciary_id?: string)` — API key or principal token, scope `READ`; also GET.
- `request_reconsent(policy_id: string, user_id: string, data_point_consents: object[], jurisdiction?: string, language_selected?: string, policy_version?: string, version?: string)` — API key or principal token, scope `WRITE`. A principal confirms fresh affirmative consent on the new policy version.

#### admin: `/api/v1/admin/policy/{function}`

- `create_policy(policy_id: string, policy_content: object, effective_date?: string, fiduciary_id?: string, jurisdiction?: string)` — permission `policy:write`.
- `delete_policy(policy_id: string)` — permission `policy:write`.
- `get_active_policy(fiduciary_id: string, jurisdiction?: string, policy_id?: string)` — permission `policy:read`; also GET.
- `get_policy(policy_id: string)` — permission `policy:read`; also GET.
- `list_active_policies(fiduciary_id?: string)` — permission `policy:read`; also GET.
- `list_policies(status: string, search: string, fiduciary_id_filter: string, limit?: number, page?: number)` — permission `policy:read`; also GET.
- `notify_policy_change(policy_id: string, change_reason?: string, fiduciary_id?: string, version?: string)` — permission `policy:write`. Notify affected principals of a changed policy (idempotent replay).
- `publish_policy(policy_id: string)` — permission `policy:write`.
- `request_reconsent(policy_id: string, user_id: string, data_point_consents: object[], jurisdiction?: string, language_selected?: string, policy_version?: string, version?: string)` — permission `policy:write`. A principal confirms fresh affirmative consent on the new policy version.
- `update_policy(policy_id: string, fiduciary_id: string, jurisdiction: string, policy_content: object, effective_date?: string)` — permission `policy:write`.

### purpose

#### admin: `/api/v1/admin/purpose/{function}`

- `close_purpose(purpose_id: string, deidentification_action?: "ERASE" | "DE_IDENTIFY", fiduciary_id?: string, reason?: string)` — permission `purpose:write`. Close a purpose and trigger erasure/de-identification of data held under it.
- `list_purpose_lifecycle(fiduciary_id?: string, limit?: integer, purpose_id?: string, state?: "OPEN" | "CLOSED")` — permission `purpose:read`; also GET.
- `set_purpose_state(purpose_id: string, state: "OPEN" | "CLOSED", deidentification_action?: "ERASE" | "DE_IDENTIFY", fiduciary_id?: string, reason?: string)` — permission `purpose:write`. Hold the open/closed state of a purpose.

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

#### admin: `/api/v1/admin/principal/{function}`

- `get_principal_identity(user_id?: string)` — permission `principal:read`; also GET. Whose principal token is this, and how was that login verified?
- `list_active_fiduciaries()` — permission `principal:read`; also GET.
- `list_fiduciary_personas(fiduciary_id: string)` — permission `principal:read`; also GET. Personas a principal can declare pre-login (Customer, Employee, Vendor...).
- `principal_login(fiduciary_id: string, user_id: string, otp: string, otp_request_id?: string, persona?: string)` — permission `principal:write`.
- `request_principal_otp(fiduciary_id: string, user_id: string)` — permission `principal:write`. Issue a one-time login code and send it to the principal out of band.

### rights

#### client: `/api/v1/client/rights/{function}`

- `create_nomination(nominating_principal_id: string, nominated_principal_id: string, fiduciary_id?: string, relationship?: string, valid_from?: string, valid_until?: string)` — API key or principal token, scope `WRITE`.
- `list_corrections(fiduciary_id?: string, limit?: integer, status?: string, user_id?: string)` — API key or principal token, scope `READ`; also GET.
- `list_nominations(fiduciary_id?: string, limit?: integer, nominating_principal_id?: string, status?: string)` — API key or principal token, scope `READ`; also GET.
- `revoke_nomination(nomination_id: string)` — API key or principal token, scope `WRITE`.
- `submit_correction(user_id: string, field_name: string, requested_value: string, current_value?: string, fiduciary_id?: string, reason?: string)` — API key or principal token, scope `WRITE`.

#### admin: `/api/v1/admin/rights/{function}`

- `create_nomination(nominating_principal_id: string, nominated_principal_id: string, fiduciary_id?: string, relationship?: string, valid_from?: string, valid_until?: string)` — permission `rights:write`.
- `list_corrections(fiduciary_id?: string, limit?: integer, status?: string, user_id?: string)` — permission `rights:read`; also GET.
- `list_nominations(fiduciary_id?: string, limit?: integer, nominating_principal_id?: string, status?: string)` — permission `rights:read`; also GET.
- `revoke_nomination(nomination_id: string)` — permission `rights:write`.
- `submit_correction(user_id: string, field_name: string, requested_value: string, current_value?: string, fiduciary_id?: string, reason?: string)` — permission `rights:write`.
- `update_correction_status(id: string, status: "PENDING" | "IN_PROGRESS" | "APPROVED" | "REJECTED", resolution_note?: string)` — permission `rights:write`.

## Consent Notifications

### alerts

#### client: `/api/v1/client/alerts/{function}`

- `acknowledge_alert(alert_id: string, acknowledged_by?: string)` — API key or principal token, scope `WRITE`.
- `list_alerts(alert_type?: string, limit?: integer, recipient_id?: string, status?: "PENDING" | "ACKNOWLEDGED" | "ESCALATED")` — API key or principal token, scope `READ`; also GET.
- `notify_alert(recipient_type: "FIDUCIARY" | "PROCESSOR" | "PRINCIPAL", alert_type: string, event_ref_id?: string, payload?: object, recipient_id?: string, requires_action?: boolean)` — API key or principal token, scope `WRITE`.

#### admin: `/api/v1/admin/alerts/{function}`

- `acknowledge_alert(alert_id: string, acknowledged_by?: string)` — permission `alert:write`.
- `list_alerts(alert_type?: string, limit?: integer, recipient_id?: string, status?: "PENDING" | "ACKNOWLEDGED" | "ESCALATED")` — permission `alert:read`; also GET.
- `notify_alert(recipient_type: "FIDUCIARY" | "PROCESSOR" | "PRINCIPAL", alert_type: string, event_ref_id?: string, payload?: object, recipient_id?: string, requires_action?: boolean)` — permission `alert:write`.

### notification

#### client: `/api/v1/client/notification/{function}`

- `list_notifications(fiduciary_id?: string, limit?: number, page?: number, recipient_id?: string, recipient_type?: string, status?: string, unread_only?: boolean)` — API key or principal token, scope `READ`; also GET.
- `mark_notification_read(fiduciary_id?: string, id?: string, notification_id?: string)` — API key or principal token, scope `WRITE`.

#### admin: `/api/v1/admin/notification/{function}`

- `dispatch_notification(recipient_type: string, recipient_id: string, context?: object, fiduciary_id?: string, notification_type?: string, payload_data?: object, template_id?: string)` — permission `notification:write`.
- `get_notification_messages(fiduciary_id: string)` — permission `notification:read`; also GET.
- `get_rights_app_config(fiduciary_id: string)` — permission `notification:read`; also GET.
- `list_notifications(fiduciary_id?: string, limit?: number, page?: number, recipient_id?: string, recipient_type?: string, status?: string, unread_only?: boolean)` — permission `notification:read`; also GET.
- `list_processor_webhook_configs(fiduciary_id: string)` — permission `notification:read`; also GET.
- `list_webhook_configs(fiduciary_id: string)` — permission `notification:read`; also GET.
- `mark_notification_read(fiduciary_id?: string, id?: string, notification_id?: string)` — permission `notification:write`.
- `set_notification_message(fiduciary_id: string, notification_type: string, messages: object)` — permission `notification:write`.
- `set_processor_webhook_config(fiduciary_id: string, app_id: string, category: string, webhook_url: string, enabled?: boolean, secret?: string)` — permission `notification:write`. A processor's own endpoint, so a withdrawal reaches each linked processor instead of one endpoint per category.
- `set_rights_app_config(fiduciary_id: string, otp_mode: "DUMMY_OTP" | "EMAIL_OTP" | "MOBILE_OTP", otp_message_template?: string, pca_qr_enabled?: boolean)` — permission `notification:write`.
- `set_webhook_config(fiduciary_id: string, category: string, webhook_url: string, enabled?: boolean, secret?: string)` — permission `notification:write`.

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

#### admin: `/api/v1/admin/grievance/{function}`

- `add_grievance_communication(grievance_id: string, message: string, channel?: string, fiduciary_id?: string, kind?: string, sender?: string)` — permission `grievance:write`. Append a threaded entry (a message, a note, an action taken) to the grievance's action log without changing its status.
- `assign_grievance(grievance_id: string, operator_id: string)` — permission `grievance:write`.
- `get_dpr_request(request_ref: string, fiduciary_id?: string)` — permission `grievance:read`; also GET. One request with the row it was filed as.
- `get_dpr_request_counts(fiduciary_id?: string)` — permission `grievance:read`; also GET. All requests to date and how many are not closed, in all and for each right.
- `get_grievance(fiduciary_id?: string, grievance_id?: string, reference_number?: string)` — permission `grievance:read`; also GET.
- `get_grievance_attachment(attachment_id: string, fiduciary_id?: string)` — permission `grievance:read`; also GET. Read back an attachment, with the same ownership rules as upload.
- `list_dpr_requests(right_code: string, fiduciary_id?: string, limit?: number, page?: number, status?: string)` — permission `grievance:read`; also GET. The requests of one right, read from that right's table, newest first.
- `list_grievance_routing(fiduciary_id?: string)` — permission `grievance:read`; also GET. Every category with its department and officer; unrouted categories are reported with the DPO fallback.
- `list_grievances(limit: number, assigned_dpo_user_id?: string, fiduciary_id?: string, page?: number, search?: string, status?: string, type?: string)` — permission `grievance:read`.
- `list_open_dpr_requests(fiduciary_id?: string, limit?: number)` — permission `grievance:read`; also GET. Every request that is not closed, ordered by status, then by what is due first.
- `list_user_dpr_requests(user_id: string, fiduciary_id?: string, limit?: number)` — permission `grievance:read`; also GET. One principal's own requests that are not closed, by status, newest first within one.
- `list_user_grievances(user_id: string)` — permission `grievance:read`; also GET.
- `set_grievance_routing(grievance_type: string, department?: string, fiduciary_id?: string, operator_id?: string, remove?: boolean)` — permission `operator:write`. Route a complaint category to a department and its officer.
- `submit_grievance(user_id: string, type: "DATA_ACCESS_REQUEST" | "CORRECTION_REQUEST" | "ERASURE_REQUEST" | "NOMINATE_REQUEST" | "COMPLAINT_REQUEST" | "WITHDRAWAL_REQUEST", subject: string, description: string, attachments?: any[], channel?: "PORTAL" | "EMAIL" | "PHONE" | "LETTER" | "IN_PERSON" | "OTHER", consent_record_id?: string, fiduciary_id?: string, full_name?: string, language?: string, nominee_id?: string, nominee_relationship?: string, reference_number?: string)` — permission `grievance:write`. Take a rights request in dpr_request; the database files it by right (db/42, db/43).
- `submit_grievance_feedback(grievance_id: string, rating: integer, comment?: string, fiduciary_id?: string, user_id?: string)` — permission `grievance:write`. The principal rates how their resolved grievance was handled.
- `update_dpr_request_status(request_ref: string, status: string, fiduciary_id?: string, outcome?: string, outcome_reason?: string)` — permission `grievance:write`. Set a request's status, and the matching status of the row it was filed as.
- `update_grievance_status(grievance_id: string, status: "NEW" | "IN_PROGRESS" | "ESCALATED" | "RESOLVED" | "CLOSED", resolution_details?: string)` — permission `grievance:write`.
- `upload_grievance_attachment(grievance_id: string, file_name: string, content_type: "application/pdf" | "image/png" | "image/jpeg" | "text/plain", content_base64: string, fiduciary_id?: string)` — permission `grievance:write`. Attach supporting evidence to a grievance.

## System Administration

### admindash

#### admin: `/api/v1/admin/admindash/{function}`

- `get_admin_metrics()` — permission `dashboard:read`; also GET.
- `get_dpo_metrics()` — permission `dashboard:read`; also GET.
- `list_access_logs()` — permission `audit:read`; also GET.
- `list_pending_grievances(limit: number)` — permission `dashboard:read`.

### apikey

#### admin: `/api/v1/admin/apikey/{function}`

- `generate_api_key(fiduciary_id: string, app_id: string, description: string, permissions: string[])` — permission `apikey:write`.
- `get_api_key_details(api_key?: string, fiduciary_id?: string, key_id?: string)` — permission `apikey:read`; also GET.
- `list_api_keys(fiduciary_id: string, status: string)` — permission `apikey:read`; also GET.
- `revoke_api_key(key_id: string)` — permission `apikey:write`.
- `update_api_key_status(status: string, api_key?: string, fiduciary_id?: string, key_id?: string)` — permission `apikey:write`.

### app

#### admin: `/api/v1/admin/app/{function}`

- `create_app(fiduciary_id: string, name: string, email: string, phone: string, processing_purposes: string, address?: string, contact_person?: string, data_categories_processed?: string[], dpa_effective_date?: string, dpa_expiry_date?: any, dpa_reference?: string, jurisdiction?: string, security_measures_description?: string, status?: string)` — permission `app:write`.
- `delete_app(app_id: string, fiduciary_id: string)` — permission `app:write`.
- `get_app(app_id: string, fiduciary_id: string)` — permission `app:read`; also GET.
- `list_apps(fiduciary_id: string, status: string, limit?: number, page?: number, search?: string)` — permission `app:read`; also GET.
- `update_app(app_id: string, fiduciary_id: string, name: string, email: string, processing_purposes: string, dpa_reference: string)` — permission `app:write`.

### fiduciary

#### admin: `/api/v1/admin/fiduciary/{function}`

- `create_fiduciary(name: string, email: string, phone: string, primary_domain: string, cms_cname: string, address?: string, contact_person?: string, dpb_registration_id?: any, dpo_user_id?: any, is_significant_data_fiduciary?: boolean)` — permission `fiduciary:write`.
- `delete_fiduciary(fiduciary_id: string)` — permission `fiduciary:write`.
- `get_fiduciary(fiduciary_id: string)` — permission `fiduciary:read`; also GET.
- `list_fiduciaries(limit?: number, page?: number, search?: string, status?: string)` — permission `fiduciary:read`; also GET.
- `update_fiduciary(fiduciary_id: string, name: string, email: string, phone: string)` — permission `fiduciary:write`.
- `validate_fiduciary_domain(fiduciary_id: string)` — permission `fiduciary:write`.

### operator

#### public: `/api/v1/public/operator/{function}`

- `sso_login(id_token: string, nonce: string)` — no credential. Single sign-on through the organisation's OpenID Connect provider.

#### admin: `/api/v1/admin/operator/{function}`

- `create_user(username: string, email: string, password: string, role: string, fiduciary_id?: string)` — permission `operator:write`.
- `deactivate_user(user_id: string)` — permission `operator:write`.
- `enrol_mfa()` — operator token. Generate a TOTP secret for the caller and return the provisioning URI.
- `generate_recovery_key(user_id: string)` — permission `operator:write`.
- `get_user(user_id: string)` — permission `operator:read`; also GET.
- `list_users(limit?: number, page?: number, search?: string, status?: string)` — permission `operator:read`; also GET.
- `login(identifier: string, password: string)` — no credential.
- `logout(fiduciary_id?: string)` — operator token. Revoke this session's token so it cannot be replayed until expiry.
- `reset_password_via_recovery(email: string, new_password: string, passphrase: string)` — no credential.
- `sso_login(id_token: string, nonce: string)` — permission `operator:write`. Single sign-on through the organisation's OpenID Connect provider.
- `update_user(user_id: string, email?: string, password?: string, role?: string, status?: string, username?: string)` — permission `operator:write`.
- `verify_mfa(code: string, auth?: string, user_id?: string)` — operator token. Confirm a TOTP code and, once verified, issue a session token that carries the mfa claim.
- `verify_recovery_key(email: string, passphrase: string)` — no credential.

### pii

#### admin: `/api/v1/admin/pii/{function}`

- `reveal_user_id(source: string, fiduciary_id: string, id?: string, user_ref?: string)` — permission `pii:reveal`.

### retention

#### admin: `/api/v1/admin/retention/{function}`

- `create_retention_policy(name: string, retention_duration_value: number, retention_duration_unit: string, action_at_expiry?: string, applicable_data_categories?: string[], applicable_purposes?: string[], description?: string, fiduciary_id?: string, legal_reference?: string, retention_start_event?: string, status?: string)` — permission `retention:write`.
- `delete_retention_policy(policy_id: string)` — permission `retention:write`.
- `get_retention_policy(policy_id: string)` — permission `retention:read`; also GET.
- `list_retention_policies(fiduciary_id?: string, limit?: number, page?: number, search?: string, status?: string)` — permission `retention:read`; also GET.
- `set_retention_policy(name: string, retention_duration_value: number, retention_duration_unit: string, action_at_expiry?: string, applicable_data_categories?: string[], applicable_purposes?: string[], description?: string, fiduciary_id?: string, legal_reference?: string, policy_id?: string, retention_start_event?: string, status?: string)` — permission `retention:write`. SA-08 alias for create_retention_policy (upsert when a policy_id is given).
- `update_retention_policy(policy_id: string, name: string, retention_duration_value: number, retention_duration_unit: string, status?: string)` — permission `retention:write`.
- `validate_completeness(id?: string, policy_id?: string)` — permission `retention:read`; also GET. Confirm a configured schedule meets the regulatory floor.

### role

#### admin: `/api/v1/admin/role/{function}`

- `create_role(name: string, permissions: string[], code?: string, description?: string, role_code?: string)` — permission `role:manage`. Define a custom role with its own permission surface.
- `delete_role(role_code: string, code?: string)` — permission `role:manage`.
- `get_role(code?: string, role_code?: string)` — permission `role:read`; also GET.
- `list_roles()` — permission `role:read`; also GET.
- `set_role_permissions(permissions: string[], code?: string, role_code?: string)` — permission `role:manage`. Set the permission hierarchy for an existing role (built-in or custom).

### setup

#### admin: `/api/v1/admin/setup/{function}`

- `initial_setup(email: string, name: string, password: string, bootstrap_token?: string)` — permission `setup:write`.

#### bootstrap: `/api/v1/bootstrap/setup/{function}`

- `initial_setup(email: string, name: string, password: string, bootstrap_token?: string)` — bootstrap token.

## Logging

### audit

#### admin: `/api/v1/admin/audit/{function}`

- `get_audit_log(fiduciary_id: string, id: string)` — permission `audit:read`; also GET.
- `get_audit_log_entry(audit_log_id: string)` — permission `audit:read`; also GET.
- `list_access_logs()` — permission `audit:read`; also GET.
- `list_access_report(end_date?: string, fiduciary_id?: string, limit?: integer | string, start_date?: string)` — permission `audit:read`; also GET. Who signed in (or failed to), and every change to accounts, roles and MFA, for a date range.
- `list_audit_logs(fiduciary_id: string)` — permission `audit:read`; also GET.
- `list_recent_audit_logs(limit: number)` — permission `audit:read`.
- `log_event(actor_user_id: string, actor_system_id: string, action_type: string, entity_type: string, entity_id: string, context_details: object, ip_address: string, status: string, source_module: string)` — permission `audit:write`.
- `verify_audit_chain(fiduciary_id?: string, limit?: integer | string)` — permission `audit:read`; also GET. Recompute the hash-chained ledger and report any break.

## Extension: Personal data breach handling (DPDP Act s.8(6), Rule 7)

### breach

#### admin: `/api/v1/admin/breach/{function}`

- `download_breach_report(id: string, fiduciary_id?: string)` — permission `breach:read`; also GET. The Rule 7 breach report as a real PDF, rendered server-side (it used to be get_breach's JSON saved under a .pdf name).
- `get_breach(id: string, fiduciary_id?: string)` — permission `breach:read`; also GET.
- `list_breaches(fiduciary_id: string, limit?: number, page?: number, status?: string)` — permission `breach:read`; also GET.
- `notify_affected_principals(id: string, fiduciary_id?: string, user_ids?: string[])` — permission `breach:write`. S.8(6) / Rule 7(1): intimate each affected Data Principal.
- `record_board_intimation(id: string, board_reference: string, fiduciary_id?: string, intimated_at?: string)` — permission `breach:write`. S.8(6) / Rule 7(2): record that the Data Protection Board was intimated.
- `report_breach(fiduciary_id: string, title: string, description: string, detected_at: string, actionable_steps: string, affected_data_categories?: string[], affected_purpose_id?: string, affected_user_ids?: string[], affected_user_ids_csv?: string, breach_category?: string, contact_point?: string, likely_consequences?: string, mitigation_measures?: string, severity?: string)` — permission `breach:write`.
- `update_breach_status(id: string, status: string, cause_findings?: string, circumstances?: string, contact_point?: string, fiduciary_id?: string, likely_consequences?: string, mitigation_measures?: string, remedial_measures?: string, resolution_notes?: string, submit_detailed_report?: boolean)` — permission `breach:write`. Status and resolution, plus the Rule 7 contents as they become known: the Rule 7(1) intimation fields and the Rule 7(2)(b) detailed report.

## Extension: Record of processing activities

### ropa

#### admin: `/api/v1/admin/ropa/{function}`

- `create_entry(fiduciary_id: string, activity_name: string, purpose: string, legal_basis: "consent" | "legal_obligation" | "vital_interest" | "legitimate_use", app_id?: string, cross_border_transfers?: object[], data_categories?: string[], data_subject_categories?: string[], dpo_id?: string, linked_policy_ids?: string[], processors?: object[], retention_period_days?: number, retention_start_event?: "COLLECTION" | "CESSATION", security_measures?: string)` — permission `ropa:write`.
- `derive_from_policy(fiduciary_id: string, policy_id: string, version?: string)` — permission `ropa:write`.
- `export_ropa(fiduciary_id: string)` — permission `ropa:read`; also GET.
- `get_entry(id: string)` — permission `ropa:read`; also GET.
- `list_entries(fiduciary_id: string, app_id?: string, legal_basis?: string, limit?: number, page?: number, status?: string)` — permission `ropa:read`; also GET.
- `publish_entry(id: string)` — permission `ropa:write`.
- `retire_entry(id: string)` — permission `ropa:write`.
- `update_entry(id: string, activity_name?: string, app_id?: string, cross_border_transfers?: object[], data_categories?: string[], data_subject_categories?: string[], dpo_id?: string, legal_basis?: "consent" | "legal_obligation" | "vital_interest" | "legitimate_use", linked_policy_ids?: string[], processors?: object[], purpose?: string, retention_period_days?: number, retention_start_event?: "COLLECTION" | "CESSATION", security_measures?: string)` — permission `ropa:write`.
- `validate_completeness(id?: string, policy_id?: string)` — permission `ropa:read`; also GET.

## Extension: Evidence certificates

### legal

#### admin: `/api/v1/admin/legal/{function}`

- `generate_certificate(case_ref_id: string, fiduciary_id: string, subject_principal_id: string, attestation_text?: string, certifying_officer_id?: string)` — permission `legal:write`. LG-05/SA-14: crystallise a principal's hash-chained trail as evidence.
- `get_certificate(id: string)` — permission `legal:read`; also GET.
- `list_certificates(fiduciary_id: string)` — permission `legal:read`; also GET.
- `verify_certificate(id: string, fiduciary_id: string, certificate_id?: string)` — permission `legal:write`. Verify an evidence certificate's HMAC signature.

## Extension: Queued report and export jobs

### job

#### admin: `/api/v1/admin/job/{function}`

- `create_job(fiduciary_id: string, job_type: string, subtype: string, end_date?: string, start_date?: string)` — permission `job:write`.
- `download_file(job_id: string, fiduciary_id?: string)` — permission `job:read`; also GET.
- `list_jobs(fiduciary_id: string, job_type?: string)` — permission `job:read`; also GET.
