---
id: architecture
title: Architecture
---

# Architecture

This page describes how the CMS is built: what runs, how a request travels through it, where data is kept and how it is protected. It is written for someone who needs to reason about the system as a whole, before reading the API reference or the code.

It is hand-written. Where it disagrees with the code or the generated reference, they are right.

## The system in one picture

The CMS sits between the applications that process personal data and the people that data is about. A fiduciary's application asks it to record and check consent. A data principal uses it to see and withdraw consent and to exercise rights. The fiduciary's staff use it to run the programme: policies, grievances, breaches, audit.

```mermaid
flowchart LR
    subgraph callers["Who calls the CMS"]
        app["Fiduciary application<br/>(API key)"]
        principal["Data principal<br/>(rights portal, one-time code)"]
        staff["Operators: Admin, DPO,<br/>Auditor, Operator (console)"]
    end

    cms["CMS"]

    subgraph outbound["What the CMS calls"]
        hooks["Fiduciary and processor<br/>webhooks"]
        mail["Email server (SMTP)"]
        gateways["SMS and push gateways"]
        idp["Identity provider<br/>(operator single sign-on)"]
    end

    app -->|"/api/v1/client"| cms
    principal -->|"/api/v1/public, /api/v1/client"| cms
    staff -->|"/api/v1/admin"| cms
    cms --> hooks
    cms --> mail
    cms --> gateways
    cms -.-> idp
```

Outbound calls go only to hosts on an approved list. See [Outbound calls](#outbound-calls).

## What runs

A deployment is two processes built from one codebase, and one database.

```mermaid
flowchart TB
    browser["Browser or integrator backend"]
    proxy["Reverse proxy<br/>(TLS termination)"]

    subgraph host["CMS host"]
        api["API process<br/>FastAPI on uvicorn<br/>also serves the static consoles"]
        worker["Worker process<br/>runs every sweep each cycle"]
        exports[("Export directory<br/>reports, CSV, PDF")]
    end

    db[("PostgreSQL 15<br/>pgcrypto, row-level security,<br/>append-only triggers")]

    browser -->|HTTPS| proxy
    proxy -->|HTTP, loopback| api
    api --> db
    worker --> db
    api --> exports
    worker --> exports
    worker -->|"webhooks, email, SMS, push"| out["Approved outbound hosts"]
```

| Part | What it is | Source |
|---|---|---|
| API process | A FastAPI application. It answers every `/api/v1/` call and serves the static console and portal pages. It keeps no state between requests. | `python_port/dpdpcms_py/main.py` |
| Worker process | A loop that runs every background sweep, sleeps, and repeats. Delivery, escalation, retention and ledger verification all happen here, never inside a request. | `python_port/dpdpcms_py/worker.py` |
| Database | PostgreSQL 15 with `pgcrypto`. It holds all state and enforces several rules itself, so they hold even for a caller that bypasses the application. | `db/*.sql` |
| Static pages | Plain HTML and JavaScript: the admin and DPO consoles, the rights portal and the guided tour. No build step, no server-side rendering. | `web/` |
| Export directory | A directory both processes share. Queued reports are written here by the worker and downloaded through the API. | `TSI_EXPORT_PATH` |

The two processes do not talk to each other. They meet only in the database: the API writes a row to a queue table, and the worker picks it up on its next cycle. A stopped worker therefore does not stop the API, but notifications, webhooks, escalations and retention stop silently, which is why the worker has its own health check (see [Health](#health)).

## How the code is organised

The Python package is arranged the way the MeitY/NeGD business requirements document (BRD) arranges the system, so a requirement can be traced to the package that implements it.

```mermaid
flowchart TB
    entry["Entry points<br/>main.py (API) · worker.py · registry.py"]

    subgraph modules["modules/ : one package per BRD module"]
        m1["consent_lifecycle"]
        m2["cookie_consent"]
        m3["user_dashboard"]
        m4["notifications"]
        m5["grievance"]
        m6["administration"]
        m7["audit_logging"]
    end

    subgraph ext["extensions/ : required by the Act, not named in the BRD"]
        e1["breach"]
        e2["ropa"]
        e3["certificates"]
        e4["reports"]
    end

    kernel["kernel/ : shared plumbing<br/>config · db · security · pii · throttle<br/>netutil · validators · single_fiduciary"]

    entry --> modules
    entry --> ext
    modules --> kernel
    ext --> kernel
```

| Package | BRD module | URL services it serves |
|---|---|---|
| `modules/consent_lifecycle` | Consent Management Lifecycle | `policy`, `consent`, `wallet`, `compliance`, `purpose` |
| `modules/cookie_consent` | Cookie Consent | none. Recorded as not applicable: no page sets a cookie. A test keeps that true. |
| `modules/user_dashboard` | User Dashboard | `principal`, `rights` |
| `modules/notifications` | Consent Notifications | `notification`, `alerts` |
| `modules/grievance` | Grievance Redressal Mechanism | `grievance` |
| `modules/administration` | System Administration | `setup`, `operator`, `admindash`, `fiduciary`, `app`, `apikey`, `retention`, `role`, `pii` |
| `modules/audit_logging` | Logging | `audit` |
| `extensions/breach` | Personal data breach handling | `breach` |
| `extensions/ropa` | Record of processing activities | `ropa` |
| `extensions/certificates` | Evidence certificates | `legal` |
| `extensions/reports` | Queued report and export jobs | `job` |

### Manifests

Each package has a `manifest.py` that declares one `Module`: its BRD title, the URL services it serves, the worker sweeps it runs and the database tables it owns. `registry.py` assembles the service registry and the sweep table from these manifests and refuses to start if two packages claim the same service, sweep or table.

The same manifests drive the generated API reference, so the module grouping you see in this portal is the grouping in the code.

### Import rules

Tests (`python_port/tests/test_module_boundaries.py`) hold the structure in place:

- `kernel/` imports nothing above it.
- A module imports the kernel, the audit ledger and its own files. Anything it needs from another module it takes from that module's `api.py`, never from its internals.
- The audit ledger is the one module every other module may import, because every module writes to it. The ledger itself sits directly on the kernel.
- Every table has exactly one owning module.

## How a request is handled

Every function is one HTTP call to `/api/v1/{category}/{service}/{function}`. There is no route per function. Three catch-all routes hand every call to a single dispatcher, which runs the same steps in the same order for all of them.

```mermaid
sequenceDiagram
    participant C as Caller
    participant D as Dispatcher (main.py)
    participant S as Service class
    participant DB as PostgreSQL

    C->>D: POST /api/v1/client/consent/record_consent
    D->>D: Parse the body, normalise the function name
    D->>D: Look up the service in the registry (404 if unknown)
    D->>DB: Authenticate the credential
    D->>D: Bind fiduciary_id (and user_id) from the credential
    D->>D: Check role permission or key scope
    D->>D: Refuse GET unless the function is a read
    D->>D: Validate the body against the function's JSON Schema
    D->>S: handle(ctx)
    S->>DB: Read and write, tenant filter applied
    S->>DB: Append to the audit ledger
    S-->>D: Result
    D-->>C: 200 or 201, JSON
```

Points worth knowing:

- **Authentication comes before validation.** The schema is checked after the server has filled in the fields it takes from the credential, so the service and the validator see the same values.
- **Validation fails closed.** A function with no schema file in `web/WEB-INF/validator/` is never dispatched. The schemas are also the source of the generated API reference.
- **Reads and writes are separated by method.** A function runs over GET only if it is classified as side-effect free. Everything else must be a POST.
- **Errors have one shape.** Database errors caused by the caller (a malformed id, a duplicate) come back as 400 or 409, not 500. See [Errors](/errors).
- **Security headers are set on every response**, including a content security policy that allows scripts from the CMS origin only.

### The four categories

| Category | Credential | Who is allowed what |
|---|---|---|
| `public` | None | A fixed allow-list: principal sign-in, requesting a one-time code, listing fiduciaries, operator single sign-on. |
| `client` | API key and secret, or a principal token | A fixed allow-list of functions. Each needs a key scope: `READ`, `WRITE` or `PURGE`. A principal token can never use `PURGE`. |
| `admin` | Operator token | Every function is gated by the operator's role in the `roles` table. |
| `bootstrap` | The one-time bootstrap token | Creating the first administrator, nothing else. |

[Authentication](/authentication) covers the credentials from an integrator's point of view.

### Operators

An operator token is checked against the database on every call, not trusted on its own:

- The operator must still be active. Deactivating an account, changing its password or signing out revokes its tokens at once, not at expiry.
- The role used for authorisation is the one in the database, not the one written into the token.
- An account with multi-factor authentication enabled must present a token that has passed it.
- Permissions are `resource:action` pairs (`grievance:write`, `audit:read`). The resource comes from the service and the action from the function name; `manage` implies `write`, which implies `read`. The built-in roles are `ADMIN`, `DPO`, `AUDITOR` and `OPERATOR`; an administrator can define more.

Sign-in and account recovery are throttled per account and per source address, with a lockout that lengthens on repeated failure.

## Tenancy

The data model is multi-tenant: almost every table carries a `fiduciary_id`. Isolation is enforced at three levels.

1. **At the door.** The dispatcher takes `fiduciary_id` from the credential and overwrites whatever the request body says. An API key, a principal token and a fiduciary-scoped operator are each bound to exactly one fiduciary. Only a global administrator may name a fiduciary in the body.
2. **In every query.** Services add a tenant filter to lookups by id, so a record that belongs to another fiduciary answers 404, the same as a record that does not exist. With a principal token, lists are further filtered to that principal.
3. **In the database.** Row-level security confines any database login that is not the application itself, for example a reporting login, to the fiduciaries it has been mapped to.

A deployment can also be pinned to a single fiduciary (`SINGLE_FIDUCIARY_DOMAIN`). Every request is then bound to that fiduciary, and a credential issued for any other is refused, not re-pointed.

[Tenancy and identity](/tenancy) describes the first level as an integrator sees it.

## Data

### What is stored

Each module owns its tables. The main groups:

| Area | Tables (examples) | Owner |
|---|---|---|
| Consent | `consent_policies`, `consent_records`, `consent_validations`, `purpose_lifecycle`, `purge_requests`, `reconsent_requests` | `consent_lifecycle` |
| Principals and rights | `data_principal`, `nominations`, `data_correction_requests` | `consent_lifecycle`, `user_dashboard` |
| Grievances and rights requests | `grievances`, `dpr_request`, `access_requests`, `erasure_requests` | `grievance` |
| Notifications | `notifications`, `notification_deliveries`, `alerts`, `webhook_configs`, `webhook_deliveries` | `notifications` |
| Tenancy and access | `fiduciaries`, `apps`, `api_keys`, `operators`, `roles`, `retention_policies` | `administration` |
| Audit | `audit_logs` and its yearly partitions, `audit_chain_verifications` | `audit_logging` |
| Extensions | `breach_incidents`, `ropa_entries`, `evidence_certificates`, `jobs` | `extensions/*` |

### Schema changes

The schema is a numbered series of SQL scripts in `db/`, applied in order. An empty database gets all of them when it is first created. An existing database gets the ones it has not seen, through the upgrade script, after a backup. Most scripts after the initial set are written to be safe to run again.

### Rules the database enforces

Several guarantees live in the database, so they do not depend on the application behaving.

- **Consent records are append-only.** A change of consent is a new row. The few sanctioned in-place rewrites (erasure, de-identification when a purpose closes) must opt in for their own transaction.
- **The audit ledger is append-only.** Update, delete and truncate on `audit_logs` fail.
- **Delivery records have a retention floor.** A notification delivery row cannot be deleted before its minimum age.
- **One active consent per principal per policy**, and purpose ids are stored in one canonical spelling.

## Protecting personal data

### Identifiers are encrypted

Every column that identifies a data principal is stored twice, and never in the clear:

- an **encrypted** copy (`pgcrypto`), used when the value itself is needed, and
- a **keyed hash** (HMAC), used to find the row.

```mermaid
flowchart LR
    id["Principal identifier<br/>(email, phone, id)"]
    enc["..._enc column<br/>ciphertext"]
    mac["..._hmac column<br/>keyed hash, indexed"]
    k1(["Encryption key"])
    k2(["Lookup key"])

    id --> enc
    id --> mac
    k1 -.-> enc
    k2 -.-> mac
```

The two use different keys. Someone holding only the lookup key can tell that two rows are the same person but cannot read who it is. Someone holding a database backup alone has neither: backups contain ciphertext and hashes, and the keys are held apart from them.

The same treatment covers guardian verification evidence, IP addresses recorded with consent, operator contact details, multi-factor secrets and webhook secrets.

### Operators see masked values

Console screens show identifiers masked. Seeing one in the clear is a separate permission (`pii:reveal`), held by the DPO role. Each reveal is rate limited and written to the audit ledger, and the worker flags unusual reveal volume.

### The audit ledger

Every module writes to one ledger, and every row is chained to the one before it.

```mermaid
flowchart LR
    r1["Row n-1<br/>hash H(n-1)"] --> r2["Row n<br/>prev = H(n-1)<br/>hash H(n)"] --> r3["Row n+1<br/>prev = H(n)<br/>hash H(n+1)"]
```

- Each row's hash covers every stored column and the previous row's hash, so altering or removing a row breaks the chain from that point on.
- Writers take a lock so that two concurrent writes cannot fork the chain.
- The ledger names principals by pseudonym, not by identifier.
- The worker re-verifies the whole chain daily and records the verdict. An operator with `audit:read` can run the check on demand.
- The table is partitioned by year. Partitions older than the configured live window are detached into archive tables. They are never deleted, and verification, search and certificates still read them.

### Sessions and secrets

- Operator and principal sessions are short-lived signed tokens. The two types share a signing key but are told apart by an explicit type, and the admin API accepts only operator tokens.
- Passwords and API secrets are stored as bcrypt hashes.
- The process refuses to start if a required secret is missing, too short or left at a placeholder value. Outside local development it also requires an encrypted connection to the database and hides the interactive API documentation.

## Background work

The worker runs a fixed list of sweeps each cycle (every 30 seconds by default). Each module declares its own sweeps in its manifest. One failing sweep is logged and reported; the rest of the cycle still runs.

| Group | What the sweeps do |
|---|---|
| Delivery | Send queued notifications by email, SMS and push. Dispatch queued webhook events. Retry up to a limit, then mark as failed. |
| Consent lifecycle | Close time-bound purposes when they fall due. Retire superseded policy versions. Flag purge requests a processor has not confirmed. |
| Escalation | Escalate unacknowledged alerts and grievances past their service level. Flag breach incidents approaching the 72-hour deadline for intimating the Board. |
| Retention | Apply the configured retention schedule: give notice, then raise purge requests. Release expired legal holds. Expire nominations. |
| Housekeeping | Prune revoked tokens, expired throttles and used sign-in nonces. Expire lapsed API keys. Trim old delivery records down to their retention floor. |
| Assurance | Verify the audit chain. Archive old audit partitions. Flag bursts of failed sign-ins. |
| Jobs | Run queued report and export jobs and write the files to the export directory. |

### Outbound calls

Everything the CMS sends leaves through one guarded path:

- The destination host must be on the approved list (`OUTBOUND_ALLOWED_HOSTS`). Outside local development the process refuses to start without one.
- A URL that resolves to a private, loopback or otherwise internal address is refused, which blocks attempts to use a webhook to reach inside the network.
- Webhook bodies are signed with a per-endpoint secret (`X-TSI-Signature`, HMAC-SHA256), so the receiver can check the event came from the CMS and was not altered.
- Principal identifiers inside queued payloads are sealed while they wait.

## Web pages

The pages under `web/` are static files served by the API process. They call the same `/api/v1/` functions any integrator can call and hold no privileges of their own.

| Path | What it is | API category |
|---|---|---|
| `/console/admin/` | Platform administration: fiduciaries, applications, API keys, users | `admin` |
| `/console/dpo/` | The DPO's desk: policies, consents, grievances, breaches, audit, reports | `admin` |
| `/console/setup/` | First-time setup | `bootstrap` |
| `/rights/` | The data principal's rights portal | `public`, then `client` with a principal token |
| `/tour/` | A guided tour of the main flows | `client` |

All scripts are same-origin files; no page loads code from a third party. The validator schemas live under `web/WEB-INF/`, which is never served.

## Deployment

The same two processes and one database run in every environment. Two layouts are supported.

| | Docker Compose | Installed on a host |
|---|---|---|
| Processes | Containers `python_app`, `python_worker`, `postgres_db` on a private network | systemd services for the API and the worker; PostgreSQL on the host |
| TLS | Supplied by a proxy in front | nginx terminates TLS and forwards to the API on loopback |
| Image | One image for both processes, running as a non-root user, with hash-pinned dependencies | Code copied to the install directory |
| Upgrade | Rebuild the image; apply new schema scripts | One script: stop, back up, apply new schema scripts, restart, health check |

The database port is bound to loopback, not to all interfaces. `TSI_DPDP_CMS_ENV` selects `local`, `test`, `staging` or `production`; any other value refuses to start.

### Health

| Endpoint | Reports |
|---|---|
| `/healthz` | The database is reachable and the core tables exist. |
| `/healthz/worker` | The worker completed a cycle recently and no sweep failed in it. |

Both answer with a status only. Detail is returned to a caller that presents the monitoring token.

## Design choices

A few decisions shape the rest, and explain things that may look unusual.

- **One dispatcher, not a route per function.** The URL scheme comes from the system this was ported from, and keeping it means existing integrations work unchanged. It also means authentication, tenancy, permission and validation run in one place, in one order, for every function. Nothing can be added without passing through them.
- **A polling worker, not a message broker.** Queues are database tables. This keeps the deployment to two processes and one database, and makes every queued item visible, auditable and covered by the same backup. The cost is latency of up to one poll interval, which suits notifications and escalations.
- **Rules in the database.** Append-only ledgers, retention floors and row-level security are enforced by PostgreSQL, so an application bug, a script or a direct database login cannot get around them.
- **Structure follows the BRD.** One package per BRD module, with what the Act requires beyond the BRD kept apart in `extensions/`. An auditor can go from a requirement to the code that meets it.
- **Consent has no expiry.** Consent is open-ended until withdrawn. In place of renewal, each purpose has a lifecycle: closing a purpose raises purge requests and de-identification for the data collected under it.

## Where to read more

| Topic | Where |
|---|---|
| Functions an integrator can call | [Integrator API](/integrator-api/tsi-dpdp-cms-api) |
| Every function, with its permission | [Internal API](/internal-api/tsi-dpdp-cms-api-internal) |
| Credentials | [Authentication](/authentication) |
| Whose data a call touches | [Tenancy and identity](/tenancy) |
| Keys, backups, breach response, log retention | `docs/security/` in the source repository |
| Running it locally and on a server | `README.md` and `docs/LOCAL_DEPLOYMENT.md` in the source repository |
