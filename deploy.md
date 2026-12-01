# Deploying the dpr_request intake

Rights requests are taken in `dpr_request`; a database trigger makes the `grievances` row the DPO console works. This note is the rollout of that change: migrations `db/38` to `db/42` and the new CMP server and worker.

The database steps are scripted in `scripts/rollout_dpr_intake.sh`.

## Before you start

- `psql` and `pg_dump` on PATH.
- `DATABASE_URL` for the CMP database, as the role that owns its tables (`tsi_admin`):

  ```bash
  export DATABASE_URL='postgresql://tsi_admin:<password>@127.0.0.1:5432/tsi_cms'
  ```

- The Intelehealth fiduciary row has `primary_domain = 'intelehealth.org'`. Without it the new CMP answers 503 and requests from the form never get a grievance. `preflight` checks this.

## Steps

```bash
scripts/rollout_dpr_intake.sh preflight     # 1. read-only checks, changes nothing
scripts/rollout_dpr_intake.sh migrate       # 2. backup, apply db/38 to db/42, verify
# 3. deploy the new CMP server AND worker
scripts/rollout_dpr_intake.sh post-deploy   # 4. after the worker has run one cycle
```

The order matters:

- **Migrations first, code second.** Step 2 is safe with the old CMP still running: it keeps writing `grievances` directly, and requests from the form gain a reference and a due date.
- **Never deploy the new CMP before step 2.** Without `db/42` a submitted request gets no reference and no grievance.
- **Deploy the worker with the server.** The worker's `dpr_backfill` sweep makes the grievance for every request inserted by a session with no encryption key, which is every request from the form.

Step 3 depends on the host:

| Host | Command |
| --- | --- |
| Installed with `install-helper` (systemd) | `sudo bash install-helper/upgrade.sh` (it also takes a backup and applies every migration from 13 up) |
| Docker stack | `scripts/local/shell_scripts/deploy.sh` |

## What each mode does

| Mode | Does |
| --- | --- |
| `preflight` | Checks the connection, that `db/37` is applied, that the role owns the tables (else prints the grant to run), that a fiduciary has the domain `intelehealth.org`, that every `right_code` is known, and whether the key is stored at database or role level. |
| `migrate` | Runs preflight and stops if it fails. Then `pg_dump` to `./backups/pre_dpr_intake_<timestamp>.dump`, applies the five migrations, verifies each. Every migration is idempotent, so it can be run again. |
| `verify` | The schema checks only. |
| `post-deploy` | The schema checks, then: every open request has a grievance, no request is without a reference, and unassigned `DPR` grievances are reported. |

Options, as environment variables:

| Variable | Effect |
| --- | --- |
| `SKIP_BACKUP=1` | No backup. Only when one was just taken. |
| `SMOKE=1` | Adds a test insert without a key, rolled back. It leaves no row but uses up one reference number. |
| `BACKUP_DIR` | Where the dump goes. Default `./backups`. |
| `FIDUCIARY_DOMAIN` | Default `intelehealth.org`. |

## What to expect

- `db/40` changes the `right_code` of request 1 from `ACCESS` to `DATA_ACCESS_REQUEST`.
- On its first cycle the new worker makes a grievance for every existing request that has none and is not closed, request 1 (`DPR00000001`) included.
- New grievances carry the `DPR00000001`-style reference. Grievances raised earlier keep their `GRV-` reference.
- Due dates follow the right: erasure 60 days, complaint 60, consent withdrawal 7, the rest 30.
- `post-deploy` fails while a request is still waiting for the sweep. Give the worker one more cycle and run it again; if the request stays, look for `dpr_backfill` in the worker log.

## If the role does not own the tables

`preflight` says so. After `migrate`, as the owner or a superuser:

```sql
GRANT EXECUTE ON FUNCTION dpr_request_to_grievance(BIGINT) TO <the role CMP connects as>;
```

## Rolling back

Restore the backup `migrate` wrote:

```bash
pg_restore --clean --if-exists -d "$DATABASE_URL" backups/pre_dpr_intake_<timestamp>.dump
```

This discards everything written after the backup, so redeploy the previous CMP first and restore straight after. To stop only the intake triggers and keep the data:

```sql
DROP TRIGGER IF EXISTS trg_dpr_request_after_insert ON dpr_request;
DROP TRIGGER IF EXISTS trg_dpr_request_before_insert ON dpr_request;
```

The new CMP must not run without those triggers; the previous CMP does not need them.

## State on 1 December 2026

`db/38` to `db/42` are already applied on the server, checked by query as `tsi_admin`, which owns the tables and the functions, so no grant is needed. Running `migrate` there again is a re-run only. Still to do: commit the code, deploy the new CMP server and worker (step 3), then `post-deploy`.
