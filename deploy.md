# Deploying the dpr_request intake

Rights requests are taken in `dpr_request`, and the database files each one in the table of its right. This note is the rollout of that change: migrations `db/38` to `db/43` and the CMP server and worker that go with them.

| `right_code` | Filed in |
| --- | --- |
| `COMPLAINT_REQUEST` | `grievances` |
| `DATA_ACCESS_REQUEST` | `access_requests` |
| `ERASURE_REQUEST` | `erasure_requests` |
| `WITHDRAWAL_REQUEST` | `dpr_withdraw_requests` |
| `CORRECTION_REQUEST` | `data_correction_requests`, status `PENDING`, placeholders for field and value |
| `NOMINATE_REQUEST` | `nominations`, status `PENDING` |

The checks before and after are scripted in `scripts/rollout_dpr_intake.sh`.

## Before you start

- `psql` and `pg_dump` on PATH.
- `DATABASE_URL` for the CMP database, as the role that owns its tables (`tsi_admin`):

  ```bash
  export DATABASE_URL='postgresql://tsi_admin:<password>@127.0.0.1:5432/tsi_cms'
  ```

- The Intelehealth fiduciary row has `primary_domain = 'intelehealth.org'`. Without it the CMP answers 503 and requests from the form are never filed. `preflight` checks this.

## Steps on the server (installed with `install-helper`)

The source checkout is `/home/ubuntu/intelehealth-cmp-tsi`; the running copy is `/opt/tsi-cms`, which only `upgrade.sh` changes.

```bash
cd /home/ubuntu/intelehealth-cmp-tsi
git status --short                              # only: ?? install-helper/install.conf
git pull --ff-only origin ih-cmp-suite

bash scripts/rollout_dpr_intake.sh preflight    # read-only, changes nothing
sudo bash install-helper/upgrade.sh             # stop, backup, migrate, start
cat /opt/tsi-cms/REVISION                       # the commit just pulled
sudo bash install-helper/smoke-test.sh

bash scripts/rollout_dpr_intake.sh post-deploy  # after the worker has run one cycle
```

`upgrade.sh` stops the server and the worker, syncs the code, takes a backup to `/var/backups/tsi-cms`, applies every migration from 13 up, and starts both. If it fails the services stay stopped and that backup is the rollback point.

## Why the migration and the code go together

- `db/43` drops `dpr_request_to_grievance()`. The worker of the release before it calls that function every cycle, so `db/43` must not be applied while that worker runs.
- The new server and worker file every request through functions `db/43` creates, so they must not start before it is applied.

`upgrade.sh` does both in the right order. Do not apply `db/43` by hand ahead of the deploy.

On a host where migrations are applied by hand, stop the server and worker, then:

```bash
APP_STOPPED=1 scripts/rollout_dpr_intake.sh migrate    # backup, apply db/38 to db/43, verify
# start the new CMP server and worker
scripts/rollout_dpr_intake.sh post-deploy
```

`migrate` refuses to run without `APP_STOPPED=1`.

## What each mode does

| Mode | Does |
| --- | --- |
| `preflight` | Checks the connection, that `db/14` and `db/37` are applied, that the role owns the tables (else prints the grant to run), that a fiduciary has the domain `intelehealth.org`, that every `right_code` is known, and whether the key is stored at database or role level. |
| `migrate` | Runs preflight and stops if it fails. Then `pg_dump` to `./backups/pre_dpr_intake_<timestamp>.dump`, applies the six migrations, verifies each. Every migration is idempotent, so it can be run again. |
| `verify` | The schema checks only. |
| `post-deploy` | The schema checks, then: every open request is filed, no request is without a reference, how many requests each right's table holds, and how many are unassigned. |

Options, as environment variables:

| Variable | Effect |
| --- | --- |
| `APP_STOPPED=1` | Confirms the server and worker are stopped. Needed by `migrate`. |
| `SKIP_BACKUP=1` | No backup. Only when one was just taken. |
| `SMOKE=1` | Adds a test insert without a key, rolled back. It leaves no row but uses up one reference number. |
| `BACKUP_DIR` | Where the dump goes. Default `./backups`. |
| `FIDUCIARY_DOMAIN` | Default `intelehealth.org`. |

## What to expect

- Only a complaint appears in the DPO grievance queue. The other five rights are in their own tables, which the console has no screen for yet; correction requests can be listed with `list_corrections` and nominations with `list_nominations`.
- The reply to `submit_grievance` has `grievance_id` for a complaint only. `reference_number` is always there.
- Requests that `db/42` filed in `grievances`, whatever their right, stay there. `post-deploy` reports how many.
- A request from the form is filed by the worker, one cycle (about 30 seconds) after it is submitted. `post-deploy` fails while one is waiting; run it again.
- Complaint, access, erasure and withdrawal requests are assigned by the routing rules, else to the DPO. Correction and nomination requests are not assigned.
- A nomination request creates a `PENDING` nomination. Nothing turns it `ACTIVE` yet.
- Due dates follow the right: erasure 60 days, complaint 60, consent withdrawal 7, the rest 30.

## If the role does not own the tables

`preflight` says so. After the migrations, as the owner or a superuser:

```sql
GRANT EXECUTE ON FUNCTION dpr_request_route(BIGINT), dpr_request_record_id(BIGINT), dpr_request_fiduciary_id()
    TO <the role CMP connects as>;
```

## Rolling back

Redeploy the previous revision and restore the backup taken before the migrations:

```bash
pg_restore --clean --if-exists -d "$DATABASE_URL" <backup file>
```

This discards everything written after the backup. The previous release cannot run on a database that has `db/43`, because its worker needs the function `db/43` drops; restoring the backup, or re-applying `db/42` by hand, puts that function back.

## State on 1 December 2026

`db/38` to `db/42` and commit `65bb9da` are live on the server (`upgrade.sh` run at 05:18 UTC, smoke test passed). `db/43` and the per-right filing are not deployed yet.
