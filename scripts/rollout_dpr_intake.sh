#!/usr/bin/env bash
# Roll out the dpr_request intake (db/38 to db/43) on an EXISTING database.
#
# Needs psql and pg_dump on PATH and DATABASE_URL pointing at the CMP database,
# as the role that owns its tables (tsi_admin):
#
#   export DATABASE_URL='postgresql://tsi_admin:<password>@127.0.0.1:5432/tsi_cms'
#
#   scripts/rollout_dpr_intake.sh preflight     read-only checks, changes nothing
#   scripts/rollout_dpr_intake.sh migrate       backup, apply db/38-43, verify
#   scripts/rollout_dpr_intake.sh verify        verify the schema only
#   scripts/rollout_dpr_intake.sh post-deploy   after the new CMP server and worker are up
#
# Order of a rollout on a host installed with install-helper:
#   1. preflight
#   2. sudo bash install-helper/upgrade.sh    stops the app and the worker, backs
#                                             up, applies the migrations, starts
#                                             the new release
#   3. post-deploy                            once the worker has run one cycle
#
# `migrate` is for a host where the migrations are applied by hand. db/43 drops
# a function the worker of the previous release calls every cycle, so the CMP
# server and worker must be STOPPED while it runs and the new release started
# straight after; it refuses to run unless told so with APP_STOPPED=1.
#
# Never start the new CMP before db/43 is applied: it files every request
# through functions that file creates.
#
# Every migration is idempotent, so `migrate` can be run again.
#
# Options (environment):
#   APP_STOPPED=1          the CMP server and worker are stopped (needed by migrate)
#   BACKUP_DIR=./backups   where the pg_dump goes
#   SKIP_BACKUP=1          do not take a backup (only if one was just taken)
#   SMOKE=1                verify also inserts one request and rolls it back.
#                          It leaves no row but uses up one reference number.
#   FIDUCIARY_DOMAIN=intelehealth.org

set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DB_DIR="$REPO_ROOT/db"
MIGRATIONS=(
  38_dpr_request.sql
  39_dpr_request_rls.sql
  40_dpr_right_code_fk.sql
  41_dpr_status_sync.sql
  42_dpr_request_intake.sql
  43_dpr_request_by_right.sql
)
# right_code:table, as db/43's dpr_right_table() files them.
RIGHT_TABLES=(
  COMPLAINT_REQUEST:grievances
  DATA_ACCESS_REQUEST:access_requests
  ERASURE_REQUEST:erasure_requests
  WITHDRAWAL_REQUEST:dpr_withdraw_requests
  CORRECTION_REQUEST:data_correction_requests
  NOMINATE_REQUEST:nominations
)
BACKUP_DIR="${BACKUP_DIR:-$REPO_ROOT/backups}"
FIDUCIARY_DOMAIN="${FIDUCIARY_DOMAIN:-intelehealth.org}"
FAILED=0

step() { printf '\n==> %s\n' "$1"; }
ok()   { printf '  [ok]   %s\n' "$1"; }
warn() { printf '  [warn] %s\n' "$1"; }
bad()  { printf '  [FAIL] %s\n' "$1"; FAILED=1; }
die()  { printf '  [FAIL] %s\n' "$1" >&2; exit 1; }

q() { psql "$DATABASE_URL" -v ON_ERROR_STOP=1 -X -q -tA -c "$1" | tr -d '\r'; }

# expect "<what>" "<sql returning one value>" "<wanted value>"
expect() {
  local got; got="$(q "$2")"
  if [ "$got" = "$3" ]; then ok "$1"; else bad "$1 (wanted $3, found ${got:-nothing})"; fi
}

require_tools() {
  [ -n "${DATABASE_URL:-}" ] || die 'DATABASE_URL is not set.'
  command -v psql >/dev/null || die 'psql is not on PATH.'
  q 'SELECT 1' >/dev/null || die 'Cannot connect with DATABASE_URL.'
}

preflight() {
  step "Preflight: $(q 'SELECT current_database()') as $(q 'SELECT current_user')"
  for f in "${MIGRATIONS[@]}"; do
    [ -f "$DB_DIR/$f" ] || bad "db/$f is missing from this checkout"
  done
  [ "$FAILED" = 0 ] && ok 'db/38 to db/43 are in this checkout.'

  expect 'grievances table exists' "SELECT to_regclass('public.grievances') IS NOT NULL" t
  expect 'data_correction_requests and nominations exist (db/14 applied)' \
    "SELECT to_regclass('public.data_correction_requests') IS NOT NULL AND to_regclass('public.nominations') IS NOT NULL" t
  expect 'tsi_lookup_key() exists (db/37 applied)' \
    "SELECT EXISTS (SELECT 1 FROM pg_proc WHERE proname = 'tsi_lookup_key')" t

  local owner; owner="$(q "SELECT tableowner FROM pg_tables WHERE schemaname = 'public' AND tablename = 'grievances'")"
  if [ "$owner" = "$(q 'SELECT current_user')" ]; then
    ok "Connected as the table owner ($owner): the new functions need no grant."
  else
    warn "Connected as $(q 'SELECT current_user') but $owner owns the tables. After migrating, run for the role CMP connects as:"
    warn '  GRANT EXECUTE ON FUNCTION dpr_request_route(BIGINT), dpr_request_record_id(BIGINT), dpr_request_fiduciary_id() TO <role>;'
  fi

  local fids; fids="$(q "SELECT count(*) FROM fiduciaries WHERE lower(primary_domain) = lower('$FIDUCIARY_DOMAIN')")"
  if [ "$fids" = "1" ]; then ok "One fiduciary has primary_domain $FIDUCIARY_DOMAIN."
  elif [ "$fids" = "0" ]; then
    bad "No fiduciary has primary_domain $FIDUCIARY_DOMAIN: requests from the form would never be filed, and the new CMP answers 503."
  else warn "$fids fiduciaries have primary_domain $FIDUCIARY_DOMAIN; the oldest is used."
  fi

  if [ "$(q "SELECT to_regclass('public.dpr_request') IS NOT NULL")" = "t" ]; then
    ok "dpr_request holds $(q 'SELECT count(*) FROM dpr_request') row(s)."
    if [ "$(q "SELECT to_regclass('public.dpr_right_type') IS NOT NULL")" = "t" ]; then
      local odd; odd="$(q "SELECT string_agg(DISTINCT right_code, ', ') FROM dpr_request d
                           WHERE right_code <> 'ACCESS'
                             AND NOT EXISTS (SELECT 1 FROM dpr_right_type t WHERE t.code = d.right_code)")"
      if [ -n "$odd" ]; then
        warn "dpr_request holds right_code(s) not in dpr_right_type: $odd. db/40 then checks new rows only; those requests are not filed until corrected."
      else ok 'Every right_code is known (ACCESS is corrected by db/40).'
      fi
    fi
  else
    ok 'dpr_request does not exist yet; db/38 creates it.'
  fi

  local stored; stored="$(q "SELECT count(*) FROM pg_db_role_setting s, unnest(s.setconfig) c WHERE c LIKE 'app.enc_key=%'")"
  if [ "$stored" = "0" ]; then
    ok 'app.enc_key is set per session only: sessions without it are skipped by the trigger and picked up by the dpr_backfill sweep.'
  else
    warn 'app.enc_key is stored as a database or role default: every session has the key, and backups carry it.'
  fi
}

backup() {
  if [ "${SKIP_BACKUP:-0}" = "1" ]; then warn 'SKIP_BACKUP=1: no backup taken.'; return; fi
  command -v pg_dump >/dev/null || die 'pg_dump is not on PATH (set SKIP_BACKUP=1 only if a backup was just taken).'
  mkdir -p "$BACKUP_DIR"
  local file; file="$BACKUP_DIR/pre_dpr_intake_$(date +%Y%m%d_%H%M%S).dump"
  step "Backup to $file"
  pg_dump "$DATABASE_URL" -Fc -f "$file"
  [ -s "$file" ] || die 'The backup file is empty.'
  ok "Backup written ($(du -h "$file" | cut -f1)). Restore with: pg_restore --clean --if-exists -d \"\$DATABASE_URL\" \"$file\""
}

apply() {
  step "Applying ${#MIGRATIONS[@]} migrations"
  for f in "${MIGRATIONS[@]}"; do
    printf '  - %s\n' "$f"
    psql "$DATABASE_URL" -v ON_ERROR_STOP=1 -X -q -c 'SET client_min_messages = warning' -f "$DB_DIR/$f" >/dev/null
  done
  ok 'Migrations applied.'
}

verify() {
  step 'Verifying the schema'
  expect 'db/38 lookup: six rights in dpr_right_type' 'SELECT count(*) FROM dpr_right_type' 6
  expect 'db/39 row-level security on dpr_request' \
    "SELECT relrowsecurity FROM pg_class WHERE oid = 'public.dpr_request'::regclass" t
  expect 'db/40 foreign key on right_code' \
    "SELECT count(*) FROM pg_constraint WHERE conname = 'dpr_request_right_code_fkey'" 1
  expect 'db/40 no request still holds ACCESS' "SELECT count(*) FROM dpr_request WHERE right_code = 'ACCESS'" 0
  expect 'db/41 status sync trigger on grievances' \
    "SELECT count(*) FROM pg_trigger WHERE tgname = 'trg_grievances_sync_to_dpr_request' AND NOT tgisinternal" 1
  expect 'db/42 both intake triggers on dpr_request' \
    "SELECT count(*) FROM pg_trigger WHERE tgrelid = 'public.dpr_request'::regclass AND NOT tgisinternal
       AND tgname IN ('trg_dpr_request_before_insert', 'trg_dpr_request_after_insert')" 2
  expect 'db/43 every right has a table that exists' \
    "SELECT count(*) FROM dpr_right_type WHERE to_regclass('public.' || dpr_right_table(code)) IS NOT NULL" 6
  expect 'db/43 nominee columns on dpr_request' \
    "SELECT count(*) FROM information_schema.columns WHERE table_schema = 'public' AND table_name = 'dpr_request'
       AND column_name IN ('nominee_identifier', 'nominee_relationship_code')" 2
  expect 'db/43 request_ref on data_correction_requests and nominations' \
    "SELECT count(*) FROM information_schema.columns WHERE table_schema = 'public' AND column_name = 'request_ref'
       AND table_name IN ('data_correction_requests', 'nominations')" 2
  expect 'db/43 dpr_request_route() and its helpers can be executed by this role' \
    "SELECT has_function_privilege(current_user, 'dpr_request_route(bigint)', 'EXECUTE')
        AND has_function_privilege(current_user, 'dpr_request_record_id(bigint)', 'EXECUTE')
        AND has_function_privilege(current_user, 'dpr_request_fiduciary_id()', 'EXECUTE')" t
  expect 'db/43 dpr_request_to_grievance() of db/42 is gone' \
    "SELECT count(*) FROM pg_proc WHERE proname = 'dpr_request_to_grievance'" 0

  if [ "${SMOKE:-0}" = "1" ]; then
    step 'Smoke test: one request inserted without a key, then rolled back'
    local out
    out="$(psql "$DATABASE_URL" -v ON_ERROR_STOP=1 -X -q -tA <<'SQL' 2>/dev/null | tr -d '\r'
BEGIN;
SET LOCAL client_min_messages = error;
SELECT set_config('app.enc_key', '', true);
INSERT INTO dpr_request (idempotency_key, full_name, identifier, requester_type_code, right_code,
                         request_details, relation_code, source)
VALUES ('rollout-smoke-' || txid_current(), 'Rollout smoke test', 'rollout-smoke', 'PATIENT',
        'ERASURE_REQUEST', 'rollout smoke test', 'SELF', 'APP')
RETURNING 'ref=' || (request_ref = 'DPR' || lpad(request_id::text, 8, '0'))::text
       || ' due=' || (due_date - submitted_at::date)::text
       || ' filed=' || (dpr_request_record_id(request_id) IS NOT NULL)::text;
ROLLBACK;
SQL
)"
    out="$(printf '%s\n' "$out" | grep '^ref=' || true)"
    if [ "$out" = "ref=true due=60 filed=false" ]; then
      ok 'Reference and 60-day due date set; with no key the insert succeeded and nothing was filed.'
    else bad "Smoke test returned: ${out:-nothing}"
    fi
    expect 'Smoke test left no row behind' \
      "SELECT count(*) FROM dpr_request WHERE idempotency_key LIKE 'rollout-smoke-%'" 0
  fi
}

post_deploy() {
  step 'After the new CMP server and worker are deployed'
  local waiting="d.request_ref IS NOT NULL AND d.status <> 'CLOSED' AND dpr_request_record_id(d.request_id) IS NULL"
  local orphans; orphans="$(q "SELECT count(*) FROM dpr_request d WHERE $waiting")"
  local filed; filed="$(q 'SELECT count(*) FROM dpr_request d WHERE dpr_request_record_id(d.request_id) IS NOT NULL')"
  if [ "$orphans" = "0" ] && [ "$filed" = "0" ]; then
    # Nothing waiting and nothing filed: this says the data is tidy, not that the intake works.
    ok 'No open request is waiting to be filed.'
    warn 'No request has been filed yet, so neither the trigger nor the dpr_backfill sweep has been seen at work. Submit one request through the CMP and one through the form, then run this again.'
  elif [ "$orphans" = "0" ]; then
    ok "Every open request is filed ($filed filed in all)."
  else
    bad "$orphans open request(s) are not filed. Give the worker one more cycle; if they stay, check the worker log for dpr_backfill."
    q "SELECT '         ' || request_ref || '  ' || right_code || '  submitted ' || submitted_at::date
       FROM dpr_request d WHERE $waiting ORDER BY request_id LIMIT 20"
  fi
  expect 'No request is without a reference' 'SELECT count(*) FROM dpr_request WHERE request_ref IS NULL' 0
  ok "Requests: $(q 'SELECT count(*) FROM dpr_request') ($(q "SELECT count(*) FROM dpr_request WHERE status = 'CLOSED'") closed)."

  local pair right table col n unassigned
  for pair in "${RIGHT_TABLES[@]}"; do
    right="${pair%%:*}"; table="${pair##*:}"
    case "$table" in data_correction_requests|nominations) col=request_ref ;; *) col=reference_number ;; esac
    n="$(q "SELECT count(*) FROM $table t JOIN dpr_request d ON d.request_ref = t.$col AND d.right_code = '$right'")"
    printf '         %-20s -> %-25s %s\n' "$right" "$table" "$n"
  done
  local legacy; legacy="$(q "SELECT count(*) FROM grievances g JOIN dpr_request d ON d.request_ref = g.reference_number
                             WHERE d.right_code <> 'COMPLAINT_REQUEST'")"
  [ "$legacy" = "0" ] || warn "$legacy request(s) of another right are in grievances: filed there by db/42, before db/43. They stay there."

  unassigned=0
  for table in grievances access_requests erasure_requests dpr_withdraw_requests; do
    n="$(q "SELECT count(*) FROM $table t JOIN dpr_request d ON d.request_ref = t.reference_number
            WHERE t.status = 'NEW' AND t.assigned_dpo_user_id IS NULL")"
    unassigned=$((unassigned + n))
  done
  if [ "$unassigned" = "0" ]; then ok 'Every new request in a ticket table is assigned.'
  else warn "$unassigned new request(s) are unassigned: no routing rule and no active DPO, or filed by the trigger for a keyed session that is not the CMP."
  fi
}

finish() {
  if [ "$FAILED" = 0 ]; then printf '\nAll checks passed.\n'; else printf '\nOne or more checks FAILED.\n' >&2; exit 1; fi
}

case "${1:-}" in
  preflight)   require_tools; preflight; finish ;;
  migrate)
    require_tools; preflight
    [ "$FAILED" = 0 ] || die 'Preflight failed; nothing was changed.'
    [ "${APP_STOPPED:-0}" = "1" ] || die 'Stop the CMP server and worker first, then run again with APP_STOPPED=1 (db/43 drops a function the previous worker calls). Nothing was changed.'
    backup; apply; verify; finish
    printf 'Next: start the new CMP server and worker, then run: %s post-deploy\n' "$0"
    ;;
  verify)      require_tools; verify; finish ;;
  post-deploy) require_tools; verify; post_deploy; finish ;;
  *) sed -n '2,37p' "$0" | sed 's/^# \{0,1\}//'; exit 2 ;;
esac
