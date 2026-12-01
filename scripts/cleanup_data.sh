#!/usr/bin/env bash
# Empty every table of the CMP database except the ones you name.
#
# DESTRUCTIVE. Without --execute it only prints what it would do.
#
#   export DATABASE_URL='postgresql://tsi_admin:<password>@127.0.0.1:5432/tsi_cms'
#
#   scripts/cleanup_data.sh --keep fiduciaries,operators,roles            # dry run: the plan
#   scripts/cleanup_data.sh --keep-file keep.txt                          # one table per line, # comments
#   scripts/cleanup_data.sh --keep-file keep.txt --execute --confirm tsi_cms
#
# What is kept, besides the tables you name:
#   - every table a kept table points to with a foreign key (keeping operators
#     keeps fiduciaries and roles): Postgres will not empty a table another
#     table still references. The plan shows each of these and why.
#   - guarded tables: append-only ones and those that refuse TRUNCATE. Here these
#     are the audit ledger and its seals, consent_records, notification_deliveries and
#     webhook_deliveries, which the DPDP rules require to be retained. They are
#     emptied only with --include-guarded.
#
# Everything else in schema public is emptied with one TRUNCATE in one
# transaction: all of it happens, or none. Tables, columns, triggers and
# functions are not touched; only rows go.
#
# Options:
#   --keep a,b,c          tables to keep (repeatable)
#   --keep-file FILE      tables to keep, one per line; blank lines and # comments ignored
#   --execute             do it (default: dry run)
#   --confirm DBNAME      required with --execute: the name of the database, typed out
#   --include-guarded     also empty guarded tables you did not name (their guard is
#                         switched off for the transaction and back on after)
#   --restart-identity    restart the sequences of emptied tables (the next request
#                         is DPR00000001 again if dpr_request is emptied)
#   --schema NAME         default public
# Environment:
#   BACKUP_DIR=./backups  where the pg_dump taken before --execute goes
#   SKIP_BACKUP=1         do not take one (only if a backup was just taken)
#
# Stop the CMP server and worker first: they write while this runs, and the
# worker re-creates rows (heartbeat, jobs) straight away.

set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BACKUP_DIR="${BACKUP_DIR:-$REPO_ROOT/backups}"
SCHEMA=public
KEEP=""
EXECUTE=0
CONFIRM=""
INCLUDE_GUARDED=f
RESTART_IDENTITY=0
# Tables the application cannot work without. Emptying one is allowed, and warned about.
REFERENCE_TABLES="dpr_right_type dpr_requester_type dpr_requester_relation dpr_nominee_relationship roles fiduciaries operators consent_policies retention_policies notification_message_templates rights_app_config"

die()  { printf '  [FAIL] %s\n' "$1" >&2; exit 1; }
step() { printf '\n==> %s\n' "$1"; }
ok()   { printf '  [ok]   %s\n' "$1"; }
warn() { printf '  [warn] %s\n' "$1"; }

usage() { sed -n '2,38p' "$0" | sed 's/^# \{0,1\}//'; exit 2; }

add_keep() { KEEP="${KEEP:+$KEEP,}$1"; }

while [ "$#" -gt 0 ]; do
  case "$1" in
    --keep)             [ "$#" -ge 2 ] || usage; add_keep "$2"; shift 2 ;;
    --keep-file)
      [ "$#" -ge 2 ] || usage
      [ -f "$2" ] || die "No such file: $2"
      while IFS= read -r line || [ -n "$line" ]; do
        line="$(printf '%s' "$line" | tr -d '\r' | sed -e 's/#.*//' -e 's/^[[:space:]]*//' -e 's/[[:space:]]*$//')"
        [ -z "$line" ] || add_keep "$line"
      done < "$2"
      shift 2 ;;
    --execute)          EXECUTE=1; shift ;;
    --confirm)          [ "$#" -ge 2 ] || usage; CONFIRM="$2"; shift 2 ;;
    --include-guarded)  INCLUDE_GUARDED=t; shift ;;
    --restart-identity) RESTART_IDENTITY=1; shift ;;
    --schema)           [ "$#" -ge 2 ] || usage; SCHEMA="$2"; shift 2 ;;
    -h|--help)          usage ;;
    *) printf 'Unknown option: %s\n\n' "$1" >&2; usage ;;
  esac
done

KEEP="$(printf '%s' "$KEEP" | tr -d ' ' | tr 'A-Z' 'a-z')"
[ -n "$KEEP" ] || die 'Name at least one table to keep (--keep or --keep-file). To empty everything, restore an empty schema instead.'
printf '%s' "$KEEP$SCHEMA" | grep -Eq '^[a-z0-9_,]+$' || die 'Table and schema names may hold only letters, digits and underscores.'
[ -n "${DATABASE_URL:-}" ] || die 'DATABASE_URL is not set.'
command -v psql >/dev/null || die 'psql is not on PATH.'

q() { psql "$DATABASE_URL" -v ON_ERROR_STOP=1 -X -q -tA -v keep="$KEEP" -v schema="$SCHEMA" -v guarded="$INCLUDE_GUARDED" "$@" | tr -d '\r'; }

DBNAME="$(q -c 'SELECT current_database()')" || die 'Cannot connect with DATABASE_URL.'
DBUSER="$(q -c 'SELECT current_user')"

# ---- the plan: one line per table, action|table|reason -------------------------
# Partitions are handled through their parent, so they are not listed.
PLAN_SQL=$(cat <<'SQL'
WITH RECURSIVE
tables AS (
    SELECT c.oid, c.relname::text AS name
    FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
    WHERE n.nspname = :'schema' AND c.relkind IN ('r', 'p') AND NOT c.relispartition
),
named AS (SELECT DISTINCT unnest(string_to_array(:'keep', ',')) AS name),
guards AS (          -- a table, or one of its partitions, refuses TRUNCATE or is append-only
    SELECT DISTINCT t.oid
    FROM tables t
    JOIN (SELECT oid AS rel, oid AS root FROM pg_class
          UNION ALL
          SELECT inhrelid, inhparent FROM pg_inherits) fam ON fam.root = t.oid
    JOIN pg_trigger g ON g.tgrelid = fam.rel AND NOT g.tgisinternal AND g.tgenabled <> 'D'
    JOIN pg_proc f ON f.oid = g.tgfoid
    WHERE (g.tgtype & 32) <> 0 OR f.proname LIKE '%append_only%'
),
seed AS (
    SELECT t.oid, 'named' AS reason, t.oid AS via FROM tables t JOIN named n ON n.name = t.name
    UNION ALL
    SELECT g.oid, 'guarded', g.oid FROM guards g
    WHERE NOT :'guarded'::boolean AND g.oid NOT IN (SELECT t.oid FROM tables t JOIN named n ON n.name = t.name)
),
closure AS (
    SELECT oid, reason, via, 0 AS depth FROM seed
    UNION
    SELECT fk.confrelid, 'referenced', cl.oid, cl.depth + 1
    FROM closure cl
    JOIN pg_constraint fk ON fk.conrelid = cl.oid AND fk.contype = 'f' AND fk.confrelid <> cl.oid
    WHERE cl.depth < 50
),
kept AS (
    SELECT DISTINCT ON (c.oid) c.oid, c.reason, c.via
    FROM closure c ORDER BY c.oid, c.depth
)
SELECT 'UNKNOWN|' || n.name || '|not a table of schema ' || :'schema'
FROM named n WHERE n.name NOT IN (SELECT name FROM tables)
UNION ALL
SELECT CASE WHEN k.oid IS NULL THEN 'EMPTY' ELSE 'KEEP' END || '|' || t.name || '|' ||
       CASE WHEN k.oid IS NULL THEN CASE WHEN t.oid IN (SELECT oid FROM guards) THEN 'guarded, --include-guarded' ELSE '' END
            WHEN k.reason = 'named' THEN 'you named it'
            WHEN k.reason = 'guarded' THEN 'guarded: append-only or refuses TRUNCATE (retention rule)'
            ELSE 'referenced by ' || (SELECT name FROM tables WHERE oid = k.via) END
FROM tables t LEFT JOIN kept k ON k.oid = t.oid
ORDER BY 1;
SQL
)

PLAN="$(printf '%s\n' "$PLAN_SQL" | q -f -)"
unknown="$(printf '%s\n' "$PLAN" | grep '^UNKNOWN|' | cut -d'|' -f2 | tr '\n' ' ' || true)"
[ -z "$unknown" ] || die "Not a table of schema $SCHEMA: $unknown"

count() { q -c "SELECT count(*) FROM \"$SCHEMA\".\"$1\""; }

step "Plan for database $DBNAME (as $DBUSER), schema $SCHEMA"
keep_tables=(); empty_tables=(); declare -A before
total_rows=0
printf '\n  KEEP\n'
while IFS='|' read -r action table reason; do
  [ "$action" = "KEEP" ] || continue
  n="$(count "$table")"; before[$table]="$n"; keep_tables+=("$table")
  printf '    %-40s %10s rows   %s\n' "$table" "$n" "$reason"
done <<< "$PLAN"
printf '\n  EMPTY\n'
while IFS='|' read -r action table reason; do
  [ "$action" = "EMPTY" ] || continue
  n="$(count "$table")"; empty_tables+=("$table"); total_rows=$((total_rows + n))
  printf '    %-40s %10s rows   %s\n' "$table" "$n" "$reason"
done <<< "$PLAN"
printf '\n  %s table(s) kept, %s emptied, %s row(s) to delete.\n' "${#keep_tables[@]}" "${#empty_tables[@]}" "$total_rows"

for t in $REFERENCE_TABLES; do
  for e in "${empty_tables[@]:-}"; do
    [ "$e" = "$t" ] && warn "$t will be emptied: the application needs its rows (re-seed them, or add it to the keep list)."
  done
done

[ "${#empty_tables[@]}" -gt 0 ] || { printf '\nNothing to empty.\n'; exit 0; }

if [ "$EXECUTE" != "1" ]; then
  printf '\nDry run: nothing was changed. To do it: add --execute --confirm %s\n' "$DBNAME"
  exit 0
fi

# ---- execute -----------------------------------------------------------------
[ "$CONFIRM" = "$DBNAME" ] || die "--confirm must name the database ($DBNAME). Nothing was changed."

if [ "${SKIP_BACKUP:-0}" = "1" ]; then
  warn 'SKIP_BACKUP=1: no backup taken.'
else
  command -v pg_dump >/dev/null || die 'pg_dump is not on PATH (set SKIP_BACKUP=1 only if a backup was just taken). Nothing was changed.'
  mkdir -p "$BACKUP_DIR"
  backup_file="$BACKUP_DIR/pre_cleanup_$(date +%Y%m%d_%H%M%S).dump"
  step "Backup to $backup_file"
  pg_dump "$DATABASE_URL" -Fc -f "$backup_file"
  [ -s "$backup_file" ] || die 'The backup file is empty. Nothing was changed.'
  ok "Backup written ($(du -h "$backup_file" | cut -f1)). Restore with: pg_restore --clean --if-exists -d \"\$DATABASE_URL\" \"$backup_file\""
fi

list=""
for t in "${empty_tables[@]}"; do list="${list:+$list, }\"$SCHEMA\".\"$t\""; done
in_list=""
for t in "${empty_tables[@]}"; do in_list="${in_list:+$in_list,}'$t'"; done

# The TRUNCATE guards of the tables being emptied, and of their partitions.
guard_sql="$(q -c "
  SELECT format('ALTER TABLE %s %s TRIGGER %I;', g.tgrelid::regclass, '@@', g.tgname)
  FROM pg_trigger g
  WHERE NOT g.tgisinternal AND g.tgenabled <> 'D' AND (g.tgtype & 32) <> 0
    AND g.tgrelid IN (
        SELECT c.oid FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
        WHERE n.nspname = '$SCHEMA' AND c.relname IN ($in_list)
        UNION
        SELECT i.inhrelid FROM pg_inherits i JOIN pg_class p ON p.oid = i.inhparent
        JOIN pg_namespace n ON n.oid = p.relnamespace
        WHERE n.nspname = '$SCHEMA' AND p.relname IN ($in_list))
  ORDER BY 1")"

restart=""; [ "$RESTART_IDENTITY" = "1" ] && restart=" RESTART IDENTITY"
step "Emptying ${#empty_tables[@]} table(s) in one transaction"
{
  printf 'BEGIN;\n'
  printf "SET LOCAL lock_timeout = '30s';\n"
  [ -z "$guard_sql" ] || printf '%s\n' "${guard_sql//@@/DISABLE}"
  printf 'TRUNCATE TABLE %s%s;\n' "$list" "$restart"
  [ -z "$guard_sql" ] || printf '%s\n' "${guard_sql//@@/ENABLE}"
  printf 'COMMIT;\n'
} | psql "$DATABASE_URL" -v ON_ERROR_STOP=1 -X -q -f - \
  || die 'The transaction failed and was rolled back: nothing was changed. If it timed out waiting for a lock, stop the CMP server and worker and run again.'
ok 'Committed.'

step 'Verifying'
failed=0
for t in "${empty_tables[@]}"; do
  n="$(count "$t")"
  [ "$n" = "0" ] || { warn "$t holds $n row(s) again: something is writing to it (is the worker stopped?)."; }
done
for t in "${keep_tables[@]}"; do
  n="$(count "$t")"
  if [ "$n" != "${before[$t]}" ]; then printf '  [FAIL] %s had %s row(s), now %s\n' "$t" "${before[$t]}" "$n"; failed=1; fi
done
left="$(q -c "SELECT count(*) FROM pg_trigger g JOIN pg_class c ON c.oid = g.tgrelid JOIN pg_namespace n ON n.oid = c.relnamespace
              WHERE n.nspname = '$SCHEMA' AND NOT g.tgisinternal AND g.tgenabled = 'D' AND (g.tgtype & 32) <> 0")"
[ "$left" = "0" ] || { printf '  [FAIL] %s TRUNCATE guard(s) are disabled\n' "$left"; failed=1; }
[ "$failed" = 0 ] || { printf '\nOne or more checks FAILED.\n' >&2; exit 1; }
ok "Every kept table has the rows it had; ${#empty_tables[@]} table(s) emptied; every TRUNCATE guard is on."
printf '\nDone.\n'
