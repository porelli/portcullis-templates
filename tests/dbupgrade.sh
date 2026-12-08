#!/usr/bin/env bash
# Database upgrade test (contracts §13.19, design 2026-12-08 §6.2):
#
#   tests/dbupgrade.sh <app> <base-ref>
#
# For a template whose PostgreSQL server moves a major between <base-ref>
# and the working tree: the app at <base-ref> starts (it creates its own
# schema) and gets seeded; it stops; every moved server's data is upgraded
# by the Hub's pinned helper (internal/dbupgrade/catalog.json of the Hub's
# same-named branch, else main) exactly as the Hub runs it (no network,
# the data's uid, every capability dropped, read-only root); then the app
# at the working tree starts on the upgraded data: the server runs the new
# major, the seeded rows and every table's row count are as before, and
# every container is running (jobs exited 0) and healthy. Its volumes are
# removed afterwards: the app's own test then starts fresh.
#
# Runs in Test Apps' harness (core booted; tests/lib.sh's compose_up).
set -euo pipefail
cd "$(dirname "$0")/.."
source tests/lib.sh
APP="$1"
BASE="$2"
# shellcheck disable=SC2034 # read by lib.sh report
TEST_NAME="dbupgrade-$APP"
section "Database upgrade: $APP ($BASE → working tree)"

[[ "$APP" =~ ^[a-z0-9][a-z0-9_-]*$ ]] || { fail "bad app id"; exit 1; }
[[ "$BASE" =~ ^[0-9a-f]{7,40}$|^origin/[A-Za-z0-9._/-]+$ ]] || { fail "bad base ref"; exit 1; }

REPO_TEMPLATES="$TEMPLATES_DIR"
BASE_DIR=$(mktemp -d)
trap 'rm -rf "$BASE_DIR"' EXIT
git archive --format=tar "$BASE" -- "$APP" | tar -x -C "$BASE_DIR"
[ -f "$BASE_DIR/$APP/compose.yml" ] || { fail "$APP has no compose.yml at $BASE"; exit 1; }

# The moved servers: service volume from to (official postgres, data volume).
mapfile -t MOVED < <(python3 - "$BASE_DIR/$APP/compose.yml" "$APP/compose.yml" <<'EOF'
import sys
sys.path.insert(0, "tests")
import db_major_guard as g, validate as v
base = g.servers(open(sys.argv[1]).read())
head = g.servers(open(sys.argv[2]).read())
doc = v.yaml.safe_load(open(sys.argv[2])) or {}
for svc, (major, _img) in sorted(head.items()):
    if svc in base and base[svc][0] != major:
        vol = next(src for src, t in v._mounts(doc["services"][svc].get("volumes")) if v._named_volume(src) and v._clean(t) in (v.PG_DATA_FLAT, v.PG_DATA_VERSIONED))
        print(svc, vol, base[svc][0], major)
EOF
)
if [ "${#MOVED[@]}" -eq 0 ]; then
  info "no PostgreSQL major moves in $APP: nothing to test"
  exit 0
fi

# The Hub's helper pins (the same-named branch, else main).
REF="${HUB_REF:-}"
if [ -z "$REF" ]; then
  REF=main
  BR="${GITHUB_HEAD_REF:-${GITHUB_REF_NAME:-}}"
  if [[ "$BR" =~ ^[A-Za-z0-9._/-]+$ ]] && git ls-remote --exit-code --heads https://github.com/porelli/portcullis-hub.git "refs/heads/$BR" >/dev/null 2>&1; then REF="$BR"; fi
fi
CATALOG=$(curl -fsSL "https://raw.githubusercontent.com/porelli/portcullis-hub/$REF/internal/dbupgrade/catalog.json")

psql_in() { # container user db query
  docker exec "$1" psql -X -q -A -t -v ON_ERROR_STOP=1 -h /var/run/postgresql -U "$2" -d "$3" -c "$4"
}

wait_db() { # container user db
  for _ in $(seq 1 120); do
    if psql_in "$1" "$2" "$3" "select 1" >/dev/null 2>&1; then return 0; fi
    sleep 2
  done
  docker logs --tail 40 "$1" || true
  return 1
}

# Every table's row count and the seeded rows' digest.
digest() { # container user db
  psql_in "$1" "$2" "$3" "select coalesce(string_agg(n, ',' order by n), '') from (
    select schemaname || '.' || relname || '=' || (xpath('/row/c/text()', query_to_xml('select count(*) as c from ' || quote_ident(schemaname) || '.' || quote_ident(relname), false, true, '')))[1]::text n
    from pg_stat_user_tables) s" | tr -d '\n'
  printf '|'
  psql_in "$1" "$2" "$3" "select md5(string_agg(t::text, ',' order by id)) from portcullis_dbupgrade_check t"
}

# up_only <svc…>: only these services of the template TEMPLATES_DIR
# points at (the digests are taken with the app stopped: an app writes its
# own rows — sessions, jobs — whenever it runs).
up_only() {
  local compose_path
  compose_path=$(_find_compose "$APP") || return 1
  _export_manifest_env "$compose_path"
  _export_instance_env "$compose_path"
  COMPOSE_IGNORE_ORPHANS=true docker compose -p portcullis -f "$compose_path" --project-directory "$PROJECT_DIR" \
    --env-file "$PROJECT_DIR/.env" up -d --no-deps "$@" >/dev/null 2>&1
}

# All of the project's containers running (jobs exited 0), none
# unhealthy, within timeout seconds.
wait_app() { # compose timeout
  local deadline=$((SECONDS + $2)) bad
  while [ "$SECONDS" -lt "$deadline" ]; do
    bad=$(docker ps -a --filter label=com.docker.compose.project=portcullis --format '{{.Names}} {{.State}} {{.Status}}' |
      awk '$2 != "running" && !($2 == "exited" && $0 ~ /Exited \(0\)/) {print} $0 ~ /\((unhealthy|health: starting)\)/ {print}')
    if [ -z "$bad" ]; then return 0; fi
    sleep 5
  done
  echo "$bad"
  return 1
}

# ── 1. the base version: started, its schema made by the app, seeded ──
# An app whose start needs the Hub's deliveries (data files, e.g.
# firefox-sync's allowlist) can't start here: then only its database
# servers run (seeded all the same) and its own test, next, starts it.
TEMPLATES_DIR="$BASE_DIR"
APP_STARTS=1
if ! compose_up "$APP" >/dev/null 2>&1; then
  APP_STARTS=0
  info "$APP doesn't start outside the Hub here: its database servers only"
  compose_down "$APP" >/dev/null 2>&1 || true
  for m in "${MOVED[@]}"; do read -r svc _ <<<"$m"; up_only "$svc"; done
fi
declare -A USERS DBS DIGESTS
for m in "${MOVED[@]}"; do
  read -r svc _vol from _to <<<"$m"
  c="portcullis-$svc-1"
  wait_for_container "$c" 120
  u=$(docker exec "$c" printenv POSTGRES_USER || echo postgres)
  d=$(docker exec "$c" printenv POSTGRES_DB || echo "$u")
  USERS[$svc]="$u" DBS[$svc]="$d"
  wait_db "$c" "$u" "$d" || { fail "$svc: PostgreSQL $from didn't answer"; exit 1; }
done
# The app makes its schema (its migrations) at start.
if [ "$APP_STARTS" = 1 ]; then wait_app "$APP" 300 || fail "the base version didn't come up healthy"; fi
for m in "${MOVED[@]}"; do
  read -r svc _vol from _to <<<"$m"
  c="portcullis-$svc-1"
  psql_in "$c" "${USERS[$svc]}" "${DBS[$svc]}" "create table portcullis_dbupgrade_check (id int primary key, v text); insert into portcullis_dbupgrade_check select g, md5(g::text) from generate_series(1, 2000) g" >/dev/null
  [ "$(psql_in "$c" "${USERS[$svc]}" "${DBS[$svc]}" "show server_version_num" | cut -c1-2)" = "$from" ] && pass "$svc runs PostgreSQL $from at $BASE" || fail "$svc isn't PostgreSQL $from"
done
compose_down "$APP" >/dev/null
# The digests with only the database servers up.
for m in "${MOVED[@]}"; do
  read -r svc _vol _from _to <<<"$m"
  up_only "$svc"
  c="portcullis-$svc-1"
  wait_db "$c" "${USERS[$svc]}" "${DBS[$svc]}" || { fail "$svc didn't come back"; exit 1; }
  DIGESTS[$svc]=$(digest "$c" "${USERS[$svc]}" "${DBS[$svc]}")
done
compose_down "$APP" >/dev/null

# ── 2. the Hub's upgrade job, per moved server ──
for m in "${MOVED[@]}"; do
  read -r svc vol from to <<<"$m"
  helper=$(jq -r --arg k "$from-to-$to" '.postgres[$k] // empty' <<<"$CATALOG")
  [[ "$helper" =~ ^ghcr\.io/porelli/portcullis-pg-upgrade:[0-9]+-to-[0-9]+@sha256:[0-9a-f]{64}$ ]] || { fail "no pinned helper for $from → $to"; exit 1; }
  volume="portcullis_$vol"
  owner=$(docker run --rm --network none --entrypoint stat -v "$volume:/v:ro" "$helper" -c '%u:%g' /v/PG_VERSION)
  [[ "$owner" =~ ^[1-9][0-9]*:[0-9]+$ ]] || { fail "$svc: the data's owner is $owner"; exit 1; }
  job() {
    docker run --rm --network none --user "$owner" --read-only \
      --tmpfs /tmp:rw,nosuid,nodev,noexec,mode=1777,size=512m --tmpfs /var/run/postgresql:rw,nosuid,nodev,noexec,mode=1777,size=16m \
      --cap-drop ALL --security-opt no-new-privileges:true --pids-limit 512 --memory 3g \
      -e PCU_FROM="$from" -e PCU_TO="$to" -e PCU_VOLUME=/var/lib/postgresql -e PCU_AMCHECK=1 \
      -v "$volume:/var/lib/postgresql" "$helper" "$1"
  }
  if out=$(job upgrade 2>&1) && grep -q '^PCU result=ok' <<<"$out"; then
    pass "$svc: PostgreSQL $from → $to ($(sed -n 's/^PCU result=ok method=\([a-z]*\).*/\1/p' <<<"$out"))"
  else
    echo "$out" | tail -40
    fail "$svc: the upgrade job failed"
    exit 1
  fi
  job finalize >/dev/null
done

# ── 3. the working tree's version on the upgraded data ──
TEMPLATES_DIR="$REPO_TEMPLATES"
for m in "${MOVED[@]}"; do
  read -r svc _vol _from to <<<"$m"
  up_only "$svc"
  c="portcullis-$svc-1"
  wait_for_container "$c" 120
  wait_db "$c" "${USERS[$svc]}" "${DBS[$svc]}" || { fail "$svc: PostgreSQL $to didn't start on the upgraded data"; exit 1; }
  [ "$(psql_in "$c" "${USERS[$svc]}" "${DBS[$svc]}" "show server_version_num" | cut -c1-2)" = "$to" ] && pass "$svc runs PostgreSQL $to" || fail "$svc isn't PostgreSQL $to"
  got=$(digest "$c" "${USERS[$svc]}" "${DBS[$svc]}")
  [ "$got" = "${DIGESTS[$svc]}" ] && pass "$svc: every table's rows as before" || { fail "$svc: the data differ"; echo "before ${DIGESTS[$svc]}"; echo "after  $got"; }
done
# Then the whole new version on it.
if [ "$APP_STARTS" = 1 ]; then
  compose_up "$APP" >/dev/null
  if wait_app "$APP" 300; then pass "the new version runs healthy on the upgraded data"; else fail "the new version isn't healthy on the upgraded data"; fi
fi

# Fresh volumes for the app's own test: the project down (with the
# template's env, as compose_down exports it) and its volumes removed.
compose_down "$APP" >/dev/null 2>&1 || true
for key in $(python3 -c 'import sys, yaml; print(" ".join((yaml.safe_load(open(sys.argv[1])) or {}).get("volumes") or {}))' "$APP/compose.yml"); do
  docker volume rm -f "portcullis_$key" >/dev/null 2>&1 || true
done
report
