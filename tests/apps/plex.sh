#!/usr/bin/env bash
# Test: Plex (custom: its own plex.tv login; the compose file has no gateway,
# the Hub adds Portcullis sign-in through its override unless the admin picks
# "App's own login only")
set -euo pipefail
cd "$(dirname "$0")/../.."
source tests/lib.sh
TEST_NAME="plex"
section "Plex"

APP_ID=plex

# Static: the libraries are a records option (contracts §13.19): each
# folder read-only at /data/libraries/<id>, the base a small tmpfs.
LIB=$(yq -r '.settings.options[] | select(.key == "libraries") | [.type, (.record.fields[] | select(.key == "folder") | .target.mount), (.record.fields[] | select(.key == "folder") | .folder.access)] | join("|")' "$(dirname "$(_find_compose "$APP_ID")")/manifest.yaml")
if [ "$LIB" = "records|/data/libraries/{id}|read" ]; then pass "libraries: records, read-only at /data/libraries/{id}"; else fail "libraries: $LIB"; fi
if grep -q '^/data/libraries:' <<< "$(yq -r '.services.plex.tmpfs[]' "$(_find_compose "$APP_ID")")"; then pass "/data/libraries is a tmpfs"; else fail "/data/libraries isn't a tmpfs"; fi
# Runtime: a library mounted the way the Hub's override does (read-only at
# /data/libraries/<id>) is there, and the app can't write to it.
LIBDIR=$(mktemp -d)
echo film > "$LIBDIR/film.txt"
chmod 755 "$LIBDIR"; chmod 644 "$LIBDIR/film.txt"
LIBOVR=$(mktemp)
printf 'services:\n  plex:\n    volumes:\n      - {type: bind, source: %s, target: /data/libraries/libaaaaa, read_only: true, bind: {create_host_path: false}}\n' "$LIBDIR" > "$LIBOVR"
export COMPOSE_OVERRIDE="$LIBOVR"

compose_up "$APP_ID"

LIBC=$(docker ps -qf name=portcullis-plex-1 | head -1)
if [ "$(docker exec "$LIBC" cat /data/libraries/libaaaaa/film.txt 2> /dev/null)" = film ]; then pass "the library is mounted at /data/libraries/libaaaaa"; else fail "library not mounted"; fi
if docker exec "$LIBC" sh -c 'echo x > /data/libraries/libaaaaa/new.txt' 2> /dev/null; then fail "the library took a write"; else pass "the library is read-only in the app"; fi

IP=$(app_container_ip "$APP_ID")
wait_for_url "http://${IP}:32400/web/index.html" 60 "$APP_ID"

# Web UI should be accessible without auth
HTTP_CODE=$(curl -sf -o /dev/null -w "%{http_code}" "http://${IP}:32400/web/index.html" 2>/dev/null || echo "000")
if [ "$HTTP_CODE" = "200" ]; then
  pass "/web/index.html → HTTP 200"
else
  fail "/web/index.html → expected HTTP 200, got $HTTP_CODE"
fi

compose_down "$APP_ID"
