#!/bin/sh
# Portcullis: nextcloud-search-indexer (full-text search, profile fts).
# Runs Nextcloud's own indexing commands for the initial and rebuild
# passes; new and changed files are indexed by the fulltextsearch app's
# background job (cron.php in nextcloud-cron, about every 12-15 minutes).
# This script only decides WHEN to call occ:
# - a rebuild is due when setup.sh left portcullis/fts_rebuild=1 (search
#   was off, so file events were missed) or the Elasticsearch index
#   "nextcloud" doesn't exist (a new or wiped volume, a restore: backups
#   skip the index, manifest derived_volumes): occ fulltextsearch:reset;
# - the initial pass runs until it completed once: occ fulltextsearch:index
#   (incremental and resumable: a restart mid-run carries on), then
#   portcullis/fts_initial_done=<UTC>.
# It checks again every 10 minutes (every 30 s while Nextcloud isn't ready). The log is the progress. It never
# blocks Nextcloud's start: Nextcloud serves files whether or not this or
# Elasticsearch runs. The password reaches curl on stdin, never argv.
set -u

: "${NEXTCLOUD_SEARCH_PASSWORD:?}"
occ() { php /var/www/html/occ --no-interaction --no-ansi "$@"; }
appval() { occ config:app:get portcullis "$1" 2>/dev/null || true; }

# sh as PID 1 ignores TERM without a trap: docker stop works while waiting.
trap 'exit 143' TERM INT
nap() { sleep "$1" & wait $!; }

ready() {
  status=$(occ status --output=json 2>/dev/null || true)
  echo "$status" | grep -q '"installed":true' && echo "$status" | grep -q '"maintenance":false' \
    && echo "$status" | grep -q '"needsDbUpgrade":false' || return 1
  for app in fulltextsearch fulltextsearch_elasticsearch files_fulltextsearch; do
    [ "$(occ config:app:get "$app" enabled 2>/dev/null || true)" = yes ] || return 1
  done
}

# index_state: present | missing | unknown (Elasticsearch unreachable or
# the credential refused: never a reason to reset).
index_state() {
  code=$(printf 'user = "nextcloud:%s"\n' "$NEXTCLOUD_SEARCH_PASSWORD" \
    | curl --config - -s -o /dev/null -w '%{http_code}' -I http://nextcloud-search:9200/nextcloud 2>/dev/null || true)
  case "$code" in
    200) echo present ;;
    404) echo missing ;;
    *) echo unknown ;;
  esac
}

# reset_index: occ fulltextsearch:reset empties the index and the
# framework's record of what was indexed (so the next pass indexes every
# file again). It asks twice (y/N, then the action typed out) and answers
# "aborted." with exit 0 under --no-interaction, so the answers go on its
# stdin and its "done." is required.
reset_index() {
  _out=$(printf 'y\nreset ALL ALL\n' | php /var/www/html/occ --no-ansi fulltextsearch:reset 2>&1) || { printf '%s\n' "$_out" >&2; return 1; }
  printf '%s\n' "$_out" | grep -qx 'done.' || { printf '%s\n' "$_out" >&2; return 1; }
  echo "portcullis: search index reset"
}

while :; do
  # Not ready yet (installing, upgrading, the apps not enabled yet): look
  # again in 30 s rather than at the next round.
  if ! ready; then
    nap 30
    continue
  fi
  state=$(index_state)
  if [ "$(appval fts_rebuild)" = 1 ] || [ "$state" = missing ]; then
    echo "portcullis: rebuilding the search index ($( [ "$state" = missing ] && echo 'the index is missing' || echo 'search was off'))"
    if reset_index && occ config:app:delete portcullis fts_initial_done >/dev/null \
        && occ config:app:delete portcullis fts_rebuild >/dev/null; then
      state=present
    else
      echo "portcullis: occ fulltextsearch:reset failed; retrying in 10 minutes" >&2
    fi
  fi
  if [ "$state" = present ] && [ -z "$(appval fts_initial_done)" ]; then
    echo "portcullis: indexing every account's files (the first pass can take hours; progress below)"
    if occ fulltextsearch:index --no-readline; then
      occ config:app:set portcullis fts_initial_done --value="$(date -u +%Y-%m-%dT%H:%M:%SZ)" >/dev/null
      echo "portcullis: initial indexing complete; new and changed files are indexed by the background job"
    else
      echo "portcullis: occ fulltextsearch:index stopped (another run holds the lock, or an error above); retrying in 10 minutes" >&2
    fi
  elif [ "$state" = unknown ]; then
    echo "portcullis: Elasticsearch (nextcloud-search) not reachable; retrying in 10 minutes" >&2
  fi
  nap 600
done
