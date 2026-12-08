#!/bin/sh
# Portcullis: nextcloud-search-init (full-text search, profile fts). A job
# that runs at every start, after Elasticsearch is healthy, and creates or
# updates Nextcloud's least-privilege account in it:
# - role nextcloud_fts: cluster monitor + manage_ingest_pipelines (the
#   app's "attachment" pipeline), and on the indices nextcloud* only what
#   fulltextsearch_elasticsearch needs (create, map, read, write, delete);
# - user nextcloud with that role, its password re-set from the
#   environment every time (NEXTCLOUD_SEARCH_PASSWORD), so it stays in step.
# Nextcloud never gets the elastic superuser. Credentials and request
# bodies reach curl on stdin (--config -), never on its command line, and
# are never printed. Idempotent; exits non-zero on any failure.
set -eu

: "${ELASTIC_PASSWORD:?}" "${NEXTCLOUD_SEARCH_PASSWORD:?}"
case "$NEXTCLOUD_SEARCH_PASSWORD" in
  *[!A-Za-z0-9]*|"") echo "portcullis: NEXTCLOUD_SEARCH_PASSWORD must be letters and digits" >&2; exit 1 ;;
esac
ES=http://nextcloud-search:9200

# es METHOD PATH [JSON]: one request as elastic; the HTTP code on stdout.
es() {
  {
    printf 'user = "elastic:%s"\n' "$ELASTIC_PASSWORD"
    if [ -n "${3:-}" ]; then
      printf 'header = "Content-Type: application/json"\n'
      # A curl config string: backslashes and double quotes escaped.
      printf 'data = "%s"\n' "$(printf '%s' "$3" | sed 's/\\/\\\\/g; s/"/\\"/g')"
    fi
  } | curl --config - -s -o /dev/null -w '%{http_code}' -X "$1" "$ES$2" || echo 000
}

i=0
until [ "$(es GET '/_cluster/health?wait_for_status=yellow&timeout=10s')" = 200 ]; do
  i=$((i + 1))
  [ "$i" -lt 30 ] || { echo "portcullis: Elasticsearch is not ready (cluster health)" >&2; exit 1; }
  echo "portcullis: waiting for Elasticsearch"
  sleep 5
done

code=$(es PUT /_security/role/nextcloud_fts '{"cluster":["monitor","manage_ingest_pipelines"],"indices":[{"names":["nextcloud*"],"privileges":["create_index","manage","read","write","delete_index","view_index_metadata"]}]}')
[ "$code" = 200 ] || { echo "portcullis: creating the role nextcloud_fts failed (HTTP $code)" >&2; exit 1; }
code=$(es PUT /_security/user/nextcloud "{\"password\":\"$NEXTCLOUD_SEARCH_PASSWORD\",\"roles\":[\"nextcloud_fts\"],\"full_name\":\"Nextcloud full-text search\"}")
[ "$code" = 200 ] || { echo "portcullis: creating the user nextcloud failed (HTTP $code)" >&2; exit 1; }
echo "portcullis: Elasticsearch account nextcloud ready (role nextcloud_fts)"
