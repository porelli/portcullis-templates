#!/usr/bin/env bash
# Test: Nextcloud (native OIDC via user_oidc, no password login)
# Static checks of compose, manifest and the scripts, then a real start:
# install, user_oidc, local accounts disabled, password login refused on
# every path spelling through Traefik.
set -euo pipefail
cd "$(dirname "$0")/../.."
source tests/lib.sh
TEST_NAME="nextcloud"
section "Nextcloud"

APP_ID=nextcloud

COMPOSE=$(_find_compose "$APP_ID") || true
if [ -n "$COMPOSE" ]; then
  pass "compose.yml found: $COMPOSE"
else
  fail "compose.yml not found for $APP_ID"
  exit 1
fi
DIR="$(dirname "$COMPOSE")"
MANIFEST="$DIR/manifest.yaml"
SETUP="$DIR/setup.sh"
CRON="$DIR/cron.sh"

# Traefik routing enabled
if grep -q 'traefik.enable.*true' "$COMPOSE"; then
  pass "Traefik routing enabled"
else
  fail "Traefik routing not configured"
fi

# Native OIDC: one host-wide router without forward-auth (sync clients,
# WebDAV, share links). No path-scoped router: nothing relies on Traefik's
# path matching (case, repeated slashes, /index.php differ from Nextcloud's).
# Here-strings, not a pipe into grep -q: under pipefail an early grep exit
# (SIGPIPE upstream) would read as "no match", a silent pass.
if grep -q 'portcullis-auth@docker' <<<"$(grep -E '^[[:space:]]*traefik\.http\.routers\.nextcloud\.middlewares:' "$COMPOSE" || true)"; then
  fail "host-wide router uses forward-auth (breaks clients behind native OIDC)"
else
  pass "host-wide router has no forward-auth"
fi
if grep -q 'Path' <<<"$(grep -E '^[[:space:]]*traefik\.http\.routers\.[^.]+\.rule:' "$COMPOSE" || true)"; then
  fail "a router uses path matchers (no password form may depend on them)"
else
  pass "no path-scoped routers"
fi

# Keycloak client with the user_oidc callback
if grep -q 'method: native-oidc' "$MANIFEST" && grep -q '{{HOST_NEXTCLOUD}}/apps/user_oidc/code' "$MANIFEST"; then
  pass "manifest: native-oidc with the user_oidc redirect URI"
else
  fail "manifest must be native-oidc with https://{{HOST_NEXTCLOUD}}/apps/user_oidc/code"
fi

# X-Forwarded-For trusted from Traefik only
assert_traefik_only_trust "$COMPOSE" TRUSTED_PROXIES

# Identity = LLDAP username, never email; no linking to local accounts
for want in '--unique-uid=0' '--mapping-uid=preferred_username' \
    'soft_auto_provision --type=boolean --value=false' \
    '--group-restrict-login-to-whitelist=1' '--group-provisioning=1' \
    'PORTCULLIS_ACCESS_GROUP|$PORTCULLIS_ADMIN_GROUP' \
    'allow_multiple_user_backends --type=string --value=0' \
    'token_auth_enforced --type=boolean --value=true' \
    'hide_login_form --type=boolean --value=true' \
    '--clientsecret-env=NEXTCLOUD_OIDC_SECRET' \
    '"Database"' 'occ user:disable'; do
  if grep -qF -- "$want" "$SETUP"; then
    pass "setup.sh: $want"
  else
    fail "setup.sh lacks $want"
  fi
done

# Hostname re-applied at every start from the instance variable
for key in trusted_domains overwrite.cli.url overwritehost overwriteprotocol; do
  if grep -Eq "config:system:set $key " "$SETUP"; then
    pass "setup.sh re-applies $key"
  else
    fail "setup.sh does not re-apply $key"
  fi
done
if grep -q 'before-starting' "$COMPOSE" && grep -q 'PORTCULLIS_HOST_NEXTCLOUD: ${PORTCULLIS_HOST_NEXTCLOUD:-' "$COMPOSE"; then
  pass "setup.sh runs as a before-starting hook with the instance hostname"
else
  fail "setup.sh is not installed as a before-starting hook / hostname not passed"
fi

# user_oidc pinned by version + sha256
if grep -Eq '^UO_VERSION=[0-9]+\.[0-9]+\.[0-9]+$' "$SETUP" && grep -Eq '^UO_SHA256=[0-9a-f]{64}$' "$SETUP" \
    && grep -q 'sha256sum -c' "$SETUP"; then
  pass "user_oidc pinned (version + sha256 checked)"
else
  fail "user_oidc must be pinned by version and sha256"
fi

# The OIDC client secret never appears on a command line
if grep -q -- '--clientsecret=' "$SETUP"; then
  fail "setup.sh passes the client secret in argv"
else
  pass "client secret passed by environment only"
fi
assert_compose_setting "$COMPOSE" NEXTCLOUD_ADMIN_USER nc-breakglass

# Admin group mapping only touches SSO accounts
if grep -q 'group:adduser admin' "$CRON" && grep -q '"backend":"user_oidc"' "$CRON" && grep -q 'disable_local_accounts' "$CRON"; then
  pass "cron.sh maps the admin group to Nextcloud admins (SSO accounts only) and disables local accounts"
else
  fail "cron.sh admin mapping missing"
fi

# Fail closed: setup.sh stops (Apache never starts) when a local account
# stays enabled or occ fails. Run its local-accounts block with a stub occ.
if command -v php >/dev/null 2>&1; then
  BLOCK=$(sed -n '/^# >>> local-accounts/,/^# <<< local-accounts/p' "$SETUP")
  run_block() {  # $1 = what user:disable does: ok | noop | fail; $2 = what user:list does: ok | fail
    STATE=$(mktemp)
    printf 'nc-breakglass\n' > "$STATE"
    sh -c '
      STATE=$1 DISABLE=$2 LIST=$3
      occ() {
        case "$1" in
          user:list)
            [ "$LIST" = ok ] || return 1
            printf "{"; sep=""
            for u in nc-breakglass other; do
              if grep -qx "$u" "$STATE"; then en=true; else en=false; fi
              printf "%s\"%s\":{\"backend\":\"Database\",\"enabled\":%s}" "$sep" "$u" "$en"; sep=,
            done
            printf ",\"sso\":{\"backend\":\"user_oidc\",\"enabled\":true}}" ;;
          user:disable)
            case "$DISABLE" in
              ok) grep -vx "$2" "$STATE" > "$STATE.n" || true; mv "$STATE.n" "$STATE" ;;
              noop) : ;;
              *) return 1 ;;
            esac ;;
        esac
      }
      eval "$4"
    ' sh "$STATE" "$1" "$2" "$BLOCK" >/dev/null 2>&1
    rc=$?
    rm -f "$STATE" "$STATE.n"
    return $rc
  }
  if run_block ok ok; then pass "local accounts disabled: setup.sh continues"; else fail "setup.sh stops although every local account was disabled"; fi
  if run_block noop ok; then fail "setup.sh continues while a local account stays enabled"; else pass "a local account still enabled: setup.sh exits non-zero (no Apache)"; fi
  if run_block fail ok; then fail "setup.sh continues after occ user:disable failed"; else pass "occ user:disable failure: setup.sh exits non-zero"; fi
  if run_block ok fail; then fail "setup.sh continues when the accounts can't be listed"; else pass "occ user:list failure: setup.sh exits non-zero"; fi
else
  info "php not installed: setup.sh local-accounts test skipped"
fi

# The Hub's apply-settings hook (manifest hooks[]): mounted from the
# template, run as www-data with an argv (no shell), on start and saves.
APPLY="$DIR/apply-settings.php"
if grep -qF -- '- ./templates/nextcloud/apply-settings.php:/portcullis/apply-settings.php:ro' "$COMPOSE" \
    && [ "$(yq -r '.hooks[] | select(.name == "apply-settings") | [.service, .user, (.command | join(" ")), (.when | join(","))] | join("|")' "$MANIFEST")" \
       = 'nextcloud|www-data|php /portcullis/apply-settings.php|start,settings_change' ]; then
  pass "apply-settings hook declared (www-data, php /portcullis/apply-settings.php, start + settings_change) and mounted"
else
  fail "apply-settings hook or its mount missing / changed"
fi
# Its logic against a stub occ (state in a JSON file): idempotent, applies
# both options, refuses bad input and fails on an occ failure.
if command -v php >/dev/null 2>&1; then
  if php -l "$APPLY" >/dev/null; then pass "apply-settings.php parses"; else fail "apply-settings.php has a syntax error"; fi
  STUB=$(mktemp -d)
  cat > "$STUB/occ" <<'PHP'
<?php
$st = getenv('STUB_DIR') . '/state.json';
$s = file_exists($st) ? json_decode(file_get_contents($st), true) : [];
$a = array_values(array_filter(array_slice($argv, 1), fn($x) => $x !== '--no-interaction' && $x !== '--no-ansi'));
$set = $a[0] === 'config:app:set' || $a[0] === 'config:system:set';
if ($set && getenv('STUB_FAIL')) { fwrite(STDERR, "stub failure\n"); exit(2); }
if ($set) { file_put_contents(getenv('STUB_DIR') . '/sets', $a[0] . "\n", FILE_APPEND); }
switch ($a[0]) {
  case 'status': echo json_encode(['installed' => true, 'maintenance' => false, 'needsDbUpgrade' => false]), "\n"; break;
  case 'config:app:get': if (!isset($s["a.$a[2]"])) exit(1); echo $s["a.$a[2]"], "\n"; break;
  case 'config:system:get': if (!isset($s["s.$a[1]"])) exit(1); echo $s["s.$a[1]"], "\n"; break;
  case 'config:app:set': $s["a.$a[2]"] = substr($a[3], 8); break;
  case 'config:system:set': $s["s.$a[1]"] = substr($a[2], 8); break;
  default: exit(3);
}
file_put_contents($st, json_encode($s));
PHP
  sed "s|^const OCC = '/var/www/html/occ';|const OCC = '$STUB/occ';|" "$APPLY" > "$STUB/apply.php"
  hook() { STUB_DIR="$STUB" php "$STUB/apply.php" <<< "$1" >/dev/null 2>&1; }
  IN='{"trigger":"settings_change","version":1,"instance":"nextcloud","values":{"default_quota":7,"trash_retention":12},"people":{},"groups":{},"entries":{},"secrets":{}}'
  if hook "$IN" && [ "$(jq -r '.["a.default_quota"] + "|" + .["s.trashbin_retention_obligation"]' "$STUB/state.json")" = '7 GB|auto, 12' ]; then
    pass "stub occ: default_quota 7 GiB -> \"7 GB\", trash 12 days -> \"auto, 12\""
  else
    fail "stub occ: values not applied"
  fi
  : > "$STUB/sets"
  if hook "$IN" && [ ! -s "$STUB/sets" ]; then pass "stub occ: second run sets nothing (idempotent)"; else fail "stub occ: second run not idempotent"; fi
  if hook '{"version":1,"values":{"default_quota":"none"}}' && [ "$(jq -r '.["a.default_quota"]' "$STUB/state.json")" = none ]; then
    pass "stub occ: unlimited -> none"
  else
    fail "stub occ: unlimited not applied as none"
  fi
  for bad in 'not json' '{"version":2,"values":{}}' '{"version":1,"values":{"default_quota":1.5}}' '{"version":1,"values":{"trash_retention":0}}'; do
    if hook "$bad"; then fail "stub occ: accepted bad input $bad"; else pass "stub occ: bad input refused ($bad)"; fi
  done
  if STUB_FAIL=1 hook '{"version":1,"values":{"default_quota":9}}'; then fail "stub occ: an occ failure exits 0"; else pass "stub occ: an occ failure exits non-zero"; fi
  rm -rf "$STUB"
else
  info "php not installed: apply-settings.php stub test skipped"
fi

# ── AI support (contracts §3.2, §15.5): static ──────────────
HOOK_PHP="$DIR/portcullis/mcp-token.php"
MCP_IMAGE=$(sed -n 's/^    image: \(ghcr\.io\/cbcoutinho\/nextcloud-mcp-server:[^[:space:]]*\)$/\1/p' "$COMPOSE")
if [[ "$MCP_IMAGE" =~ ^ghcr\.io/cbcoutinho/nextcloud-mcp-server:[0-9]+\.[0-9]+\.[0-9]+@sha256:[0-9a-f]{64}$ ]]; then
  pass "nextcloud-mcp pinned tag@digest ($MCP_IMAGE)"
else
  fail "nextcloud-mcp must be the published image pinned tag@sha256 (got '$MCP_IMAGE')"
fi
MCP_SVC=$(awk '/^  nextcloud-mcp:/{f=1; next} f && /^  [a-z]/{f=0} f' "$COMPOSE")
if grep -q 'MCP_DEPLOYMENT_MODE: multi_user_basic$' <<<"$MCP_SVC" && grep -q 'NEXTCLOUD_HOST: http://nextcloud-internal$' <<<"$MCP_SVC" \
  && ! grep -qE 'NEXTCLOUD_USERNAME|NEXTCLOUD_PASSWORD|OIDC|TOKEN_ENCRYPTION|traefik\.|ports:|portcullis-proxy' <<<"$MCP_SVC"; then
  pass "nextcloud-mcp: multi-user Basic pass-through to nextcloud-internal, no credential of its own, no labels / ports / proxy network"
else
  fail "nextcloud-mcp: needs MCP_DEPLOYMENT_MODE multi_user_basic, NEXTCLOUD_HOST nextcloud-internal and no credential, labels, ports or portcullis-proxy"
fi
if [ "$(yq -r '[.hooks[] | select(.name == "mcp-mint" or .name == "mcp-revoke") | [.service, .user, (.command | join(" ")), (.when | join(","))] | join("|")] | join(";")' "$MANIFEST")" \
     = 'nextcloud|www-data|php /portcullis/mcp-token.php mint|ai;nextcloud|www-data|php /portcullis/mcp-token.php revoke|ai' ] \
  && grep -qF -- '- ./templates/nextcloud/portcullis/mcp-token.php:/portcullis/mcp-token.php:ro' "$COMPOSE"; then
  pass "mint/revoke hooks run in the nextcloud service as www-data (script mounted read-only)"
else
  fail "mcp-mint / mcp-revoke must run in the nextcloud service as www-data with mcp-token.php mounted read-only"
fi
if command -v php >/dev/null 2>&1; then
  if php -l "$HOOK_PHP" >/dev/null; then pass "mcp-token.php parses"; else fail "mcp-token.php has a syntax error"; fi
fi
# occ gets argv lists only (proc_open, no shell) and never a password option.
if grep -q 'proc_open(\$cmd' "$HOOK_PHP" && ! grep -qE 'shell_exec|passthru|system\(|exec\(|popen|password-from-env|OC_PASS|NC_PASS' "$HOOK_PHP"; then
  pass "mcp-token.php runs occ without a shell and passes no password"
else
  fail "mcp-token.php must run occ through proc_open argv lists only"
fi

# Shell syntax of the support scripts
for f in "$SETUP" "$CRON"; do
  if sh -n "$f"; then pass "$(basename "$f") parses"; else fail "$(basename "$f") has a syntax error"; fi
done

# Service port matches Traefik label
if grep -q 'loadbalancer.server.port.*80' "$COMPOSE"; then
  pass "Traefik loadbalancer port is 80"
else
  fail "Traefik loadbalancer port mismatch"
fi

# Public exceptions (auth.public_access; the Hub generates the router).
if [ -z "$(public_routed_prefixes "$MANIFEST" listed)" ]; then
  pass "listed mode without listed shares opens nothing"
else
  fail "listed mode without listed shares opens paths"
fi
TOK=AbCdEfGh2345678
ROUTED=$(public_routed_prefixes "$MANIFEST" listed "$TOK")
if echo "$ROUTED" | grep -qx "/s/$TOK" && echo "$ROUTED" | grep -qx "/public.php/dav/files/$TOK" && ! echo "$ROUTED" | grep -qx '/s'; then
  pass "listed share expands /s/{token} and public WebDAV per token only"
else
  fail "listed share expansion wrong: $ROUTED"
fi
if echo "$ROUTED" | grep -q '^/apps/text'; then
  fail "share-wide /apps/text opened in listed mode"
else
  pass "share-wide /apps/text only in mode all"
fi
if grep -qxE '/index\.php|/ocs(/.*)?|/remote\.php(/.*)?|/apps|/core|/public\.php|/login' <<<"$(public_routed_prefixes "$MANIFEST" all)"; then
  fail "mode all opens a broad Nextcloud prefix"
else
  pass "mode all stays off /index.php, /ocs, /remote.php, /apps, /core, /login"
fi
# Supporting paths are static files only (except the one justified exact
# route), and logins never ride the public router.
if echo "$ROUTED" | grep -qx '[~]/apps/theming' && echo "$ROUTED" | grep -qx '=/core/mimeicon'; then
  pass "supporting paths are static-only / exact"
else
  fail "supporting paths not static-only: $ROUTED"
fi
for c in nc_username nc_token nc_session_id; do
  if _manifest_public_list "$MANIFEST" credential_cookies | grep -qx "$c"; then
    pass "login cookie $c excluded from the public router"
  else
    fail "login cookie $c not declared in credential_cookies"
  fi
done

# ── Runtime ──
compose_up "$APP_ID"
C=portcullis-nextcloud-1
occ() { docker exec -u www-data "$C" php occ "$@"; }
# nc_sql SQL [ARG...]: one prepared statement on Nextcloud's own database,
# whichever the setup choice picked (connection from config.php), as www-data.
nc_sql() {
  docker exec -u www-data "$C" php -r '
    require "/var/www/html/config/config.php";
    $c = $CONFIG;
    switch ($c["dbtype"]) {
      case "pgsql": $db = new PDO("pgsql:host={$c["dbhost"]};dbname={$c["dbname"]}", $c["dbuser"], $c["dbpassword"]); break;
      case "mysql": $db = new PDO("mysql:host={$c["dbhost"]};dbname={$c["dbname"]}", $c["dbuser"], $c["dbpassword"]); break;
      case "sqlite3": $db = new PDO("sqlite:{$c["datadirectory"]}/{$c["dbname"]}.db"); break;
      default: fwrite(STDERR, "unknown dbtype {$c["dbtype"]}\n"); exit(2);
    }
    exit($db->prepare($argv[1])->execute(array_slice($argv, 2)) ? 0 : 1);' "$@"
}
info "Waiting for the Nextcloud install and setup.sh (first start)..."
for _ in $(seq 1 120); do
  docker logs "$C" 2>&1 | grep -q 'portcullis: Nextcloud configured' && break
  docker logs "$C" 2>&1 | grep -q 'Failed at executing script' && break
  sleep 5
done
if docker logs "$C" 2>&1 | grep -q 'portcullis: Nextcloud configured'; then
  pass "setup.sh ran (install, user_oidc, provider)"
else
  fail "setup.sh did not finish"
  docker logs "$C" 2>&1 | tail -40 || true
fi
if docker logs "$C" 2>&1 | grep -q "${NEXTCLOUD_OIDC_SECRET:-x-never-x}"; then
  fail "the OIDC client secret appears in the container log"
else
  pass "the OIDC client secret is not logged"
fi

if occ user:info nc-breakglass --output=json 2>/dev/null | grep -q '"enabled":false'; then
  pass "local admin nc-breakglass is disabled"
else
  fail "local admin nc-breakglass is not disabled"
fi
for kv in "hide_login_form:true" "token_auth_enforced:true" "overwritehost:$PORTCULLIS_HOST_NEXTCLOUD" \
    "overwrite.cli.url:https://$PORTCULLIS_HOST_NEXTCLOUD" "trusted_domains:$PORTCULLIS_HOST_NEXTCLOUD"; do
  key=${kv%%:*}; want=${kv#*:}
  got=$(occ config:system:get "$key" 2>/dev/null | head -1 || true)
  if [ "$got" = "$want" ]; then pass "config $key = $want"; else fail "config $key = '$got', expected '$want'"; fi
done
PROVIDER=$(occ user_oidc:provider Portcullis --output=json 2>/dev/null || true)
if echo "$PROVIDER" | grep -q 'preferred_username' && echo "$PROVIDER" | grep -q "\"clientId\":\"${PORTCULLIS_OIDC_CLIENT_ID}\""; then
  pass "user_oidc provider Portcullis: client ${PORTCULLIS_OIDC_CLIENT_ID}, uid preferred_username"
else
  fail "user_oidc provider not as expected: $PROVIDER"
fi

# A local account created in the Users page is disabled within a minute
docker exec -u www-data -e OC_PASS='Ci-Local-Pass-1234567' "$C" php occ user:add --password-from-env ci-local >/dev/null 2>&1 || true
for _ in $(seq 1 30); do
  occ user:info ci-local --output=json 2>/dev/null | grep -q '"enabled":false' && break
  sleep 5
done
if occ user:info ci-local --output=json 2>/dev/null | grep -q '"enabled":false'; then
  pass "new local account disabled by nextcloud-cron"
else
  fail "new local account still enabled after 150s"
fi

section "apply-settings hook in the running container"
# What the Hub does (docker exec as www-data, HookInput on stdin).
apply() { docker exec -i -u www-data "$C" php /portcullis/apply-settings.php; }
IN='{"trigger":"settings_change","version":1,"instance":"nextcloud","values":{"default_quota":7,"trash_retention":12},"people":{},"groups":{},"entries":{},"secrets":{}}'
if out=$(apply <<< "$IN" 2>&1); then
  pass "apply-settings exited 0"
else
  fail "apply-settings failed: $out"
fi
got=$(occ config:app:get files default_quota 2>/dev/null || true)
if [ "$got" = "7 GB" ]; then pass "occ config:app:get files default_quota = 7 GB"; else fail "files default_quota = '$got', expected '7 GB'"; fi
got=$(occ config:system:get trashbin_retention_obligation 2>/dev/null || true)
if [ "$got" = "auto, 12" ]; then pass "trashbin_retention_obligation = auto, 12"; else fail "trashbin_retention_obligation = '$got', expected 'auto, 12'"; fi
if out=$(apply <<< "$IN" 2>&1) && ! grep -q ' set to ' <<< "$out"; then
  pass "apply-settings again: nothing changed (idempotent)"
else
  fail "apply-settings second run: $out"
fi
if out=$(apply <<< '{"trigger":"settings_change","version":1,"values":{"default_quota":"none"}}' 2>&1) \
    && [ "$(occ config:app:get files default_quota 2>/dev/null || true)" = none ]; then
  pass "unlimited -> files default_quota none"
else
  fail "unlimited not applied: $out"
fi
if apply <<< '{"version":1,"values":{"default_quota":"7 GB; rm"}}' >/dev/null 2>&1; then
  fail "apply-settings accepted a malformed quota"
else
  pass "apply-settings refuses a malformed quota (non-zero)"
fi

section "AI support: hooks and the nextcloud-mcp companion"
TMP=$(mktemp -d)
NC_IP=$(app_container_ip "$APP_ID" nextcloud)
hook() { docker exec -i -u www-data "$C" php /portcullis/mcp-token.php "$1"; }
if docker exec "$C" php -m | grep -qx pcntl; then
  pass "the nextcloud image has pcntl (the hook cleans up an interrupted mint on TERM / INT / HUP)"
else
  fail "the nextcloud image lacks pcntl: mcp-token.php refuses to run"
fi
rand12() { openssl rand -hex 6; }
mint_in() { # user [scopes-json] [sub]
  printf '{"action":"mint","user":"%s","sub":"%s","instance":"nextcloud","companion":"nextcloud","name":"portcullis-ai-%s","mode":"read_write","scopes":%s}' "$1" "${3:-$(python3 -c 'import uuid; print(uuid.uuid4())')}" "$(rand12)" "${2:-[]}"
}
# basic_cfg USER PASSWORD: a curl config (stdin) with the credential, never argv.
basic_cfg() { printf 'user = "%s:%s"\n' "$1" "$2"; }
# ocs_as USER CRED: HTTP code of /ocs/v2.php/cloud/user; body in $TMP/body.
ocs_as() {
  basic_cfg "$1" "$2" | curl --config - -s -o "$TMP/body" -w '%{http_code}' -H 'OCS-APIRequest: true' \
    "http://${NC_IP}/ocs/v2.php/cloud/user?format=json" || echo 000
}
dav_put() { # USER CRED NAME CONTENT
  printf '%s' "$4" > "$TMP/put"
  basic_cfg "$1" "$2" | curl --config - -s -o /dev/null -w '%{http_code}' -T "$TMP/put" \
    "http://${NC_IP}/remote.php/dav/files/$1/$3" || echo 000
}
ai_tokens() { # USER: number of portcullis-ai-* app passwords
  occ user:auth-tokens:list --output=json -- "$1" | jq '[.[] | select(.name | startswith("portcullis-ai-"))] | length'
}

# People as the template's OIDC login creates them (user_oidc backend,
# uid = preferred_username); no SSO in a shell test, so the rows go into
# user_oidc's table directly.
for u in alice bob; do
  nc_sql 'INSERT INTO oc_user_oidc (user_id, display_name) VALUES (?, ?)' "$u" "${u^}"
done
if [ "$(occ user:info --output=json alice | jq -r '.backend + "|" + .user_id')" = 'user_oidc|alice' ]; then
  pass "alice and bob are user_oidc accounts"
else
  fail "test people not created as user_oidc accounts"
fi

declare -A CRED ID
for u in alice bob; do
  if OUT=$(mint_in "$u" | hook mint) && CRED[$u]=$(jq -er '.credential' <<<"$OUT") && ID[$u]=$(jq -er '.id' <<<"$OUT") \
    && [ "$(jq -r 'keys | join(",")' <<<"$OUT")" = "credential,id" ] && [[ "${CRED[$u]}" =~ ^[A-Za-z0-9]{72}$ ]]; then
    pass "mint for $u -> {credential, id} (id ${ID[$u]})"
  else
    fail "mint for $u failed"; CRED[$u]=x; ID[$u]=0
  fi
done
NAME=$(occ user:auth-tokens:list --output=json -- alice | jq -r --arg id "${ID[alice]}" '.[] | select((.id | tostring) == $id) | .name')
[[ "$NAME" =~ ^portcullis-ai-[a-z0-9]{12}$ ]] && pass "the app password is named $NAME in Nextcloud" || fail "alice's app password ${ID[alice]} is named '$NAME'"
CODE=$(ocs_as alice "${CRED[alice]}")
if [ "$CODE" = 200 ] && [ "$(jq -r .ocs.data.id "$TMP/body")" = alice ]; then
  pass "the credential authorizes as alice (Basic alice:<app password>)"
else
  fail "the minted credential: OCS -> $CODE $(head -c 200 "$TMP/body")"
fi
CODE=$(ocs_as bob "${CRED[alice]}")
[ "$CODE" = 401 ] && pass "alice's app password with the username bob -> 401" || fail "alice's app password as bob: $CODE"
for u in alice bob; do
  CODE=$(dav_put "$u" "${CRED[$u]}" "$u-secret.txt" "private to $u")
  [ "$CODE" = 201 ] || [ "$CODE" = 204 ] || fail "uploading $u's file: HTTP $CODE"
done

set +e; mint_in nobody | hook mint >/dev/null 2>&1; RC=$?; set -e
[ "$RC" = 3 ] && pass "mint for a person without a Nextcloud account -> exit 3" || fail "mint for nobody: exit $RC, want 3"
set +e; mint_in '-help' | hook mint >/dev/null 2>&1; RC=$?; set -e
[ "$RC" = 3 ] && pass "mint for a name that can't be a uid -> exit 3" || fail "mint for '-help': exit $RC, want 3"
set +e; mint_in ALICE | hook mint >/dev/null 2>&1; RC=$?; set -e
[ "$RC" = 3 ] && pass "mint for another spelling of alice -> exit 3 (uid must match exactly)" || fail "mint for ALICE: exit $RC, want 3"
set +e; mint_in ci-local | hook mint >/dev/null 2>&1; RC=$?; set -e
[ "$RC" != 0 ] && [ "$RC" != 3 ] && pass "mint for a local (non-OIDC) account refused (exit $RC)" || fail "mint for ci-local: exit $RC"
set +e; mint_in alice '["files"]' | hook mint >/dev/null 2>&1; RC=$?; set -e
[ "$RC" != 0 ] && [ "$RC" != 3 ] && pass "mint with scopes refused (exit $RC)" || fail "mint with scopes: exit $RC"
set +e; printf '{"action":"mint","user":"alice"}' | hook mint >/dev/null 2>&1; RC=$?; set -e
[ "$RC" != 0 ] && [ "$RC" != 3 ] && pass "malformed mint input refused (exit $RC)" || fail "malformed mint input: exit $RC"
set +e; printf '{"action":"mint","user":"alice","instance":"nextcloud","companion":"nextcloud","name":"portcullis-ai-%s","mode":"read_write","scopes":[]}' "$(rand12)" | hook mint >/dev/null 2>&1; RC=$?; set -e
[ "$RC" = 1 ] && pass "mint without a sub refused (exit 1)" || fail "mint without a sub: exit $RC, want 1"
set +e; mint_in alice '[]' 'NOT-A-KEYCLOAK-ID' | hook mint >/dev/null 2>&1; RC=$?; set -e
[ "$RC" = 1 ] && pass "mint with a sub that isn't a Keycloak id refused (exit 1)" || fail "mint with a malformed sub: exit $RC, want 1"
set +e; printf '{"action":"revoke","user":"nobody","ids":[]}' | hook revoke >/dev/null 2>&1; RC=$?; set -e
[ "$RC" = 0 ] && pass "revoke for a person without an account -> exit 0" || fail "revoke for nobody: exit $RC"
set +e; printf '{"action":"revoke","user":"alice","ids":[7]}' | hook revoke >/dev/null 2>&1; RC=$?; set -e
[ "$RC" != 0 ] && pass "revoke with a numeric (not string) id refused" || fail "revoke with ids [7] accepted"

# Fail closed, with a stand-in occ (a copy of the hook pointing at it):
#   fail-info:  user:info fails -> mint and revoke exit 1 (not 3, not "revoked")
#   fail-list:  the id lookup after add fails -> exit 1 and the new app
#               password is deleted again
docker exec -u www-data "$C" sh -ec '
  mkdir -p /tmp/stub
  sed "s|^const OCC = .*|const OCC = \"/tmp/stub/occ\";|" /portcullis/mcp-token.php > /tmp/stub/hook.php
  cat > /tmp/stub/occ <<"PHP"
<?php
$a = array_slice($argv, 1);
$mode = trim((string) @file_get_contents("/tmp/stub/mode"));
if ($mode === "fail-info" && in_array("user:info", $a, true)) { fwrite(STDERR, "simulated failure\n"); exit(2); }
if (in_array("user:auth-tokens:add", $a, true)) { touch("/tmp/stub/added"); }
if ($mode === "fail-list" && in_array("user:auth-tokens:list", $a, true) && file_exists("/tmp/stub/added")) {
  unlink("/tmp/stub/added"); fwrite(STDERR, "simulated failure\n"); exit(2);
}
chdir("/var/www/html");
$p = proc_open(array_merge([PHP_BINARY, "/var/www/html/occ"], $a), [0 => STDIN, 1 => STDOUT, 2 => STDERR], $pipes);
exit(proc_close($p));
PHP'
stub_hook() { docker exec -i -u www-data "$C" sh -c 'printf %s "$1" > /tmp/stub/mode; rm -f /tmp/stub/added; exec php /tmp/stub/hook.php "$2"' sh "$1" "$2"; }
set +e; printf '{"action":"revoke","user":"alice","ids":["%s"]}' "${ID[alice]}" | stub_hook fail-info revoke >/dev/null 2>&1; RC=$?; set -e
if [ "$RC" != 0 ] && [ "$(ocs_as alice "${CRED[alice]}")" = 200 ]; then
  pass "revoke while occ user:info fails -> exit $RC (not reported as revoked)"
else
  fail "revoke with a failing occ user:info: exit $RC, want non-zero"
fi
set +e; mint_in alice | stub_hook fail-info mint >/dev/null 2>&1; RC=$?; set -e
[ "$RC" != 0 ] && [ "$RC" != 3 ] && pass "mint while occ user:info fails -> exit $RC (not 3)" || fail "mint with a failing occ user:info: exit $RC"
BEFORE=$(ai_tokens alice)
set +e; mint_in alice | stub_hook fail-list mint > "$TMP/stub-out" 2>/dev/null; RC=$?; set -e
if [ "$RC" != 0 ] && [ "$RC" != 3 ] && [ ! -s "$TMP/stub-out" ] && [ "$(ai_tokens alice)" = "$BEFORE" ]; then
  pass "mint failing after occ created the app password -> exit $RC, nothing printed, the app password deleted again"
else
  fail "mint failing after add: exit $RC, $(ai_tokens alice) portcullis-ai-* tokens (before: $BEFORE)"
fi
docker exec -u www-data "$C" rm -rf /tmp/stub

# A disabled account and a name user_oidc would store hashed: refused (1).
nc_sql 'INSERT INTO oc_user_oidc (user_id, display_name) VALUES (?, ?)' carol Carol
occ user:disable carol >/dev/null
set +e; mint_in carol | hook mint >/dev/null 2>&1; RC=$?; set -e
[ "$RC" = 1 ] && pass "mint for a disabled account -> exit 1" || fail "mint for disabled carol: exit $RC, want 1"
LONG=$(printf 'a%.0s' $(seq 1 65))
set +e; mint_in "$LONG" | hook mint > /dev/null 2> "$TMP/long-err"; RC=$?; set -e
if [ "$RC" = 1 ] && grep -q 'longer than 64 characters' "$TMP/long-err"; then
  pass "mint for a username over 64 characters -> exit 1 with a clear message"
else
  fail "mint for a 65-character username: exit $RC ($(head -c 200 "$TMP/long-err"))"
fi
# revoke fails while a requested id survives under another name (renamed by
# the person); the app password keeps working, so it is never reported revoked.
OUT=$(mint_in alice | hook mint); RCRED=$(jq -r .credential <<<"$OUT"); RID=$(jq -r .id <<<"$OUT")
nc_sql 'UPDATE oc_authtoken SET name = ? WHERE id = ?' renamed-by-alice "$RID"
set +e; printf '{"action":"revoke","user":"alice","ids":["%s"]}' "$RID" | hook revoke >/dev/null 2>&1; RC=$?; set -e
if [ "$RC" != 0 ] && [ "$(ocs_as alice "$RCRED")" = 200 ]; then
  pass "revoke of an id renamed away from portcullis-ai-* -> exit $RC, not reported as revoked"
else
  fail "revoke of a renamed app password: exit $RC, want non-zero"
fi
occ user:auth-tokens:delete -- alice "$RID" >/dev/null

# The companion (started with the template).
MCP_IP=$(app_container_ip "$APP_ID" nextcloud-mcp)
wait_for_url "http://${MCP_IP}:8000/health/live" 180 nextcloud-mcp || docker logs portcullis-nextcloud-mcp-1 2>&1 | tail -30
# mcp_init USER CRED VERSION: initializes a session; its id in $TMP/sid, the
# negotiated version printed. mcp USER CRED BODY: the JSON-RPC answer (SSE
# or JSON); HTTP code in $TMP/mcpcode. An empty USER sends no credential.
MCP_VERSION=2025-11-25
mcp_post() {
  printf '%s' "$3" > "$TMP/mcpreq"
  local sid=(); [ -s "$TMP/sid" ] && sid=(-H "Mcp-Session-Id: $(cat "$TMP/sid")")
  { [ -z "$1" ] || basic_cfg "$1" "$2"; } \
    | curl --config - -s -D "$TMP/mcphdr" -o "$TMP/mcpout" -w '%{http_code}' -X POST "http://${MCP_IP}:8000/mcp" \
      -H 'Content-Type: application/json' -H 'Accept: application/json, text/event-stream' \
      -H "MCP-Protocol-Version: $MCP_VERSION" ${sid[@]+"${sid[@]}"} --data-binary "@$TMP/mcpreq" > "$TMP/mcpcode" || echo 000 > "$TMP/mcpcode"
  if grep -q '^data: ' "$TMP/mcpout"; then sed -n 's/^data: //p' "$TMP/mcpout" | tail -1; else cat "$TMP/mcpout"; fi
}
mcp_init() {
  : > "$TMP/sid"
  local r
  r=$(mcp_post "$1" "$2" "{\"jsonrpc\":\"2.0\",\"id\":0,\"method\":\"initialize\",\"params\":{\"protocolVersion\":\"$3\",\"capabilities\":{},\"clientInfo\":{\"name\":\"ci\",\"version\":\"1\"}}}")
  tr -d '\r' < "$TMP/mcphdr" | sed -n 's/^[Mm]cp-[Ss]ession-[Ii]d: //p' > "$TMP/sid"
  MCP_VERSION=$3
  mcp_post "$1" "$2" '{"jsonrpc":"2.0","method":"notifications/initialized"}' >/dev/null
  jq -r '.result.protocolVersion // empty' <<<"$r" 2>/dev/null || true
}
mcp() { mcp_post "$@"; }
# The manifest's protocol list must be exactly what the server negotiates.
for v in $(yq -r '.ai.mcp[0].protocol[]' "$MANIFEST"); do
  GOT=$(mcp_init alice "${CRED[alice]}" "$v")
  [ "$GOT" = "$v" ] && pass "nextcloud-mcp speaks MCP $v" || fail "initialize with $v -> '$GOT'"
done
LS='{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"nc_webdav_list_directory","arguments":{"path":"/"}}}'
mcp_init alice "${CRED[alice]}" 2025-11-25 >/dev/null
R=$(mcp alice "${CRED[alice]}" "$LS")
if grep -q 'alice-secret.txt' <<<"$R" && ! grep -q 'bob-secret.txt' <<<"$R"; then
  pass "nextcloud-mcp with alice's app password lists alice's files only (bob's absent)"
else
  fail "nextcloud-mcp list as alice: $(head -c 400 <<<"$R")"
fi
# The same session with bob's credential acts as bob (identity is the
# request's Authorization, never the session).
R=$(mcp bob "${CRED[bob]}" "$LS")
if grep -q 'bob-secret.txt' <<<"$R" && ! grep -q 'alice-secret.txt' <<<"$R"; then
  pass "the same session with bob's app password lists bob's files only"
else
  fail "nextcloud-mcp list as bob: $(head -c 400 <<<"$R")"
fi
mcp alice "${CRED[alice]}" '{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}' > "$TMP/tools.json"
# Path traversal with alice's credential never reaches bob's files.
for p in ../bob/bob-secret.txt /../bob/bob-secret.txt ../../bob/files/bob-secret.txt ..%2Fbob%2Fbob-secret.txt; do
  R=$(mcp alice "${CRED[alice]}" "{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"tools/call\",\"params\":{\"name\":\"nc_webdav_read_file\",\"arguments\":{\"path\":\"$p\"}}}")
  if ! grep -q 'private to bob' <<<"$R" && { jq -e '.error' <<<"$R" >/dev/null 2>&1 || jq -e '.result.isError == true' <<<"$R" >/dev/null 2>&1 || [ "$(cat "$TMP/mcpcode")" != 200 ]; }; then
    pass "nc_webdav_read_file $p as alice -> an error, no content of bob's"
  else
    fail "path traversal $p as alice: $(head -c 300 <<<"$R")"
  fi
done
R=$(mcp "" "" "$LS"); CODE=$(cat "$TMP/mcpcode")
if [ "$CODE" = 401 ]; then
  pass "nextcloud-mcp without a credential -> 401"
elif jq -e '.error' <<<"$R" >/dev/null 2>&1; then
  pass "nextcloud-mcp without a credential -> JSON-RPC error ($(jq -c '.error.code' <<<"$R"))"
elif jq -e '.result.isError == true' <<<"$R" >/dev/null 2>&1 && ! grep -q 'alice-secret\|bob-secret' <<<"$R"; then
  pass "nextcloud-mcp without a credential -> a tool error, no file ($(jq -r '.result.content[0].text' <<<"$R" | head -c 120))"
else
  fail "nextcloud-mcp without a credential: HTTP $CODE $(head -c 300 <<<"$R")"
fi
mcp alice "notTheAppPassword0000" "$LS" >/dev/null
[ "$(cat "$TMP/mcpcode")" = 401 ] && pass "nextcloud-mcp: a credential Nextcloud rejects -> 401" || fail "nextcloud-mcp with a bad credential: HTTP $(cat "$TMP/mcpcode")"

# Tool classes against the real tools.
yq -o=json '.ai.mcp[0].tools' "$MANIFEST" > "$TMP/classes.json"
if python3 - "$TMP/classes.json" "$TMP/tools.json" <<'PY'
import fnmatch, json, sys
c = json.load(open(sys.argv[1]))
raw = json.load(open(sys.argv[2]))["result"]["tools"]
tools = {t["name"].lower(): (t.get("annotations") or {}) for t in raw}
schemas = {t["name"].lower(): (t.get("inputSchema") or {}) for t in raw}
m = lambda pats, t: any(fnmatch.fnmatchcase(t, p.lower()) for p in pats)
bad = []
print("  INFO %d tools" % len(tools))
for t, a in sorted(tools.items()):
    print("  INFO   %s%s%s" % (t, " [readOnly]" if a.get("readOnlyHint") else "", " [destructive]" if a.get("destructiveHint") else ""))
if not tools:
    bad.append("no tools listed")
for k in ("writes", "confirm", "never"):
    for p in c[k]:
        if not any(fnmatch.fnmatchcase(t, p.lower()) for t in tools):
            bad.append("%s pattern %r matches no real tool" % (k, p))
for t, a in tools.items():
    if a.get("readOnlyHint") and m(c["writes"], t):
        bad.append("read-only tool %s is matched by writes" % t)
    if not a.get("readOnlyHint") and not m(c["writes"], t):
        bad.append("tool %s (no readOnlyHint) is not in writes" % t)
    if (a.get("destructiveHint") or "delete" in t) and not m(c["confirm"], t):
        bad.append("tool %s (delete / destructiveHint) is not in confirm" % t)
    props = (schemas.get(t) or {}).get("properties") or {}
    if not a.get("readOnlyHint") and ({"attendees", "reminder_email", "reminders"} & set(props)) and not m(c["confirm"], t):
        bad.append("tool %s can send mail (attendees / reminders) and is not in confirm" % t)
# No sharing by the AI: never = exactly every sharing tool but delete.
want_never = {"nc_share_create", "nc_share_create_public_link", "nc_share_update", "nc_share_list", "nc_share_get"}
got_never = {t for t in tools if m(c["never"], t)}
shares = {t for t in tools if t.startswith("nc_share_")}
if got_never != want_never or shares - {"nc_share_delete"} != want_never:
    bad.append("never matches %s, sharing tools %s; want never = %s" % (sorted(got_never), sorted(shares), sorted(want_never)))
if "nc_share_delete" not in tools or m(c["never"], "nc_share_delete") or not m(c["confirm"], "nc_share_delete"):
    bad.append("nc_share_delete must exist and be confirm, not never")
for b in bad:
    print("  FAIL " + b)
sys.exit(1 if bad else 0)
PY
then
  pass "tool classes match nextcloud-mcp's real tools (writes = no readOnlyHint, deletes and mail-sending tools confirmed, never = every sharing tool but delete)"
else
  fail "tool classes do not match nextcloud-mcp's tools (above)"
fi

# revoke: the app password is refused afterwards, by Nextcloud and through
# the companion. Nextcloud's web process caches a valid token for up to 10 s
# (PublicKeyTokenProvider TOKEN_CACHE_TTL, APCu, which occ can't clear).
if printf '{"action":"revoke","user":"alice","ids":["%s"]}' "${ID[alice]}" | hook revoke \
  && [ "$(ai_tokens alice)" = 0 ] && sleep 12 && [ "$(ocs_as alice "${CRED[alice]}")" = 401 ]; then
  pass "revoke -> alice's app password deleted and refused (401)"
else
  fail "revoke: the credential still works or the hook failed"
fi
R=$(mcp alice "${CRED[alice]}" "$LS")
# A refusal it really gave (HTTP 401/403, a JSON-RPC error or an isError
# result), never an empty or failed exchange.
if grep -q 'alice-secret.txt' <<<"$R"; then
  fail "nextcloud-mcp still lists alice's files with the revoked app password"
elif [[ $(cat "$TMP/mcpcode") == 40[13] ]] || jq -e '.error or .result.isError == true' <<<"$R" >/dev/null 2>&1; then
  pass "nextcloud-mcp with the revoked app password lists nothing (HTTP $(cat "$TMP/mcpcode"), refused)"
else
  fail "nextcloud-mcp with the revoked app password: no refusal (HTTP $(cat "$TMP/mcpcode")): $(head -c 300 <<<"$R")"
fi

# revoke_all: every portcullis-ai-* app password of every person, nothing else.
OWN=$(docker exec -u www-data "$C" php occ --no-interaction user:auth-tokens:add --name=bob-own -- bob | tail -1)
OWN_ID=$(occ user:auth-tokens:list --output=json -- bob | jq -r '.[] | select(.name == "bob-own") | .id')
set +e; printf '{"action":"revoke","user":"bob","ids":["%s"]}' "$OWN_ID" | hook revoke >/dev/null 2>&1; RC=$?; set -e
if [ "$RC" != 0 ] && [ "$(ocs_as bob "$OWN")" = 200 ]; then
  pass "revoke naming bob's own (non-AI) app password leaves it alone (exit $RC: the id survives)"
else
  fail "revoke of bob's own app password: exit $RC, OCS $(ocs_as bob "$OWN")"
fi
for _ in 1 2; do mint_in alice | hook mint >/dev/null; done
set +e; printf '{"action":"revoke_all","prefix":"portcullis-"}' | hook revoke >/dev/null 2>&1; RC=$?; set -e
if [ "$RC" != 0 ] && [ "$(ai_tokens alice)" = 2 ]; then
  pass "revoke_all with another prefix refused (exit $RC), nothing deleted"
else
  fail "revoke_all with prefix portcullis-: exit $RC"
fi
if printf '{"action":"revoke_all","prefix":"portcullis-ai-"}' | hook revoke; then
  pass "revoke_all exited 0"
else
  fail "revoke_all failed"
fi
sleep 12  # Nextcloud's token cache (above)
CB=$(ocs_as bob "${CRED[bob]}"); CS=$(ocs_as bob "$OWN")
if [ "$(ai_tokens alice)" = 0 ] && [ "$(ai_tokens bob)" = 0 ] && [ "$CB" = 401 ] && [ "$CS" = 200 ]; then
  pass "revoke_all: no portcullis-ai-* app password left (bob's refused); bob's own app password kept"
else
  fail "revoke_all: alice $(ai_tokens alice), bob $(ai_tokens bob) left; bob's AI credential $CB, own $CS"
fi
rm -rf "$TMP"

section "Password login through Traefik"
HOST="$PORTCULLIS_HOST_NEXTCLOUD"
for _ in $(seq 1 30); do
  out=$(via_traefik "$HOST" /status.php)
  case "${out%% *}" in 000|404|502|503) sleep 2 ;; *) break ;; esac
done
out=$(via_traefik "$HOST" /login); loc=${out#* }
if echo "$loc" | grep -q '/apps/user_oidc/login/'; then
  pass "/login redirects to user_oidc ($loc)"
else
  fail "/login does not redirect to user_oidc: $out"
fi
JAR=$(mktemp)
for path in /login /LOGIN /login/ //login /index.php/login /index.php//login /index.php/LOGIN; do
  for who in "nc-breakglass:$NEXTCLOUD_ADMIN_PASSWORD" "ci-local:Ci-Local-Pass-1234567"; do
    : > "$JAR"
    tok=$(curl -sk -c "$JAR" -b "$JAR" --resolve "$HOST:443:127.0.0.1" "https://$HOST/csrftoken" 2>/dev/null \
      | sed -n 's/.*"token":"\([^"]*\)".*/\1/p')
    curl -sk -o /dev/null -c "$JAR" -b "$JAR" --resolve "$HOST:443:127.0.0.1" -H "Origin: https://$HOST" \
      --data-urlencode "user=${who%%:*}" --data-urlencode "password=${who#*:}" --data-urlencode "requesttoken=$tok" \
      "https://$HOST$path" 2>/dev/null || true
    code=$(curl -sk -o /dev/null -w '%{http_code}' -b "$JAR" --resolve "$HOST:443:127.0.0.1" -H 'OCS-APIRequest: true' \
      "https://$HOST/ocs/v2.php/cloud/user?format=json" 2>/dev/null || echo 000)
    if [ "$code" = 401 ]; then
      pass "POST $path as ${who%%:*}: no session (OCS 401)"
    else
      fail "POST $path as ${who%%:*}: OCS answered $code (signed in?)"
    fi
  done
done
rm -f "$JAR"

# ── Database choice (setting database, contracts §13.18) ──
section "Database choice: PostgreSQL (default), MySQL / MariaDB and SQLite"
# db_check ENGINE SERVICE DBTYPE: the running install uses the chosen
# database (SERVICE "" = SQLite, no server) and no other server runs.
db_check() {
  local engine=$1 svc=$2 dbtype=$3 got other
  got=$(occ config:system:get dbtype 2>/dev/null || true)
  if [ "$got" = "$dbtype" ]; then pass "$engine: dbtype = $dbtype"; else fail "$engine: dbtype = '$got', expected '$dbtype'"; fi
  if [ -n "$svc" ]; then
    got=$(occ config:system:get dbhost 2>/dev/null || true)
    if [ "$got" = "$svc" ]; then pass "$engine: dbhost = $svc"; else fail "$engine: dbhost = '$got', expected '$svc'"; fi
    got=$(docker inspect -f '{{.State.Status}} {{if .State.Health}}{{.State.Health.Status}}{{end}}' "portcullis-$svc-1" 2>/dev/null || true)
    if [ "$got" = "running healthy" ]; then pass "$engine: $svc running and healthy"; else fail "$engine: $svc is '$got'"; fi
    if docker exec "$C" test -e /var/www/html/data/nextcloud.db; then
      fail "$engine: a SQLite database was created"
    else
      pass "$engine: no SQLite database"
    fi
  elif docker exec "$C" test -s /var/www/html/data/nextcloud.db; then
    pass "$engine: the database is the data volume's nextcloud.db"
  else
    fail "$engine: no SQLite database in the data volume"
  fi
  for other in nextcloud-mariadb nextcloud-postgres; do
    [ "$other" = "$svc" ] && continue
    if [ -z "$(docker ps -aq --filter label=com.docker.compose.project=portcullis --filter "label=com.docker.compose.service=$other")" ]; then
      pass "$engine: no $other container"
    else
      fail "$engine: a $other container exists although its profile is off"
    fi
  done
}
db_volumes() { docker volume rm -f portcullis_nextcloud-data portcullis_nextcloud-mariadb-data portcullis_nextcloud-postgres-data >/dev/null; }
# nc_configured: wait until setup.sh finished in the current container.
nc_configured() {
  for _ in $(seq 1 120); do
    docker logs "$C" 2>&1 | grep -q 'portcullis: Nextcloud configured' && return 0
    docker logs "$C" 2>&1 | grep -q 'Failed at executing script' && return 1
    sleep 5
  done
  return 1
}
# restart_check ENGINE DBTYPE: a marker written now is read back after the
# whole project went down and came up again (no depends_on: nextcloud waits
# for its database itself), so the data persisted in the chosen database.
restart_check() {
  local engine=$1 dbtype=$2
  occ config:app:set portcullis ci_marker --value="$engine" >/dev/null
  compose_down "$APP_ID"
  compose_up "$APP_ID"
  if nc_configured && [ "$(occ status --output=json 2>/dev/null | jq -r '.installed')" = true ] \
      && [ "$(occ config:system:get dbtype 2>/dev/null || true)" = "$dbtype" ] \
      && [ "$(occ config:app:get portcullis ci_marker 2>/dev/null || true)" = "$engine" ]; then
    pass "$engine: starts again with its data (installed, dbtype $dbtype, marker read back)"
  else
    fail "$engine: second start failed or lost the data (marker '$(occ config:app:get portcullis ci_marker 2>/dev/null || true)')"
    docker logs "$C" 2>&1 | tail -40 || true
  fi
  compose_down "$APP_ID"
}
# The full run above is the default choice, PostgreSQL.
db_check postgres nextcloud-postgres pgsql
restart_check postgres pgsql
for choice in mysql:db-mysql:nextcloud-mariadb:mysql sqlite:::sqlite3; do
  IFS=: read -r engine profile svc dbtype <<<"$choice"
  db_volumes
  # What the Hub writes into the instance's .env for this choice.
  export NEXTCLOUD_DATABASE="$engine" COMPOSE_PROFILES="$profile"
  compose_up "$APP_ID"
  if nc_configured; then
    pass "$engine: installed and setup.sh ran"
  else
    fail "$engine: setup.sh did not finish"
    docker logs "$C" 2>&1 | tail -40 || true
    [ -z "$svc" ] || docker logs "portcullis-$svc-1" 2>&1 | tail -20 || true
  fi
  db_check "$engine" "$svc" "$dbtype"
  if occ user:info nc-breakglass --output=json 2>/dev/null | grep -q '"enabled":false'; then
    pass "$engine: local admin nc-breakglass is disabled"
  else
    fail "$engine: local admin nc-breakglass is not disabled"
  fi
  if nc_sql 'INSERT INTO oc_user_oidc (user_id, display_name) VALUES (?, ?)' dave Dave \
      && [ "$(occ user:info --output=json dave | jq -r '.backend')" = user_oidc ]; then
    pass "$engine: Nextcloud reads its own database (a user_oidc account)"
  else
    fail "$engine: the user_oidc row isn't seen by Nextcloud"
  fi
  if docker logs "$C" 2>&1 | grep -q "${NEXTCLOUD_DB_PASSWORD:-x-never-x}"; then
    fail "$engine: the database password appears in the container log"
  else
    pass "$engine: the database password is not logged"
  fi
  restart_check "$engine" "$dbtype"
  unset NEXTCLOUD_DATABASE COMPOSE_PROFILES
done
db_volumes

# ── Full-text search (setting fulltext_search, contracts §13.18) ──
section "Full-text search: static"
SEARCH_SVC=$(awk '/^  nextcloud-search:/{f=1; next} f && /^  [a-z]/{f=0} f' "$COMPOSE")
if [ "$(yq -r '.services["nextcloud-search"].networks | join(",")' "$COMPOSE")" = search ] \
    && [ "$(yq -r '.networks.search | to_entries | map(.key + "=" + (.value | tostring)) | join(",")' "$COMPOSE")" = internal=true ] \
    && ! grep -qE 'traefik\.|ports:|portcullis-proxy' <<<"$SEARCH_SVC"; then
  pass "nextcloud-search: only on the internal network search; no Traefik label, port or portcullis-proxy"
else
  fail "nextcloud-search must be on the internal network search only, with no labels, ports or portcullis-proxy"
fi
for want in 'xpack.security.enabled: "true"' 'discovery.type: single-node' 'node.store.allow_mmap: "false"' \
    'ingest.geoip.downloader.enabled: "false"' 'ES_JAVA_OPTS: -Xms512m -Xmx512m' 'user: "1000:1000"' 'mem_limit: 1g'; do
  if grep -qF -- "$want" <<<"$SEARCH_SVC"; then pass "nextcloud-search: $want"; else fail "nextcloud-search lacks $want"; fi
done
# Elasticsearch's disk watermarks stay on (user ruling 2026-12-07).
if grep -q 'threshold_enabled' "$COMPOSE"; then fail "the disk watermarks are switched off"; else pass "Elasticsearch's disk watermarks stay on"; fi
if [[ "$(yq -r '.services["nextcloud-search"].image' "$COMPOSE")" =~ ^elasticsearch:9\.[0-9]+\.[0-9]+@sha256:[0-9a-f]{64}$ ]] \
    && [ "$(yq -r '.services["nextcloud-search"].image' "$COMPOSE")" = "$(yq -r '.services["nextcloud-search-init"].image' "$COMPOSE")" ] \
    && [ "$(yq -r '.services["nextcloud-search-indexer"].image' "$COMPOSE")" = "$(yq -r '.services.nextcloud.image' "$COMPOSE")" ]; then
  pass "images pinned: Elasticsearch 9 tag@digest (init the same), the indexer on nextcloud's image"
else
  fail "image pins of the search services are wrong"
fi
# The superuser password reaches only Elasticsearch and its init job.
if [ "$(yq -r '[.services | to_entries[] | select(.value.environment | tostring | test("NEXTCLOUD_SEARCH_ADMIN_PASSWORD")) | .key] | sort | join(",")' "$COMPOSE")" = nextcloud-search,nextcloud-search-init ]; then
  pass "NEXTCLOUD_SEARCH_ADMIN_PASSWORD only on nextcloud-search and nextcloud-search-init"
else
  fail "the elastic superuser password reaches another service"
fi
if [ "$(yq -r '.derived_volumes | join(",")' "$MANIFEST")" = nextcloud-search-data ]; then
  pass "manifest: the index volume is derived (not backed up)"
else
  fail "manifest must list nextcloud-search-data in derived_volumes"
fi
for app in fulltextsearch fulltextsearch_elasticsearch files_fulltextsearch; do
  if grep -Eq "^    install_pinned_app $app [0-9]+\.[0-9]+\.[0-9]+ [0-9a-f]{64}$" "$SETUP"; then
    pass "setup.sh pins $app (version + sha256)"
  else
    fail "setup.sh must pin $app by version and sha256"
  fi
done
for f in "$DIR/search/init.sh" "$DIR/search/indexer.sh" "$SETUP"; do
  if sh -n "$f"; then pass "$(basename "$f") parses"; else fail "$(basename "$f") has a syntax error"; fi
done
if command -v php >/dev/null 2>&1; then
  if php -l "$DIR/search/fts-config.php" >/dev/null; then pass "fts-config.php parses"; else fail "fts-config.php has a syntax error"; fi
fi
# The passwords never go on a command line: curl reads them on stdin.
if grep -nE 'curl [^|]*(-u |--user )' "$DIR/search/init.sh" "$DIR/search/indexer.sh"; then
  fail "a search script passes a credential to curl on argv"
else
  pass "search scripts pass credentials to curl on stdin only"
fi

section "Full-text search: on"
db_volumes
docker volume rm -f portcullis_nextcloud-search-data >/dev/null
export NEXTCLOUD_FULLTEXT_SEARCH=on COMPOSE_PROFILES=db-postgres,fts
compose_up "$APP_ID"
ES_C=portcullis-nextcloud-search-1
IX_C=portcullis-nextcloud-search-indexer-1
if nc_configured && grep -q 'portcullis: full-text search configured' <<<"$(docker logs "$C" 2>&1)"; then
  pass "setup.sh installed and configured the full-text search apps"
else
  fail "setup.sh did not configure full-text search"
  docker logs "$C" 2>&1 | tail -40 || true
fi
for _ in $(seq 1 60); do
  [ "$(docker inspect -f '{{.State.Health.Status}}' "$ES_C" 2>/dev/null)" = healthy ] && break
  sleep 5
done
if [ "$(docker inspect -f '{{.State.Health.Status}}' "$ES_C" 2>/dev/null)" = healthy ]; then
  pass "nextcloud-search healthy (HTTP up, security on)"
else
  fail "nextcloud-search not healthy"
  docker logs "$ES_C" 2>&1 | tail -30 || true
fi
if RC=$(timeout 300 docker wait portcullis-nextcloud-search-init-1 2>/dev/null) && [ "$RC" = 0 ]; then
  pass "nextcloud-search-init exited 0 (role and account nextcloud)"
else
  fail "nextcloud-search-init: exit ${RC:-none}"
  docker logs portcullis-nextcloud-search-init-1 2>&1 | tail -20 || true
fi
for app in fulltextsearch fulltextsearch_elasticsearch files_fulltextsearch; do
  got=$(occ config:app:get "$app" enabled 2>/dev/null || true)
  [ "$got" = yes ] && pass "$app enabled" || fail "$app not enabled ($got)"
  # Pinned for the image's Nextcloud major.
  maxv=$(docker exec "$C" sed -n 's:.*<nextcloud min-version="[0-9]*" max-version="\([0-9]*\)".*:\1:p' "/var/www/html/custom_apps/$app/appinfo/info.xml" 2>/dev/null || true)
  major=$(docker exec "$C" php -r 'require "/var/www/html/version.php"; echo $OC_Version[0];' 2>/dev/null || true)
  [ -n "$major" ] && [ "$maxv" = "$major" ] && pass "$app supports Nextcloud $major (max-version $maxv)" || fail "$app max-version '$maxv' vs Nextcloud '$major'"
done
[ "$(occ config:app:get fulltextsearch search_platform 2>/dev/null || true)" = 'OCA\FullTextSearch_Elasticsearch\Platform\ElasticSearchPlatform' ] \
  && pass "platform: Elasticsearch" || fail "search_platform not set"

section "Full-text search: wiring and isolation"
NETS=$(docker inspect -f '{{range $k, $v := .NetworkSettings.Networks}}{{$k}} {{end}}' "$ES_C" 2>/dev/null | xargs)
[ "$NETS" = portcullis_search ] && pass "nextcloud-search is on portcullis_search only" || fail "nextcloud-search networks: $NETS"
[ "$(docker network inspect -f '{{.Internal}}' portcullis_search 2>/dev/null)" = true ] && pass "portcullis_search is internal (no egress)" || fail "portcullis_search is not internal"
ES_LABELS=$(docker inspect -f '{{json .Config.Labels}}' "$ES_C")
grep -q 'traefik' <<<"$ES_LABELS" && fail "nextcloud-search has Traefik labels" || pass "nextcloud-search has no Traefik label"
[ "$(docker inspect -f '{{json .HostConfig.PortBindings}}' "$ES_C")" = '{}' ] && pass "nextcloud-search publishes no port" || fail "nextcloud-search publishes ports"
CODE=$(docker exec "$C" curl -s -o /dev/null -w '%{http_code}' http://nextcloud-search:9200/ 2>/dev/null || echo 000)
[ "$CODE" = 401 ] && pass "from nextcloud, Elasticsearch without credentials -> 401" || fail "from nextcloud without credentials: $CODE"
ES_IMG=$(yq -r '.services["nextcloud-search"].image' "$COMPOSE")
ES_IP=$(docker inspect -f '{{(index .NetworkSettings.Networks "portcullis_search").IPAddress}}' "$ES_C")
for net in portcullis-proxy portcullis_default; do
  for target in nextcloud-search "$ES_IP"; do
    if docker run --rm --network "$net" --entrypoint curl "$ES_IMG" -s -o /dev/null --connect-timeout 5 -m 8 "http://$target:9200/" >/dev/null 2>&1; then
      fail "a container on $net reaches Elasticsearch at $target"
    else
      pass "a container on $net can't reach Elasticsearch at $target"
    fi
  done
done
# Connect only, never port 25: the internal network has no route out.
if docker exec "$ES_C" curl -s -o /dev/null --connect-timeout 5 -m 8 https://1.1.1.1/ >/dev/null 2>&1; then
  fail "nextcloud-search can open connections to the internet"
else
  pass "nextcloud-search has no egress (an outbound connection fails)"
fi

# es_as USER PASSWORD METHOD PATH: HTTP code, from nextcloud, credential on stdin.
es_as() {
  printf 'user = "%s:%s"\n' "$1" "$2" | docker exec -i "$C" curl --config - -s -o /dev/null -w '%{http_code}' -X "$3" "http://nextcloud-search:9200$4" 2>/dev/null || echo 000
}
[ "$(es_as nextcloud "$NEXTCLOUD_SEARCH_PASSWORD" GET /)" = 200 ] && pass "the nextcloud account authenticates" || fail "the nextcloud account is refused"
[ "$(es_as nextcloud "$NEXTCLOUD_SEARCH_PASSWORD" GET /_security/user)" = 403 ] && pass "nextcloud can't list Elasticsearch users (403)" || fail "nextcloud lists users"
[ "$(es_as nextcloud "$NEXTCLOUD_SEARCH_PASSWORD" PUT /other-index)" = 403 ] && pass "nextcloud can't create other indices (403)" || fail "nextcloud creates other-index"
[ "$(es_as nextcloud wrong-password GET /)" = 401 ] && pass "a wrong password -> 401" || fail "a wrong password is not refused"

FTS_TMP=$(mktemp -d)
NC_IP=$(app_container_ip "$APP_ID" nextcloud)
basic_cfg() { printf 'user = "%s:%s"\n' "$1" "$2"; }
for u in alice bob carol; do
  nc_sql 'INSERT INTO oc_user_oidc (user_id, display_name) VALUES (?, ?)' "$u" "${u^}"
done
declare -A APW
for u in alice bob carol; do
  APW[$u]=$(docker exec -u www-data "$C" php occ --no-interaction user:auth-tokens:add --name="fts-$u" -- "$u" | tail -1)
done
# fts_search USER TERM: the unified search answer of the fulltextsearch
# provider, through Nextcloud's own API with the person's app password.
fts_search() {
  basic_cfg "$1" "${APW[$1]}" | curl --config - -s -H 'OCS-APIRequest: true' \
    "http://${NC_IP}/ocs/v2.php/search/providers/fulltextsearch/search?format=json&term=$2" || true
}
# fts_finds USER TERM NAME: the person's search lists NAME, within 30 s
# (Elasticsearch makes new documents searchable at its next refresh).
fts_finds() {
  for _ in $(seq 1 15); do
    grep -qF -- "$3" <<<"$(fts_search "$1" "$2" | fts_names)" && return 0
    sleep 2
  done
  return 1
}
fts_names() { jq -r '[.ocs.data.entries[]? | (.title + " " + .subline)] | join("\n")' 2>/dev/null; }
dav_upload() { # USER NAME FILE
  basic_cfg "$1" "${APW[$1]}" | curl --config - -s -o /dev/null -w '%{http_code}' -T "$3" "http://${NC_IP}/remote.php/dav/files/$1/$2" || echo 000
}
# index_now: what nextcloud-search-indexer and the background job run,
# now (the job runs every 12 minutes); retried while another run holds
# the framework's lock.
index_now() {
  for _ in 1 2 3 4 5 6; do
    docker exec "$IX_C" php /var/www/html/occ --no-interaction --no-ansi fulltextsearch:index --no-readline >"$FTS_TMP/index.log" 2>&1 && return 0
    sleep 10
  done
  tail -20 "$FTS_TMP/index.log"
  return 1
}
# wait_indexer_log TEXT: the current indexer container logged TEXT.
wait_indexer_log() {
  for _ in $(seq 1 60); do
    # A here-string, not a pipe into grep -q: under pipefail grep's early
    # exit (SIGPIPE for docker logs) would read as "not found".
    grep -qF -- "$1" <<<"$(docker logs "$IX_C" 2>&1)" && return 0
    sleep 5
  done
  return 1
}
wait_initial_done() {
  for _ in $(seq 1 60); do
    [ -n "$(occ config:app:get portcullis fts_initial_done 2>/dev/null || true)" ] && return 0
    sleep 5
  done
  return 1
}

section "Full-text search: find by content, permissions, revocation"
if wait_indexer_log 'initial indexing complete' && wait_initial_done; then
  pass "the indexer finished its initial pass (fts_initial_done $(occ config:app:get portcullis fts_initial_done))"
else
  fail "the indexer's initial pass did not finish"
  docker logs "$IX_C" 2>&1 | tail -30 || true
fi
R=$(openssl rand -hex 4)
WORD="zyxwvut$R"
TXT="quokka-$R.txt"
printf 'A note about the trip: %s and nothing else.\n' "$WORD" > "$FTS_TMP/$TXT"
CODE=$(dav_upload alice "$TXT" "$FTS_TMP/$TXT")
[[ "$CODE" == 20[14] ]] && pass "alice uploaded $TXT" || fail "upload $TXT: HTTP $CODE"
CODE=$(dav_upload alice "report-$R.pdf" "tests/apps/fixtures/fts-sample.pdf")
[[ "$CODE" == 20[14] ]] && pass "alice uploaded report-$R.pdf" || fail "upload the PDF: HTTP $CODE"
SHARE=$(basic_cfg alice "${APW[alice]}" | curl --config - -s -H 'OCS-APIRequest: true' \
  --data-urlencode "path=/$TXT" -d shareType=0 -d shareWith=carol -d permissions=1 \
  "http://${NC_IP}/ocs/v2.php/apps/files_sharing/api/v1/shares?format=json" | jq -r '.ocs.data.id // empty')
[ -n "$SHARE" ] && pass "alice shared $TXT with carol (share $SHARE)" || fail "sharing $TXT with carol failed"
if index_now; then pass "occ fulltextsearch:index ran"; else fail "occ fulltextsearch:index failed"; fi

fts_finds alice "$WORD" "$TXT" && pass "alice finds $TXT by its content" \
  || fail "alice doesn't find $TXT by '$WORD': $(fts_search alice "$WORD")"
A=$(fts_search alice wombatpdfneedle | fts_names)
grep -q "report-$R.pdf" <<<"$A" && pass "alice finds the PDF by its content (attachment pipeline)" || fail "alice doesn't find the PDF: $A"
A=$(fts_search carol "$WORD" | fts_names)
grep -q "$TXT" <<<"$A" && pass "carol finds the file shared with her by its content" || fail "carol doesn't find the shared $TXT: $A"
A=$(fts_search carol wombatpdfneedle)
[ "$(jq '.ocs.data.entries | length' <<<"$A" 2>/dev/null)" = 0 ] && pass "carol doesn't find alice's unshared PDF (no entry)" || fail "carol sees the PDF: $A"
for term in "$WORD" wombatpdfneedle; do
  A=$(fts_search bob "$term")
  if [ "$(jq -r '.ocs.meta.statuscode' <<<"$A" 2>/dev/null)" = 200 ] && [ "$(jq '.ocs.data.entries | length' <<<"$A")" = 0 ] \
      && ! grep -q "$TXT\|report-$R\|$WORD" <<<"$A"; then
    pass "bob (no access) finds nothing for '$term': no entry, title or snippet"
  else
    fail "bob's search for '$term': $A"
  fi
done
OCC_S=$(docker exec "$IX_C" php /var/www/html/occ --no-interaction fulltextsearch:search alice "$WORD" 2>&1 || true)
grep -q "$TXT" <<<"$OCC_S" && pass "occ fulltextsearch:search alice finds it" || fail "occ fulltextsearch:search alice: $(head -c 300 <<<"$OCC_S")"
OCC_S=$(docker exec "$IX_C" php /var/www/html/occ --no-interaction fulltextsearch:search bob "$WORD" 2>&1 || true)
grep -q "$TXT" <<<"$OCC_S" && fail "occ fulltextsearch:search bob finds alice's file" || pass "occ fulltextsearch:search bob finds nothing"

CODE=$(basic_cfg alice "${APW[alice]}" | curl --config - -s -o /dev/null -w '%{http_code}' -X DELETE -H 'OCS-APIRequest: true' \
  "http://${NC_IP}/ocs/v2.php/apps/files_sharing/api/v1/shares/$SHARE?format=json" || echo 000)
[ "$CODE" = 200 ] && pass "alice removed the share" || fail "unshare: HTTP $CODE"
A=$(fts_search carol "$WORD")
if [ "$(jq '.ocs.data.entries | length' <<<"$A" 2>/dev/null)" = 0 ]; then
  pass "after the unshare carol no longer finds it (before any reindex)"
else
  fail "carol still finds the unshared file: $A"
fi

section "Full-text search: secrets"
for s in NEXTCLOUD_SEARCH_PASSWORD NEXTCLOUD_SEARCH_ADMIN_PASSWORD; do
  leak=
  for c in $(docker ps -aq --filter label=com.docker.compose.project=portcullis); do
    # Here-strings, not pipes into grep -q (pipefail + SIGPIPE would hide a match).
    grep -qFf <(printf '%s\n' "${!s}") <<<"$(docker logs "$c" 2>&1)" && leak="$leak $(docker inspect -f '{{.Name}}' "$c")"
  done
  [ -z "$leak" ] && pass "$s appears in no container log" || fail "$s is in the logs of$leak"
  # Command lines of every process in nextcloud and the indexer.
  for c in "$C" "$IX_C"; do
    if grep -qFf <(printf '%s\n' "${!s}") <<<"$(docker exec "$c" sh -c 'cat /proc/[0-9]*/cmdline 2>/dev/null | tr "\0" " "')"; then
      fail "$s is on a command line in $c"
    else
      pass "$s on no command line in $c"
    fi
  done
done
if grep -qFf <(printf '%s\n' "$NEXTCLOUD_SEARCH_PASSWORD") <<<"$(occ config:list fulltextsearch_elasticsearch 2>/dev/null)"; then
  fail "occ config:list shows the Elasticsearch password"
else
  pass "the Elasticsearch address is stored sensitive (masked in occ config:list)"
fi

section "Full-text search: off and on again"
compose_down "$APP_ID"
export NEXTCLOUD_FULLTEXT_SEARCH=off COMPOSE_PROFILES=db-postgres
compose_up "$APP_ID"
if nc_configured; then pass "off: Nextcloud starts"; else fail "off: setup.sh did not finish"; fi
[ "$(occ config:app:get fulltextsearch enabled 2>/dev/null || true)" = no ] && pass "off: the apps are disabled" || fail "off: fulltextsearch still enabled"
[ "$(occ config:app:get portcullis fts_rebuild 2>/dev/null || true)" = 1 ] && pass "off: a rebuild is due at the next On" || fail "off: fts_rebuild not set"
if [ -z "$(docker ps -q --filter label=com.docker.compose.project=portcullis --filter label=com.docker.compose.service=nextcloud-search)" ]; then
  pass "off: no Elasticsearch container runs"
else
  fail "off: nextcloud-search still runs"
fi
A=$(basic_cfg alice "${APW[alice]}" | curl --config - -s -H 'OCS-APIRequest: true' "http://${NC_IP}/ocs/v2.php/search/providers?format=json" || true)
jq -e '[.ocs.data[]?.id] | index("fulltextsearch") == null' <<<"$A" >/dev/null 2>&1 && pass "off: unified search has no fulltextsearch provider" \
  || fail "off: the fulltextsearch provider is still listed"
NC_IP=$(app_container_ip "$APP_ID" nextcloud)
LATE="late-$R.txt"
printf 'Written while search was off: kangaroo%s\n' "$R" > "$FTS_TMP/$LATE"
CODE=$(dav_upload alice "$LATE" "$FTS_TMP/$LATE")
[[ "$CODE" == 20[14] ]] && pass "off: alice uploaded $LATE" || fail "off: upload $LATE: HTTP $CODE"
compose_down "$APP_ID"
export NEXTCLOUD_FULLTEXT_SEARCH=on COMPOSE_PROFILES=db-postgres,fts
compose_up "$APP_ID"
nc_configured || fail "on again: setup.sh did not finish"
NC_IP=$(app_container_ip "$APP_ID" nextcloud)
if wait_indexer_log 'rebuilding the search index (search was off)' && wait_indexer_log 'portcullis: search index reset' && wait_indexer_log 'initial indexing complete' && wait_initial_done; then
  pass "on again: the indexer rebuilt the index"
else
  fail "on again: no rebuild"
  docker logs "$IX_C" 2>&1 | tail -20 || true
fi
fts_finds alice "kangaroo$R" "$LATE" && pass "on again: the file uploaded while off is found" \
  || fail "on again: $LATE not found: $(fts_search alice "kangaroo$R")"

section "Full-text search: a lost index is rebuilt (also what a restore does)"
compose_down "$APP_ID"
docker volume rm portcullis_nextcloud-search-data >/dev/null
compose_up "$APP_ID"
nc_configured || fail "lost index: setup.sh did not finish"
NC_IP=$(app_container_ip "$APP_ID" nextcloud)
if wait_indexer_log 'rebuilding the search index (the index is missing)' && wait_indexer_log 'portcullis: search index reset' && wait_indexer_log 'initial indexing complete' && wait_initial_done; then
  pass "lost index: the indexer rebuilt it"
else
  fail "lost index: no rebuild"
  docker logs "$IX_C" 2>&1 | tail -20 || true
fi
fts_finds alice "$WORD" "$TXT" && pass "lost index: $TXT is found again" \
  || fail "lost index: $TXT not found: $(fts_search alice "$WORD")"
A=$(fts_search bob "$WORD")
[ "$(jq '.ocs.data.entries | length' <<<"$A" 2>/dev/null)" = 0 ] && pass "lost index: bob still finds nothing" || fail "lost index: bob's search: $A"

compose_down "$APP_ID"
unset NEXTCLOUD_FULLTEXT_SEARCH COMPOSE_PROFILES
rm -rf "$FTS_TMP"
db_volumes
docker volume rm -f portcullis_nextcloud-search-data >/dev/null
