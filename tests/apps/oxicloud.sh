#!/usr/bin/env bash
# Test: OxiCloud (native OIDC only; authorize endpoint group-gated; setup endpoint closed before boot)
set -euo pipefail
cd "$(dirname "$0")/../.."
source tests/lib.sh
TEST_NAME="oxicloud"
section "OxiCloud"

APP_ID=oxicloud
SERVICE=oxicloud

COMPOSE=$(_find_compose "$APP_ID") || { fail "compose.yml not found for $APP_ID"; exit 1; }
MANIFEST="$(dirname "$COMPOSE")/manifest.yaml"

# Static: the host router has no forward-auth; the authorize endpoint does
if grep -E '^[[:space:]]*traefik\.http\.routers\.oxicloud\.middlewares:' "$COMPOSE" | grep -q 'portcullis-auth@docker'; then
  fail "host router uses forward-auth (native OIDC: WebDAV/API clients would break)"
else
  pass "host router without forward-auth"
fi
if grep -E '^[[:space:]]*traefik\.http\.routers\.oxicloud-sso\.rule:' "$COMPOSE" | grep -q 'PathPrefix(`/api/auth/oidc/authorize`)' \
  && grep -E '^[[:space:]]*traefik\.http\.routers\.oxicloud-sso\.middlewares:' "$COMPOSE" | grep -q 'portcullis-auth@docker,portcullis-groups@docker'; then
  pass "authorize endpoint behind portcullis-auth + portcullis-groups"
else
  fail "oxicloud-sso router must gate /api/auth/oidc/authorize"
fi

assert_compose_setting "$COMPOSE" OXICLOUD_AUTH_METHODS oidc
assert_compose_setting "$COMPOSE" OXICLOUD_OIDC_ENABLED true
assert_compose_setting "$COMPOSE" OXICLOUD_OIDC_AUTO_LINK_EMAIL_MATCH false
assert_compose_setting "$COMPOSE" OXICLOUD_DISABLE_REGISTRATION true
assert_compose_setting "$COMPOSE" OXICLOUD_NEXTCLOUD_ENABLED false
assert_compose_setting "$COMPOSE" OXICLOUD_OIDC_ADMIN_GROUPS '\$\{PORTCULLIS_ADMIN_GROUP:-admin_oxicloud\}'
assert_compose_setting "$COMPOSE" OXICLOUD_TRUST_PROXY_CIDR '\$\{PORTCULLIS_TRAEFIK_SOURCE:-172\.31\.250\.2/32\}'
if grep -q '^  group_access: true' "$MANIFEST" && grep -q '^  keycloak_access_role: true' "$MANIFEST"; then
  pass "manifest: group_access + keycloak_access_role"
else
  fail "manifest must set group_access: true and keycloak_access_role: true"
fi

compose_up "$APP_ID"
HOST="$PORTCULLIS_HOST_OXICLOUD"

info "Waiting for oxicloud-init..."
if INIT_RC=$(timeout 300 docker wait "portcullis-oxicloud-init-1" 2>/dev/null) && [ "$INIT_RC" = 0 ]; then
  pass "oxicloud-init exited 0"
else
  fail "oxicloud-init did not finish successfully (rc=${INIT_RC:-none})"
fi
docker logs "portcullis-oxicloud-init-1" 2>&1 | tail -3 || true

IP=$(app_container_ip "$APP_ID" "$SERVICE")
wait_for_url "http://${IP}:8086/ready" 240 "$APP_ID" || docker logs "portcullis-${SERVICE}-1" 2>&1 | tail -40

STATUS=$(curl -s "http://${IP}:8086/api/config" 2>/dev/null || echo "{}")
if echo "$STATUS" | grep -q '"initialized":true'; then
  pass "instance initialized before first use: $STATUS"
else
  fail "instance not initialized (setup endpoint open?): $STATUS"
fi

# The first-run setup endpoint refuses (would create a password owner)
CODE=$(curl -s -o /dev/null -w '%{http_code}' -H 'Content-Type: application/json' \
  -d '{"username":"e2e-setup","email":"e2e-setup@x.invalid","password":"e2e-setup-password"}' \
  "http://${IP}:8086/api/setup" 2>/dev/null || echo 000)
if [ "$CODE" = 403 ]; then
  pass "POST /api/setup -> 403"
else
  fail "POST /api/setup -> $CODE (expected 403)"
fi

# No password login, no sign-up
CODE=$(curl -s -o /dev/null -w '%{http_code}' -H 'Content-Type: application/json' \
  -d '{"username":"e2e-setup","password":"e2e-setup-password"}' "http://${IP}:8086/api/auth/login" 2>/dev/null || echo 000)
case "$CODE" in
  401|403|404) pass "POST /api/auth/login -> $CODE (password login off)" ;;
  *) fail "POST /api/auth/login -> $CODE (expected 401/403/404)" ;;
esac
CODE=$(curl -s -o /dev/null -w '%{http_code}' -H 'Content-Type: application/json' \
  -d '{"username":"e2e-reg","email":"e2e-reg@x.invalid","password":"e2e-reg-password"}' "http://${IP}:8086/api/auth/register" 2>/dev/null || echo 000)
case "$CODE" in
  403|404|501|503) pass "POST /api/auth/register -> $CODE (sign-up off)" ;;
  *) fail "POST /api/auth/register -> $CODE (expected a refusal)" ;;
esac
USERS=$(docker exec portcullis-oxicloud-db-1 psql -U oxicloud -d oxicloud -tAc "SELECT count(*) FROM auth.users" 2>&1 || true)
if [ "$USERS" = 0 ]; then
  pass "no account exists before the first SSO login"
else
  fail "unexpected accounts: $USERS"
fi

# Through Traefik, once healthy
for _ in $(seq 1 40); do
  [ "$(docker inspect -f '{{.State.Health.Status}}' "portcullis-${SERVICE}-1" 2>/dev/null)" = healthy ] && break
  sleep 3
done
if [ "$(docker inspect -f '{{.State.Health.Status}}' "portcullis-${SERVICE}-1" 2>/dev/null)" = healthy ]; then
  pass "oxicloud healthy (initialized)"
else
  fail "oxicloud not healthy"
fi
# Traefik adds the router only once it has seen the container healthy (its
# Docker provider: the health event, then its 2 s throttle), a moment after
# `docker inspect` says healthy. With start_interval 2s OxiCloud (already
# initialized by oxicloud-init) is healthy within seconds of starting, so
# retry while Traefik still answers 404 / 502 / nothing (as firefox-sync
# and mealie do).
for _ in $(seq 1 30); do
  out=$(via_traefik "$HOST" /ready)
  case "${out%% *}" in 000|404|502) sleep 1 ;; *) break ;; esac
done
if [ "${out%% *}" = 200 ]; then
  pass "https://$HOST/ready -> 200 via Traefik (ungated)"
else
  fail "via Traefik: $out"
fi
out=$(via_traefik "$HOST" /login)
if echo "${out#* }" | grep -q '/api/auth/oidc/authorize'; then
  pass "/login redirects to the OIDC authorize endpoint"
else
  fail "/login: $out"
fi
# The authorize endpoint goes to Portcullis sign-in (oauth2-proxy), not
# straight to OxiCloud's Keycloak client.
assert_gated_path "$HOST" /api/auth/oidc/authorize
out=$(via_traefik "$HOST" /api/auth/oidc/authorize); loc=${out#* }
if echo "$loc" | grep -q 'client_id=oxicloud'; then
  fail "authorize reached OxiCloud without Portcullis sign-in: $loc"
else
  pass "authorize not answered by OxiCloud without a Portcullis session"
fi
# Back-channel logout: reachable by Keycloak without Portcullis sign-in, and
# it refuses a logout token it can't verify.
out=$(via_traefik "$HOST" /api/auth/oidc/backchannel-logout -X POST -d 'logout_token=e2e.not.a-jwt'); code=${out%% *}
if echo "${out#* }" | grep -q "auth\.$DOMAIN"; then
  fail "back-channel logout is behind forward-auth (Keycloak can't reach it): $out"
elif [ "$code" -ge 400 ] 2>/dev/null && [ "$code" -lt 500 ]; then
  pass "back-channel logout answered by OxiCloud, bad token refused ($code)"
else
  fail "back-channel logout with a bad token: $out"
fi
if grep -q 'backchannel_logout_url: "https://{{HOST_OXICLOUD}}/api/auth/oidc/backchannel-logout"' "$MANIFEST"; then
  pass "manifest: back-channel logout URL on the Keycloak client"
else
  fail "manifest must set keycloak_clients[].backchannel_logout_url"
fi
# Logout (post_logout_redirect_uri) is tested end to end by the sign-in
# e2e: tests.signin.logout in the manifest (tests/e2e/app_signin.py).
out=$(via_traefik "$HOST" /webdav/)
case "${out%% *}" in
  401) pass "WebDAV without credentials -> 401 from OxiCloud (ungated, app passwords)" ;;
  *) fail "WebDAV: $out (expected 401)" ;;
esac


# ── Content search (built in, always on: user ruling 2026-12-07) ──
section "OxiCloud content search"
if grep -q 'OXICLOUD_ENABLE_CONTENT_SEARCH' "$COMPOSE" && ! grep -Eq 'OXICLOUD_ENABLE_CONTENT_SEARCH: "?true"?$' "$COMPOSE"; then
  fail "compose switches content search off"
else
  pass "content search stays on (OxiCloud's default; no setting)"
fi
# No SSO in a shell test: an admin row in OxiCloud's own database and
# tokens signed with the instance's JWT secret (HS256, as OxiCloud mints
# them); alice and bob are created through the admin API, which gives
# each a personal drive. Tokens and the secret never go on argv.
TMPS=$(mktemp -d)
# mint_jwt ID USERNAME ROLE: an access token (the secret from env).
mint_jwt() {
  python3 - "$1" "$2" "$3" <<'PY'
import base64, hashlib, hmac, json, os, sys, time, uuid
b64 = lambda b: base64.urlsafe_b64encode(b).rstrip(b"=").decode()
now = int(time.time())
head = b64(json.dumps({"alg": "HS256", "typ": "JWT"}).encode())
body = b64(json.dumps({"sub": sys.argv[1], "exp": now + 3600, "iat": now, "jti": str(uuid.uuid4()),
                       "username": sys.argv[2], "email": sys.argv[2] + "@example.invalid", "role": sys.argv[3]}).encode())
sig = b64(hmac.new(os.environ["OXICLOUD_JWT_SECRET"].encode(), (head + "." + body).encode(), hashlib.sha256).digest())
print(head + "." + body + "." + sig)
PY
}
# api TOKEN METHOD PATH [JSON]: body in $TMPS/out, HTTP code printed; the
# token reaches curl on stdin, the request body through a file.
api() {
  local data=()
  if [ -n "${4:-}" ]; then printf '%s' "$4" > "$TMPS/body"; data=(--data-binary "@$TMPS/body"); fi
  { printf 'header = "Authorization: Bearer %s"\n' "$1"; } \
    | curl --config - -s -o "$TMPS/out" -w '%{http_code}' -X "$2" -H 'Content-Type: application/json' \
      ${data[@]+"${data[@]}"} "http://${IP}:8086$3" || echo 000
}
ADMIN_ID=$(docker exec portcullis-oxicloud-db-1 psql -U oxicloud -d oxicloud -tAc \
  "INSERT INTO auth.users (username, email, role) VALUES ('ci-search-admin', 'ci-search-admin@example.invalid', 'admin') RETURNING id" 2>&1 | head -1)
ADMIN_TOKEN=$(mint_jwt "$ADMIN_ID" ci-search-admin admin)
declare -A UID_OF TOKEN_OF
for u in alice bob; do
  CODE=$(api "$ADMIN_TOKEN" POST /api/admin/users "{\"username\":\"$u\",\"password\":\"$(openssl rand -hex 16)\",\"email\":\"$u@example.invalid\"}")
  UID_OF[$u]=$(jq -r '.user.id // .id // empty' "$TMPS/out" 2>/dev/null)
  if [ "$CODE" = 201 ] && [ -n "${UID_OF[$u]}" ]; then
    pass "admin API created $u"
  else
    fail "creating $u: HTTP $CODE $(head -c 300 "$TMPS/out")"
  fi
  TOKEN_OF[$u]=$(mint_jwt "${UID_OF[$u]:-00000000-0000-0000-0000-000000000000}" "$u" user)
done
R=$(openssl rand -hex 4)
WORD="numbat$R"
printf 'Travel notes: the %s is a marsupial.\n' "$WORD" > "$TMPS/notes-$R.txt"
CODE=$( { printf 'header = "Authorization: Bearer %s"\n' "${TOKEN_OF[alice]}"; } \
  | curl --config - -s -o "$TMPS/out" -w '%{http_code}' -T "$TMPS/notes-$R.txt" "http://${IP}:8086/webdav/notes-$R.txt" || echo 000)
[[ "$CODE" == 20[14] ]] && pass "alice uploaded notes-$R.txt (WebDAV)" || fail "upload: HTTP $CODE $(head -c 300 "$TMPS/out")"
# search TOKEN TERM [LIMIT]: GET /api/search (the answer in $TMPS/out).
# OxiCloud caches each (person, query) answer for 5 minutes, so every poll
# asks with another page size.
search() { api "$1" GET "/api/search?query=$2&resource_types=file&limit=${3:-50}"; }
found=
for i in $(seq 1 30); do
  CODE=$(search "${TOKEN_OF[alice]}" "$WORD" $((10 + i)))
  if [ "$CODE" = 200 ] && jq -e --arg n "notes-$R.txt" '[.items[] | select(.resource.name == $n and .meta.via == "content")] | length == 1' "$TMPS/out" >/dev/null 2>&1; then
    found=1; break
  fi
  sleep 2
done
if [ -n "$found" ]; then
  pass "alice finds notes-$R.txt by its content (meta.via content, snippet: $(jq -r '.items[0].meta.snippet // "-"' "$TMPS/out" | head -c 80))"
else
  fail "alice doesn't find notes-$R.txt by '$WORD': HTTP $CODE $(head -c 400 "$TMPS/out")"
fi
CODE=$(search "${TOKEN_OF[bob]}" "$WORD")
if [ "$CODE" = 200 ] && [ "$(jq '.items | length' "$TMPS/out")" = 0 ] && [ "$(jq '.total // 0' "$TMPS/out")" = 0 ] \
    && ! grep -q "notes-$R\|$WORD" "$TMPS/out"; then
  pass "bob (no access) finds nothing: no item, total 0, no snippet"
else
  fail "bob's search: HTTP $CODE $(head -c 400 "$TMPS/out")"
fi
rm -rf "$TMPS"

compose_down "$APP_ID"
