#!/usr/bin/env bash
# shellcheck disable=SC2034 # variables used inside eval'd checks
# Unit tests of portcullis-sync (contract §13.17, §13.20), the Samba
# template's converge script: Home, the shares records, Time Machine shares. Every tool the script calls that
# changes the system or needs Samba is a stub on PATH that records its argv
# (one line per call in $LOG); the file system is a scratch tree the script
# sees through PORTCULLIS_SYNC_ROOT. Runs on Linux and macOS, no root, no
# Docker:
#
#   bash tests/sync/test_portcullis_sync.sh [test_name ...]
set -euo pipefail
cd "$(dirname "$0")/../.."
REPO=$PWD
SCRIPT="$REPO/samba/bin/portcullis-sync"

ORIG_PATH=$PATH
PASS=0
FAIL=0
FAILED=()
TAB=$(printf '\t')

# 32-hex NT hashes (test values, uppercase like the Hub's).
H_ALICE=0123456789ABCDEF0123456789ABCDEF
H_ALICE2=FEDCBA9876543210FEDCBA9876543210
H_BOB=AAAABBBBCCCCDDDDEEEEFFFF00001111
H_CAROL=1111222233334444555566667777AAAA

# ── scratch tree + stubs ─────────────────────────────────────
setup() {
  T=$(mktemp -d "${TMPDIR:-/tmp}/psync.XXXXXX")
  R="$T/root"
  STUBS="$T/stubs"
  LOG="$T/argv.log"
  : > "$LOG"
  mkdir -p "$R/portcullis/data" "$R/portcullis/secrets" "$R/homes" "$R/etc/samba" \
    "$R/run/portcullis" "$R/var/lib/samba/private" "$R/proc/self" "$STUBS"
  : > "$R/proc/self/mountinfo"
  # The image's own accounts (a few) and nothing managed.
  printf 'root:x:0:0:root:/root:/bin/sh\nnobody:x:65534:65534:nobody:/:/sbin/nologin\navahi:x:86:86::/dev/null:/sbin/nologin\n' > "$R/etc/passwd"
  printf 'root:x:0:\nwheel:x:10:root\nusers:x:100:\nnogroup:x:65533:\nnobody:x:65534:\n' > "$R/etc/group"
  : > "$T/owners"     # fake stat: "<path> <uid> <gid> <mode> <dev>"
  : > "$T/smbstatus"  # fake sessions: "<pid> <uid>"
  write_stubs
  export PATH="$STUBS:$ORIG_PATH"
  export PORTCULLIS_SYNC_ROOT="$R" STUB_LOG="$LOG" STUB_T="$T"
  export PORTCULLIS_INSTANCE=smb1
  export PORTCULLIS_LOCAL_NETWORKS='192.168.0.0/16,fd00:1::/64'
  export PORTCULLIS_SMB_PORT=445
  export PORTCULLIS_USERNAME_PATTERN='^[a-z_][a-z0-9_.-]{0,31}$'
  export PORTCULLIS_USERNAME_RESERVED='root bin daemon nobody guest wheel users'
  export MIMIC_MODEL='MacSamba'
  unset STUB_TESTPARM_DROP STUB_TESTPARM_SET STUB_SMBD_RUNNING STUB_SMBSTATUS_FAIL STUB_SMBSTATUS_STICKY STUB_CP_FAIL STUB_PEER 2>/dev/null || true
  SLEEPERS=()
}

teardown() {
  local p
  wait_jobs || true
  for p in ${SLEEPERS[@]+"${SLEEPERS[@]}"}; do kill -KILL "$p" 2>/dev/null || true; done
  rm -rf "$T"
}

stub() {  # stub <name> <body>: records argv, then runs body
  {
    printf '#!/bin/sh\n'
    printf 'printf "%%s" "%s" >> "$STUB_LOG"; for a in "$@"; do printf " %%s" "$a" >> "$STUB_LOG"; done; printf "\\n" >> "$STUB_LOG"\n' "$1"
    printf '%s\n' "$2"
  } > "$STUBS/$1"
  chmod +x "$STUBS/$1"
}

write_stubs() {
  # s6-applyuidgid: drop the id flags, run the command (the uid drop is
  # what production does; here it is only recorded).
  stub s6-applyuidgid 'while [ $# -gt 0 ]; do case "$1" in -u|-g|-G) shift 2 ;; *) break ;; esac; done; exec "$@"'
  stub timeout 'shift; exec "$@"'
  stub flock ':'
  # cp: the real one, or a failure (STUB_CP_FAIL) mid-run.
  REAL_CP=$(env PATH="$ORIG_PATH" sh -c "command -v cp")
  stub cp "[ -z \"\${STUB_CP_FAIL:-}\" ] || exit 1; exec $REAL_CP \"\$@\""
  # chown <uid>:<gid> <path>: what stat then reports for the path.
  stub chown 'o=${1%%:*}; g=${1#*:}; echo "$2 $o $g 700 1" >> "$STUB_T/owners"'
  stub s6-svc ':'
  stub smbcontrol ':'
  # "running" without a pid: the script's fail-closed kill finds nothing real.
  stub pidof '[ -n "${STUB_SMBD_RUNNING:-}" ] && exit 0; exit 1'
  # stat -c '%u %g %a %d' PATH: from the owners table, else the caller.
  stub stat 'p=; for a do p=$a; done; l=$(awk -v p="$p" '"'"'$1 == p { l = $2 " " $3 " " $4 " " $5 } END { print l }'"'"' "$STUB_T/owners"); if [ -n "$l" ]; then echo "$l"; else echo "$(id -u) $(id -g) 700 1"; fi'
  # smbstatus -p -n: the live sessions (like the real one, which drops
  # dead processes); STUB_SMBSTATUS_STICKY lists dead ones too (a session
  # that survived), STUB_SMBSTATUS_FAIL fails.
  stub smbstatus '[ -z "${STUB_SMBSTATUS_FAIL:-}" ] || exit 1; echo; echo "Samba version 4.23.8"; echo "PID     Username     Group        Machine"; echo "-------------------------------------"; while read -r pid uid; do [ -n "$pid" ] || continue; [ -n "${STUB_SMBSTATUS_STICKY:-}" ] || kill -0 "$pid" 2>/dev/null || continue; echo "$pid     $uid        $uid        ${STUB_PEER:-192.168.1.20} (ipv4:${STUB_PEER:-192.168.1.20}:50000)  SMB3_11  AES-128-GCM  partial(AES-128-GMAC)"; done < "$STUB_T/smbstatus"; exit 0'
  # Accounts: the busybox tools, writing the scratch /etc files.
  stub addgroup 'g=; n=; while [ $# -gt 0 ]; do case "$1" in -g) g=$2; shift 2 ;; *) n=$1; shift ;; esac; done; echo "$n:x:$g:" >> "$PORTCULLIS_SYNC_ROOT/etc/group"'
  stub adduser 'u=; n=; while [ $# -gt 0 ]; do case "$1" in -u|-G|-s|-h) [ "$1" = -u ] && u=$2; shift 2 ;; -*) shift ;; *) n=$1; shift ;; esac; done; echo "$n:x:$u:$u::/nonexistent:/bin/false" >> "$PORTCULLIS_SYNC_ROOT/etc/passwd"'
  stub deluser 'f=$PORTCULLIS_SYNC_ROOT/etc/passwd; awk -F: -v n="$1" '"'"'$1 != n'"'"' "$f" > "$f.t" && mv "$f.t" "$f"'
  stub delgroup 'f=$PORTCULLIS_SYNC_ROOT/etc/group; awk -F: -v n="$1" '"'"'$1 != n'"'"' "$f" > "$f.t" && mv "$f.t" "$f"'
  # testparm -s -v [FILE]: a small model of the real one. It prints every
  # parameter of the file with testparm's normalised spellings (mandatory ->
  # required, yes -> Yes, never -> Never), the global defaults the script
  # checks, and a share's parameters only when they differ from the
  # defaults. STUB_TESTPARM_DROP=<param> leaves one out, STUB_TESTPARM_SET
  # ="<section>|<param>|<value>" adds/overrides one (a tampered config).
  cat > "$STUBS/testparm" << 'EOF'
#!/bin/sh
printf "testparm" >> "$STUB_LOG"; for a in "$@"; do printf " %s" "$a" >> "$STUB_LOG"; done; printf "\n" >> "$STUB_LOG"
f="$PORTCULLIS_SYNC_ROOT/etc/samba/smb.conf"
for a in "$@"; do case "$a" in -*) ;; *) f=$a ;; esac; done
[ -f "$f" ] || { echo "Can't load $f" >&2; exit 1; }
echo "Load smb config files from $f" >&2
awk -v drop="${STUB_TESTPARM_DROP:-}" -v set="${STUB_TESTPARM_SET:-}" '
function norm(v,  l) {
  l = tolower(v)
  if (l == "yes") return "Yes"
  if (l == "no") return "No"
  if (l == "mandatory") return "required"
  if (l == "never") return "Never"
  return v
}
function emit(s, k, v) {
  if (k == drop) return
  if (s != "global" && ((k == "guest ok" && v == "No") || (k == "read only" && v == "Yes"))) return
  out[s] = out[s] "\t" k " = " v "\n"
}
BEGIN { split(set, st, "|") }
/^[ \t]*[#;]/ || /^[ \t]*$/ { next }
/^\[/ { s = $0; sub(/^\[/, "", s); sub(/\][ \t]*$/, "", s); if (!(s in seen)) { order[++n] = s; seen[s] = 1 }; next }
{
  line = $0; sub(/^[ \t]+/, "", line)
  i = index(line, "="); if (i == 0) next
  k = substr(line, 1, i - 1); v = substr(line, i + 1)
  sub(/[ \t]+$/, "", k); sub(/^[ \t]+/, "", v); sub(/[ \t]+$/, "", v)
  if (k == "smb ports") k = "server smb transports"   # a synonym (Samba 4.23)
  if (st[1] == s && st[2] == k) next
  emit(s, k, norm(v))
}
END {
  if (st[1] != "") { if (!(st[1] in seen)) order[++n] = st[1]; emit(st[1], st[2], st[3]) }
  print "# Global parameters"
  print "[global]"
  printf "%s", out["global"]
  if (drop != "config backend") print "\tconfig backend = file"
  if (drop != "registry shares") print "\tregistry shares = No"
  print "\tinclude = "
  for (j = 1; j <= n; j++) if (order[j] != "global") { printf "\n[%s]\n%s", order[j], out[order[j]] }
}' "$f"
EOF
  chmod +x "$STUBS/testparm"
}

# ── fixtures ─────────────────────────────────────────────────
people() {  # people <line>...: people.tsv with version + instance first
  { printf 'version\t1\ninstance\t%s\n' "${PORTCULLIS_INSTANCE}"; printf '%s\n' "$@" | sed 's/|/\t/g'; } > "$R/portcullis/data/people.tsv"
}
nt() { printf '%s\n' "$2" > "$R/portcullis/secrets/$1.nt"; }
own() { echo "$1 $2 $3 $4 ${5:-1}" >> "$T/owners"; }      # own <path> <uid> <gid> <mode> [dev]
session() {  # session <uid> [ignore-term]: a live process smbstatus lists for uid
  if [ "${2:-}" = ignore-term ]; then (trap '' TERM; while :; do sleep 1; done) & else sleep 300 & fi
  local p=$!
  disown "$p" 2>/dev/null || true
  SLEEPERS+=("$p")
  mkdir -p "$R/proc/$p"; echo smbd > "$R/proc/$p/comm"
  echo "$p $1" >> "$T/smbstatus"
  LAST_PID=$p
}
alive() { kill -0 "$1" 2>/dev/null; }

run() {  # run [args]: OUT, ERR, RC
  set +e
  "$SCRIPT" "$@" > "$T/out" 2> "$T/err" < /dev/null
  RC=$?
  set -e
  OUT=$(cat "$T/out"); ERR=$(cat "$T/err")
}
run_in() {  # run_in <stdin text> [args]: run with the Hub's HookInput on stdin
  local in=$1; shift
  printf '%s' "$in" > "$T/in"
  set +e
  "$SCRIPT" "$@" > "$T/out" 2> "$T/err" < "$T/in"
  RC=$?
  set -e
  OUT=$(cat "$T/out"); ERR=$(cat "$T/err")
}
# wait_sizes: the background size job has written the cache and is gone
# (its work dir removed), at most 20 s.
wait_sizes() {
  local i
  for i in $(seq 1 200); do
    if [ -s "$R/run/portcullis/state/sizes" ] && ! pgrep -f -- "$SCRIPT --sizes" > /dev/null 2>&1 \
        && ! ls -d "$R/run/portcullis"/work.* > /dev/null 2>&1; then return 0; fi
    sleep 0.1
  done
  return 1
}
# wait_jobs: no size job running and no work dir left, at most 20 s.
wait_jobs() {
  local i
  for i in $(seq 1 200); do
    if ! pgrep -f -- "$SCRIPT --sizes" > /dev/null 2>&1 && ! ls -d "$R/run/portcullis"/work.* > /dev/null 2>&1; then return 0; fi
    sleep 0.1
  done
  return 1
}
report() { sed -n 's/^PORTCULLIS-REPORT //p' "$T/out"; }
# hub_accepts: $T/out passes the Hub's ParseHookReport rules (settings/wire.go):
# exactly one PORTCULLIS-REPORT line of at most 64 KiB, one strict JSON
# document with only the known fields, version 1, at most 500 findings and
# 500 folders, known codes and severities, strings of at most 200 runes
# without control characters.
hub_accepts() {
  python3 - "$T/out" << 'PY'
import json, sys
lines = [l for l in open(sys.argv[1], "rb").read().split(b"\n") if l.startswith(b"PORTCULLIS-REPORT ")]
assert len(lines) == 1, f"{len(lines)} report lines"
assert len(lines[0]) <= 64 * 1024, f"{len(lines[0])} bytes"
d = json.loads(lines[0][len(b"PORTCULLIS-REPORT "):])
assert set(d) <= {"version", "findings", "folders"} and d["version"] == 1, d.keys()
fs, ds = d.get("findings") or [], d.get("folders") or []
assert len(fs) <= 500 and len(ds) <= 500, (len(fs), len(ds))
def s(v):
    assert isinstance(v, str) and len(v) <= 200 and not any(ord(c) < 32 or ord(c) == 127 for c in v), v
for f in fs:
    assert set(f) <= {"code", "severity", "subject", "message", "option", "uid", "former"}, f
    assert f["code"] in ("former_account", "wrong_owner", "name_refused", "owner_unwritable", "record_refused", "share_filter_ineffective"), f
    assert f["severity"] in ("problem", "warning", "info"), f
    s(f["subject"]); s(f["message"]); s(f.get("option", ""))
for x in ds:
    assert set(x) == {"option", "name", "uid", "former", "bytes"}, x
    s(x["option"]); s(x["name"])
    assert isinstance(x["uid"], int) and isinstance(x["former"], bool) and (x["bytes"] is None or isinstance(x["bytes"], int)), x
PY
}
conf() { cat "$R/etc/samba/smb.conf"; }
passdb() { cat "$R/var/lib/samba/private/smbpasswd" 2>/dev/null || true; }

ok() { PASS=$((PASS + 1)); }
no() { FAIL=$((FAIL + 1)); FAILED+=("$CUR: $*"); echo "    FAIL: $*"; }
check() { if eval "$1"; then ok; else no "${2:-$1}"; fi; }
has() { case "$1" in *"$2"*) return 0 ;; esac; return 1; }

# ── tests ────────────────────────────────────────────────────
test_hardened_global() {
  people 'person|alice|uid|20000'
  nt alice "$H_ALICE"
  run --boot
  check '[ "$RC" = 0 ]' "boot exits 0 (rc $RC: $ERR)"
  local l
  for l in 'server min protocol = SMB3' 'server smb encrypt = required' 'server signing = mandatory' \
      'ntlm auth = ntlmv2-only' 'map to guest = never' 'restrict anonymous = 2' \
      'disable netbios = yes' 'smb ports = 445' 'wide links = no' \
      'hosts allow = 192.168.0.0/16 fd00:1::/64' 'hosts deny = 0.0.0.0/0 ::/0' 'guest ok = no' \
      'follow symlinks = no' 'smb3 unix extensions = no'; do
    check 'conf | sed -n "/^\[global\]/,/^\[/p" | grep -qxF "   $l"' "[global] has '$l'"
  done
  check '! conf | grep -qi "^[[:space:]]*include"' "no include"
  # A testparm that drops one hardened line: exit 4, naming it, and the
  # config already in place is left as it was.
  cp "$R/etc/samba/smb.conf" "$T/before"
  people 'person|alice|uid|20000' 'person|bob|uid|20001'
  nt bob "$H_BOB"
  STUB_TESTPARM_DROP='server smb encrypt' run
  check '[ "$RC" = 4 ]' "dropped server smb encrypt: exit 4 (rc $RC)"
  check 'has "$ERR" "server smb encrypt"' "the error names the parameter: $ERR"
  check 'cmp -s "$R/etc/samba/smb.conf" "$T/before"' "smb.conf unchanged after a refused verification"
  check '! has "$OUT" PORTCULLIS-REPORT' "no report on failure"
  # A weakened value (hosts allow opened up) is refused too.
  STUB_TESTPARM_SET='global|hosts allow|0.0.0.0/0' run
  check '[ "$RC" = 4 ]' "weakened hosts allow: exit 4 (rc $RC)"
  # include / registry config in the effective configuration: exit 4.
  STUB_TESTPARM_SET='global|include|/tmp/evil.conf' run
  check '[ "$RC" = 4 ] && has "$ERR" include' "an include: exit 4 (rc $RC: $ERR)"
  STUB_TESTPARM_SET='global|config backend|registry' run
  check '[ "$RC" = 4 ]' "config backend registry: exit 4 (rc $RC)"
  # follow symlinks / smb3 unix extensions are pinned too.
  STUB_TESTPARM_SET='global|follow symlinks|Yes' run
  check '[ "$RC" = 4 ] && has "$ERR" "follow symlinks"' "follow symlinks = Yes: exit 4 (rc $RC: $ERR)"
  STUB_TESTPARM_DROP='smb3 unix extensions' run
  check '[ "$RC" = 4 ] && has "$ERR" "smb3 unix extensions"' "smb3 unix extensions missing: exit 4 (rc $RC: $ERR)"
  STUB_TESTPARM_SET='global|config backend|registry' run
  check '[ "$RC" = 4 ]' "config backend registry: exit 4 (rc $RC)"
  # A share that testparm says opens guest access: exit 4.
  STUB_TESTPARM_SET='Home|guest ok|Yes' run
  check '[ "$RC" = 4 ]' "a guest share: exit 4 (rc $RC)"
  # A share testparm sees that we never rendered: exit 4.
  STUB_TESTPARM_SET='printers|path|/tmp' run
  check '[ "$RC" = 4 ]' "an extra share: exit 4 (rc $RC)"
  # At hook time a refused verification stops smbd (fail closed).
  : > "$LOG"
  STUB_SMBD_RUNNING=1 STUB_TESTPARM_DROP='server signing' run
  check '[ "$RC" = 4 ] && grep -q "^s6-svc -d" "$LOG"' "hook-time refusal brings smbd down"
}

test_no_empty_valid_users() {
  people
  run --boot
  check '[ "$RC" = 0 ]' "nobody: exit 0 (rc $RC: $ERR)"
  check '! conf | grep -q "^\[Home\]"' "nobody eligible: no share stanza"
  check '! conf | grep -qE "^ +valid users"' "no valid users line at all"
  check '[ -z "$(passdb)" ]' "nobody: empty passdb"
  check '! grep -q "^adduser" "$LOG"' "nobody: no account added"
  # A person refused by name gets no stanza; the others do.
  people 'person|alice|uid|20000' 'person|Bad.Name|uid|20001' 'person|-rf|uid|20002' 'person|root|uid|20003' \
    'person|../etc|uid|20004'
  nt alice "$H_ALICE"
  run
  check '[ "$RC" = 0 ]' "exit 0 (rc $RC: $ERR)"
  check 'conf | grep -qxF "[Home]"' "alice served"
  check '[ "$(conf | grep -c "^\[")" = 2 ]' "only [global] and [Home]"
  check '! stanza Home | grep -qE "(Bad|root|rf|etc)"' "no refused name in [Home]"
  check 'conf | grep -A3 "^\[Home\]" | grep -qxF "   valid users = alice"' "valid users = alice"
  local r; r=$(report)
  check 'has "$r" "\"code\":\"name_refused\",\"severity\":\"info\",\"subject\":\"Bad.Name\""' "Bad.Name reported name_refused: $r"
  check 'has "$r" "\"subject\":\"root\""' "root (reserved) reported"
  check 'grep -q "portcullis-read $R/portcullis/secrets alice$" "$LOG"' "the hash reader gets the valid names only: $(grep portcullis-read "$LOG")"
  check '! grep -vE "^(testparm|s6-applyuidgid -u 10001 -g 10001 -G 10001 cat) " "$LOG" | grep -qE "(^| |/)(Bad\.Name|-rf|\.\./etc|homes/root)( |$|/)"' "a refused name is never used (as a path or an account)"
}

test_empty_local_networks_refused() {
  people 'person|alice|uid|20000'
  nt alice "$H_ALICE"
  PORTCULLIS_LOCAL_NETWORKS='' run --boot
  check '[ "$RC" = 3 ]' "empty: exit 3 (rc $RC)"
  check 'has "$ERR" "Local networks is empty; file sharing is off"' "message: $ERR"
  check '[ ! -e "$R/etc/samba/smb.conf" ]' "no smb.conf written"
  check '[ -z "$(passdb)" ]' "no passdb written"
  PORTCULLIS_LOCAL_NETWORKS=' , ' run --boot
  check '[ "$RC" = 3 ]' "only separators: exit 3 (rc $RC)"
  PORTCULLIS_LOCAL_NETWORKS='0.0.0.0/0' run --boot
  check '[ "$RC" = 3 ] && [ ! -e "$R/etc/samba/smb.conf" ]' "allow-all /0 refused (rc $RC)"
  PORTCULLIS_LOCAL_NETWORKS='192.168.0.0/16 ,10.0.0.0/8' run --boot
  check '[ "$RC" = 3 ]' "a space inside the list refused (rc $RC)"
  PORTCULLIS_LOCAL_NETWORKS='192.168.0.0/16,ALL' run --boot
  check '[ "$RC" = 3 ]' "a keyword refused (rc $RC)"
}

test_former_account_not_served() {
  people 'person|alice|uid|20000' 'person|bob|uid|20001'
  nt alice "$H_ALICE"; nt bob "$H_BOB"
  mkdir "$R/homes/alice" "$R/homes/bob" "$R/homes/carol"
  own "$R/homes/alice" 20023 20023 700
  own "$R/homes/bob" 20001 20001 700
  own "$R/homes/carol" 20009 20009 700
  run
  check '[ "$RC" = 0 ]' "exit 0 (rc $RC: $ERR)"
  check 'stanza Home | grep -qxF "   valid users = bob"' "alice's former home: [Home] serves bob only"
  local r; r=$(report)
  check 'has "$r" "{\"code\":\"former_account\",\"severity\":\"warning\",\"subject\":\"alice\",\"message\":\"alice'"'"'s home folder belongs to a former account (uid 20023)\",\"option\":\"homes\",\"uid\":20023}"' "former_account finding: $r"
  check 'has "$r" "{\"option\":\"homes\",\"name\":\"alice\",\"uid\":20023,\"former\":true,"' "alice's folder listed former"
  check 'has "$r" "{\"option\":\"homes\",\"name\":\"bob\",\"uid\":20001,\"former\":false,"' "bob's folder listed current"
  check 'has "$r" "{\"option\":\"homes\",\"name\":\"carol\",\"uid\":20009,\"former\":true,"' "a former member's folder listed former"
  check '! grep -q "^chown.*homes/alice" "$LOG"' "alice's folder never chowned"
}

test_folder_checks() {
  people 'person|alice|uid|20000' 'person|bob|uid|20001' 'person|dan|uid|20003' 'person|eve|uid|20004'
  nt alice "$H_ALICE"; nt bob "$H_BOB"; nt dan "$H_CAROL"; nt eve "$H_CAROL"
  mkdir "$R/homes/bob" "$R/homes/dan" "$R/homes/eve"
  own "$R/homes/bob" 20001 100 755
  own "$R/homes/dan" 20003 20003 500
  own "$R/homes/eve" 20004 100 755 7      # its own filesystem
  run
  check '[ "$RC" = 0 ]' "exit 0 (rc $RC: $ERR)"
  check '[ -d "$R/homes/alice" ] && grep -qx "chown 20000:20000 $R/homes/alice" "$LOG"' "missing folder created and chowned uid:uid"
  check 'stanza Home | grep -q "valid users = .*bob"' "wrong owner still served"
  local r; r=$(report)
  check 'has "$r" "\"code\":\"wrong_owner\",\"severity\":\"warning\",\"subject\":\"bob\""' "bob wrong_owner: $r"
  check 'has "$r" "\"code\":\"owner_unwritable\",\"severity\":\"problem\",\"subject\":\"dan\""' "dan owner_unwritable"
  check 'has "$r" "\"subject\":\"eve\",\"message\":\"eve'"'"'s home folder is its own filesystem"' "eve's own filesystem named"
  check '! grep -q "^chown.*homes/\(bob\|dan\|eve\)" "$LOG"' "existing folders never chowned"
  # A chown that fails leaves no root-owned folder behind.
  people 'person|fay|uid|20005'
  nt fay "$H_CAROL"
  stub chown 'exit 1'
  run
  check '[ ! -e "$R/homes/fay" ] && has "$(report)" "\"code\":\"owner_unwritable\",\"severity\":\"problem\",\"subject\":\"fay\""' "failed chown: folder removed, owner_unwritable"
  stub chown 'o=${1%%:*}; g=${1#*:}; echo "$2 $o $g 700 1" >> "$STUB_T/owners"'
  people 'person|alice|uid|20000' 'person|bob|uid|20001' 'person|dan|uid|20003' 'person|eve|uid|20004'
  # A symlink in place of a folder is never served.
  rm -rf "$R/homes/alice"; ln -s /etc "$R/homes/alice"
  run
  check '! stanza Home | grep -q "valid users = .*alice"' "a symlink folder isn't served"
}

test_removed_person_dropped() {
  people 'person|alice|uid|20000' 'person|bob|uid|20001'
  nt alice "$H_ALICE"; nt bob "$H_BOB"
  run --boot
  check '[ "$RC" = 0 ]' "boot (rc $RC: $ERR)"
  check 'grep -q "^alice:x:20000:" "$R/etc/passwd" && grep -q "^bob:x:20001:" "$R/etc/passwd"' "accounts made with the Hub uid"
  check 'grep -q "^adduser -D -H -h /nonexistent -u 20000 -G alice -s /bin/false alice" "$LOG"' "adduser argv"
  check 'grep -q "^addgroup -g 20000 alice" "$LOG"' "addgroup argv"
  check 'passdb | grep -q "^alice:20000:X\{32\}:$H_ALICE:\[U          \]:LCT-"' "alice in passdb"
  session 20000; local pa=$LAST_PID
  session 20001; local pb=$LAST_PID
  session 20001 ignore-term; local pb2=$LAST_PID
  rm "$R/portcullis/secrets/bob.nt"
  : > "$LOG"
  STUB_SMBD_RUNNING=1 run
  check '[ "$RC" = 0 ]' "hook (rc $RC: $ERR)"
  check '! passdb | grep -q "^bob:"' "bob gone from passdb"
  check 'passdb | grep -q "^alice:"' "alice still in passdb"
  check 'grep -qx "deluser bob" "$LOG"' "deluser bob"
  check '! grep -q "^bob:" "$R/etc/passwd"' "bob's Unix account gone"
  check 'stanza Home | grep -qxF "   valid users = alice"' "bob's share gone"
  check 'grep -qx "smbcontrol all reload-config" "$LOG"' "live reload"
  check '! alive "$pb" && ! alive "$pb2"' "bob's sessions ended (TERM, then KILL)"
  check 'alive "$pa"' "alice's session kept"
  check 'grep -q "^smbstatus -p -n" "$LOG"' "sessions from smbstatus -p -n"
  # Accounts are removed before sessions end (a revocation must be quick).
  check '[ "$(grep -n "^deluser bob" "$LOG" | cut -d: -f1)" -lt "$(grep -n "^smbstatus" "$LOG" | head -n 1 | cut -d: -f1)" ]' "deluser before smbstatus"
  # Managed leftovers (uid in the managed range, not in the Hub's file) go too.
  echo 'mallory:x:30000:30000::/:/bin/false' >> "$R/etc/passwd"
  echo 'mallory:x:30000:' >> "$R/etc/group"
  run
  check '! grep -q "^mallory:" "$R/etc/passwd" "$R/etc/group"' "a stray managed account is removed"
  check 'grep -q "^nobody:" "$R/etc/passwd" && grep -q "^nogroup:" "$R/etc/group"' "image accounts kept"
  # Removal from people.tsv (left the population) drops alice too.
  people
  STUB_SMBD_RUNNING=1 run
  check '[ -z "$(passdb)" ] && ! alive "$pa"' "nobody left: empty passdb, alice's session ended"
}

test_session_end_fails_closed() {
  people 'person|alice|uid|20000' 'person|bob|uid|20001'
  nt alice "$H_ALICE"; nt bob "$H_BOB"
  run --boot
  session 20001
  rm "$R/portcullis/secrets/bob.nt"
  : > "$LOG"
  # smbstatus fails while bob's sessions must end: not applied live.
  STUB_SMBD_RUNNING=1 STUB_SMBSTATUS_FAIL=1 run
  check '[ "$RC" != 0 ]' "smbstatus failing: non-zero exit (rc $RC)"
  check 'has "$ERR" "can'"'"'t list the SMB sessions"' "a fixed message: $ERR"
  check 'grep -q "^s6-svc -d" "$LOG"' "smbd brought down"
  check '! has "$OUT" PORTCULLIS-REPORT' "no report"
  check '! grep -qiE "[0-9a-f]{32}" "$T/out" "$T/err"' "no hash printed"
  # A session that survives TERM and KILL: non-zero, named by username.
  session 20000
  nt alice "$H_ALICE2"
  : > "$LOG"
  STUB_SMBD_RUNNING=1 STUB_SMBSTATUS_STICKY=1 run
  check '[ "$RC" != 0 ]' "a surviving session: non-zero exit (rc $RC)"
  check 'has "$ERR" "a session of alice couldn'"'"'t be ended"' "logged by username: $ERR"
  check '! has "$ERR" 20000' "by username only, no uid: $ERR"
  check 'grep -q "^s6-svc -d" "$LOG"' "smbd brought down"
  check '! grep -qiE "[0-9a-f]{32}" "$T/out" "$T/err"' "no hash printed"
}

test_failure_after_a_change_stops_smbd() {
  people 'person|alice|uid|20000'
  nt alice "$H_ALICE"
  run --boot
  people 'person|alice|uid|20000' 'person|bob|uid|20001'
  nt bob "$H_BOB"
  : > "$LOG"
  # A plain command failing (set -e) after the passdb changed.
  STUB_SMBD_RUNNING=1 STUB_CP_FAIL=1 run
  check '[ "$RC" != 0 ]' "cp failing mid-run: non-zero exit (rc $RC)"
  check 'grep -q "^s6-svc -d" "$LOG"' "smbd brought down by the exit trap"
  check '! has "$OUT" PORTCULLIS-REPORT' "no report"
  # The same failure at boot: nothing to bring down, still non-zero.
  : > "$LOG"
  STUB_CP_FAIL=1 run --boot
  check '[ "$RC" != 0 ] && ! grep -q "^s6-svc" "$LOG"' "boot: non-zero, no s6-svc (rc $RC)"
}

test_stale_tmpfs_files_removed() {
  people 'person|alice|uid|20000'
  nt alice "$H_ALICE"
  mkdir -p "$R/run/portcullis/work.OLD1"
  echo "$H_ALICE" > "$R/run/portcullis/work.OLD1/hashes"
  echo "alice:20000:X:$H_ALICE:" > "$R/var/lib/samba/private/.smbpasswd.OLD2"
  echo junk > "$R/etc/samba/.smb.conf.OLD3"
  run --boot
  check '[ "$RC" = 0 ]' "boot (rc $RC: $ERR)"
  check '[ ! -e "$R/run/portcullis/work.OLD1" ]' "a killed run's work dir removed"
  check '[ ! -e "$R/var/lib/samba/private/.smbpasswd.OLD2" ]' "a killed run's passdb temp removed"
  check '[ ! -e "$R/etc/samba/.smb.conf.OLD3" ]' "a killed run's smb.conf temp removed"
  check '[ -z "$(find "$R/run/portcullis" -maxdepth 1 -name "work.*")" ]' "no work dir left after the run"
}

test_live_work_dir_kept() {
  people 'person|alice|uid|20000'
  nt alice "$H_ALICE"
  run --boot
  # The first run is in its report phase (lock released, its work dir in
  # use); a dead run's dir is a leftover.
  sleep 300 & local live=$!
  disown "$live" 2>/dev/null || true
  SLEEPERS+=("$live")
  mkdir -p "$R/run/portcullis/work.$live.aaaaaa" "$R/run/portcullis/work.999999.bbbbbb"
  echo x > "$R/run/portcullis/work.$live.aaaaaa/sizes"
  run
  check '[ "$RC" = 0 ]' "second run (rc $RC: $ERR)"
  check '[ -f "$R/run/portcullis/work.$live.aaaaaa/sizes" ]' "the live run's work dir is left alone"
  check '[ ! -e "$R/run/portcullis/work.999999.bbbbbb" ]' "a dead run's work dir is removed"
  # --check never cleans up.
  mkdir -p "$R/run/portcullis/work.999998.cccccc"
  run --check
  check '[ "$RC" = 0 ] && [ -d "$R/run/portcullis/work.999998.cccccc" ]' "--check removes nothing (rc $RC)"
}

test_report_failure_keeps_smbd() {
  people 'person|alice|uid|20000'
  nt alice "$H_ALICE"
  mkdir -p "$R/homes/alice"; own "$R/homes/alice" 20000 20000 700
  run --boot
  wait_sizes || no "the boot's size job never finished"
  touch "$R/run/portcullis/state/sizes"; chmod 000 "$R/run/portcullis/state/sizes"   # the sizes cache can't be read
  : > "$LOG"
  STUB_SMBD_RUNNING=1 run_in '{"trigger":"credential_change"}'
  chmod 600 "$R/run/portcullis/state/sizes"
  check '[ "$RC" = 0 ]' "the converge applied: exit 0 (rc $RC: $ERR)"
  check '! grep -q "^s6-svc -d" "$LOG"' "smbd left up"
  check 'has "$ERR" "the report failed"' "logged: $ERR"
  check '! has "$OUT" PORTCULLIS-REPORT' "no report line"
}

test_share_group_names_refused() {
  people 'person|pfg60001|uid|20000' 'person|pfg1|uid|20001' 'person|pfgx|uid|20002' 'person|pfu33|uid|20003'
  nt pfg60001 "$H_ALICE"; nt pfg1 "$H_BOB"; nt pfgx "$H_CAROL"; nt pfu33 "$H_CAROL"
  run
  check '[ "$RC" = 0 ]' "exit 0 (rc $RC: $ERR)"
  check '[ "$(passdb | cut -d: -f1)" = pfgx ]' "pfg<digits> and pfu<digits> names refused, pfgx kept: $(passdb | cut -d: -f1 | tr '\n' ' ')"
  check 'has "$(report)" "\"code\":\"name_refused\",\"severity\":\"info\",\"subject\":\"pfg60001\""' "reported name_refused"
}

test_account_match_is_exact() {
  # A managed account whose name is a regex-alike of a person's must not
  # count as that person's account.
  people 'person|a.b|uid|20000'
  nt a.b "$H_ALICE"
  echo 'axb:x:20000:20000::/nonexistent:/bin/false' >> "$R/etc/passwd"
  echo 'axb:x:20000:' >> "$R/etc/group"
  run --boot
  check '[ "$RC" = 0 ]' "boot (rc $RC: $ERR)"
  check '! grep -q "^axb:" "$R/etc/passwd" "$R/etc/group"' "the look-alike account and group removed"
  check 'grep -q "^a.b:x:20000:20000:" "$R/etc/passwd" && grep -qx "addgroup -g 20000 a.b" "$LOG"' "a.b created for real"
}

test_size_budget() {
  people 'person|alice|uid|20000'
  nt alice "$H_ALICE"
  mkdir -p "$R/homes/alice"; own "$R/homes/alice" 20000 20000 700
  run
  wait_sizes || no "the size job never finished"
  check 'grep -qE "^timeout (20|1[0-9]|[1-9]) s6-applyuidgid -u 20000 .* du -sk" "$LOG"' "du under timeout <= 20: $(grep du "$LOG" | head -1)"
  check 'grep -q "^SIZE_BUDGET=30 " "$SCRIPT"' "budget 30 s"
}

test_uid_rules() {
  people 'person|alice|uid|0' 'person|bob|uid|20001' 'person|carol|uid|20001' 'person|dan|uid|65534' 'person|eve|uid|2x0' 'person|fay|uid|20005'
  nt alice "$H_ALICE"; nt bob "$H_BOB"; nt carol "$H_CAROL"; nt dan "$H_CAROL"; nt eve "$H_CAROL"; nt fay "$H_CAROL"
  run --boot
  check '[ "$RC" = 0 ]' "exit 0 (rc $RC: $ERR)"
  check '[ "$(passdb | cut -d: -f1)" = fay ]' "only fay (uid 0, a shared uid, 65534 and garbage refused): $(passdb | cut -d: -f1 | tr '\n' ' ')"
  # A bad hash file is not an account.
  printf 'nothex\n' > "$R/portcullis/secrets/fay.nt"
  run
  check '[ -z "$(passdb)" ]' "a malformed .nt is refused"
}

test_hash_never_on_argv() {
  people 'person|alice|uid|20000' 'person|bob|uid|20001'
  nt alice "$H_ALICE"; nt bob "$H_BOB"
  run --boot
  STUB_SMBD_RUNNING=1 run
  nt alice "$H_ALICE2"
  STUB_SMBD_RUNNING=1 run
  check '[ "$RC" = 0 ]' "runs ok (rc $RC: $ERR)"
  check '! grep -qiE "[0-9a-f]{32}" "$LOG"' "no stub argv holds a 32-hex string"
  check 'grep -q "^s6-applyuidgid -u 10001 -g 10001 -G 10001 cat -- $R/portcullis/data/people.tsv" "$LOG"' "people file read as 10001"
  check 'grep -q "^s6-applyuidgid -u 10001 -g 10001 -G 10001 /bin/sh -c" "$LOG"' "hash files read as 10001"
  check '! grep -qiE "[0-9a-f]{32}" "$T/out" "$T/err"' "no output holds one"
  check '! grep -rqiE "$H_ALICE|$H_ALICE2|$H_BOB" "$R/run/portcullis"' "no hash left under /run/portcullis"
  check '[ "$(find "$R/run/portcullis" -type f -perm -004 | wc -l | tr -d " ")" = 0 ]' "nothing world-readable under /run/portcullis"
}

test_regenerated_hash_ends_sessions() {
  people 'person|alice|uid|20000' 'person|bob|uid|20001'
  nt alice "$H_ALICE"; nt bob "$H_BOB"
  run --boot
  session 20000; local pa=$LAST_PID
  session 20001; local pb=$LAST_PID
  nt alice "$H_ALICE2"
  : > "$LOG"
  STUB_SMBD_RUNNING=1 run
  check '[ "$RC" = 0 ]' "exit 0 (rc $RC: $ERR)"
  check 'passdb | grep -q "^alice:20000:X\{32\}:$H_ALICE2:"' "new hash imported"
  check '! passdb | grep -q "$H_ALICE"' "old hash gone"
  check '! alive "$pa"' "alice's session ended"
  check 'alive "$pb"' "bob's session kept"
  check '[ "$(grep -n "^smbstatus" "$LOG" | head -1 | cut -d: -f1)" -gt 0 ]' "smbstatus queried"
  # An unchanged hash ends nothing.
  session 20000; local pa2=$LAST_PID
  STUB_SMBD_RUNNING=1 run
  check 'alive "$pa2"' "unchanged hash: session kept"
}

test_check_mode() {
  people 'person|alice|uid|20000'
  nt alice "$H_ALICE"
  run --boot
  run --check
  check '[ "$RC" = 0 ]' "--check passes on the installed config (rc $RC: $ERR)"
  STUB_TESTPARM_DROP='hosts deny' run --check
  check '[ "$RC" = 4 ]' "--check refuses a weakened config (rc $RC)"
}

test_bad_env_refused() {
  people 'person|alice|uid|20000'
  nt alice "$H_ALICE"
  PORTCULLIS_INSTANCE='../x' run --boot
  check '[ "$RC" = 2 ]' "bad instance id (rc $RC)"
  PORTCULLIS_USERNAME_PATTERN='' run --boot
  check '[ "$RC" = 2 ]' "no username pattern (rc $RC)"
  MIMIC_MODEL=$'Mac\n[evil]' run --boot
  check '[ "$RC" = 2 ]' "a model with a newline (rc $RC)"
  PORTCULLIS_SMB_PORT=0 run --boot
  check '[ "$RC" = 2 ]' "port 0 (rc $RC)"
  check '[ ! -e "$R/etc/samba/smb.conf" ]' "nothing written"
  # A people file for another instance serves nobody.
  PORTCULLIS_INSTANCE=smb2 run --boot
  check '[ "$RC" = 0 ] && [ -z "$(passdb)" ]' "another instance's file: nobody (rc $RC)"
}

test_folder_sizes() {
  people 'person|alice|uid|20000'
  nt alice "$H_ALICE"
  mkdir -p "$R/homes/alice"; own "$R/homes/alice" 20000 20000 700
  head -c 5000 /dev/zero > "$R/homes/alice/f"
  run
  local r; r=$(report)
  check 'printf "%s" "$r" | grep -qE "\"name\":\"alice\",\"uid\":20000,\"former\":false,\"bytes\":null"' "no size measured yet: null ($r)"
  wait_sizes || no "the size job never finished"
  run_in '{"trigger":"credential_change"}'
  r=$(report)
  check 'printf "%s" "$r" | grep -qE "\"name\":\"alice\",\"uid\":20000,\"former\":false,\"bytes\":[1-9][0-9]*"' "bytes from du: $r"
  check 'grep -q "^timeout 20 s6-applyuidgid -u 20000 -g 20000 -G 20000 du -sk" "$LOG"' "du as the owner under timeout 20"
  # The Hub reads the report as JSON.
  check 'printf "%s" "$r" | python3 -c "import json,sys; d=json.load(sys.stdin); assert d[\"version\"] == 1"' "report is JSON"
}

# ── folder sizes in a background job (final fix T1) ─────────
slow_du() {  # du takes 3 s (a large tree), then measures for real
  local real; real=$(env PATH="$ORIG_PATH" sh -c "command -v du")
  stub du "sleep 3; exec $real \"\$@\""
}

test_sizes_measured_in_background() {
  slow_du
  people 'person|alice|uid|20000'
  nt alice "$H_ALICE"
  mkdir -p "$R/homes/alice"; own "$R/homes/alice" 20000 20000 700
  head -c 5000 /dev/zero > "$R/homes/alice/f"
  run --boot
  # Boot starts a job too.
  check 'has "$ERR" "measuring folder sizes in the background"' "boot starts the size job: $ERR"
  wait_sizes || no "the boot's size job never finished"
  check 'grep -q "^alice${TAB}20000${TAB}[1-9]" "$R/run/portcullis/state/sizes"' "boot's job filled the cache: $(cat "$R/run/portcullis/state/sizes")"
  rm -f "$R/run/portcullis/state/sizes"
  # The hook's stdout and stderr are a pipe (docker exec): the size job must
  # not hold it, or the Hub would wait for it.
  local t0 t1
  t0=$(date +%s)
  set +e
  printf '{"trigger":"settings_change","version":1}' | "$SCRIPT" 2>&1 | cat > "$T/out"
  set -e
  t1=$(date +%s)
  OUT=$(cat "$T/out")
  check '[ $((t1 - t0)) -lt 3 ]' "the hook returns before du finishes ($((t1 - t0)) s)"
  check 'has "$(report)" "\"name\":\"alice\",\"uid\":20000,\"former\":false,\"bytes\":null"' "first report: no size yet: $(report)"
  # The job touches the cache file as it starts (empty = nothing measured);
  # only the finished measurement fills it.
  check '[ ! -s "$R/run/portcullis/state/sizes" ]' "no measured cache yet when the hook returns: $(cat "$R/run/portcullis/state/sizes" 2>/dev/null)"
  wait_sizes || no "the size job never finished"
  check 'grep -qE "^timeout (20|1[0-9]|[1-9]) s6-applyuidgid -u 20000 -g 20000 -G 20000 du -sk" "$LOG"' "du as the owner under timeout <= 20 in the job"
  # The next run (any trigger) reports the cache, with its age.
  : > "$LOG"
  run_in '{"trigger":"credential_change","version":1}'
  check '[ "$RC" = 0 ]' "exit 0 (rc $RC: $ERR)"
  check 'printf "%s" "$(report)" | grep -qE "\"name\":\"alice\",\"uid\":20000,\"former\":false,\"bytes\":[1-9][0-9]{3,}"' "cached bytes reported: $(report)"
  check 'has "$ERR" "folder sizes measured"' "the cache's age logged: $ERR"
  check '! grep -q "du -sk" "$LOG"' "a credential change starts no measurement"
  check '! has "$ERR" "measuring folder sizes in the background"' "no job on a credential change"
}

test_size_job_not_under_the_lock() {
  # The converge (accounts, sessions) never waits on du: the job holds
  # only its own lock.
  slow_du
  stub flock 'echo "flock $*" >> "$STUB_T/flock.log"'
  people 'person|alice|uid|20000'
  nt alice "$H_ALICE"
  mkdir -p "$R/homes/alice"; own "$R/homes/alice" 20000 20000 700
  run_in '{"trigger":"membership_change"}'
  check '[ "$RC" = 0 ]' "exit 0 (rc $RC: $ERR)"
  check 'has "$ERR" "measuring folder sizes in the background"' "job started: $ERR"
  wait_sizes || no "the size job never finished"
  check '[ "$(grep -c "^flock 9$" "$T/flock.log")" = 1 ]' "only the hook took the main lock: $(tr '\n' ';' < "$T/flock.log")"
  check 'grep -q "^flock -n 8$" "$T/flock.log"' "the job took the sizes lock without waiting"
}

test_trigger_detection() {
  # H16: trigger is the first key; an older Hub put it last. A nested
  # "trigger" key elsewhere never wins over the leading one.
  people 'person|alice|uid|20000'
  nt alice "$H_ALICE"
  mkdir -p "$R/homes/alice"; own "$R/homes/alice" 20000 20000 700
  run_in '{"trigger":"credential_change","values":{"x":{"trigger":"start"}},"people":{}}'
  check '! has "$ERR" "measuring folder sizes"' "trigger first: credential_change ($ERR)"
  run_in '{"version":1,"people":{},"trigger":"credential_change"}'
  check '! has "$ERR" "measuring folder sizes"' "trigger last: credential_change ($ERR)"
  # A large input (more than 1 MiB) with the trigger last is read whole.
  { printf '{"version":1,"values":{"pad":"'; head -c 1200000 /dev/zero | tr '\0' a; printf '"},"trigger":"credential_change"}'; } > "$T/big"
  run_in "$(cat "$T/big")"
  check '! has "$ERR" "measuring folder sizes"' "big input, trigger last: credential_change"
  run_in '{"trigger":"start","values":{"x":"\"trigger\":\"credential_change\""}}'
  check 'has "$ERR" "measuring folder sizes in the background"' "an escaped value isn't the trigger ($ERR)"
}

test_report_capped_below_60k() {
  # 600 refused names (info findings), 3 unusable folders (problem
  # findings) and 450 folders: more than 64 KiB in full.
  local i lines=() n kept total
  for i in $(seq 1 600); do lines+=("person|Refused-user-with-a-long-name-$i|uid|$((20000 + i))"); done
  for i in 1 2 3; do lines+=("person|p$i|uid|$((21000 + i))"); done
  people "${lines[@]}"
  for i in 1 2 3; do nt "p$i" "$H_ALICE"; mkdir -p "$R/homes/p$i"; own "$R/homes/p$i" $((21000 + i)) $((21000 + i)) 500; done
  for i in $(seq 1 450); do mkdir -p "$R/homes/former-account-folder-$i"; done
  run_in '{"trigger":"credential_change"}'
  check '[ "$RC" = 0 ]' "exit 0 (rc $RC: $ERR)"
  n=$(grep '^PORTCULLIS-REPORT ' "$T/out" | wc -c | tr -d ' ')
  check '[ "$n" -le 61440 ]' "the report line is under 60 KiB ($n bytes)"
  check 'hub_accepts' "the Hub's parser accepts it"
  # Folders go first, then the lowest severity: every problem stays.
  check 'report | python3 -c "import json,sys; d=json.load(sys.stdin); assert d[\"folders\"] == [], len(d[\"folders\"])"' "folders dropped first"
  check '[ "$(report | grep -o "\"code\":\"owner_unwritable\",\"severity\":\"problem\"" | wc -l | tr -d " ")" = 3 ]' "the three problems kept"
  kept=$(report | python3 -c 'import json,sys; d=json.load(sys.stdin); print(len(d["findings"]) + len(d["folders"]))')
  total=$((600 + 3 + 453))
  check 'grep -qx "report truncated: $((total - kept)) entries dropped" "$T/out"' "one plain line counts the dropped entries: $(grep truncated "$T/out")"
  check '[ "$(grep -c "^PORTCULLIS-REPORT " "$T/out")" = 1 ]' "still one report line"
  # Few findings: the folders fill what is left.
  people 'person|alice|uid|20000'
  nt alice "$H_ALICE"
  rm -rf "$R/homes"/p[123]
  for i in $(seq 451 700); do mkdir -p "$R/homes/former-account-folder-$i"; done
  run_in '{"trigger":"credential_change"}'
  check 'hub_accepts' "the Hub's parser accepts the folders-only report"
  check 'report | python3 -c "import json,sys; d=json.load(sys.stdin); assert len(d[\"folders\"]) == 500, len(d[\"folders\"])"' "500 folders at most"
  check 'grep -qx "report truncated: 201 entries dropped" "$T/out"' "701 folders: 201 dropped ($(grep truncated "$T/out"))"
  # A small report is whole.
  rm -rf "$R/homes"/former-account-folder-*
  run_in '{"trigger":"credential_change"}'
  check '! grep -q truncated "$T/out"' "a small report isn't truncated"
  check 'hub_accepts' "the Hub's parser accepts the small report"
}

test_name_refused_username_subject() {
  # T5: a refused username is reported with the username as the subject
  # (the Hub keeps name_refused whose subject is a population member, H8).
  people 'person|a..b|uid|20000' 'person|pfg2024|uid|20001' 'person|Upper|uid|20002' 'person|alice|uid|20003'
  nt a..b "$H_ALICE"; nt pfg2024 "$H_BOB"; nt Upper "$H_CAROL"; nt alice "$H_ALICE2"
  run_in '{"trigger":"credential_change"}'
  check '[ "$RC" = 0 ]' "exit 0 (rc $RC: $ERR)"
  local u
  for u in a..b pfg2024 Upper; do
    check 'has "$(report)" "{\"code\":\"name_refused\",\"severity\":\"info\",\"subject\":\"$u\",\"message\":\"$u isn"' "name_refused with subject $u"
  done
  check '[ "$(passdb | cut -d: -f1)" = alice ]' "only alice served"
}

test_name_refused_subjects() {
  # A refusal about a person names that person's exact username; a
  # share-name refusal names the share.
  people 'person|a..b|uid|20000' 'person|alice|uid|20001'
  nt a..b "$H_ALICE"; nt alice "$H_BOB"
  mkdir -p "$R/homes/alice"; own "$R/homes/alice" 20001 20001 700
  run_in '{"trigger":"credential_change"}'
  check 'has "$(report)" "\"code\":\"name_refused\",\"severity\":\"info\",\"subject\":\"a..b\""' "person: subject is the username: $(report)"
  # A reserved / duplicate share name names the share.
  samba_env aaaaaaaa bbbbbbbb cccccccc
  people 'person|alice|uid|20001' "$(rec aaaaaaaa 1 60001 name=Homes readers=alice)" \
    "$(rec bbbbbbbb 2 60002 name=Data readers=alice)" "$(rec cccccccc 3 60003 name=data readers=alice)"
  run_in '{"trigger":"credential_change"}'
  check 'has "$(report)" "\"code\":\"name_refused\",\"severity\":\"info\",\"subject\":\"Homes\""' "reserved share: subject Homes: $(report)"
  check 'has "$(report)" "\"code\":\"name_refused\",\"severity\":\"info\",\"subject\":\"data\""' "duplicate share: subject data"
  check '! report | grep -q "\"subject\":\"alice\""' "no person refusal for alice"
}

# ── shares (records, §13.20) ─────────────────────────────────
samba_env() {  # samba_env <id>...: each record's folder mounted at /shares/<id>
  local id
  for id in "$@"; do
    mkdir -p "$R/shares/$id"
    mounted "/shares/$id"
  done
}
# mounted <container path>: a mount point in the scratch /proc/self/mountinfo
mounted() { echo "40 30 0:50 / $1 rw,relatime - ext4 /dev/sdb1 rw" >> "$R/proc/self/mountinfo"; }
stanza() { conf | awk -v s="[$1]" '$0 == s { on = 1; print; next } /^\[/ { on = 0 } on'; }
# rec <id> <position> <gid> [field=value]...: one share record as the Hub
# writes it (the Hub-derived @ fields first, then the fields).
rec() {
  local id=$1 pos=$2 gid=$3 kv
  shift 3
  printf 'record|shares|%s|@position|%s\n' "$id" "$pos"
  printf 'record|shares|%s|@folder.mount|/shares/%s\n' "$id" "$id"
  printf 'record|shares|%s|@folder.gid|%s\n' "$id" "$gid"
  printf 'record|shares|%s|@folder.read_only|false\n' "$id"
  printf 'record|shares|%s|@folder.uid|\n' "$id"
  for kv in "$@"; do printf 'record|shares|%s|%s|%s\n' "$id" "${kv%%=*}" "${kv#*=}"; done
}
# setrec <id> <field> <value>: change one line of the people file's record.
setrec() {
  local f="$R/portcullis/data/people.tsv"
  awk -F "$TAB" -v OFS="$TAB" -v i="$1" -v k="$2" -v v="$3" '$1 == "record" && $3 == i && $4 == k { $5 = v; f = 1 } { print } END { if (!f) print "record", "shares", i, k, v }' "$f" > "$f.t"
  mv "$f.t" "$f"
}

test_shares_valid_users_and_write_list() {
  samba_env aaaaaaaa bbbbbbbb
  # carol has no password, zed isn't a person, dave is refused by name.
  people 'person|alice|uid|20000' 'person|bob|uid|20001' 'person|carol|uid|20002' 'person|Dave|uid|20003' \
    "$(rec aaaaaaaa 1 60001 name=Family readers=alice,carol,zed,Dave writers=bob)" \
    "$(rec bbbbbbbb 2 60002 'name=Photos Archive' readers=bob,alice)"
  nt alice "$H_ALICE"; nt bob "$H_BOB"; nt Dave "$H_CAROL"
  run --boot
  check '[ "$RC" = 0 ]' "exit 0 (rc $RC: $ERR)"
  local f; f=$(stanza Family)
  check 'grep -qxF "   path = /shares/aaaaaaaa" <<< "$f"' "Family: path /shares/<id>: $f"
  check 'grep -qxF "   valid users = alice bob" <<< "$f"' "Family: valid users = eligible readers ∪ writers: $f"
  check 'grep -qxF "   write list = bob" <<< "$f"' "Family: write list = writers"
  check 'grep -qxF "   read only = yes" <<< "$f"' "Family: read only = yes"
  check 'grep -qxF "   guest ok = no" <<< "$f"' "Family: guest ok = no"
  check 'grep -qxF "   create mask = 0660" <<< "$f" && grep -qxF "   directory mask = 2770" <<< "$f"' "Family: masks 0660 / 2770"
  check '! grep -qE "carol|zed|Dave" <<< "$f"' "no ineligible name in Family"
  local p; p=$(stanza 'Photos Archive')
  check 'grep -qxF "   valid users = alice bob" <<< "$p"' "Photos Archive: readers only: $p"
  check '! grep -q "write list" <<< "$p"' "Photos Archive: no writers, no write list line"
  check 'grep -qxF "   path = /shares/bbbbbbbb" <<< "$p"' "Photos Archive: /shares/<id>"
  local h; h=$(stanza Home)
  check 'grep -qxF "   path = /homes/%u" <<< "$h" && grep -qxF "   valid users = alice bob" <<< "$h"' "[Home]: /homes/%u, alice bob: $h"
  check '! grep -q "%U" <<< "$(conf)"' "never %U"
  STUB_TESTPARM_DROP='write list' run
  check '[ "$RC" = 4 ] && has "$ERR" "write list"' "write list missing from testparm: exit 4 (rc $RC: $ERR)"
  STUB_TESTPARM_SET='Family|valid users|alice bob carol' run
  check '[ "$RC" = 4 ]' "a widened valid users: exit 4 (rc $RC)"
  STUB_TESTPARM_SET='Photos Archive|write list|alice' run
  check '[ "$RC" = 4 ]' "a write list the script didn't render: exit 4 (rc $RC)"
  STUB_TESTPARM_SET='Family|force user|root' run
  check '[ "$RC" = 4 ]' "a force user the script didn't render: exit 4 (rc $RC)"
}

test_records_none_one_ten_64() {
  # No numbered slots: any count up to the template's cap is served.
  people 'person|alice|uid|20000'
  nt alice "$H_ALICE"
  run
  check '[ "$RC" = 0 ] && [ "$(conf | grep "^\[" | tr "\n" " ")" = "[global] [Home] " ]' "no records: [global] and [Home] (rc $RC)"
  local n lines=() ids=()
  for n in 1 10 64; do
    lines=('person|alice|uid|20000'); ids=()
    local i id
    for i in $(seq 1 "$n"); do
      id=$(printf 'r%07d' "$i" | tr '0-9' 'a-j')   # raaaaaab … (base32 letters)
      ids+=("$id")
      lines+=("$(rec "$id" "$i" $((60000 + i)) "name=Share $i" readers=alice)")
    done
    samba_env "${ids[@]}"
    people "${lines[@]}"
    run
    check '[ "$RC" = 0 ]' "$n records: exit 0 (rc $RC: $ERR)"
    check '[ "$(conf | grep -c "^\[Share [0-9]*\]")" = "$n" ]' "$n shares rendered: $(conf | grep -c "^\[Share")"
  done
  check 'stanza "Share 64" | grep -qxF "   force group = pfg60064"' "the 64th share has its own folder group"
}

test_records_order() {
  samba_env aaaaaaaa bbbbbbbb cccccccc
  people 'person|alice|uid|20000' \
    "$(rec aaaaaaaa 3 60001 name=Third readers=alice)" "$(rec bbbbbbbb 1 60002 name=First readers=alice)" \
    "$(rec cccccccc 2 60003 name=Second readers=alice)"
  nt alice "$H_ALICE"
  run
  check '[ "$(conf | grep "^\[" | grep -v "global\|Home" | tr "\n" " ")" = "[First] [Second] [Third] " ]' "sections follow @position: $(conf | grep "^\[" | tr "\n" " ")"
  # A record without a valid position isn't served.
  people 'person|alice|uid|20000' "$(rec aaaaaaaa 1 60001 name=Kept readers=alice)" \
    "$(rec bbbbbbbb x 60002 name=NoPos readers=alice)"
  run
  check 'conf | grep -qxF "[Kept]" && ! conf | grep -q "^\[NoPos\]"' "no position: not served"
  check 'has "$ERR" "record bbbbbbbb has no position"' "logged: $ERR"
}

test_record_refusals() {
  # Each refusal: the record isn't rendered and is reported with its id.
  samba_env aaaaaaaa bbbbbbbb cccccccc dddddddd eeeeeeee ffffffff gggggggg
  mkdir -p "$R/shares/hhhhhhhh"          # a plain directory, not a mount
  ln -s /etc "$R/shares/iiiiiiii"; mounted /shares/iiiiiiii
  people 'person|alice|uid|20000' 'person|zed|uid|20009' \
    "$(rec aaaaaaaa 1 60001 name=Good readers=alice)" \
    "$(rec bbbbbbbb 2 1000 name=LowGid readers=alice)" \
    "$(rec cccccccc 3 '' name=NoFolder readers=alice)" \
    "$(rec dddddddd 4 60004 name=Nobody readers=zed)" \
    "$(rec eeeeeeee 5 60005 'name=Bad;Name' readers=alice)" \
    "$(rec ffffffff 6 60006 name=Owner owner=mystery readers=alice)" \
    "$(rec gggggggg 7 60007 name=Filter allow_from=8.8.8.0/24 readers=alice)" \
    "$(rec hhhhhhhh 8 60008 name=Loose readers=alice)" \
    "$(rec iiiiiiii 9 60009 name=Link readers=alice)" \
    "$(rec BADIDxxx 10 60010 name=BadId readers=alice)"
  nt alice "$H_ALICE"
  run_in '{"trigger":"credential_change"}'
  check '[ "$RC" = 0 ]' "exit 0 (rc $RC: $ERR)"
  check '[ "$(conf | grep "^\[" | grep -v "global\|Home" | tr "\n" " ")" = "[Good] " ]' "only Good served: $(conf | grep "^\[" | tr "\n" " ")"
  local r; r=$(report)
  for id in bbbbbbbb cccccccc gggggggg hhhhhhhh iiiiiiii ffffffff; do
    check 'has "$r" "\"code\":\"record_refused\"" && has "$r" "\"option\":\"shares/$id/folder\""' "record $id reported: $r"
  done
  check 'has "$r" "\"code\":\"name_refused\",\"severity\":\"info\",\"subject\":\"Bad;Name\""' "a bad name is name_refused: $r"
  check 'has "$ERR" "share Nobody has nobody to serve"' "no members: not rendered ($ERR)"
  check '! has "$r" "BADIDxxx"' "a bad id isn't reported (not an id)"
  check 'hub_accepts' "the Hub's parser accepts the report"
  check '! grep -q "^addgroup -g 60004" "$LOG"' "no folder group for an unrendered share"
}

test_reserved_share_name_refused() {
  samba_env aaaaaaaa bbbbbbbb cccccccc dddddddd eeeeeeee
  people 'person|alice|uid|20000' 'person|bob|uid|20001' \
    "$(rec aaaaaaaa 1 60001 name=Family readers=alice writers=bob)" \
    "$(rec bbbbbbbb 2 60002 name=HOMES readers=alice)" \
    "$(rec cccccccc 3 60003 name=family readers=alice)" \
    "$(rec dddddddd 4 60004 name=Global writers=bob)" \
    "$(rec eeeeeeee 5 60005 name=Home writers=bob)"
  nt alice "$H_ALICE"; nt bob "$H_BOB"
  run
  check '[ "$RC" = 0 ]' "exit 0 (rc $RC: $ERR)"
  check 'conf | grep -qxF "[Family]"' "Family served"
  check '[ "$(conf | grep -ciE "^\[(family)\]")" = 1 ] && ! conf | grep -qxF "[HOMES]" && ! conf | grep -qxF "[Global]"' "no reserved stanza, family once"
  check '[ "$(conf | grep -ciE "^\[home\]")" = 1 ]' "only our own [Home]"
  local r; r=$(report)
  check 'has "$r" "\"subject\":\"HOMES\"" && has "$r" "\"subject\":\"Global\"" && has "$r" "\"subject\":\"Home\"" && has "$r" "\"subject\":\"family\""' "every refusal reported: $r"
  check 'stanza Family | grep -qxF "   force group = pfg60001"' "force group = the folder gid"
  check 'grep -q "^addgroup -g 60001 pfg60001" "$LOG"' "folder group made"
}

test_home_former_account_excluded() {
  samba_env aaaaaaaa
  people 'person|alice|uid|20000' 'person|bob|uid|20001' "$(rec aaaaaaaa 1 60001 name=Family readers=alice,bob)"
  nt alice "$H_ALICE"; nt bob "$H_BOB"
  mkdir -p "$R/homes/alice" "$R/homes/bob"
  own "$R/homes/alice" 20077 20077 700   # a former account's alice
  own "$R/homes/bob" 20001 20001 700
  run
  check '[ "$RC" = 0 ]' "exit 0 (rc $RC: $ERR)"
  check 'stanza Home | grep -qxF "   valid users = bob"' "[Home] serves bob only: $(stanza Home)"
  local r; r=$(report)
  check 'has "$r" "{\"option\":\"homes\",\"name\":\"alice\",\"uid\":20077,\"former\":true"' "folders[]: alice's former home: $r"
  check 'stanza Family | grep -qxF "   valid users = alice bob"' "Family still serves alice"
  people 'person|alice|uid|20000' "$(rec aaaaaaaa 1 60001 name=Family readers=alice)"
  run
  check '! conf | grep -q "^\[Home\]"' "no [Home] when nobody's home is served"
}

test_force_group_from_folder_gid() {
  samba_env aaaaaaaa
  people 'person|alice|uid|20000' "$(rec aaaaaaaa 1 60042 name=Family writers=alice)"
  nt alice "$H_ALICE"
  run --boot
  check 'stanza Family | grep -qxF "   force group = pfg60042"' "force group = pfg<gid>: $(stanza Family)"
  check 'grep -q "^pfg60042:x:60042:" "$R/etc/group"' "pfg60042 in /etc/group"
  setrec aaaaaaaa @folder.gid 60043
  : > "$LOG"
  run
  check 'stanza Family | grep -qxF "   force group = pfg60043"' "force group follows the gid"
  check 'grep -qxF "delgroup pfg60042" "$LOG"' "the old folder group removed"
  local g
  for g in "" 1000 59999 61000 6004 600430 "60043 " "60043;x"; do
    setrec aaaaaaaa @folder.gid "$g"
    run
    check '[ "$RC" = 0 ] && ! conf | grep -q "^\[Family\]"' "gid '$g': Family not served (rc $RC)"
  done
  check '! grep -q "^pfg" "$R/etc/group"' "no folder group left"
}

test_samba_share_group_removal_ends_sessions() {
  samba_env aaaaaaaa
  people 'person|alice|uid|20000' 'person|bob|uid|20001' "$(rec aaaaaaaa 1 60001 name=Family readers=alice writers=bob)"
  nt alice "$H_ALICE"; nt bob "$H_BOB"
  run --boot
  session 20000; local pa=$LAST_PID
  session 20001; local pb=$LAST_PID
  setrec aaaaaaaa readers ''
  STUB_SMBD_RUNNING=1 run
  check '[ "$RC" = 0 ]' "exit 0 (rc $RC: $ERR)"
  check 'stanza Family | grep -qxF "   valid users = bob"' "Family: bob only"
  check '! alive "$pa"' "alice left the readers: her session ended"
  check 'alive "$pb"' "bob's session kept"
}

test_writer_demoted_ends_sessions() {
  samba_env aaaaaaaa
  people 'person|alice|uid|20000' 'person|bob|uid|20001' 'person|carol|uid|20002' \
    "$(rec aaaaaaaa 1 60001 name=Family readers=bob,carol writers=alice)"
  nt alice "$H_ALICE"; nt bob "$H_BOB"; nt carol "$H_CAROL"
  run --boot
  session 20000; local pa=$LAST_PID
  session 20001; local pb=$LAST_PID
  session 20002; local pc=$LAST_PID
  setrec aaaaaaaa readers alice,carol; setrec aaaaaaaa writers bob
  STUB_SMBD_RUNNING=1 run
  check 'stanza Family | grep -qxF "   write list = bob"' "write list = bob: $(stanza Family)"
  check '! alive "$pa"' "alice demoted to reader: her session ended"
  check 'alive "$pb" && alive "$pc"' "bob promoted and carol unchanged: sessions kept"
  check 'grep -q "^alice${TAB}Family${TAB}aaaaaaaa${TAB}ro${TAB}" "$R/run/portcullis/state/served"' "served state keyed on the record id: $(cat "$R/run/portcullis/state/served")"
  check 'grep -qxF "alice${TAB}Home${TAB}Home${TAB}rw${TAB}home" "$R/run/portcullis/state/served"' "Home is rw"
  session 20000; local pa2=$LAST_PID
  STUB_SMBD_RUNNING=1 run
  check 'alive "$pa2" && alive "$pb" && alive "$pc"' "no change: every session kept"
}

test_record_read_only_ends_sessions() {
  # read_only: no write list (writers become readers) and the mount is
  # read-only: a writer's session ends.
  samba_env aaaaaaaa
  people 'person|alice|uid|20000' "$(rec aaaaaaaa 1 60001 name=Family writers=alice)"
  nt alice "$H_ALICE"
  run --boot
  session 20000; local pa=$LAST_PID
  setrec aaaaaaaa read_only true; setrec aaaaaaaa @folder.read_only true
  STUB_SMBD_RUNNING=1 run
  check '[ "$RC" = 0 ]' "exit 0 (rc $RC: $ERR)"
  check 'stanza Family | grep -qxF "   valid users = alice" && ! stanza Family | grep -q "write list"' "read-only: alice reads, no write list: $(stanza Family)"
  check '! alive "$pa"' "rw -> ro: the session ended"
}

test_record_rename_ends_sessions() {
  # Same id, new name: the old name is gone for the people connected.
  samba_env aaaaaaaa
  people 'person|alice|uid|20000' "$(rec aaaaaaaa 1 60001 name=Family readers=alice)"
  nt alice "$H_ALICE"
  run --boot
  session 20000; local pa=$LAST_PID
  setrec aaaaaaaa name Household
  STUB_SMBD_RUNNING=1 run
  check 'conf | grep -qxF "[Household]" && ! conf | grep -q "^\[Family\]"' "renamed"
  check '! alive "$pa"' "rename: the session ended"
}

test_record_other_folder_ends_sessions() {
  # A name moved to another record (another folder): sessions end.
  samba_env aaaaaaaa bbbbbbbb
  people 'person|alice|uid|20000' "$(rec aaaaaaaa 1 60001 name=Family readers=alice)"
  nt alice "$H_ALICE"
  run --boot
  session 20000; local pa=$LAST_PID
  people 'person|alice|uid|20000' "$(rec bbbbbbbb 1 60002 name=Family readers=alice)"
  STUB_SMBD_RUNNING=1 run
  check 'stanza Family | grep -qxF "   path = /shares/bbbbbbbb"' "Family now serves the other record"
  check '! alive "$pa"' "the name moved to another record: the session ended"
  session 20000; local pa2=$LAST_PID
  STUB_SMBD_RUNNING=1 run
  check 'alive "$pa2"' "no change: session kept"
}

test_record_must_be_a_mount() {
  samba_env aaaaaaaa
  mkdir -p "$R/shares/cccccccc"
  people 'person|alice|uid|20000' "$(rec aaaaaaaa 1 60001 name=Family readers=alice)" "$(rec cccccccc 2 60003 name=Loose readers=alice)"
  nt alice "$H_ALICE"
  run
  check 'conf | grep -qxF "[Family]" && ! conf | grep -q "^\[Loose\]"' "a plain directory isn't served"
  check 'has "$ERR" "/shares/cccccccc isn'"'"'t mounted"' "logged: $ERR"
  mounted /shares/cccccccc
  run
  check 'conf | grep -qxF "[Loose]"' "once mounted it is served"
  # A record whose mount isn't /shares/<id> is refused.
  setrec cccccccc @folder.mount /shares/aaaaaaaa
  run
  check '! conf | grep -q "^\[Loose\]"' "a mount other than /shares/<id>: not served"
}

test_allow_from_subset() {
  samba_env aaaaaaaa bbbbbbbb cccccccc
  people 'person|alice|uid|20000' \
    "$(rec aaaaaaaa 1 60001 name=Office allow_from=192.168.10.0/24,fd00:1::/80 readers=alice)" \
    "$(rec bbbbbbbb 2 60002 name=Mixed allow_from=192.168.20.0/24,10.0.0.0/8 readers=alice)" \
    "$(rec cccccccc 3 60003 name=Outside allow_from=8.8.8.0/24,10.1.0.0/16 readers=alice)"
  nt alice "$H_ALICE"
  run_in '{"trigger":"credential_change"}'
  check '[ "$RC" = 0 ]' "exit 0 (rc $RC: $ERR)"
  check 'stanza Office | grep -qxF "   hosts allow = 192.168.10.0/24 fd00:1::/80"' "share-level hosts allow (IPv4 and IPv6 inside Local networks): $(stanza Office)"
  check 'stanza Mixed | grep -qxF "   hosts allow = 192.168.20.0/24"' "an entry outside Local networks dropped: $(stanza Mixed)"
  check 'has "$ERR" "10.0.0.0/8 is outside Local networks"' "the drop is logged"
  check '! conf | grep -q "^\[Outside\]"' "no entry left: not served (never back to everyone)"
  check 'has "$(report)" "\"option\":\"shares/cccccccc/folder\""' "reported"
  check 'conf | sed -n "/^\[global\]/,/^\[/p" | grep -qxF "   hosts allow = 192.168.0.0/16 fd00:1::/64"' "[global] keeps Local networks"
  STUB_TESTPARM_SET='Office|hosts allow|0.0.0.0/0' run
  check '[ "$RC" = 4 ]' "a widened share hosts allow: exit 4 (rc $RC)"
  # A wider prefix than the Local network isn't inside it.
  setrec aaaaaaaa allow_from 192.0.0.0/8
  run
  check '! conf | grep -q "^\[Office\]"' "a /8 around a /16 isn't inside it"
}

test_filter_ineffective_finding() {
  # R4: every session from the container's gateway, a share with
  # allowed networks: share_filter_ineffective (never a change).
  samba_env aaaaaaaa bbbbbbbb
  people 'person|alice|uid|20000' \
    "$(rec aaaaaaaa 1 60001 name=Office allow_from=192.168.0.0/24 readers=alice)" "$(rec bbbbbbbb 2 60002 name=Open readers=alice)"
  nt alice "$H_ALICE"
  mkdir -p "$R/proc/net"
  printf 'Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\neth0\t00000000\t0140A8C0\t0003\t0\t0\t0\t00000000\t0\t0\t0\n' > "$R/proc/net/route"
  run --boot
  session 20000
  STUB_SMBD_RUNNING=1 STUB_PEER=192.168.64.1 run_in '{"trigger":"settings_change"}'
  check '[ "$RC" = 0 ]' "exit 0 (rc $RC: $ERR)"
  local r; r=$(report)
  check 'has "$r" "\"code\":\"share_filter_ineffective\",\"severity\":\"warning\",\"subject\":\"Office\"" && has "$r" "\"option\":\"shares/aaaaaaaa/allow_from\""' "warning for the filtered share: $r"
  check '! has "$r" "\"subject\":\"Open\""' "no warning for a share without a filter"
  check 'stanza Office | grep -qxF "   hosts allow = 192.168.0.0/24"' "the list is never widened to the gateway"
  check 'hub_accepts' "the Hub's parser accepts it"
  STUB_SMBD_RUNNING=1 STUB_PEER=192.168.1.20 run_in '{"trigger":"settings_change"}'
  check '! has "$(report)" share_filter_ineffective' "a real client address: no warning"
}

test_time_machine_subfolders() {
  # A Time Machine share: path /shares/<id>/%u, each person's own 0700
  # subfolder created as that person (no chown), the limit in MiB.
  samba_env aaaaaaaa
  people 'person|alice|uid|20000' 'person|bob|uid|20001' \
    "$(rec aaaaaaaa 1 60001 name=Backups time_machine=true time_machine_limit=512000 writers=alice,bob)"
  nt alice "$H_ALICE"; nt bob "$H_BOB"
  mkdir -p "$R/portcullis/avahi"
  people 'person|alice|uid|20000' 'person|bob|uid|20001' 'value|advertise|true' \
    "$(rec aaaaaaaa 1 60001 name=Backups time_machine=true time_machine_limit=512000 writers=alice,bob)"
  run
  check '[ "$RC" = 0 ]' "exit 0 (rc $RC: $ERR)"
  local f; f=$(stanza Backups)
  check 'grep -qxF "   path = /shares/aaaaaaaa/%u" <<< "$f" && grep -qxF "   valid users = alice bob" <<< "$f"' "per-person path, explicit valid users: $f"
  check 'grep -qxF "   fruit:time machine = yes" <<< "$f" && grep -qxF "   fruit:time machine max size = 512000M" <<< "$f"' "Time Machine with its limit"
  check 'grep -qxF "   create mask = 0600" <<< "$f" && grep -qxF "   directory mask = 0700" <<< "$f"' "private masks"
  check '[ -d "$R/shares/aaaaaaaa/alice" ] && [ -d "$R/shares/aaaaaaaa/bob" ]' "each person's subfolder created"
  check 'grep -q "^s6-applyuidgid -u 20000 -g 60001 -G 60001 mkdir -m 0700 -- $R/shares/aaaaaaaa/alice" "$LOG"' "created as the person with the folder's group: $(grep mkdir "$LOG")"
  check '! grep -q "^chown.*shares" "$LOG"' "never a chown in a share"
  local a="$R/portcullis/avahi/portcullis-smb1.service"
  check 'grep -q "<txt-record>dk0=adVN=Backups,adVF=0x82</txt-record>" "$a" && grep -q "<type>_device-info._tcp</type>" "$a"' "advertised as a backup disk"
  setrec aaaaaaaa time_machine_limit unlimited
  run
  check '! stanza Backups | grep -q "max size"' "unlimited: no max size"
  # Read-only with Time Machine, or the folder owner: refused.
  setrec aaaaaaaa read_only true
  run
  check '! conf | grep -q "^\[Backups\]"' "a read-only Time Machine share isn't served"
}

test_time_machine_former_account() {
  samba_env aaaaaaaa
  mkdir -p "$R/shares/aaaaaaaa/alice"; own "$R/shares/aaaaaaaa/alice" 20077 60001 700
  people 'person|alice|uid|20000' 'person|bob|uid|20001' \
    "$(rec aaaaaaaa 1 60001 name=Backups time_machine=true writers=alice,bob)"
  nt alice "$H_ALICE"; nt bob "$H_BOB"
  run_in '{"trigger":"credential_change"}'
  check 'stanza Backups | grep -qxF "   valid users = bob"' "alice's subfolder belongs to a former account: bob only: $(stanza Backups)"
  check 'has "$(report)" "\"code\":\"former_account\",\"severity\":\"warning\",\"subject\":\"alice\""' "reported former_account: $(report)"
  # A symlink subfolder is never served (bob's, made by the first run as
  # bob, stays his).
  own "$R/shares/aaaaaaaa/bob" 20001 60001 700
  rm -rf "$R/shares/aaaaaaaa/alice"; ln -s /etc "$R/shares/aaaaaaaa/alice"
  run_in '{"trigger":"credential_change"}'
  check 'stanza Backups | grep -qxF "   valid users = bob"' "a symlink subfolder: not served: $(stanza Backups) $ERR"
}

test_folder_owner_force_user() {
  samba_env aaaaaaaa bbbbbbbb cccccccc
  people 'person|alice|uid|20000' \
    "$(rec aaaaaaaa 1 60001 name=Cloud owner=folder_owner writers=alice)" "$(rec bbbbbbbb 2 60002 name=NoOwner owner=folder_owner writers=alice)" \
    "$(rec cccccccc 3 60003 name=TM owner=folder_owner time_machine=true writers=alice)"
  setrec aaaaaaaa @folder.uid 33
  setrec cccccccc @folder.uid 33
  nt alice "$H_ALICE"
  run_in '{"trigger":"credential_change"}'
  check '[ "$RC" = 0 ]' "exit 0 (rc $RC: $ERR)"
  check 'stanza Cloud | grep -qxF "   force user = pfu33"' "force user = the owner's account: $(stanza Cloud)"
  check 'grep -q "^pfu33:x:33:" "$R/etc/passwd"' "pfu33 created with uid 33"
  check '! conf | grep -q "^\[NoOwner\]" && ! conf | grep -q "^\[TM\]"' "no owner uid, or with Time Machine: not served"
  setrec aaaaaaaa @folder.uid 0
  run
  check '! conf | grep -q "^\[Cloud\]"' "uid 0 is never a folder owner"
  check '! grep -q "^pfu" "$R/etc/passwd"' "the owner's account goes with it"
  echo 'www:x:44:44::/:/bin/false' >> "$R/etc/passwd"
  setrec aaaaaaaa @folder.uid 44
  run
  check '! conf | grep -q "^\[Cloud\]"' "an image account's uid is never borrowed"
}

test_time_machine_folder_owner_mode() {
  # A person's Time Machine folder is served only when it is exactly
  # <uid>:<folder gid> mode 0700; anything else is refused and reported.
  samba_env aaaaaaaa
  mkdir -p "$R/shares/aaaaaaaa/alice" "$R/shares/aaaaaaaa/bob" "$R/shares/aaaaaaaa/carol"
  own "$R/shares/aaaaaaaa/alice" 20000 60001 700     # right
  own "$R/shares/aaaaaaaa/bob" 20001 100 700         # another group
  own "$R/shares/aaaaaaaa/carol" 20002 60001 750     # group bits
  people 'person|alice|uid|20000' 'person|bob|uid|20001' 'person|carol|uid|20002' \
    "$(rec aaaaaaaa 1 60001 name=Backups time_machine=true writers=alice,bob,carol)"
  nt alice "$H_ALICE"; nt bob "$H_BOB"; nt carol "$H_CAROL"
  run_in '{"trigger":"credential_change"}'
  check '[ "$RC" = 0 ]' "exit 0 (rc $RC: $ERR)"
  check 'stanza Backups | grep -qxF "   valid users = alice"' "only alice's exact 0700 folder is served: $(stanza Backups)"
  local r; r=$(report)
  check 'has "$r" "\"code\":\"wrong_owner\",\"severity\":\"warning\",\"subject\":\"bob\""' "bob's folder (another group) reported: $r"
  check 'has "$r" "\"code\":\"wrong_owner\",\"severity\":\"warning\",\"subject\":\"carol\""' "carol's folder (mode 0750) reported"
  own "$R/shares/aaaaaaaa/carol" 20002 60001 701
  run_in '{"trigger":"credential_change"}'
  check '! stanza Backups | grep -q "carol"' "other bits (0701): not served"
}

test_time_machine_shared_folder_refused() {
  # A Time Machine share on a shared folder another (not Time Machine)
  # share of the instance also serves would show everyone's backups.
  samba_env aaaaaaaa bbbbbbbb cccccccc
  people 'person|alice|uid|20000' \
    "$(rec aaaaaaaa 1 60001 name=Backups time_machine=true writers=alice)" "$(rec bbbbbbbb 2 60001 name=Family readers=alice)" \
    "$(rec cccccccc 3 60003 name=Own time_machine=true writers=alice)"
  nt alice "$H_ALICE"
  run_in '{"trigger":"credential_change"}'
  check '[ "$RC" = 0 ]' "exit 0 (rc $RC: $ERR)"
  check '! conf | grep -q "^\[Backups\]" && conf | grep -qxF "[Family]" && conf | grep -qxF "[Own]"' "the Time Machine share on a shared folder is refused, the others served: $(conf | grep '^\[' | tr '\n' ' ')"
  check 'has "$(report)" "\"code\":\"record_refused\"" && has "$(report)" "\"option\":\"shares/aaaaaaaa/folder\""' "reported: $(report)"
  check '[ ! -e "$R/shares/aaaaaaaa/alice" ]' "no per-person folder made for a refused share"
}

test_policy_reduction_ends_sessions() {
  # A share's effective policy changing (hosts allow, path, force user,
  # Time Machine, read-only) ends the sessions it serves: an open session
  # keeps what it connected with.
  samba_env aaaaaaaa bbbbbbbb
  people 'person|alice|uid|20000' 'person|bob|uid|20001' \
    "$(rec aaaaaaaa 1 60001 name=Family writers=alice)" "$(rec bbbbbbbb 2 60002 name=Other readers=bob)"
  nt alice "$H_ALICE"; nt bob "$H_BOB"
  run --boot
  local field value pa pb
  for change in "allow_from=192.168.0.0/24" "owner=folder_owner" "comment=Only a comment" "hidden=true"; do
    session 20000; pa=$LAST_PID
    session 20001; pb=$LAST_PID
    field=${change%%=*}; value=${change#*=}
    setrec aaaaaaaa "$field" "$value"
    [ "$field" != owner ] || setrec aaaaaaaa @folder.uid 33
    STUB_SMBD_RUNNING=1 run
    check '[ "$RC" = 0 ]' "$change: exit 0 (rc $RC: $ERR)"
    case $field in
      comment | hidden)
        check 'alive "$pa"' "$change doesn't reduce access: alice's session kept" ;;
      *)
        check '! alive "$pa"' "$change reduces Family's policy: alice's session ended" ;;
    esac
    check 'alive "$pb"' "$change: bob's session on another share kept"
    [ "$field" != owner ] || { setrec aaaaaaaa owner person; setrec aaaaaaaa @folder.uid ''; STUB_SMBD_RUNNING=1 run; }
  done
  # A served-state line records the share's policy.
  check 'grep -q "^alice${TAB}Family${TAB}aaaaaaaa${TAB}rw${TAB}" "$R/run/portcullis/state/served"' "the policy is part of the served state: $(cat "$R/run/portcullis/state/served")"
  # Time Machine switched on (another path): sessions end.
  session 20000; pa=$LAST_PID
  setrec aaaaaaaa time_machine true
  STUB_SMBD_RUNNING=1 run
  check '! alive "$pa"' "Time Machine on (path /shares/<id>/%u): alice's session ended"
}

test_avahi_file() {
  people 'person|alice|uid|20000' 'person|bob|uid|20001' 'value|advertise|true'
  nt alice "$H_ALICE"; nt bob "$H_BOB"
  mkdir -p "$R/portcullis/avahi"
  local f="$R/portcullis/avahi/portcullis-smb1.service"
  run
  check '[ "$RC" = 0 ]' "exit 0 (rc $RC: $ERR)"
  check '[ -f "$f" ]' "service file written"
  check 'grep -q "<type>_smb._tcp</type>" "$f" && grep -q "<port>445</port>" "$f"' "_smb._tcp on 445"
  check '! grep -q "_adisk" "$f"' "no Time Machine share: no _adisk"
  check '! grep -q "host-name" "$f"' "no <host-name>"
  check '[ -z "$(find "$R/portcullis/avahi" -name ".*")" ]' "no temp file left"
  PORTCULLIS_SMB_PORT=1445 run
  check 'grep -q "<port>1445</port>" "$f"' "published port followed"
  people 'person|alice|uid|20000' 'value|advertise|false'
  run
  check '[ ! -e "$f" ]' "advertise false: file removed"
  people 'person|alice|uid|20000' 'value|advertise|true'
  run
  run --stop
  check '[ "$RC" = 0 ] && [ ! -e "$f" ]' "--stop removes it (rc $RC)"
  rm -rf "$R/portcullis/avahi"
  run
  check '[ "$RC" = 0 ] && [ ! -e "$R/portcullis/avahi" ]' "unmounted: no directory created"
}

test_runit_supervisor() {
  samba_env aaaaaaaa
  stub sv ':'
  mkdir -p "$R/run/portcullis-sv/smbd"
  people 'person|alice|uid|20000' "$(rec aaaaaaaa 1 60001 name=Family readers=alice)"
  nt alice "$H_ALICE"
  run --boot
  : > "$LOG"
  STUB_SMBD_RUNNING=1 run
  check '[ "$RC" = 0 ]' "exit 0 (rc $RC: $ERR)"
  check 'grep -qxF "sv up $R/run/portcullis-sv/smbd" "$LOG"' "runit: sv up after a good run: $(grep '^sv' "$LOG")"
  check '! grep -q "^s6-svc" "$LOG"' "no s6-svc under runit"
  : > "$LOG"
  STUB_SMBD_RUNNING=1 STUB_TESTPARM_DROP='server signing' run
  check '[ "$RC" = 4 ] && grep -qxF "sv down $R/run/portcullis-sv/smbd" "$LOG"' "runit: a refusal brings smbd down with sv down (rc $RC)"
}

test_chpst_drop() {
  rm -f "$STUBS/s6-applyuidgid"
  if env PATH="$ORIG_PATH" sh -c 'command -v s6-applyuidgid' > /dev/null 2>&1; then
    echo "    (skipped: a real s6-applyuidgid is on PATH)"; return 0
  fi
  stub chpst '[ "$1" = -u ] && shift 2; exec "$@"'
  people 'person|alice|uid|20000'
  nt alice "$H_ALICE"
  run
  wait_sizes || no "the size job never finished"
  check '[ "$RC" = 0 ]' "exit 0 (rc $RC: $ERR)"
  check 'grep -q "^chpst -u :10001:10001 cat -- $R/portcullis/data/people.tsv$" "$LOG"' "people file read through chpst -u :10001:10001"
  check 'grep -q "^chpst -u :20000:20000 du -sk" "$LOG"' "du as the owner through chpst"
  # A Time Machine folder is made as the person with the folder's group.
  samba_env aaaaaaaa
  people 'person|alice|uid|20000' "$(rec aaaaaaaa 1 60001 name=Backups time_machine=true writers=alice)"
  run
  check 'grep -q "^chpst -u :20000:60001 mkdir -m 0700 -- $R/shares/aaaaaaaa/alice" "$LOG"' "chpst -u :uid:gid for the Time Machine folder"
}

# ── runner ───────────────────────────────────────────────────
ALL=$(declare -F | awk '{print $3}' | grep '^test_')
SEL=${*:-$ALL}
for CUR in $SEL; do
  echo "--- $CUR"
  setup
  "$CUR" || no "test function returned non-zero"
  teardown
done
echo
echo "$PASS passed, $FAIL failed"
if [ "$FAIL" -gt 0 ]; then printf '  %s\n' "${FAILED[@]}"; exit 1; fi
