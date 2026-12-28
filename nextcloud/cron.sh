#!/bin/sh
# Portcullis: nextcloud-cron service (runs as www-data on the shared volume).
# Every minute, ONE PHP process (sync.php: Nextcloud booted once, not three
# or more `occ` runs a minute):
# - admin mapping: Nextcloud's administrators are the members of its
#   "admin" group, and user_oidc can only sync groups under their OIDC
#   names. So members of the instance's admin group (synced at each SSO
#   login) are added to "admin", and SSO accounts (backend user_oidc) that
#   are no longer in it are removed. Local accounts are never made admins.
# - local accounts (backend Database) are disabled, so an account created
#   in the Users page can't keep a usable password (setup.sh does the same
#   at every start; no password login, see the manifest).
# Every 5 minutes also Nextcloud's background jobs (cron.php), as upstream
# recommends for Docker (https://github.com/nextcloud/docker#cron).
# Both skip while Nextcloud isn't installed, is in maintenance or needs a
# database upgrade (sync.php exits 3).
set -u

: "${PORTCULLIS_ADMIN_GROUP:?}"

i=0
while :; do
  rc=0
  php -f /portcullis/sync.php || rc=$?
  case "$rc" in
    3) ;;
    *)
      [ "$rc" -eq 0 ] || echo "portcullis: admin sync / local account check failed (exit $rc)" >&2
      if [ $((i % 5)) -eq 0 ]; then
        php -f /var/www/html/cron.php || echo "portcullis: cron.php failed" >&2
      fi ;;
  esac
  i=$((i + 1))
  sleep 60
done
