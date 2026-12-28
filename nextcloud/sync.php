<?php
// Portcullis: the nextcloud-cron minute pass in ONE PHP process (cron.sh).
// It used to be three or more `occ` runs a minute (status, user:list,
// group:list, plus one per change), each booting the whole Nextcloud stack.
// Nextcloud is booted once here (lib/base.php, as cron.php does), then:
// - not installed, in maintenance or needing a database upgrade: nothing,
//   exit 3 (cron.sh then skips cron.php too). "Not installed" is read from
//   config/config.php BEFORE booting, since base.php on a fresh instance
//   would start the setup path instead;
// - local accounts (backend Database) still enabled are disabled, so an
//   account created in the Users page can't keep a usable password;
// - Nextcloud's "admin" group = the members of the instance's admin group
//   (PORTCULLIS_ADMIN_GROUP, synced by user_oidc at each SSO login): its SSO
//   accounts (backend user_oidc) not yet admins are added, and SSO accounts
//   no longer in it are removed. Local accounts are never made admins by
//   this, nor removed.
// Exit 1 when a step failed (cron.sh logs it); the other step still runs.

declare(strict_types=1);

$want = getenv('PORTCULLIS_ADMIN_GROUP');
if ($want === false || $want === '') {
	fwrite(STDERR, "portcullis: PORTCULLIS_ADMIN_GROUP is not set\n");
	exit(2);
}

// Not installed yet (no config.php, or installed => false): exit before
// base.php. Read in its own scope so $CONFIG stays out of this file's.
$installed = (static function (): bool {
	$file = '/var/www/html/config/config.php';
	if (!is_file($file) || !is_readable($file)) {
		return false;
	}
	$CONFIG = [];
	include $file;
	return is_array($CONFIG) && ($CONFIG['installed'] ?? false) === true;
})();
if (!$installed) {
	exit(3);
}

require_once '/var/www/html/lib/versioncheck.php';
require_once '/var/www/html/lib/base.php';

use OCP\IConfig;
use OCP\IGroupManager;
use OCP\IUser;
use OCP\IUserManager;

$config = \OC::$server->get(IConfig::class);
if (!$config->getSystemValueBool('installed', false)
	|| $config->getSystemValueBool('maintenance', false)
	|| \OCP\Util::needUpgrade()) {
	exit(3);
}

$users = \OC::$server->get(IUserManager::class);
$groups = \OC::$server->get(IGroupManager::class);
$rc = 0;

try {
	$local = [];
	$users->callForAllUsers(function (IUser $u) use (&$local): void {
		if ($u->getBackendClassName() === 'Database' && $u->isEnabled()) {
			$local[] = $u;
		}
	});
	foreach ($local as $u) {
		$u->setEnabled(false);
		echo 'portcullis: disabled local account ', $u->getUID(), " (Portcullis sign-in only)\n";
	}
} catch (\Throwable $e) {
	fwrite(STDERR, 'portcullis: disabling local accounts failed: ' . $e->getMessage() . "\n");
	$rc = 1;
}

try {
	$admin = $groups->get('admin');
	if ($admin === null) {
		throw new \RuntimeException('no admin group');
	}
	$src = $groups->get($want);
	$wantIds = $src === null ? [] : array_map(fn (IUser $u): string => $u->getUID(), array_values($src->getUsers()));
	$haveIds = array_map(fn (IUser $u): string => $u->getUID(), array_values($admin->getUsers()));
	foreach (array_diff($wantIds, $haveIds) as $uid) {
		$u = $users->get($uid);
		if ($u !== null && $u->getBackendClassName() === 'user_oidc') {
			$admin->addUser($u);
			echo "portcullis: $uid is now a Nextcloud admin\n";
		}
	}
	foreach (array_diff($haveIds, $wantIds) as $uid) {
		$u = $users->get($uid);
		if ($u !== null && $u->getBackendClassName() === 'user_oidc') {
			$admin->removeUser($u);
			echo "portcullis: $uid is no longer a Nextcloud admin\n";
		}
	}
} catch (\Throwable $e) {
	fwrite(STDERR, 'portcullis: admin sync failed: ' . $e->getMessage() . "\n");
	$rc = 1;
}

exit($rc);
