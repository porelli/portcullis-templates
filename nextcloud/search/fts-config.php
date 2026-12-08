<?php
// Portcullis: configures Nextcloud's full-text search apps (setup.sh runs
// it at every start while the setup choice fulltext_search is on, after
// the three apps are enabled). It never contacts Elasticsearch, so a
// search server that is down never blocks Nextcloud's start.
// - the framework's platform: fulltextsearch_elasticsearch;
// - files_fulltextsearch: local files, PDF and Office on; ZIP, team folders
//   and external storage off; 20 MB per file (upstream's defaults, set
//   explicitly so a change by hand is put back);
// - the platform: http://nextcloud:<password>@nextcloud-search:9200, index
//   "nextcloud". The password comes from the environment
//   (NEXTCLOUD_SEARCH_PASSWORD), never an occ argv, and the value is
//   stored sensitive (encrypted, masked in occ config:list). The
//   elasticsearch-php logger stays off (at DEBUG it would log the
//   credential) and self-signed certificates stay refused.
declare(strict_types=1);

$pw = getenv('NEXTCLOUD_SEARCH_PASSWORD');
if (!is_string($pw) || !preg_match('/^[A-Za-z0-9]{16,128}$/', $pw)) {
	fwrite(STDERR, "portcullis: NEXTCLOUD_SEARCH_PASSWORD is missing or not 16-128 letters and digits\n");
	exit(1);
}

require_once '/var/www/html/lib/base.php';

$c = \OCP\Server::get(\OCP\IAppConfig::class);
$c->setValueString('fulltextsearch', 'search_platform', 'OCA\FullTextSearch_Elasticsearch\Platform\ElasticSearchPlatform');

$files = 'files_fulltextsearch';
$c->setValueBool($files, 'files_local', true);
$c->setValueBool($files, 'files_pdf', true);
$c->setValueBool($files, 'files_office', true);
$c->setValueBool($files, 'files_zip', false);
$c->setValueBool($files, 'files_group_folders', false);
$c->setValueInt($files, 'files_external', 0);
$c->setValueInt($files, 'files_size', 20);

$es = 'fulltextsearch_elasticsearch';
$c->setValueString($es, 'elastic_host', 'http://nextcloud:' . rawurlencode($pw) . '@nextcloud-search:9200', lazy: true);
$c->updateSensitive($es, 'elastic_host', true);
$c->setValueString($es, 'elastic_index', 'nextcloud', lazy: true);
$c->setValueBool($es, 'elastic_logger_enabled', false, lazy: true);
$c->setValueBool($es, 'allow_self_signed_cert', false, lazy: true);

echo "portcullis: full-text search configured (Elasticsearch at nextcloud-search:9200, index nextcloud)\n";
