<?php
/**
 * Smoke test for the hub's pure functions: no database, no config.php, no network, no files written.
 *
 *   php tests/smoke.php        exit 0 = all passed
 */
error_reporting(E_ALL);
$root = dirname(__DIR__) . '/hub/public/includes/sec';
require $root . '/lib.php';

$fail = 0;
function check(string $what, bool $ok): void {
    global $fail;
    echo ($ok ? 'ok   ' : 'FAIL ') . $what . "\n";
    if (!$ok) $fail++;
}

// config: no config.php, so every default is there and the DB is off
$c = sec_cfg();
check('defaults: observe mode', $c['mode'] === 'observe');
check('defaults: no database configured', sec_db() === null);

// secure defaults: no single client-chosen header (Sec-Fetch-Dest, X-Requested-With, Accept) walks past the
// challenge gate, and the Linux agent takes only signed self-updates unless the operator turns that on
check('defaults: no header skips the challenge gate', $c['challenge_skip_dest'] === false
    && $c['challenge_skip_xhr'] === false && $c['challenge_skip_accept'] === false);
$linuxAgent = (string)@file_get_contents(dirname(__DIR__) . '/agents/linux/pw-sentinel-agent.sh');
check('defaults: Linux agent refuses unsigned updates', preg_match('/^ALLOW_UNSIGNED_UPDATES=off$/m', $linuxAgent) === 1
    && preg_match('/^ALLOW_UNSIGNED_UPDATES=on$/m', $linuxAgent) === 0);

// signature tagging
$f = sec_flags(['uri' => '/search', 'qs' => "q=1' union select password from users--", 'ua' => 'Mozilla/5.0']);
check('sqli is tagged', in_array('sqli', $f, true));
$f = sec_flags(['uri' => '/index.php', 'qs' => 'page=../../etc/passwd', 'ua' => 'Mozilla/5.0']);
check('traversal is tagged', in_array('traversal', $f, true));
$f = sec_flags(['uri' => '/search', 'qs' => 'q=<script>alert(1)</script>', 'ua' => 'Mozilla/5.0']);
check('xss is tagged', in_array('xss', $f, true));
$f = sec_flags(['uri' => '/ping.php', 'qs' => 'host=x||whoami', 'ua' => 'Mozilla/5.0']);
check('cmdi is tagged', in_array('cmdi', $f, true));
$f = sec_flags(['uri' => '/search', 'qs' => 'q=select a shirt from our shop', 'ua' => 'Mozilla/5.0']);
check('plain words are not sqli', !in_array('sqli', $f, true));
$f = sec_flags(['uri' => '/', 'qs' => '', 'ua' => 'sqlmap/1.7']);
check('scanner user-agent is tagged', in_array('scanner', $f, true));
$f = sec_flags(['uri' => '/', 'qs' => '', 'ua' => '']);
check('missing user-agent is tagged', in_array('noua', $f, true));
$f = sec_flags(['uri' => '/about', 'qs' => 'ref=home', 'ua' => 'Mozilla/5.0']);
check('a clean request has no flags', $f === []);

// scoring
check('clean 200 scores 0', sec_score([], 200) === 0);
check('sqli scores above a probe', sec_score(['sqli'], 200) > sec_score(['probe'], 200));
check('score is capped at 100', sec_score(['sqli', 'cmdi', 'traversal', 'xss', 'scanner', 'decoy'], 500) === 100);
check('bookkeeping flags score nothing', sec_score(['blocked', 'tarpit'], null) === 0);

// CIDR matching
check('v4 inside /24', sec_ip_in_cidr('203.0.113.77', '203.0.113.0/24'));
check('v4 outside /24', !sec_ip_in_cidr('198.51.100.1', '203.0.113.0/24'));
check('v6 inside /64', sec_ip_in_cidr('2001:db8:1:2::abcd', '2001:db8:1:2::/64'));
check('single address', sec_ip_in_cidr('192.0.2.5', '192.0.2.5'));
check('mixed families never match', !sec_ip_in_cidr('192.0.2.5', '2001:db8::/32'));
check('trust click covers the v6 /64', sec_trust_cidr('2001:db8:1:2:3:4:5:6') === '2001:db8:1:2::/64');

// fingerprint: stable, header-shaped, 12 hex
$srv = ['HTTP_USER_AGENT' => 'curl/8.0', 'HTTP_ACCEPT' => '*/*'];
$fp = sec_fingerprint($srv);
check('fingerprint is 12 hex', is_string($fp) && preg_match('/^[0-9a-f]{12}$/', $fp) === 1);
check('fingerprint is stable', $fp === sec_fingerprint($srv));
check('no headers, no fingerprint', sec_fingerprint([]) === null);

// the example decoy catalogue
$catalogue = require $root . '/decoys.php';
$hit = $catalogue('/bait-example.env');
check('example decoy answers', is_array($hit) && $hit['type'] === 'text/plain' && $hit['body'] !== '');
check('other paths are not decoys', $catalogue('/index.php') === null);

// The site agent has ONE source (sec/agent/sentinel-agent.php). Both ways the hub hands it
// out (hub/agent.php?f=agent and the one-file connector) must resolve to that file and carry its exact bytes.
require_once $root . '/hub.php';
$agentSrc = $root . '/agent/sentinel-agent.php';
$agentBytes = (string)@file_get_contents($agentSrc);
check('agent source exists', $agentBytes !== '');
check('served path (agent.php?f=agent) is the source', sec_hub_agent_file('agent') !== ''
    && realpath(sec_hub_agent_file('agent')) === realpath($agentSrc));
check('unknown agent file is refused', sec_hub_agent_file('../lib') === '' && sec_hub_agent_file('') === '');
$hubAgentPhp = (string)@file_get_contents(dirname(__DIR__) . '/hub/public/admin/security/hub/agent.php');
check('hub/agent.php looks the file up through sec_hub_agent_file()', strpos($hubAgentPhp, 'sec_hub_agent_file(') !== false
    && strpos($hubAgentPhp, "readfile(\$path)") !== false && strpos($hubAgentPhp, "hash_file('sha256', \$path)") !== false);
$conn = sec_hub_connector(['slug' => 'example', 'name' => 'Example', 'hosts' => 'www.example.com'],
    'pws_1_' . str_repeat('0', 40), str_repeat('a', 64), 'https://sentinel.example.com/admin/security/hub');
$blob = preg_match("/\\\$A = <<<'B64'\\n(.*?)B64;/s", $conn, $mm) ? base64_decode(str_replace("\n", '', $mm[1]), true) : false;
check('connector embeds the agent byte-identically', $blob !== false && $blob === $agentBytes);
check('connector carries the source sha256', strpos($conn, "'agent_sha' => '" . hash('sha256', $agentBytes) . "'") !== false);
// one file has to work both behind a per-site stub (PWS_BASE) and as a plain single-folder install (__DIR__)
check('agent reads config from PWS_BASE, falling back to __DIR__',
    strpos($agentBytes, "\$base = defined('PWS_BASE') ? PWS_BASE : __DIR__;") !== false
    && strpos($agentBytes, "\$cf = \$base . '/sentinel-agent.config.php';") !== false);

// Release hygiene: fixes from the second export review, guarded so a later source edit can't undo them.
$top = dirname(__DIR__);
$schema = (string)@file_get_contents($top . '/hub/schema/schema.sql');
check('schema.sql creates sec_dev_net', preg_match('/CREATE TABLE IF NOT EXISTS sec_dev_net \(/', $schema) === 1);
check('schema.sql gives sec_fleet_devices a unique vpn_node_id', preg_match('/\n\s*vpn_node_id\s+BIGINT UNSIGNED NULL/', $schema) === 1
    && strpos($schema, 'UNIQUE KEY uq_sec_fleet_devices_vpn_node_id (vpn_node_id)') !== false);
$sample = require $root . '/config.sample.php';
check('config.sample ships blank dash/sweep tokens (blank = 404)', ($sample['dash_token'] ?? null) === '' && ($sample['sweep_token'] ?? null) === '');
$ignore = preg_split('/\R/', (string)@file_get_contents($top . '/.gitignore'));
check('.gitignore keeps signing and API keys out', in_array('*.key', $ignore, true) && in_array('pw-agent-signing*', $ignore, true));
// hub/install.php writes the site name into a bash script: it must be cut to a safe set, and the
// config heredoc (unquoted on purpose) must read it from a single-quoted variable, never inline.
$install = (string)@file_get_contents($top . '/hub/public/admin/security/hub/install.php');
check('install.php filters the site name', strpos($install, "preg_replace('/[^A-Za-z0-9 ._-]/', '', (string)\$site['name'])") !== false
    && strpos($install, 'SITE_NAME={$sq($name)}') !== false && strpos($install, '\$SITE_NAME (\$SLUG)') !== false);
$safe = trim(preg_replace('/[^A-Za-z0-9 ._-]/', '', "x\$(id)`id`\nEOF\n'\\"));
check('the name filter leaves nothing a shell would run', $safe === 'xididEOF');
// The owner's two store names, by sha256 so this file does not spell them out.
$store = ['015cefbabba6794695ef355874b8ce3a9b49bb78ed813ad1b4338a0dd21f4d3e',   // pragma: allowlist secret
          '7122e687bf295ea233190956ab5bba7ad313d4e9f929e12a43be840ee6358b6d'];  // pragma: allowlist secret
foreach (['includes/sec/lib.php', 'includes/sec/devices.php', 'includes/sec/seclog.php', 'admin/security/sites.php'] as $rel) {
    $words = preg_split('/[^a-z0-9]+/', strtolower((string)@file_get_contents($top . '/hub/public/' . $rel)), -1, PREG_SPLIT_NO_EMPTY);
    $words = array_flip(array_map(fn($w) => hash('sha256', $w), array_unique($words)));
    check("$rel names no store domain", !isset($words[$store[0]]) && !isset($words[$store[1]]) && count($words) > 50);
}

// Fixes from the third export review, guarded the same way.
// ingest.php: a gzip body is capped while it inflates (8x the wire cap), and a failed inflate is the plain 404.
$ingest = (string)@file_get_contents($top . '/hub/public/admin/security/hub/ingest.php');
check('ingest.php caps the inflated gzip body', strpos($ingest, '@gzdecode($raw, SEC_HUB_MAX_BODY * 8)') !== false
    && preg_match('/gzdecode\(\$raw\)/', $ingest) === 0);
// device.php writes an invite label into the Windows and Linux join scripts: cut to a safe set when the invite
// is minted and again when each script is written (older invites), never escaped by hand. The download URL
// keeps only host characters from the Host header.
$device = (string)@file_get_contents($top . '/hub/public/admin/security/hub/device.php');
check('device.php filters invite labels', strpos($device, 'function sec_dev_label_safe(string $label): string') !== false
    && strpos($device, "preg_replace('/[^A-Za-z0-9 ._-]/', '', \$label)") !== false
    && substr_count($device, '$label = sec_dev_label_safe((string)$inv[\'label\']);') === 2
    && strpos($device, "sec_dev_invite_new(\$db, sec_dev_label_safe(") !== false
    && strpos($device, "addslashes((string)\$inv['label'])") === false);
check('device.php filters the Host header in its URLs', preg_match_all('/preg_replace\(\'\/\[\^a-z0-9\.\\\\-:\]\/i\', \'\', \(string\)\(\$_SERVER\[\'HTTP_HOST\'\]/', $device) >= 4
    && substr_count($device, "\$_SERVER['HTTP_HOST']") === preg_match_all('/preg_replace\(\'\/\[\^a-z0-9\.\\\\-:\]\/i\', \'\', \(string\)\(\$_SERVER\[\'HTTP_HOST\'\]/', $device));
$label = trim(substr((string)preg_replace('/[^A-Za-z0-9 ._-]/', '', "lab\"el\n\$(id)`id`'\\;rm -rf /"), 0, 80));
check('the label filter leaves nothing a shell would run', $label === 'labelididrm -rf');
// qr.php is include-only: requested directly it is a 404; included (as here, and from devices.php) it loads.
$qrFile = $top . '/hub/public/admin/security/qr.php';
$qr = (string)@file_get_contents($qrFile);
check('qr.php answers a direct request with 404', strpos($qr, "realpath((string) (\$_SERVER['SCRIPT_FILENAME'] ?? '')) === __FILE__") !== false
    && strpos($qr, 'http_response_code(404)') !== false);
require $qrFile;
check('qr.php still loads when included', defined('SEC_QR') && function_exists('sec_qr_blocks'));
// 2026-12-24, job #731: sites.php's JSON view answers a driver error with a plain 'error' unless ?debug is on; only its
// own two RuntimeExceptions ('no database connection', schema out of date) reach the page in words.
$sites = (string)@file_get_contents($top . '/hub/public/admin/security/sites.php');
check('sites.php keeps driver error messages out of the JSON view', strpos($sites, "\$plain = \$e instanceof RuntimeException && !(\$e instanceof PDOException);") !== false
    && strpos($sites, "(\$plain ? \$e->getMessage() : 'error')") !== false
    && preg_match('/:\s*\$e->getMessage\(\)\]\);/', $sites) === 0);

echo $fail ? "$fail failed\n" : "all passed\n";
exit($fail ? 1 : 0);
