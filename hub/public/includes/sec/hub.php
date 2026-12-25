<?php
/**
 * PW Sentinel — hub (multi-site) library. No output, no side effects on include.
 *
 * Makes this Sentinel the CONTROL PLANE for other servers. A remote server runs
 * the thin site agent (docs/site-agent.md; outbound HTTPS only, no scoring, no
 * secrets worth having); the agent POSTs request telemetry to hub/ingest.php and
 * GETs a signed block policy from hub/policy.php. Everything that is actually
 * Sentinel — signatures, scoring, the analyst, the dashboards, tarpit logic —
 * stays here and is never shipped.
 *
 * Trust model
 *  - Each site has ONE key (pws_<id>_<40 hex>). The hub stores sha256(key) only.
 *    The key authenticates the agent to the hub; it is sent in X-Sentinel-Key.
 *  - The policy the hub hands back is SIGNED (Ed25519 via sodium, seed in
 *    config 'hub_sign_seed'); the agent carries the hub's public key and refuses
 *    anything that does not verify. A compromised hub, or anyone who steals a
 *    site key, can at most send that one site a block list — which the agent
 *    caps and expires on its own. There is no code path from hub to agent other
 *    than "here is a list of IPs".
 *  - Everything is fail-closed on the hub side (wrong key = 404, flag off = 404)
 *    and fail-OPEN on the agent side (no hub = the site just isn't watched).
 *
 * Requires: the hub tables (hub/schema/schema.sql), 'multisite' => true and
 * 'hub_sign_seed' set in config.php (beside lib.php).
 */

if (defined('SEC_HUB')) { return; }
define('SEC_HUB', 1);

if (!function_exists('sec_cfg')) { require_once __DIR__ . '/lib.php'; }

const SEC_HUB_PROTO     = 1;      // wire protocol version (agent sends "v")
const SEC_HUB_MAX_BATCH = 500;    // events per ingest call
const SEC_HUB_MAX_BODY  = 1048576;// 1 MB
const SEC_HUB_MAX_BLOCK = 2000;   // rows a policy may carry

/** Is the hub switched on at all? Both the flag and a usable signing seed. */
function sec_hub_enabled(): bool {
    $c = sec_cfg();
    return !empty($c['multisite']) && sec_hub_seed() !== null;
}

/** The 32-byte Ed25519 seed from config (64 hex chars), or null. */
function sec_hub_seed(): ?string {
    $hex = trim((string)(sec_cfg()['hub_sign_seed'] ?? ''));
    if (!preg_match('/^[0-9a-f]{64}$/i', $hex)) return null;
    return hex2bin($hex);
}

/** Hub public key as hex (what the agent config carries), or '' when sodium is missing. */
function sec_hub_pubkey_hex(): string {
    $seed = sec_hub_seed();
    if ($seed === null || !function_exists('sodium_crypto_sign_seed_keypair')) return '';
    try {
        $kp = sodium_crypto_sign_seed_keypair($seed);
        return bin2hex(sodium_crypto_sign_publickey($kp));
    } catch (\Throwable $e) { return ''; }
}

/* ===================================================================== keys */

/** Generate a fresh site key. Returned ONCE; only its hash is stored. */
function sec_hub_key_new(int $siteId): array {
    $raw = bin2hex(random_bytes(20));                      // 40 hex
    $key = 'pws_' . $siteId . '_' . $raw;
    return ['key' => $key, 'prefix' => 'pws_' . $siteId . '_' . substr($raw, 0, 6), 'hash' => hash('sha256', $key)];
}

/**
 * Authenticate a request by its X-Sentinel-Key header. Returns the sec_sites row or null. Constant-time compare on the
 * hash; lookup by prefix so a wrong key costs one indexed read.
 */
function sec_hub_auth(PDO $db, ?string $given = null): ?array {
    // Header only: a key in a query string would land in access logs.
    if ($given === null) $given = (string)($_SERVER['HTTP_X_SENTINEL_KEY'] ?? '');
    $given = trim($given);
    if (!preg_match('/^pws_(\d{1,5})_([0-9a-f]{40})$/', $given, $m)) return null;
    $prefix = 'pws_' . (int)$m[1] . '_' . substr($m[2], 0, 6);
    try {
        $st = $db->prepare('SELECT * FROM sec_sites WHERE key_prefix = ? LIMIT 1');
        $st->execute([$prefix]);
        $site = $st->fetch();
    } catch (\Throwable $e) { return null; }
    if (!$site || $site['status'] !== 'active' || (int)$site['id'] === 1) return null;
    // Gate sites: a site fed by this
    // server's own gate takes no agent. A key left over from before (site 2's
    // old standalone agent) must not add a second copy of its traffic, so it
    // is refused like a wrong key. Pre-088 rows have no 'gate': unchanged.
    if (!empty($site['gate'])) return null;
    if (!hash_equals((string)$site['key_hash'], hash('sha256', $given))) return null;
    return $site;
}

/* ============================================================ enrol tokens */

/**
 * Mint a single-use enrol token for a site (24 h). The install command carries
 * it; hub/install.php consumes it. Only the hash is stored. Returns the token.
 */
function sec_hub_enrol_new(PDO $db, int $siteId, int $hours = 24): string {
    $tok = 'enr_' . bin2hex(random_bytes(16));
    $db->prepare('UPDATE sec_sites SET enrol_hash = ?, enrol_expires = DATE_ADD(NOW(), INTERVAL ? HOUR), enrol_used = NULL WHERE id = ?')
       ->execute([hash('sha256', $tok), max(1, min(168, $hours)), $siteId]);
    sec_hub_audit($db, $siteId, 'dashboard', 'enrol_token', "valid {$hours}h");
    return $tok;
}

/**
 * Consume an enrol token: returns [site, key, pubkey] with a FRESH site key
 * (any previous key stops working), or null. One use, then it is gone.
 */
function sec_hub_enrol_consume(PDO $db, string $tok): ?array {
    $tok = trim($tok);
    if (!preg_match('/^enr_[0-9a-f]{32}$/', $tok)) return null;
    $h = hash('sha256', $tok);
    try {
        $st = $db->prepare('SELECT * FROM sec_sites WHERE enrol_hash = ? AND enrol_used IS NULL AND enrol_expires > NOW() AND status <> "revoked" AND id <> 1 LIMIT 1');
        $st->execute([$h]);
        $site = $st->fetch();
        if (!$site) return null;
        $k = sec_hub_key_new((int)$site['id']);
        $up = $db->prepare('UPDATE sec_sites SET key_prefix = ?, key_hash = ?, key_created = NOW(), enrol_used = NOW(), status = IF(status = "paused", "active", status) WHERE id = ? AND enrol_hash = ? AND enrol_used IS NULL');
        $up->execute([$k['prefix'], $k['hash'], (int)$site['id'], $h]);
        if ($up->rowCount() !== 1) return null;   // two installers raced for one token: only the first wins
    } catch (\Throwable $e) { return null; }
    sec_hub_audit($db, (int)$site['id'], 'installer', 'key_issued', $k['prefix'] . ' from ' . sec_client_ip($_SERVER));
    $site['key_prefix'] = $k['prefix'];
    return ['site' => $site, 'key' => $k['key'], 'pubkey' => sec_hub_pubkey_hex()];
}

/** The one-line install command for a token. */
function sec_hub_install_cmd(string $hubUrl, string $tok): string {
    return 'curl -fsSL "' . rtrim($hubUrl, '/') . '/install.php?t=' . $tok . '" | bash -s -- /path/to/docroot';
}

/* ====================================================== fleet self-enrol */
/*
 * The second way in: a FLEET enrol secret (pwe_…) generated once on the Sites
 * page and kept in sec_settings (hash only). A box that presents it in the
 * X-Sentinel-Enrol header creates its own site row, gets a key minted and the
 * installer streamed — no click on the hub per site. What the secret can do
 * is exactly that and nothing else: it reads nothing, blocks nothing, and
 * cannot touch an existing site. Revoke it on the Sites page when the
 * onboarding round is over; new self-enrols are capped per hour.
 */

/** Current fleet-enrol state for the Sites page (never the secret). */
function sec_hub_fleet_enrol_info(): array {
    $s = sec_setting('hub_enrol');
    if (!is_array($s) || empty($s['hash'])) return ['active' => false];
    $exp = isset($s['expires']) ? (int)$s['expires'] : 0;
    return ['active' => $exp === 0 || $exp > time(), 'prefix' => (string)($s['prefix'] ?? ''),
            'created' => (int)($s['created'] ?? 0), 'expires' => $exp, 'count' => (int)($s['count'] ?? 0)];
}

/** Mint (or rotate) the fleet enrol secret. $hours 0 = no expiry. Returned once. */
function sec_hub_fleet_enrol_new(PDO $db, int $hours = 168): string {
    $raw = bin2hex(random_bytes(20));
    $sec = 'pwe_' . $raw;
    $hours = max(0, min(24 * 365, $hours));
    sec_setting_set('hub_enrol', ['hash' => hash('sha256', $sec), 'prefix' => 'pwe_' . substr($raw, 0, 6), 'created' => time(),
                                  'expires' => $hours ? time() + $hours * 3600 : 0, 'count' => 0], 'sites');
    sec_hub_audit($db, 1, 'dashboard', 'fleet_enrol', $hours ? "valid {$hours}h" : 'no expiry');
    return $sec;
}

function sec_hub_fleet_enrol_revoke(PDO $db): void {
    sec_setting_set('hub_enrol', null, 'sites');
    sec_hub_audit($db, 1, 'dashboard', 'fleet_enrol_revoked');
}

/** Slug from a free-text name (same rule the Sites page uses). */
function sec_hub_slug(string $s): string {
    $s = strtolower(trim($s));
    $s = preg_replace('/[^a-z0-9]+/', '-', $s);
    return trim(substr($s, 0, 40), '-');
}

/**
 * Self-enrol: a box presents the fleet secret + a name → new site row + key.
 * Same return shape as sec_hub_enrol_consume(). Null on any doubt.
 */
function sec_hub_self_enrol(PDO $db, string $secret, string $name, string $hosts = ''): ?array {
    $secret = trim($secret);
    if (!preg_match('/^pwe_[0-9a-f]{40}$/', $secret)) return null;
    $s = sec_settings(true)['hub_enrol'] ?? null;      // fresh read: a revoke must bite at once
    if (!is_array($s) || empty($s['hash']) || !hash_equals((string)$s['hash'], hash('sha256', $secret))) return null;
    $exp = (int)($s['expires'] ?? 0);
    if ($exp !== 0 && $exp <= time()) return null;
    try {
        $n = (int)$db->query('SELECT COUNT(*) FROM sec_site_audit WHERE action = "self_enrol" AND ts >= (NOW() - INTERVAL 1 HOUR)')->fetchColumn();
        if ($n >= 20) return null;                     // a leaked secret can make noise, not a flood
    } catch (\Throwable $e) { return null; }
    $name = mb_substr(trim(preg_replace('/[\x00-\x1F\x7F]/u', ' ', $name)), 0, 120);
    $hosts = mb_substr(trim(preg_replace('/[^a-z0-9.,\-: ]/i', '', $hosts)), 0, 255);
    if ($name === '') $name = $hosts !== '' ? explode(',', $hosts)[0] : 'site ' . gmdate('Y-m-d H:i');
    $base = sec_hub_slug($name) ?: 'site';
    try {
        $slug = $base;
        for ($i = 2; $i < 50; $i++) {
            $st = $db->prepare('SELECT 1 FROM sec_sites WHERE slug = ?'); $st->execute([$slug]);
            if (!$st->fetch()) break;
            $slug = substr($base, 0, 36) . '-' . $i;
        }
        $ip = sec_client_ip($_SERVER);
        $db->prepare('INSERT INTO sec_sites (slug, name, hosts, inherit_fleet, store_qs, notes) VALUES (?,?,?,1,0,?)')
           ->execute([$slug, $name, $hosts ?: null, 'self-enrolled from ' . $ip . ' ' . gmdate('Y-m-d H:i') . ' UTC']);
        $id = (int)$db->lastInsertId();
        $k  = sec_hub_key_new($id);
        $db->prepare('UPDATE sec_sites SET key_prefix = ?, key_hash = ?, key_created = NOW() WHERE id = ?')->execute([$k['prefix'], $k['hash'], $id]);
        $site = $db->query('SELECT * FROM sec_sites WHERE id = ' . $id)->fetch();
    } catch (\Throwable $e) { return null; }
    sec_hub_audit($db, $id, 'installer', 'self_enrol', "$slug ($name) from $ip with " . ($s['prefix'] ?? 'pwe_?'));
    sec_hub_audit($db, $id, 'installer', 'key_issued', $k['prefix'] . ' from ' . $ip);
    $s['count'] = (int)($s['count'] ?? 0) + 1;
    sec_setting_set('hub_enrol', $s, 'installer');
    return ['site' => $site, 'key' => $k['key'], 'pubkey' => sec_hub_pubkey_hex()];
}

/** The one-line self-enrol command (bash) for a fleet secret. */
function sec_hub_self_enrol_cmd(string $hubUrl, string $sec): string {
    return 'curl -fsSL -H "X-Sentinel-Enrol: ' . $sec . '" "' . rtrim($hubUrl, '/') . '/install.php?name=SITE-NAME" | bash -s -- /path/to/docroot';
}

/* sentinel-agent.php has one source:
 * sec/agent/sentinel-agent.php is THE agent; the copy
 * in the repo's sentinel-agent/ folder (the deploy ships it to the shared
 * _src/ folder the sibling sites' stubs require) is generated from it by
 * sentinel-agent/build.php, and the smoke test fails if the two drift.
 * Every place the hub hands out an agent file (hub/agent.php?f=…, the
 * one-file connector below) asks this one function for the path, so they
 * cannot drift from each other either. */
const SEC_HUB_AGENT_FILES = ['agent' => 'sentinel-agent.php', 'shipper' => 'shipper.php', 'sample' => 'sentinel-agent.config.sample.php'];

/** Absolute path of a served agent file ('agent' | 'shipper' | 'sample'), or '' if unknown / missing. */
function sec_hub_agent_file(string $which): string {
    $f = SEC_HUB_AGENT_FILES[$which] ?? null;
    if ($f === null) return '';
    $p = __DIR__ . '/agent/' . $f;
    return is_file($p) ? $p : '';
}

/* ============================================================== connector */

/**
 * The third way in: ONE downloadable PHP file with the site's key, the hub's
 * public key, the agent and the shipper baked in. Copy it to the server and
 *
 *   php sentinel-connect-<slug>.php /path/to/docroot [--log=…] [--dir=…]
 *
 * installs everything (no curl, no bash — works on Windows/IIS too) and
 * checks in. Over the web it does nothing (404). The file IS the key: keep
 * it like one, delete it after the install, revoke on the hub if it leaks.
 */
function sec_hub_connector(array $site, string $key, string $pub, string $hubUrl): string {
    $pa = sec_hub_agent_file('agent');
    $ps = sec_hub_agent_file('shipper');
    $agent = $pa !== '' ? (string)@file_get_contents($pa) : '';
    $ship  = $ps !== '' ? (string)@file_get_contents($ps) : '';
    $slug  = preg_replace('/[^a-z0-9-]/', '', (string)$site['slug']);
    $name  = str_replace(['*/', "\r", "\n"], ' ', (string)$site['name']);
    $host  = preg_replace('/[^a-z0-9.\-:]/i', '', trim(explode(',', (string)($site['hosts'] ?? ''))[0] ?? ''));
    if ($agent === '' || $ship === '') return '';
    $made  = gmdate('Y-m-d\TH:i:s\Z');
    $meta  = var_export(['hub' => rtrim($hubUrl, '/'), 'key' => $key, 'pub' => $pub, 'slug' => $slug, 'name' => (string)$site['name'], 'host' => $host,
                         'made' => $made, 'agent_sha' => hash('sha256', $agent), 'shipper_sha' => hash('sha256', $ship)], true);
    $blobA = chunk_split(base64_encode($agent), 120, "\n");
    $blobS = chunk_split(base64_encode($ship), 120, "\n");
    return <<<PHP
<?php
/**
 * PW Sentinel connector — {$name} ({$slug}). Made {$made} by {$hubUrl}.
 *
 * ONE file: this site's key, the hub's public key, the agent and the log
 * shipper. Copy it anywhere on the server that runs the site and, as the
 * user that owns the site:
 *
 *   php sentinel-connect-{$slug}.php /path/to/docroot            PHP site (auto_prepend)
 *   php sentinel-connect-{$slug}.php --log=/var/log/nginx/access.log   not PHP: log shipper
 *   options: --dir=/install/dir (default ~/sentinel-agent/{$slug}, outside the web root)
 *            --mode=prepend|shipper   --yes (no prompt)
 *
 * It writes sentinel-agent.php, shipper.php and sentinel-agent.config.php
 * (observe mode) to the install dir, adds the auto_prepend_file line to
 * <docroot>/.user.ini, checks the hub is reachable and reports in. Nothing
 * is refused until BOTH the config says 'enforce' AND the hub's switch for
 * this site is on. THIS FILE IS THE KEY: delete it after the install
 * (it offers to); if it leaks, revoke or rotate the site on the hub.
 * Served over the web it does nothing.
 */
if (PHP_SAPI !== 'cli') { http_response_code(404); echo "Not found\\n"; exit; }
\$M = {$meta};
\$A = <<<'B64'
{$blobA}B64;
\$S = <<<'B64'
{$blobS}B64;

\$say = static function (string \$s): void { fwrite(STDOUT, "  \$s\\n"); };
\$die = static function (string \$s): void { fwrite(STDERR, "ERROR: \$s\\n"); exit(1); };
\$mode = 'prepend'; \$log = ''; \$dir = (string)getenv('SENTINEL_DIR'); \$docroot = ''; \$yes = false;
foreach (array_slice(\$argv, 1) as \$a) {
    if (strpos(\$a, '--log=') === 0)       { \$log = substr(\$a, 6); \$mode = 'shipper'; }
    elseif (strpos(\$a, '--mode=') === 0)  { \$mode = substr(\$a, 7); }
    elseif (strpos(\$a, '--dir=') === 0)   { \$dir = substr(\$a, 6); }
    elseif (\$a === '--yes' || \$a === '-y') { \$yes = true; }
    elseif (\$a === '-h' || \$a === '--help' || (\$a !== '' && \$a[0] === '-')) { fwrite(STDERR, "usage: php " . basename(__FILE__) . " /path/to/docroot [--log=ACCESS_LOG] [--dir=DIR] [--mode=prepend|shipper] [--yes]\\n"); exit(2); }
    else \$docroot = \$a;
}
echo "== PW Sentinel connector: {\$M['slug']} (\$mode)\\n";
if (PHP_VERSION_ID < 70200) \$die('PHP ' . PHP_VERSION . ' is too old (need 7.2+)');
\$agent = base64_decode(\$A, true); \$ship = base64_decode(\$S, true);
if (\$agent === false || hash('sha256', \$agent) !== \$M['agent_sha'])  \$die('embedded agent is corrupt — download the connector again');
if (\$ship === false  || hash('sha256', \$ship)  !== \$M['shipper_sha']) \$die('embedded shipper is corrupt — download the connector again');
\$win = DIRECTORY_SEPARATOR === '\\\\';
if (\$mode === 'prepend') {
    if (\$docroot === '') \$docroot = getcwd();
    if (!is_dir(\$docroot)) \$die("docroot \$docroot does not exist");
    \$docroot = realpath(\$docroot);
} elseif (\$mode === 'shipper') {
    if (\$log === '') \$die('shipper mode needs --log=/path/to/access.log');
} else \$die("unknown mode \$mode");
if (\$dir === '') {
    \$home = (string)(getenv('HOME') ?: getenv('USERPROFILE'));
    if (\$home !== '' && is_writable(\$home)) \$dir = \$home . DIRECTORY_SEPARATOR . 'sentinel-agent' . DIRECTORY_SEPARATOR . \$M['slug'];
    elseif (\$docroot !== '') \$dir = dirname(\$docroot) . DIRECTORY_SEPARATOR . 'sentinel-agent' . DIRECTORY_SEPARATOR . \$M['slug'];
    else \$dir = getcwd() . DIRECTORY_SEPARATOR . 'sentinel-agent' . DIRECTORY_SEPARATOR . \$M['slug'];
}
if (!is_dir(\$dir . '/spool') && !@mkdir(\$dir . '/spool', 0700, true)) \$die("cannot create \$dir");
\$dir = realpath(\$dir); @chmod(\$dir, 0700);
if (\$docroot !== '' && strpos(\$dir . DIRECTORY_SEPARATOR, \$docroot . DIRECTORY_SEPARATOR) === 0) \$say("WARNING: \$dir is inside the web root; pass --dir= somewhere outside if you can");
\$say("install dir: \$dir");
\$q = static function (string \$v): string { return "'" . str_replace(["\\\\", "'"], ["\\\\\\\\", "\\\\'"], \$v) . "'"; };
if (!file_put_contents(\$dir . '/sentinel-agent.php', \$agent, LOCK_EX)) \$die('cannot write the agent');
if (!file_put_contents(\$dir . '/shipper.php', \$ship, LOCK_EX)) \$die('cannot write the shipper');
\$cfgFile = \$dir . '/sentinel-agent.config.php';
if (is_file(\$cfgFile) && filesize(\$cfgFile) > 0) { copy(\$cfgFile, \$cfgFile . '.bak-' . gmdate('YmdHis')); \$say('existing config backed up'); }
\$cfg = "<?php\\n// PW Sentinel agent — " . preg_replace('/[^\\w .,()\\-]/u', ' ', \$M['name']) . " ({\$M['slug']}). Installed " . gmdate('Y-m-d\\TH:i:s\\Z') . " on " . gethostname() . " by the connector.\\n"
     . "return [\\n"
     . "    'hub_url'     => " . \$q(\$M['hub'] . '/') . ",\\n"
     . "    'site_key'    => " . \$q(\$M['key']) . ",\\n"
     . "    'hub_pubkey'  => " . \$q(\$M['pub']) . ",\\n"
     . "    'mode'        => 'observe',          // 'enforce' only after the hub's switch for this site is on too\\n"
     . "    'trusted_ips' => [],                 // never refused here: office egress, monitoring\\n"
     . "    'skip_prefix' => [],                 // paths never reported: ['/health']\\n"
     . "    'behind_proxy' => false,             // true + proxy_header if YOUR OWN proxy sits in front\\n"
     . "    'proxy_header' => 'HTTP_X_FORWARDED_FOR',\\n"
     . "    'strip_query' => false,\\n"
     . "    'anon_ip'     => false,\\n"
     . "    'spool_dir'   => " . \$q(\$dir . '/spool') . ",\\n"
     . "];\\n";
if (!file_put_contents(\$cfgFile, \$cfg, LOCK_EX)) \$die('cannot write the config');
@chmod(\$cfgFile, 0600);
foreach (['sentinel-agent.php', 'shipper.php', 'sentinel-agent.config.php'] as \$f) {
    exec('php -l ' . escapeshellarg(\$dir . '/' . \$f) . ' 2>&1', \$o, \$rc);
    if (\$rc !== 0) \$die("\$f did not parse: " . implode(' ', \$o));
}
\$say('agent, shipper and config written');
if (\$mode === 'prepend') {
    \$ini = \$docroot . DIRECTORY_SEPARATOR . '.user.ini';
    \$cur = is_file(\$ini) ? (string)file_get_contents(\$ini) : '';
    if (preg_match('/^\\s*auto_prepend_file/m', \$cur)) {
        \$say("\$ini already sets auto_prepend_file — NOT changed:");
        foreach (preg_grep('/auto_prepend_file/', explode("\\n", \$cur)) as \$l) \$say("      \$l");
        \$say("chain it: make that file require_once '\$dir/sentinel-agent.php'; or set auto_prepend_file in php.ini / the FPM pool instead");
    } else {
        \$line = (\$cur !== '' && substr(\$cur, -1) !== "\\n" ? "\\n" : '') . 'auto_prepend_file = ' . \$dir . DIRECTORY_SEPARATOR . "sentinel-agent.php\\n";
        file_put_contents(\$ini, \$line, FILE_APPEND | LOCK_EX) !== false ? \$say("prepend added to \$ini") : \$say("could not write \$ini — add by hand: auto_prepend_file = \$dir/sentinel-agent.php");
        \$say("(mod_php? .htaccess:  php_value auto_prepend_file \$dir/sentinel-agent.php ; FPM pool / php.ini: auto_prepend_file = \$dir/sentinel-agent.php)");
    }
} else {
    \$fmt = preg_match('/W3SVC|u_ex/i', \$log) ? 'w3c' : 'combined';
    \$run = \$win ? \$dir . '\\\\run-shipper.cmd' : \$dir . '/run-shipper.sh';
    \$cmd = 'php ' . \$q(\$dir . '/shipper.php') . ' --config=' . \$q(\$cfgFile) . ' --log=' . \$q(\$log) . " --format=\$fmt" . (\$M['host'] !== '' ? ' --host=' . \$q(\$M['host']) : '');
    file_put_contents(\$run, \$win ? "@echo off\\r\\n" . str_replace("'", '"', \$cmd) . " %*\\r\\n" : "#!/bin/bash\\nexec \$cmd \\"\\\$@\\"\\n", LOCK_EX);
    @chmod(\$run, 0700);
    \$say("shipper written: \$run (log \$log, format \$fmt)");
    \$say(\$win ? "run it as a scheduled task every minute with --once, or as a service" : "run it as a service, or every minute from cron:  * * * * * \$run --once >/dev/null 2>&1");
    \$say("enforce later by including the deny file it writes: \$dir/spool/deny.nginx.conf / deny.apache.conf / deny.ips.txt");
}
/* ---- can this box reach the hub? ---- */
\$http = static function (string \$url, string \$key, ?string \$body = null): int {
    if (function_exists('curl_init')) {
        \$c = curl_init(\$url);
        curl_setopt_array(\$c, [CURLOPT_RETURNTRANSFER => true, CURLOPT_TIMEOUT => 12, CURLOPT_HTTPHEADER => ['X-Sentinel-Key: ' . \$key], CURLOPT_FOLLOWLOCATION => false]);
        if (\$body !== null) { curl_setopt(\$c, CURLOPT_POST, true); curl_setopt(\$c, CURLOPT_POSTFIELDS, \$body); }
        curl_exec(\$c); \$code = (int)curl_getinfo(\$c, CURLINFO_RESPONSE_CODE); curl_close(\$c); return \$code;
    }
    \$ctx = stream_context_create(['http' => ['method' => \$body === null ? 'GET' : 'POST', 'timeout' => 12, 'ignore_errors' => true,
                                              'header' => "X-Sentinel-Key: \$key\\r\\n" . (\$body === null ? '' : "Content-Type: text/plain\\r\\n"), 'content' => (string)\$body]]);
    @file_get_contents(\$url, false, \$ctx);
    return isset(\$http_response_header[0]) && preg_match('~ (\\d{3}) ~', \$http_response_header[0], \$m) ? (int)\$m[1] : 0;
};
\$code = \$http(\$M['hub'] . '/policy.php', \$M['key']);
\$code === 200 ? \$say('hub reachable, policy issued') : \$say("WARNING: hub answered \$code for policy.php — check outbound HTTPS from this box");
\$note = 'php ' . PHP_VERSION . "; \$mode; dir \$dir; " . (\$docroot !== '' ? "docroot \$docroot" : "log \$log") . '; ' . PHP_OS . ' ' . gethostname() . '; connector';
\$http(\$M['hub'] . '/install.php?fmt=report', \$M['key'], \$note);
if (\$mode === 'prepend' && \$M['host'] !== '') { @file_get_contents('https://' . \$M['host'] . '/', false, stream_context_create(['http' => ['timeout' => 15, 'ignore_errors' => true]])); \$say("requested https://{\$M['host']}/ once; PHP re-reads .user.ini within 5 min, then this site's card on the hub goes green"); }
echo "== done. Observe mode. Nothing is refused until BOTH the config says 'enforce' AND the hub's switch for {\$M['slug']} is on.\\n";
/* ---- this file is the key ---- */
\$me = realpath(__FILE__);
if (\$yes) { @unlink(\$me); \$say('connector file deleted (it held the key)'); }
elseif (stream_isatty(STDIN)) {
    fwrite(STDOUT, "  delete this connector file now? It holds the site key and is no longer needed. [Y/n] ");
    \$ans = strtolower(trim((string)fgets(STDIN)));
    if (\$ans === '' || \$ans === 'y' || \$ans === 'yes') { @unlink(\$me) ? \$say('deleted') : \$say('could not delete — remove it yourself'); } else \$say("kept — remember: \$me holds the key");
} else \$say("NOTE: \$me holds the site key — delete it (or rerun with --yes)");

PHP;
}

/** Deny like every other Sentinel endpoint: a plain 404, never a 403. */
function sec_hub_deny(): void {
    http_response_code(404);
    header('Content-Type: text/plain; charset=utf-8');
    header('Cache-Control: no-store');
    echo "Not found\n";
    exit;
}

function sec_hub_audit(PDO $db, int $siteId, string $actor, string $action, ?string $detail = null): void {
    try {
        $db->prepare('INSERT INTO sec_site_audit (site_id, actor, action, detail) VALUES (?,?,?,?)')
           ->execute([$siteId, mb_substr($actor, 0, 40), mb_substr($action, 0, 40), $detail === null ? null : mb_substr($detail, 0, 500)]);
    } catch (\Throwable $e) {}
}

/* =================================================================== ingest */

/**
 * Normalise one event from the wire into the row we store. Returns null for
 * anything unusable. Scoring reuses lib.php's sec_flags / sec_score, so a
 * remote site gets exactly the same signature tagging as this one — that is
 * the point of keeping the logic here.
 */
function sec_hub_event(array $site, array $e): ?array {
    $cut = static fn($v, int $n) => ($v === null || $v === '') ? null : mb_substr((string)$v, 0, $n);
    $ip  = trim((string)($e['ip'] ?? ''));
    if ($ip !== '' && !filter_var($ip, FILTER_VALIDATE_IP)) {
        // Agent-side anonymised IP (anon_ip): "h:<12 hex>". Keep as a label, no packed form.
        if (!preg_match('/^h:[0-9a-f]{12}$/', $ip)) $ip = '';
    }
    $uri = (string)($e['u'] ?? '');
    if ($uri === '' ) return null;
    $qs  = $cut($e['q'] ?? null, 768);
    $ctx = [
        'uri'     => $uri,
        'qs'      => $qs ?? '',
        'referer' => (string)($e['r'] ?? ''),
        'ua'      => (string)($e['ua'] ?? ''),
    ];
    $flags  = sec_flags($ctx);
    // Same reputation prior as the hub's own requests (feeds.php), when the
    // address is real (not an agent-side hash).
    if (filter_var($ip, FILTER_VALIDATE_IP)) {
        try { require_once __DIR__ . '/feeds.php'; $flags = array_merge($flags, sec_feed_flags($ip)); } catch (\Throwable $e) {}
    }
    // The agent marks the requests it refused itself ('x' => 'refused'), so
    // "refused by agent" can be counted the same way as here ('blocked').
    if (($e['x'] ?? '') === 'refused' && !in_array('blocked', $flags, true)) $flags[] = 'blocked';
    $status = isset($e['s']) && is_numeric($e['s']) ? (int)$e['s'] : null;
    $t      = isset($e['t']) && is_numeric($e['t']) ? (float)$e['t'] : null;
    $cts    = null;
    if ($t !== null && $t > 1e9 && $t < 4e9) {
        $cts = gmdate('Y-m-d H:i:s', (int)$t) . sprintf('.%03d', (int)round(($t - floor($t)) * 1000));
    }
    return [
        'cts'     => $cts,
        'ip'      => filter_var($ip, FILTER_VALIDATE_IP) ? (@inet_pton($ip) ?: null) : null,
        'ip_str'  => $cut($ip, 45),
        'country' => $cut(strtoupper((string)($e['c'] ?? '')), 2),
        'method'  => $cut(strtoupper((string)($e['m'] ?? '')), 8),
        'host'    => $cut($e['h'] ?? null, 128),
        'uri'     => $cut($uri, 512),
        'qs'      => !empty($site['store_qs']) ? $qs : null,     // scored above, stored only if the site allows
        'referer' => $cut($e['r'] ?? null, 512),
        'ua'      => $cut($e['ua'] ?? null, 512),
        'fp'      => preg_match('/^[0-9a-f]{12}$/', (string)($e['fp'] ?? '')) ? $e['fp'] : null,
        'status'  => $status,
        'dur_ms'  => isset($e['d']) && is_numeric($e['d']) ? max(0, min(2147483647, (int)$e['d'])) : null,
        'score'   => sec_score($flags, $status),
        'flags'   => $flags ? implode(',', $flags) : null,
    ];
}

/** Insert a batch of normalised rows. Returns the number stored. */
function sec_hub_store(PDO $db, int $siteId, array $rows): int {
    if (!$rows) return 0;
    $st = $db->prepare(
        'INSERT INTO sec_site_events
           (site_id, cts, ip, ip_str, country, method, host, uri, qs, referer, ua, fp, status, dur_ms, score, flags)
         VALUES (:site, :cts, :ip, :ip_str, :country, :method, :host, :uri, :qs, :referer, :ua, :fp, :status, :dur_ms, :score, :flags)');
    $n = 0;
    $db->beginTransaction();
    try {
        foreach ($rows as $r) {
            $st->bindValue(':site',    $siteId, PDO::PARAM_INT);
            $st->bindValue(':cts',     $r['cts']);
            $st->bindValue(':ip',      $r['ip'], $r['ip'] === null ? PDO::PARAM_NULL : PDO::PARAM_LOB);
            foreach (['ip_str','country','method','host','uri','qs','referer','ua','fp','flags'] as $k) $st->bindValue(":$k", $r[$k]);
            $st->bindValue(':status',  $r['status'], $r['status'] === null ? PDO::PARAM_NULL : PDO::PARAM_INT);
            $st->bindValue(':dur_ms',  $r['dur_ms'], $r['dur_ms'] === null ? PDO::PARAM_NULL : PDO::PARAM_INT);
            $st->bindValue(':score',   (int)$r['score'], PDO::PARAM_INT);
            $st->execute();
            $n++;
        }
        $db->commit();
    } catch (\Throwable $e) {
        try { $db->rollBack(); } catch (\Throwable $e2) {}
        throw $e;
    }
    return $n;
}

/** Record an agent check-in on the site row (last seen, versions, totals). */
function sec_hub_touch(PDO $db, int $siteId, array $agent, int $added = 0, ?string $policyRev = null): void {
    $cut = static fn($v, int $n) => ($v === null || $v === '') ? null : mb_substr((string)$v, 0, $n);
    try {
        $db->prepare(
            'UPDATE sec_sites
                SET last_seen = NOW(3), last_ip = ?, agent_ver = COALESCE(?, agent_ver),
                    agent_mode = COALESCE(?, agent_mode), agent_php = COALESCE(?, agent_php),
                    policy_rev = COALESCE(?, policy_rev), events_total = events_total + ?
              WHERE id = ?')
           ->execute([
               $cut(sec_client_ip($_SERVER), 45),
               $cut($agent['ver'] ?? null, 20), $cut($agent['mode'] ?? null, 10), $cut($agent['php'] ?? null, 20),
               $policyRev !== null && preg_match('/^[0-9a-f]{16}$/', $policyRev) ? $policyRev : null,
               $added, $siteId]);
    } catch (\Throwable $e) {}
}

/* =================================================================== policy */

/**
 * The block rows that apply to one site:
 *   fleet-wide rows ('all') when the site inherits them, or when the site
 *   made them itself; plus its own site-scoped rows. Active only.
 */
function sec_hub_policy_rows(PDO $db, array $site): array {
    $sid = (int)$site['id'];
    $sql = 'SELECT ip_str, mode, reason, UNIX_TIMESTAMP(expires) AS until_ts
              FROM sec_blocklist
             WHERE (expires IS NULL OR expires > NOW(3))
               AND ( (scope = "all" AND (? = 1 OR site_id = ?)) OR (scope = "site" AND site_id = ?) )
             ORDER BY ip_str
             LIMIT ' . SEC_HUB_MAX_BLOCK;
    $st = $db->prepare($sql);
    $st->execute([(int)!empty($site['inherit_fleet']), $sid, $sid]);
    $out = [];
    foreach ($st->fetchAll() as $r) {
        if (!filter_var($r['ip_str'], FILTER_VALIDATE_IP)) continue;
        if ($r['mode'] === 'challenge') continue;      // an agent cannot serve the puzzle; hub-only
        $out[] = [
            'ip'    => $r['ip_str'],
            'mode'  => $r['mode'] === 'tarpit' ? 'tarpit' : 'block',
            'until' => $r['until_ts'] ? (int)$r['until_ts'] : 0,
            'why'   => mb_substr((string)$r['reason'], 0, 60),
        ];
    }
    return $out;
}

/** Build the policy document for a site (unsigned array). */
function sec_hub_policy(PDO $db, array $site): array {
    $c    = sec_cfg();
    $rows = sec_hub_policy_rows($db, $site);
    // rev changes whenever the effective list or the site's switches change.
    $rev  = substr(hash('sha256', json_encode([$rows, (int)$site['enforce'], (int)$site['inherit_fleet']])), 0, 16);
    return [
        'v'        => SEC_HUB_PROTO,
        'site'     => $site['slug'],
        'site_id'  => (int)$site['id'],
        'rev'      => $rev,
        'issued'   => time(),
        'ttl'      => max(30, min(3600, (int)($c['hub_policy_ttl_s'] ?? 60))),     // re-pull interval the agent should use
        'max_age'  => max(300, min(86400, (int)($c['hub_policy_max_age_s'] ?? 3600))),// after this, the agent stops enforcing
        'enforce'  => (bool)$site['enforce'],
        'tarpit_s' => max(0, min(60, (int)($c['hub_tarpit_s'] ?? 0))),             // 0 = plain 429 on the agent
        'block'    => $rows,
    ];
}

/**
 * Sign + envelope a policy. Wire format:
 *   { "p": base64(canonical JSON), "s": hex Ed25519 sig | "", "h": hex HMAC-SHA256 }
 * The agent verifies over the base64-DECODED bytes, so there is no
 * re-serialisation ambiguity. HMAC key = sha256(site key), which both sides
 * can derive and the hub never stores in the clear (it stores the hash, which
 * IS the HMAC key — fine: holding the site key already lets you speak for that
 * site, and a forged policy can only reach that same site's agent).
 */
function sec_hub_envelope(array $policy, array $site): string {
    $canon = json_encode($policy, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
    $sig = '';
    $seed = sec_hub_seed();
    if ($seed !== null && function_exists('sodium_crypto_sign_detached')) {
        try {
            $kp  = sodium_crypto_sign_seed_keypair($seed);
            $sig = bin2hex(sodium_crypto_sign_detached($canon, sodium_crypto_sign_secretkey($kp)));
        } catch (\Throwable $e) { $sig = ''; }
    }
    $hmac = hash_hmac('sha256', $canon, (string)$site['key_hash']);
    return json_encode(['p' => base64_encode($canon), 's' => $sig, 'h' => $hmac], JSON_UNESCAPED_SLASHES);
}

/* ============================================================ scoped blocks */

/**
 * Block an IP for one site or the whole fleet, from the Sites page or the
 * analyst. Goes to the same sec_blocklist as every other block so expiry,
 * hits and the dashboard all still see it. Only fleet-wide rows are mirrored
 * to this hub's Cloudflare edge (a site-scoped block is another server's
 * business, not sentinel.example.com's zone).
 *
 * If the IP is already on the list fleet-wide, a site-scoped request leaves
 * it fleet-wide (the wider block wins); a fleet-wide request upgrades a
 * site-scoped row.
 */
function sec_hub_block_ip(PDO $db, string $ip, string $reason, int $ttlDays, string $mode, int $siteId, string $scope): bool {
    // Public addresses only: an agent never refuses private/loopback/link-local
    // ranges anyway, and a hub must not be talked into listing them.
    if (!filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE) || sec_is_trusted($ip)) return false;
    // Nor the network an enrolled phone checks in from (lib.php sec_dev_shield).
    if (sec_dev_shield($db, $ip) !== null) return false;
    $mode   = $mode === 'tarpit' ? 'tarpit' : 'block';
    $scope  = $scope === 'site' ? 'site' : 'all';
    $reason = mb_substr($reason, 0, 190);
    try {
        $cur = $db->prepare('SELECT scope, site_id, expires FROM sec_blocklist WHERE ip_str = ? AND (expires IS NULL OR expires > NOW(3)) LIMIT 1');
        $cur->execute([$ip]);
        $row = $cur->fetch();
        if ($row && $row['scope'] === 'all' && $scope === 'site') {
            // Already blocked fleet-wide: the wider block stands, untouched.
            sec_hub_audit($db, $siteId, 'dashboard', $mode, "$ip already fleet-wide; left as is");
            return true;
        }
        $sql = $ttlDays > 0
            ? 'INSERT INTO sec_blocklist (ip_str, site_id, scope, mode, reason, expires)
               VALUES (?, ?, ?, ?, ?, DATE_ADD(NOW(3), INTERVAL ? DAY))
               ON DUPLICATE KEY UPDATE site_id = VALUES(site_id), scope = VALUES(scope), mode = VALUES(mode), reason = VALUES(reason), expires = VALUES(expires)'
            : 'INSERT INTO sec_blocklist (ip_str, site_id, scope, mode, reason, expires)
               VALUES (?, ?, ?, ?, ?, NULL)
               ON DUPLICATE KEY UPDATE site_id = VALUES(site_id), scope = VALUES(scope), mode = VALUES(mode), reason = VALUES(reason), expires = NULL';
        $args = [$ip, $siteId, $scope, $mode, $reason];
        if ($ttlDays > 0) $args[] = $ttlDays;
        $db->prepare($sql)->execute($args);
    } catch (\Throwable $e) { return false; }
    if ($scope === 'all' && $mode === 'block') sec_cf_push_block($db, $ip, $reason);
    sec_hub_audit($db, $siteId, 'dashboard', $mode, "$ip scope=$scope ttl={$ttlDays}d $reason");
    return true;
}

/* ============================================================= site stats */

/** Per-site headline numbers for a window of $days (today = 1). */
// $thr 0 (the default) means the configured line, sec_hostile_min().
// Gate sites: $gate = the site is fed by
// this server's own gate, so its rows are in sec_events (site_id = N), not in
// sec_site_events. Each request is in exactly one of the two.
function sec_hub_site_table(bool $gate): string {
    return $gate ? 'sec_events' : 'sec_site_events';
}
function sec_hub_site_stats(PDO $db, int $siteId, int $days, int $thr = 0, bool $gate = false): array {
    if ($thr <= 0) $thr = sec_hostile_min();
    $st = $db->prepare(
        'SELECT COUNT(*) AS hits,
                COUNT(DISTINCT ip_str) AS ips,
                SUM(score >= ?) AS hostile,
                COUNT(DISTINCT CASE WHEN score >= ? THEN ip_str END) AS hostile_ips,
                SUM(status >= 400) AS errs,
                SUM(FIND_IN_SET("blocked", COALESCE(flags,"")) > 0) AS refused,
                MAX(ts) AS last_event
           FROM ' . sec_hub_site_table($gate) . '
          WHERE site_id = ? AND ts >= (NOW() - INTERVAL ? DAY)');
    $st->execute([$thr, $thr, $siteId, $days]);
    $r = $st->fetch() ?: [];
    foreach (['hits','ips','hostile','hostile_ips','errs','refused'] as $k) $r[$k] = (int)($r[$k] ?? 0);
    return $r;
}

/** Hostile IPs for a site, with what they did. Block status is merged in PHP
 *  (the blocklist is small) so no join has to agree on a collation. */
function sec_hub_site_hostile(PDO $db, int $siteId, int $days, int $thr = 0, int $limit = 50, bool $gate = false): array {
    if ($thr <= 0) $thr = sec_hostile_min();   // see sec_hub_site_stats()
    $st = $db->prepare(
        'SELECT ip_str, COUNT(*) AS hits, MAX(score) AS max_score, SUM(status >= 400) AS errs,
                MIN(ts) AS first_seen, MAX(ts) AS last_seen, MIN(country) AS country,
                GROUP_CONCAT(DISTINCT flags ORDER BY flags SEPARATOR ",") AS flags,
                SUBSTRING_INDEX(GROUP_CONCAT(uri ORDER BY score DESC, ts DESC SEPARATOR "\n"), "\n", 1) AS top_uri
           FROM ' . sec_hub_site_table($gate) . '
          WHERE site_id = ? AND ts >= (NOW() - INTERVAL ? DAY) AND ip_str IS NOT NULL
          GROUP BY ip_str
         HAVING max_score >= ?
          ORDER BY max_score DESC, hits DESC
          LIMIT ' . max(1, min(500, $limit)));
    $st->execute([$siteId, $days, $thr]);
    $rows = $st->fetchAll();
    $bl = [];
    try {
        foreach ($db->query('SELECT ip_str, mode, scope, site_id, expires FROM sec_blocklist WHERE expires IS NULL OR expires > NOW(3)') as $b) $bl[$b['ip_str']] = $b;
    } catch (\Throwable $e) {}
    $out = [];
    foreach ($rows as $r) {
        $f = array_values(array_unique(array_filter(explode(',', (string)$r['flags']))));
        sort($f);
        $r['flags'] = implode(',', $f);
        foreach (['hits','max_score','errs'] as $k) $r[$k] = (int)$r[$k];
        $b = $bl[$r['ip_str']] ?? null;
        // a site-scoped block for ANOTHER site does not protect this one
        if ($b && $b['scope'] === 'site' && (int)$b['site_id'] !== $siteId) $b = null;
        $r['block_mode']    = $b['mode'] ?? null;
        $r['block_scope']   = $b['scope'] ?? null;
        $r['block_expires'] = $b['expires'] ?? null;
        $out[] = $r;
    }
    return $out;
}
