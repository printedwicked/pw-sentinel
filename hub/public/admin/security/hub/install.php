<?php
/**
 * PW Sentinel hub — the one-command agent installer.
 *
 * The Sites page mints a single-use enrol token and shows:
 *
 *   curl -fsSL "https://sentinel.example.com/admin/security/hub/install.php?t=enr_…" | bash -s -- /path/to/docroot
 *
 * Run on the remote server as the user that owns the site. This endpoint
 * consumes the token, mints the site's key, and streams back a bash script
 * with the key, the hub's public key and the agent baked in. The key is
 * never displayed anywhere; it travels inside this one HTTPS response to
 * whoever holds the token, once, within 24 h.
 *
 * What the script does on the box:
 *   - picks an install dir outside the web root ($SENTINEL_DIR, else
 *     ~/sentinel-agent/<slug>, else <docroot>/../sentinel-agent/<slug>)
 *   - fetches sentinel-agent.php + shipper.php from hub/agent.php with the
 *     new key (verifies the sha256 the hub sends with each)
 *   - writes sentinel-agent.config.php (observe mode) with the key + pubkey
 *   - prepend mode: appends auto_prepend_file to <docroot>/.user.ini (or
 *     tells you the php.ini / .htaccess line if a prepend is already set)
 *   - shipper mode (--log=/path/access.log): writes a run script + prints
 *     the cron line instead
 *   - checks it can reach hub/policy.php from the box, and reports the PHP
 *     version / docroot / mode back to the hub so the Sites card shows it
 *
 * Refuses (404) on a bad, used or expired token. Nothing else here is
 * reachable without a token.
 *
 * Two more ways in (same key-minting, same script):
 *   - fleet self-enrol: the box sends the fleet secret from the Sites page
 *       curl -fsSL -H "X-Sentinel-Enrol: pwe_…" "…/install.php?name=agency" | bash -s -- /docroot
 *     and a site row is created for it on the spot (capped at 20 an hour).
 *   - ?fmt=connector streams a ONE-FILE PHP connector (key + agent baked in)
 *     to run with `php sentinel-connect-<slug>.php /docroot` — no bash/curl.
 */
if (!function_exists('sec_cfg')) { require_once __DIR__ . '/../../../includes/sec/lib.php'; }
require_once __DIR__ . '/../../../includes/sec/hub.php';

header('Cache-Control: no-store');
header('X-Robots-Tag: noindex, nofollow');
if (!sec_hub_enabled()) sec_hub_deny();
$db = sec_db();
if (!$db) sec_hub_deny();

/* ---- the agent reports back after install (same key auth as ingest) ------ */
if (($_SERVER['REQUEST_METHOD'] ?? '') === 'POST' && ($_GET['fmt'] ?? '') === 'report') {
    $site = sec_hub_auth($db);
    if (!$site) sec_hub_deny();
    $note = mb_substr(preg_replace('/[\x00-\x1F\x7F]/u', ' ', (string)file_get_contents('php://input', false, null, 0, 600)), 0, 255);
    try { $db->prepare('UPDATE sec_sites SET install_note = ?, last_seen = NOW(3), last_ip = ? WHERE id = ?')->execute([$note, mb_substr(sec_client_ip($_SERVER), 0, 45), (int)$site['id']]); } catch (\Throwable $e) {}
    sec_hub_audit($db, (int)$site['id'], 'installer', 'installed', $note);
    header('Content-Type: application/json'); echo '{"ok":1}'; exit;
}

/* ---- who is this? ----------------------------------------------------------
 *  ?t=enr_…                       single-use token minted on the Sites page (one site)
 *  X-Sentinel-Enrol: pwe_…        fleet secret → the box creates its own site (?name=, ?host=)
 * Either way the key is minted here and travels only inside this response.
 * ?fmt=connector streams the one-file PHP connector instead of the bash script
 * (for Windows/IIS boxes, or to keep a copy to run later).
 */
$hubUrl = 'https://' . preg_replace('/[^a-z0-9.\-:]/i', '', (string)($_SERVER['HTTP_HOST'] ?? 'sentinel.example.com')) . '/admin/security/hub';
$fleetSecret = (string)($_SERVER['HTTP_X_SENTINEL_ENROL'] ?? '');
if ($fleetSecret !== '') {
    $got = sec_hub_self_enrol($db, $fleetSecret, (string)($_GET['name'] ?? ''), (string)($_GET['host'] ?? ''));
} else {
    $got = sec_hub_enrol_consume($db, (string)($_GET['t'] ?? ''));
}
if (!$got) sec_hub_deny();
$site = $got['site']; $key = $got['key']; $pub = $got['pubkey'];
if (($_GET['fmt'] ?? '') === 'connector') {
    $body = sec_hub_connector($site, $key, $pub, $hubUrl);
    if ($body === '') sec_hub_deny();
    header('Content-Type: application/x-php; charset=utf-8');
    header('Content-Disposition: attachment; filename="sentinel-connect-' . preg_replace('/[^a-z0-9-]/', '', (string)$site['slug']) . '.php"');
    echo $body;
    exit;
}
$slug = preg_replace('/[^a-z0-9-]/', '', (string)$site['slug']);
$hosts = trim((string)($site['hosts'] ?? ''));
$firstHost = preg_replace('/[^a-z0-9.\-:]/i', '', trim(explode(',', $hosts)[0] ?? ''));
// The site name lands in a bash comment and in the config heredoc below, and that
// heredoc must stay unquoted ($HUB, $KEY, $DIR, $(date) expand on purpose). A
// name with a newline, $(...) or a backtick would run on the box that pipes
// this into bash, so it is cut down to letters, digits, space . _ - (a name
// with other characters still installs, minus those). The heredoc then reads
// it from the single-quoted SITE_NAME variable, never from inline text.
$name = trim(preg_replace('/[^A-Za-z0-9 ._-]/', '', (string)$site['name']));
if ($name === '') $name = $slug !== '' ? $slug : 'site';
$sq = static fn(string $v): string => "'" . str_replace("'", "'\\''", $v) . "'";   // single-quote for bash

header('Content-Type: text/x-shellscript; charset=utf-8');
echo <<<BASH
#!/bin/bash
# PW Sentinel agent installer — {$name} ({$slug}). Generated {$site['key_created']} UTC by {$hubUrl}.
# Usage:  bash -s -- /path/to/docroot [--log=/path/to/access.log] [--mode=prepend|shipper] [--dir=/install/dir]
set -u
HUB={$sq($hubUrl)}
KEY={$sq($key)}
PUB={$sq($pub)}
SLUG={$sq($slug)}
SITE_NAME={$sq($name)}
HOST={$sq($firstHost)}
MODE=prepend; LOG=""; DIR="\${SENTINEL_DIR:-}"; DOCROOT=""
for a in "\$@"; do
  case "\$a" in
    --log=*) LOG="\${a#--log=}"; MODE=shipper ;;
    --mode=*) MODE="\${a#--mode=}" ;;
    --dir=*) DIR="\${a#--dir=}" ;;
    -*) echo "unknown option \$a" >&2; exit 2 ;;
    *) DOCROOT="\$a" ;;
  esac
done
say() { printf '  %s\\n' "\$*"; }
die() { printf 'ERROR: %s\\n' "\$*" >&2; exit 1; }
echo "== PW Sentinel agent: \$SLUG (\$MODE)"
command -v php >/dev/null || die "php is not on PATH (the agent needs PHP 7.2+)"
command -v curl >/dev/null || die "curl is required"
PHPV=\$(php -r 'echo PHP_VERSION;')
[ "\$(php -r 'echo PHP_VERSION_ID >= 70200 ? 1 : 0;')" = 1 ] || die "PHP \$PHPV is too old (need 7.2+)"

# ---- where ------------------------------------------------------------------
if [ "\$MODE" = prepend ]; then
  [ -n "\$DOCROOT" ] || DOCROOT="\$PWD"
  [ -d "\$DOCROOT" ] || die "docroot \$DOCROOT does not exist"
  DOCROOT=\$(cd "\$DOCROOT" && pwd)
fi
if [ -z "\$DIR" ]; then
  if [ -n "\${HOME:-}" ] && [ -w "\$HOME" ]; then DIR="\$HOME/sentinel-agent/\$SLUG"
  elif [ -n "\$DOCROOT" ]; then DIR="\$(dirname "\$DOCROOT")/sentinel-agent/\$SLUG"
  else DIR="\$PWD/sentinel-agent/\$SLUG"; fi
fi
mkdir -p "\$DIR/spool" || die "cannot create \$DIR"
chmod 700 "\$DIR" 2>/dev/null
case "\$DIR" in "\$DOCROOT"/*) say "WARNING: \$DIR is inside the web root; pass --dir=/somewhere/outside if you can";; esac
say "install dir: \$DIR"

# ---- fetch the agent (sha256 checked against what the hub says it sent) ------
fetch() {   # fetch <f> <out>
  local hdr; hdr=\$(mktemp)
  curl -fsSL -H "X-Sentinel-Key: \$KEY" -D "\$hdr" "\$HUB/agent.php?f=\$1" -o "\$2" || { rm -f "\$hdr"; die "could not fetch \$1 from \$HUB (is the hub reachable from this box?)"; }
  local want have; want=\$(tr -d '\\r' < "\$hdr" | awk -F': ' 'tolower(\$1)=="x-sentinel-agent-sha256"{print \$2}'); rm -f "\$hdr"
  have=\$(php -r 'echo hash_file("sha256", \$argv[1]);' "\$2")
  [ -n "\$want" ] && [ "\$want" = "\$have" ] || die "checksum mismatch on \$1"
  php -l "\$2" >/dev/null || die "\$1 did not parse"
}
fetch agent   "\$DIR/sentinel-agent.php"
fetch shipper "\$DIR/shipper.php"
say "agent fetched and verified"

# ---- config -------------------------------------------------------------------
CFG="\$DIR/sentinel-agent.config.php"
if [ -s "\$CFG" ]; then cp "\$CFG" "\$CFG.bak-\$(date +%Y%m%d%H%M%S)"; say "existing config backed up"; fi
cat > "\$CFG" <<EOF
<?php
// PW Sentinel agent — \$SITE_NAME (\$SLUG). Installed \$(date -u +%FT%TZ) on \$(hostname).
return [
    'hub_url'     => '\$HUB/',
    'site_key'    => '\$KEY',
    'hub_pubkey'  => '\$PUB',
    'mode'        => 'observe',          // 'enforce' only after the hub's switch for this site is on too
    'trusted_ips' => [],                 // never refused here: office egress, monitoring
    'skip_prefix' => [],                 // paths never reported: ['/health']
    'behind_proxy' => false,             // true + proxy_header if YOUR OWN proxy sits in front
    'proxy_header' => 'HTTP_X_FORWARDED_FOR',
    'strip_query' => false,
    'anon_ip'     => false,
    'spool_dir'   => '\$DIR/spool',
];
EOF
chmod 600 "\$CFG"
php -l "\$CFG" >/dev/null || die "config did not parse"

# ---- hook it in ------------------------------------------------------------------
if [ "\$MODE" = prepend ]; then
  INI="\$DOCROOT/.user.ini"
  if [ -f "\$INI" ] && grep -q '^[[:space:]]*auto_prepend_file' "\$INI"; then
    say "\$INI already sets auto_prepend_file — NOT changed:"; grep auto_prepend_file "\$INI" | sed 's/^/      /'
    say "chain it: make that file require_once '\$DIR/sentinel-agent.php'; or set auto_prepend_file in php.ini / the FPM pool instead"
  else
    printf 'auto_prepend_file = %s/sentinel-agent.php\\n' "\$DIR" >> "\$INI" && say "prepend added to \$INI"
    say "(mod_php? use instead in .htaccess:  php_value auto_prepend_file \$DIR/sentinel-agent.php ; FPM pool / php.ini: auto_prepend_file = \$DIR/sentinel-agent.php)"
  fi
else
  [ -n "\$LOG" ] || die "shipper mode needs --log=/path/to/access.log"
  FMT=combined; case "\$LOG" in *W3SVC*|*u_ex*) FMT=w3c;; esac
  cat > "\$DIR/run-shipper.sh" <<EOF
#!/bin/bash
exec php "\$DIR/shipper.php" --config="\$CFG" --log="\$LOG" --format=\$FMT --host="\$HOST" "\\\$@"
EOF
  chmod 700 "\$DIR/run-shipper.sh"
  say "shipper written: \$DIR/run-shipper.sh (log \$LOG, format \$FMT)"
  say "run it as a service, or every minute from cron:  * * * * * \$DIR/run-shipper.sh --once >/dev/null 2>&1"
  say "enforce later by including the deny file it writes: \$DIR/spool/deny.nginx.conf / deny.apache.conf / deny.ips.txt"
fi

# ---- can this box reach the hub? ---------------------------------------------------
CODE=\$(curl -s -o /dev/null -m 10 -w '%{http_code}' -H "X-Sentinel-Key: \$KEY" "\$HUB/policy.php")
[ "\$CODE" = 200 ] && say "hub reachable, policy issued" || say "WARNING: hub answered \$CODE for policy.php — check outbound HTTPS from this box"

# ---- first request + report --------------------------------------------------------
NOTE="php \$PHPV; \$MODE; dir \$DIR; docroot \${DOCROOT:-\$LOG}; \$(uname -s) \$(hostname)"
curl -s -o /dev/null -m 10 -X POST -H "X-Sentinel-Key: \$KEY" --data-binary "\$NOTE" "\$HUB/install.php?fmt=report" || true
if [ "\$MODE" = prepend ] && [ -n "\$HOST" ]; then
  curl -s -o /dev/null -m 15 "https://\$HOST/" || true
  say "requested https://\$HOST/ once; PHP re-reads .user.ini within 5 min, then the site's card on the hub goes green"
fi
echo "== done. Observe mode. Nothing is refused until BOTH this config says 'enforce' AND the hub's switch for \$SLUG is on."
BASH;
