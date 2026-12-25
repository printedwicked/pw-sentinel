<?php
/**
 * PW Sentinel agent — log-shipper mode (CLI). For servers that are not PHP,
 * or where a change-control board will approve "tail a log file" long before
 * "hook every request": IIS, nginx, Apache serving anything.
 *
 *   php shipper.php --config=/path/sentinel-agent.config.php --log=/var/log/nginx/access.log [--format=combined|w3c] [--host=www.example.gov] [--once]
 *
 * Reads the access log from where it left off (state file beside the spool),
 * turns each line into the same event the prepend agent would send, ships in
 * batches, and pulls the signed policy. It survives log rotation (restarts
 * when the file shrinks or its inode changes).
 *
 * Enforcement in this mode: the shipper cannot refuse a request itself (it is
 * not in the request path), so it WRITES deny includes next to the spool and
 * your web server includes them:
 *   deny.nginx.conf    -> nginx:   include /path/deny.nginx.conf;   (inside server {}, then `nginx -s reload`)
 *   deny.apache.conf   -> Apache:  Include /path/deny.apache.conf   (then graceful reload)
 *   deny.ips.txt       -> IIS / anything: one IP per line for a script to feed IP Restrictions
 * The files are rewritten only when the policy rev changes, and only hold IPs
 * when BOTH this config's mode and the hub's switch are 'enforce'; otherwise
 * they are written empty (so a stale include can never block anyone).
 *
 * Run it as a service / scheduled task (it loops; --once does one pass).
 * Needs PHP 7.2+ CLI. The same config file as the prepend agent.
 */

if (PHP_SAPI !== 'cli') { http_response_code(404); exit; }
define('PWS_AGENT', 1);
define('PWS_AGENT_VER', '1.0.0-shipper');

$opt = getopt('', ['config:', 'log:', 'format::', 'once', 'interval::', 'host::']);
$cf  = $opt['config'] ?? (__DIR__ . '/sentinel-agent.config.php');
$log = $opt['log'] ?? '';
$fmt = $opt['format'] ?? 'combined';
$once = isset($opt['once']);
$interval = max(2, (int)($opt['interval'] ?? 5));
$host = $opt['host'] ?? php_uname('n');     // combined logs carry no Host; label events with this
if (!is_file($cf) || $log === '') { fwrite(STDERR, "usage: php shipper.php --config=FILE --log=ACCESS_LOG [--format=combined|w3c] [--once] [--interval=5]\n"); exit(2); }
$c = include $cf;
if (!is_array($c) || empty($c['hub_url']) || empty($c['site_key'])) { fwrite(STDERR, "config: hub_url and site_key are required\n"); exit(2); }
$c += ['hub_pubkey' => '', 'mode' => 'observe', 'trusted_ips' => [], 'skip_prefix' => [], 'strip_query' => false, 'anon_ip' => false,
       'spool_dir' => '', 'timeout' => 4, 'max_blocks' => 1000, 'policy_s' => 60];
$c['hub_url'] = rtrim($c['hub_url'], '/') . '/';

// Reuse the agent's helpers (http, verify, fp, cidr) without its prepend body.
require __DIR__ . '/sentinel-agent.php';   // returns immediately under CLI; the functions are declared
$dir = pws_dir($c);
if ($dir === '') { fwrite(STDERR, "no writable spool dir\n"); exit(2); }
$state = $dir . '/shipper.state.json';
$st = @json_decode((string)@file_get_contents($state), true) ?: ['inode' => null, 'pos' => 0];

echo "[shipper] hub={$c['hub_url']} log=$log format=$fmt mode={$c['mode']} spool=$dir\n";

/* ---- parsers ------------------------------------------------------------- */
// Apache/nginx combined: ip - user [time] "METHOD /path?q HTTP/x" status bytes "referer" "ua"
function parse_combined(string $l): ?array {
    if (!preg_match('/^(\S+) \S+ \S+ \[([^\]]+)\] "(\S+) (\S+)[^"]*" (\d{3}) (\S+)(?: "([^"]*)" "([^"]*)")?/', $l, $m)) return null;
    $t = DateTime::createFromFormat('d/M/Y:H:i:s O', $m[2]);
    $u = parse_url($m[4]);
    return ['t' => $t ? (float)$t->getTimestamp() : microtime(true), 'ip' => $m[1], 'm' => $m[3],
            'u' => $u['path'] ?? $m[4], 'q' => $u['query'] ?? null, 's' => (int)$m[5],
            'r' => isset($m[7]) && $m[7] !== '-' ? $m[7] : null, 'ua' => isset($m[8]) && $m[8] !== '-' ? $m[8] : null];
}
// IIS W3C: #Fields: header names the columns; we track them.
$W3C = [];
function parse_w3c(string $l, array &$fields): ?array {
    if ($l === '' || $l[0] === '#') {
        if (strpos($l, '#Fields:') === 0) $fields = preg_split('/\s+/', trim(substr($l, 8)));
        return null;
    }
    if (!$fields) return null;
    $v = preg_split('/\s+/', trim($l));
    if (count($v) !== count($fields)) return null;
    $r = array_combine($fields, $v);
    $g = function ($k) use ($r) { return isset($r[$k]) && $r[$k] !== '-' ? $r[$k] : null; };
    $ts = strtotime(($g('date') ?? '') . ' ' . ($g('time') ?? '') . ' UTC');
    return ['t' => $ts ?: microtime(true), 'ip' => $g('c-ip') ?? '', 'm' => $g('cs-method'), 'h' => $g('cs-host'),
            'u' => $g('cs-uri-stem') ?? '/', 'q' => $g('cs-uri-query'), 's' => (int)($g('sc-status') ?? 0),
            'r' => $g('cs(Referer)'), 'ua' => $g('cs(User-Agent)') ? str_replace('+', ' ', $g('cs(User-Agent)')) : null,
            'd' => $g('time-taken') !== null ? (int)$g('time-taken') : null];
}

/* ---- deny includes --------------------------------------------------------- */
function write_deny(string $dir, array $c): void {
    $pol = pws_policy_load($dir, $c);
    $on  = $c['mode'] === 'enforce' && $pol && !empty($pol['enforce']);
    $ips = [];
    if ($on) {
        $n = 0;
        foreach ((array)$pol['block'] as $b) {
            if (++$n > (int)$c['max_blocks']) break;
            if (empty($b['ip']) || !filter_var($b['ip'], FILTER_VALIDATE_IP) || pws_is_private($b['ip'])) continue;
            if (!empty($b['until']) && (int)$b['until'] < time()) continue;
            if (pws_trusted($b['ip'], (array)$c['trusted_ips'])) continue;
            $ips[] = $b['ip'];
        }
    }
    $rev = $pol['rev'] ?? 'none';
    $hdr = "# PW Sentinel agent — generated " . gmdate('c') . " rev $rev enforce=" . ($on ? 'on' : 'off') . " (" . count($ips) . " ips)\n";
    $ng = $hdr; $ap = $hdr; $tx = '';
    foreach ($ips as $ip) { $ng .= "deny $ip;\n"; $ap .= "Require not ip $ip\n"; $tx .= "$ip\n"; }
    if ($ap !== $hdr) $ap = $hdr . "<RequireAll>\nRequire all granted\n" . substr($ap, strlen($hdr)) . "</RequireAll>\n";
    foreach (['deny.nginx.conf' => $ng, 'deny.apache.conf' => $ap, 'deny.ips.txt' => $tx] as $f => $body) {
        $p = $dir . '/' . $f;
        if (@file_get_contents($p) !== $body) { @file_put_contents($p . '.tmp', $body, LOCK_EX); @rename($p . '.tmp', $p); }
    }
}

/* ---- main loop --------------------------------------------------------------- */
$lastRev = null;
do {
    clearstatcache();
    if (is_file($log)) {
        $ino = @fileinode($log); $size = (int)@filesize($log);
        if ($st['inode'] !== $ino || $size < (int)$st['pos']) { $st = ['inode' => $ino, 'pos' => 0]; $W3C = []; }
        $fh = @fopen($log, 'r');
        if ($fh) {
            fseek($fh, (int)$st['pos']);
            $batch = []; $n = 0;
            while (($line = fgets($fh)) !== false) {
                $st['pos'] = ftell($fh);
                $line = rtrim($line, "\r\n");
                $e = $fmt === 'w3c' ? parse_w3c($line, $W3C) : parse_combined($line);
                if (!$e) continue;
                $skip = false;
                foreach ((array)$c['skip_prefix'] as $pre) if ($pre !== '' && strpos($e['u'], $pre) === 0) { $skip = true; break; }
                if ($skip) continue;
                if (!isset($e['h'])) $e['h'] = $host;
                if (!empty($c['strip_query'])) $e['q'] = null;
                if (!empty($c['anon_ip']) && $e['ip'] !== '') $e['ip'] = 'h:' . substr(hash('sha256', $e['ip'] . '|' . $c['site_key']), 0, 12);
                $e['fp'] = $e['ua'] ? substr(sha1($e['ua'] . "\x1f\x1f\x1f"), 0, 12) : null;   // UA only: logs carry no Accept headers
                $batch[] = $e;
                if (count($batch) >= 400) { pws_spool_lines($dir, $batch); $batch = []; }
                $n++;
            }
            fclose($fh);
            if ($batch) pws_spool_lines($dir, $batch);
            @file_put_contents($state, json_encode($st), LOCK_EX);
            if ($n) echo "[shipper] read $n line(s)\n";
        }
    } else {
        echo "[shipper] waiting for $log\n";
    }
    // ship + policy using the agent's own routines
    @unlink($dir . '/.last-flush');
    pws_maybe_flush($dir, $c);
    @unlink($dir . '/.policy-fresh');
    pws_maybe_policy($dir, $c);
    $rev = pws_policy_rev($dir);
    if ($rev !== $lastRev || !is_file($dir . '/deny.ips.txt')) { write_deny($dir, $c); $lastRev = $rev; echo "[shipper] policy rev $rev -> deny files written\n"; }
    if (!$once) sleep($interval);
} while (!$once);

function pws_spool_lines(string $dir, array $events): void {
    $out = '';
    foreach ($events as $e) { $l = json_encode($e, JSON_UNESCAPED_SLASHES | JSON_INVALID_UTF8_SUBSTITUTE); if ($l !== false) $out .= $l . "\n"; }
    if ($out !== '') @file_put_contents($dir . '/spool.jsonl', $out, FILE_APPEND | LOCK_EX);
}
