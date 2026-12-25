<?php
/**
 * PW Sentinel — Honey Domain, hub side. No output on include.
 *
 * A site enrolled with kind = 'honeypot' is a throwaway
 * domain running the honeypot page (hub/honeypot/): it serves nothing real (plain 404/403 for
 * everything, no imitation login pages, no fake secrets) and stores no
 * credentials. Nobody legitimate ever requests anything from it, so every
 * event its agent ships is an attacker.
 * The hub's ingest calls sec_honey_handle() for such a site, which
 *   1. tags every event 'honey' (weighted in sec_score) — it lands in sec_site_events
 *      like any other remote event, so the Sites page shows the site as usual;
 *   2. keeps the capture (path family, method, form field NAMES, body size,
 *      telling headers) in sec_honey — the museum;
 *   3. blocks the address fleet-wide for honey_block_days, unless it is
 *      trusted or private (sec_hub_block_ip refuses those), so the next hit
 *      on any site in the fleet is refused — and the hub's own Cloudflare
 *      edge gets the rule when cf_push is on;
 *   4. reports it to AbuseIPDB on the spot when abuseipdb_report is on.
 * All fail-soft; a honeypot can never break the hub or a real site.
 */

if (defined('SEC_HONEY')) { return; }
define('SEC_HONEY', 1);

if (!function_exists('sec_cfg')) { require_once __DIR__ . '/lib.php'; }

/** Normalise the agent's 'hp' capture (what the honeypot agent (hub/honeypot/) attached) into a row. */
function sec_honey_capture(array $e, array $row): array {
    $hp  = is_array($e['hp'] ?? null) ? $e['hp'] : [];
    $cut = static fn($v, int $n) => ($v === null || $v === '') ? null : mb_substr(preg_replace('/[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]/u', '', (string)$v), 0, $n);
    return [
        'ip_str'   => $row['ip_str'],  'country' => $row['country'], 'fp' => $row['fp'],
        'method'   => $row['method'],  'host'    => $row['host'],    'uri' => $row['uri'], 'qs' => $row['qs'] ?? $cut($e['q'] ?? null, 768),
        'ua'       => $row['ua'],
        'bait'     => $cut($hp['bait'] ?? null, 40),
        'fields'   => $cut(isset($hp['fields']) && is_array($hp['fields']) ? implode(',', array_map('strval', $hp['fields'])) : ($hp['fields'] ?? null), 255),
        'body_len' => isset($hp['len']) && is_numeric($hp['len']) ? max(0, (int)$hp['len']) : null,
        'headers'  => $cut(isset($hp['hdr']) && is_array($hp['hdr']) ? json_encode($hp['hdr'], JSON_UNESCAPED_SLASHES) : ($hp['hdr'] ?? null), 1024),
    ];
}

/**
 * Called by hub/ingest.php after the rows are stored, with the raw events and
 * the normalised rows (same order). Returns [captured, blocked].
 */
function sec_honey_handle(PDO $db, array $site, array $events, array $rows): array {
    $c = sec_cfg();
    $days = max(1, (int)($c['honey_block_days'] ?? 14));
    $captured = $blocked = 0;
    $seen = [];
    $ins = null;
    try {
        $ins = $db->prepare('INSERT INTO sec_honey (site_id, ip_str, country, fp, method, host, uri, qs, ua, bait, fields, body_len, headers, blocked)
                             VALUES (:site, :ip_str, :country, :fp, :method, :host, :uri, :qs, :ua, :bait, :fields, :body_len, :headers, :blocked)');
    } catch (\Throwable $e) { $ins = null; }
    foreach ($rows as $i => $row) {
        $e = $events[$i] ?? [];
        $ip = (string)($row['ip_str'] ?? '');
        $didBlock = false;
        if ($ip !== '' && filter_var($ip, FILTER_VALIDATE_IP) && !array_key_exists($ip, $seen)) {
            $seen[$ip] = false;
            $bait = is_array($e['hp'] ?? null) ? (string)($e['hp']['bait'] ?? '') : '';
            $why  = 'honey: ' . ($bait !== '' ? $bait . ' on ' : '') . (string)$site['slug'] . ' ' . mb_substr((string)($row['uri'] ?? ''), 0, 80);
            try {
                $didBlock = sec_hub_block_ip($db, $ip, $why, $days, 'block', (int)$site['id'], 'all');
                if ($didBlock) { $blocked++; $seen[$ip] = true; }
            } catch (\Throwable $x) {}
            if ($didBlock && !empty($c['abuseipdb_report'])) {
                try { require_once __DIR__ . '/feeds.php'; sec_abuse_report($db, $ip, $why, 'honey,' . (string)($row['flags'] ?? '')); } catch (\Throwable $x) {}
            }
        }
        if ($ins) {
            try {
                $cap = sec_honey_capture($e, $row);
                $ins->bindValue(':site', (int)$site['id'], PDO::PARAM_INT);
                foreach ($cap as $k => $v) $ins->bindValue(':' . $k, $v);
                $ins->bindValue(':blocked', (int)($didBlock || !empty($seen[$ip])), PDO::PARAM_INT);
                $ins->execute(); $captured++;
            } catch (\Throwable $x) {}
        }
    }
    return [$captured, $blocked];
}

/* ------------------------------------------------------------ Honey page data */

function sec_honey_stats(?PDO $db, int $days): array {
    $q = function (string $sql, array $a = []) use ($db): array { if (!$db) return []; try { $st = $db->prepare($sql); $st->execute($a); return $st->fetchAll(); } catch (\Throwable $e) { return []; } };
    $tot = $q('SELECT COUNT(*) n, COUNT(DISTINCT ip_str) ips, SUM(fields IS NOT NULL) forms, SUM(method = "POST") posts, SUM(blocked) blocked, COUNT(DISTINCT country) countries
                 FROM sec_honey WHERE ts >= (NOW() - INTERVAL ? DAY)', [$days])[0] ?? [];
    foreach (['n','ips','forms','posts','blocked','countries'] as $k) $tot[$k] = (int)($tot[$k] ?? 0);
    return [
        'totals'    => $tot,
        'baits'     => $q('SELECT COALESCE(bait,"other") bait, COUNT(*) n, COUNT(DISTINCT ip_str) ips FROM sec_honey WHERE ts >= (NOW() - INTERVAL ? DAY) GROUP BY 1 ORDER BY n DESC', [$days]),
        'paths'     => $q('SELECT uri, COUNT(*) n, COUNT(DISTINCT ip_str) ips FROM sec_honey WHERE ts >= (NOW() - INTERVAL ? DAY) GROUP BY uri ORDER BY n DESC LIMIT 30', [$days]),
        'fields'    => $q('SELECT fields v, COUNT(*) n, COUNT(DISTINCT ip_str) ips FROM sec_honey WHERE ts >= (NOW() - INTERVAL ? DAY) AND fields IS NOT NULL AND fields <> "" GROUP BY fields ORDER BY n DESC LIMIT 25', [$days]),
        'agents'    => $q('SELECT ua v, COUNT(*) n, COUNT(DISTINCT ip_str) ips FROM sec_honey WHERE ts >= (NOW() - INTERVAL ? DAY) AND ua IS NOT NULL GROUP BY ua ORDER BY n DESC LIMIT 25', [$days]),
        'ips'       => $q('SELECT ip_str, MIN(country) country, COUNT(*) n, COUNT(DISTINCT bait) baits, SUM(method = "POST") posts, UNIX_TIMESTAMP(MIN(ts)) first, UNIX_TIMESTAMP(MAX(ts)) last,
                                  SUBSTRING_INDEX(GROUP_CONCAT(ua ORDER BY ts DESC SEPARATOR "\n"), "\n", 1) ua
                             FROM sec_honey WHERE ts >= (NOW() - INTERVAL ? DAY) AND ip_str IS NOT NULL GROUP BY ip_str ORDER BY n DESC LIMIT 60', [$days]),
        'recent'    => $q('SELECT id, UNIX_TIMESTAMP(ts) ts, ip_str, country, method, host, uri, qs, ua, bait, fields, body_len, headers, blocked FROM sec_honey ORDER BY id DESC LIMIT 100'),
        'hours'     => $q('SELECT DATE_FORMAT(ts, "%Y-%m-%d %H:00") h, COUNT(*) n, COUNT(DISTINCT ip_str) ips FROM sec_honey WHERE ts >= (NOW() - INTERVAL ? DAY) GROUP BY h ORDER BY h', [$days]),
        'sites'     => $q('SELECT id, slug, name, hosts, status, agent_mode, UNIX_TIMESTAMP(last_seen) last_seen, events_total FROM sec_sites WHERE kind = "honeypot" ORDER BY id'),
    ];
}
