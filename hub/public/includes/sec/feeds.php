<?php
/**
 * PW Sentinel — threat feeds (reputation lists in, our blocklist out).
 *
 * INBOUND  sec_feeds_refresh()  pulls the configured public lists into
 *          sec_feed_ip. Default sources:
 *            drop       Spamhaus DROP v4+v6 — hijacked / bulletproof netblocks
 *                       that should never be routed. Free; fetch at most once an
 *                       hour, once a day is what they ask for. Credit kept.
 *            tor        Tor exit nodes (check.torproject.org bulk list).
 *            abuseipdb  AbuseIPDB blacklist (needs abuseipdb_key; the free plan
 *                       allows 5 pulls/day and 10,000 rows, 100% confidence).
 *            custom:*   any URL in config 'feeds_custom' that serves one IP or
 *                       CIDR per line (# comments ignored).
 *          sec_feed_flags($ip)  = ['feed:drop', ...] for one address: ONE indexed
 *          range query, memoised per request, used by seclog's shutdown logger
 *          and by the hub's ingest so remote events get the same prior.
 *
 * OUTBOUND sec_feed_publish()  renders our active blocklist as a feed (txt /
 *          json / detached sig / pubkey), signed with the hub's Ed25519 seed
 *          when it is set, cached on disk for feed_pub_cache_s. Served by
 *          /projects/blocklist/index.php.
 *
 * REPORT   sec_abuse_report()  sends one block to AbuseIPDB (1,000/day free,
 *          one report per IP per 15 min). The sweep reports what is due; the
 *          decoy handler reports a trip on the spot.
 *
 * Everything fails soft: a dead source, a missing table (pre-046 DB) or a
 * refused report never breaks a page or the sweep. No function here runs on
 * include.
 */

if (defined('SEC_FEEDS')) { return; }
define('SEC_FEEDS', 1);

if (!function_exists('sec_cfg')) { require_once __DIR__ . '/lib.php'; }

/* ================================================================ catalogue */

/** The feeds this install pulls: name => [url(s), parser, min interval, credit]. */
function sec_feeds_catalogue(): array {
    $c = sec_cfg();
    $out = [];
    $on = (array)($c['feeds'] ?? ['drop', 'tor', 'abuseipdb']);
    if (in_array('drop', $on, true)) {
        $out['drop'] = [
            'label'  => 'Spamhaus DROP',
            'urls'   => ['https://www.spamhaus.org/drop/drop_v4.json', 'https://www.spamhaus.org/drop/drop_v6.json'],
            'parse'  => 'spamhaus_json',
            'min_s'  => 3600,            // "do not auto-fetch more than once per hour"
            'credit' => 'The Spamhaus Project — https://www.spamhaus.org/drop/',
        ];
    }
    if (in_array('tor', $on, true)) {
        $out['tor'] = [
            'label'  => 'Tor exit nodes',
            'urls'   => ['https://check.torproject.org/torbulkexitlist'],
            'parse'  => 'lines',
            'min_s'  => 1800,
            'credit' => 'The Tor Project — https://check.torproject.org/',
        ];
    }
    $akey = sec_abuse_key();
    if (in_array('abuseipdb', $on, true) && $akey !== '') {
        $out['abuseipdb'] = [
            'label'  => 'AbuseIPDB blacklist',
            'urls'   => ['https://api.abuseipdb.com/api/v2/blacklist?limit=10000'],
            'parse'  => 'lines',
            'min_s'  => 6 * 3600,        // 5 pulls a day on the free plan; we take one
            'headers'=> ['Key: ' . $akey, 'Accept: text/plain'],
            'credit' => 'AbuseIPDB — https://www.abuseipdb.com/',
        ];
    }
    foreach ((array)($c['feeds_custom'] ?? []) as $slug => $url) {
        $slug = preg_replace('/[^a-z0-9-]/', '', strtolower((string)$slug));
        if ($slug === '' || !preg_match('#^https://#', (string)$url)) continue;
        $out['custom:' . substr($slug, 0, 17)] = [
            'label' => 'Custom: ' . $slug, 'urls' => [(string)$url], 'parse' => 'lines', 'min_s' => 3600, 'credit' => (string)$url,
        ];
    }
    return $out;
}

function sec_abuse_key(): string {
    $k = trim((string)(sec_cfg()['abuseipdb_key'] ?? ''));
    return ($k === '' || stripos($k, 'FILL') !== false) ? '' : $k;
}

/* ================================================================== lookup */

/** Pack an IP or CIDR into [fam, start, end, cidr] or null. */
function sec_feed_range(string $s): ?array {
    $s = trim($s);
    if ($s === '') return null;
    $bits = null;
    if (strpos($s, '/') !== false) { [$s, $b] = explode('/', $s, 2); $bits = (int)$b; }
    $p = @inet_pton($s);
    if ($p === false) return null;
    $len = strlen($p); $fam = $len === 4 ? 4 : 6; $max = $len * 8;
    if ($bits === null) $bits = $max;
    if ($bits < 0 || $bits > $max) return null;
    // never list the whole internet or a near-whole of it
    if (($fam === 4 && $bits < 8) || ($fam === 6 && $bits < 16)) return null;
    $start = $p; $end = $p;
    $full = intdiv($bits, 8); $rem = $bits % 8;
    for ($i = $full; $i < $len; $i++) {
        if ($i === $full && $rem) { $mask = (0xFF << (8 - $rem)) & 0xFF; $start[$i] = chr(ord($p[$i]) & $mask); $end[$i] = chr(ord($p[$i]) | (~$mask & 0xFF)); }
        else { $start[$i] = "\x00"; $end[$i] = "\xff"; }
    }
    return [$fam, $start, $end, $bits === $max ? $s : "$s/$bits"];
}

/**
 * Which feeds list this IP? Returns e.g. ['drop' => '198.51.100.0/24', 'tor' => '…'].
 * One query, memoised; [] on any failure (incl. a pre-046 database).
 */
function sec_feed_hits(string $ip): array {
    static $memo = [];
    if (isset($memo[$ip])) return $memo[$ip];
    $memo[$ip] = [];
    if (empty(sec_cfg()['feeds_score']) || !filter_var($ip, FILTER_VALIDATE_IP)) return [];
    $db = sec_db();
    if (!$db) return [];
    $p = @inet_pton($ip);
    if ($p === false) return [];
    try {
        $st = $db->prepare('SELECT feed, cidr FROM sec_feed_ip WHERE fam = ? AND ip_start <= ? AND ip_end >= ? LIMIT 8');
        $st->bindValue(1, strlen($p) === 4 ? 4 : 6, PDO::PARAM_INT);
        $st->bindValue(2, $p, PDO::PARAM_LOB);
        $st->bindValue(3, $p, PDO::PARAM_LOB);
        $st->execute();
        foreach ($st->fetchAll() as $r) $memo[$ip][$r['feed']] = $r['cidr'];
    } catch (\Throwable $e) { $memo[$ip] = []; }
    return $memo[$ip];
}

/** Flags for the event row: feed:drop, feed:tor, feed:abuseipdb, feed:custom. */
function sec_feed_flags(string $ip): array {
    $out = [];
    foreach (array_keys(sec_feed_hits($ip)) as $f) {
        $out[] = 'feed:' . (strpos($f, 'custom:') === 0 ? 'custom' : $f);
    }
    return array_values(array_unique($out));
}

/** Score weight of a feed flag (added to sec_score's table). */
function sec_feed_weights(): array {
    $c = sec_cfg();
    return [
        'feed:drop'      => (int)($c['feed_w_drop'] ?? 25),
        'feed:abuseipdb' => (int)($c['feed_w_abuseipdb'] ?? 25),
        'feed:tor'       => (int)($c['feed_w_tor'] ?? 5),
        'feed:custom'    => (int)($c['feed_w_custom'] ?? 15),
    ];
}

/** Enforce-mode: should this IP be refused outright because of a feed? Returns the feed name or null. */
function sec_feed_block_hit(string $ip): ?string {
    $want = (array)(sec_cfg()['feed_block'] ?? []);
    if (!$want) return null;
    foreach (array_keys(sec_feed_hits($ip)) as $f) {
        if (in_array($f, $want, true) || (strpos($f, 'custom:') === 0 && in_array('custom', $want, true))) return $f;
    }
    return null;
}

/* ================================================================= refresh */

/** HTTP GET with a short timeout. Returns [body|null, code]. */
function sec_feed_http(string $url, array $headers = [], int $timeout = 25): array {
    if (!function_exists('curl_init')) return [null, 0];
    $ch = curl_init($url);
    curl_setopt_array($ch, [
        CURLOPT_RETURNTRANSFER => true, CURLOPT_TIMEOUT => $timeout, CURLOPT_CONNECTTIMEOUT => 8,
        CURLOPT_FOLLOWLOCATION => true, CURLOPT_MAXREDIRS => 3, CURLOPT_ENCODING => '',
        CURLOPT_HTTPHEADER => array_merge(['User-Agent: pw-sentinel-feeds/1.0 (+https://github.com/printedwicked/pw-sentinel)'], $headers),
        CURLOPT_SSL_VERIFYPEER => true, CURLOPT_SSL_VERIFYHOST => 2,
    ]);
    $body = curl_exec($ch); $code = (int)curl_getinfo($ch, CURLINFO_HTTP_CODE); curl_close($ch);
    return [$body === false ? null : $body, $code];
}

/** Parse one source body into [[cidr, note], ...] and a note for the feed row. */
function sec_feed_parse(string $how, string $body): array {
    $rows = []; $note = null;
    if ($how === 'spamhaus_json') {
        foreach (preg_split('/\r?\n/', $body) as $line) {
            $line = trim($line); if ($line === '') continue;
            $j = json_decode($line, true); if (!is_array($j)) continue;
            if (isset($j['type']) || !isset($j['cidr'])) { if (isset($j['timestamp'])) $note = 'stamp ' . gmdate('Y-m-d H:i', (int)$j['timestamp']) . 'Z'; continue; }
            $rows[] = [(string)$j['cidr'], isset($j['sblid']) ? (string)$j['sblid'] : null];
        }
    } else {  // 'lines': one IP or CIDR per line; '#'/';' comments; trailing " ; note" allowed
        foreach (preg_split('/\r?\n/', $body) as $line) {
            $line = trim($line);
            if ($line === '' || $line[0] === '#' || $line[0] === ';') continue;
            $n = null;
            if (preg_match('/^(\S+)\s*[;#,]\s*(.*)$/', $line, $m)) { $line = $m[1]; $n = trim($m[2]) ?: null; }
            $rows[] = [$line, $n];
        }
    }
    return [$rows, $note];
}

/**
 * Pull every (or one) feed and replace its rows. $force ignores the per-source
 * minimum interval. Returns name => ['status','entries','note'].
 */
function sec_feeds_refresh(PDO $db, ?string $only = null, bool $force = false): array {
    $res = [];
    foreach (sec_feeds_catalogue() as $name => $f) {
        if ($only !== null && $only !== $name) continue;
        // throttle: the sources ask not to be hammered
        try {
            $q = $db->prepare('SELECT UNIX_TIMESTAMP(last_fetch) FROM sec_feed WHERE name = ?'); $q->execute([$name]);
            $last = (int)$q->fetchColumn();
            if (!$force && $last && (time() - $last) < (int)$f['min_s']) { $res[$name] = ['status' => 'skipped', 'entries' => null, 'note' => 'fetched recently']; continue; }
            $db->prepare('INSERT INTO sec_feed (name, url, status, last_fetch) VALUES (?,?,?,NOW()) ON DUPLICATE KEY UPDATE url = VALUES(url), last_fetch = NOW()')
               ->execute([$name, mb_substr(implode(' ', $f['urls']), 0, 255), 'fetching']);
        } catch (\Throwable $e) { $res[$name] = ['status' => 'error', 'entries' => null, 'note' => 'no table (reload hub/schema/schema.sql)']; continue; }

        $all = []; $note = null; $err = null;
        foreach ($f['urls'] as $url) {
            [$body, $code] = sec_feed_http($url, (array)($f['headers'] ?? []));
            if ($body === null || $code !== 200) { $err = "HTTP $code from " . parse_url($url, PHP_URL_HOST); break; }
            [$rows, $n] = sec_feed_parse($f['parse'], $body);
            if ($n) $note = $n;
            foreach ($rows as $r) $all[] = $r;
        }
        if ($err === null && count($all) === 0) $err = 'empty response';
        if ($err !== null) {
            try { $db->prepare('UPDATE sec_feed SET status = ?, note = ? WHERE name = ?')->execute(['error', mb_substr($err, 0, 255), $name]); } catch (\Throwable $e) {}
            $res[$name] = ['status' => 'error', 'entries' => null, 'note' => $err];
            continue;
        }
        // replace rows atomically
        $n = 0;
        try {
            $db->beginTransaction();
            $db->prepare('DELETE FROM sec_feed_ip WHERE feed = ?')->execute([$name]);
            $ins = $db->prepare('INSERT INTO sec_feed_ip (feed, fam, ip_start, ip_end, cidr, note) VALUES (?,?,?,?,?,?)');
            foreach ($all as [$cidr, $rn]) {
                $r = sec_feed_range($cidr);
                if ($r === null) continue;
                // our own addresses never go on a list we act on
                if (sec_is_trusted(explode('/', $r[3], 2)[0])) continue;
                $ins->bindValue(1, $name); $ins->bindValue(2, $r[0], PDO::PARAM_INT);
                $ins->bindValue(3, $r[1], PDO::PARAM_LOB); $ins->bindValue(4, $r[2], PDO::PARAM_LOB);
                $ins->bindValue(5, mb_substr($r[3], 0, 50)); $ins->bindValue(6, $rn === null ? null : mb_substr($rn, 0, 120));
                $ins->execute(); $n++;
                if ($n >= 60000) break;
            }
            $db->prepare('UPDATE sec_feed SET status = ?, note = ?, entries = ?, last_ok = NOW() WHERE name = ?')
               ->execute(['ok', mb_substr((string)($note ?? $f['credit']), 0, 255), $n, $name]);
            $db->commit();
        } catch (\Throwable $e) {
            try { $db->rollBack(); } catch (\Throwable $e2) {}
            try { $db->prepare('UPDATE sec_feed SET status = ?, note = ? WHERE name = ?')->execute(['error', 'store failed', $name]); } catch (\Throwable $e3) {}
            $res[$name] = ['status' => 'error', 'entries' => null, 'note' => 'store failed'];
            continue;
        }
        $res[$name] = ['status' => 'ok', 'entries' => $n, 'note' => $note ?? $f['credit']];
    }
    return $res;
}

/** Status rows for the Intel page. */
function sec_feeds_status(?PDO $db): array {
    $cat = sec_feeds_catalogue(); $out = [];
    $rows = [];
    if ($db) { try { foreach ($db->query('SELECT name, url, status, note, entries, UNIX_TIMESTAMP(last_fetch) AS last_fetch, UNIX_TIMESTAMP(last_ok) AS last_ok FROM sec_feed') as $r) $rows[$r['name']] = $r; } catch (\Throwable $e) {} }
    foreach ($cat as $name => $f) {
        $r = $rows[$name] ?? [];
        $out[] = ['name' => $name, 'label' => $f['label'], 'credit' => $f['credit'], 'status' => $r['status'] ?? 'never',
                  'entries' => (int)($r['entries'] ?? 0), 'last_ok' => $r['last_ok'] ?? null, 'last_fetch' => $r['last_fetch'] ?? null,
                  'note' => $r['note'] ?? null, 'weight' => sec_feed_weights()['feed:' . (strpos($name, 'custom:') === 0 ? 'custom' : $name)] ?? 0];
    }
    foreach ($rows as $name => $r) if (!isset($cat[$name])) {
        $out[] = ['name' => $name, 'label' => $name . ' (no longer configured)', 'credit' => '', 'status' => 'off',
                  'entries' => (int)$r['entries'], 'last_ok' => $r['last_ok'], 'last_fetch' => $r['last_fetch'], 'note' => $r['note'], 'weight' => 0];
    }
    return $out;
}

/* ================================================================= publish */

/** Confidence (0-100) + label for a blocklist row, from the reason prefix. */
function sec_feed_label(string $reason, string $mode): array {
    $r = $reason;
    if (stripos($r, 'decoy') !== false)                                      return ['decoy',   95];
    if (stripos($r, 'honey') === 0)                                          return ['honeypot',95];
    if (stripos($r, 'AI ') === 0)                                            return ['analyst', 85];
    if (stripos($r, 'manual') === 0)                                         return ['manual',  90];
    if (stripos($r, 'autoblock') === 0)                                      return ['auto',    80];
    if (stripos($r, 'campaign') === 0 || stripos($r, 'neighbourhood') === 0) return ['campaign',75];
    if (stripos($r, 'feed') === 0)                                           return ['feed',    70];
    return ['other', 70];
}

/**
 * Build the feed documents from the live blocklist. Returns
 * ['txt' => …, 'json' => …, 'sig' => …, 'pub' => …, 'generated' => ts, 'count' => n].
 */
function sec_feed_build(PDO $db): array {
    $c = sec_cfg();
    $ttl = max(300, (int)($c['feed_pub_ttl_s'] ?? 3600));
    $now = time();
    $rows = $db->query(
        'SELECT b.ip_str, b.mode, b.reason, UNIX_TIMESTAMP(b.added) AS added, UNIX_TIMESTAMP(b.expires) AS until_ts, b.hits,
                i.asn, i.as_org, i.is_datacenter, d.country, d.first_seen, d.last_seen, d.hits AS daily_hits, d.max_score
           FROM sec_blocklist b
           LEFT JOIN sec_ip_intel i ON i.ip_str = b.ip_str
           LEFT JOIN (SELECT ip_str, MIN(country) AS country, UNIX_TIMESTAMP(MIN(first_seen)) AS first_seen, UNIX_TIMESTAMP(MAX(last_seen)) AS last_seen,
                             SUM(hits) AS hits, MAX(max_score) AS max_score
                        FROM sec_ip_daily WHERE day >= (CURRENT_DATE() - INTERVAL 30 DAY) GROUP BY ip_str) d ON d.ip_str = b.ip_str
          WHERE (b.expires IS NULL OR b.expires > NOW(3)) AND b.scope = "all" AND b.mode IN ("block","tarpit")
          ORDER BY b.ip_str')->fetchAll();
    $entries = [];
    foreach ($rows as $r) {
        $ip = $r['ip_str'];
        if (!filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE) || sec_is_trusted($ip)) continue;
        [$label, $conf] = sec_feed_label((string)$r['reason'], (string)$r['mode']);
        $e = [
            'ip'         => $ip,
            'label'      => $label,
            'confidence' => $conf,
            'mode'       => $r['mode'],
            'added'      => $r['added'] ? gmdate('c', (int)$r['added']) : null,
            'expires'    => $r['until_ts'] ? gmdate('c', (int)$r['until_ts']) : null,
            'stops'      => (int)$r['hits'],
        ];
        if ($r['first_seen'])  $e['first_seen'] = gmdate('c', (int)$r['first_seen']);
        if ($r['last_seen'])   $e['last_seen']  = gmdate('c', (int)$r['last_seen']);
        if ($r['daily_hits'])  $e['requests_30d'] = (int)$r['daily_hits'];
        if ($r['max_score'] !== null) $e['peak_score'] = (int)$r['max_score'];
        if ($r['country'])     $e['country'] = $r['country'];
        if ($r['asn'])         { $e['asn'] = (int)$r['asn']; if ($r['as_org']) $e['as_org'] = $r['as_org']; }
        if ($r['is_datacenter'] !== null) $e['datacenter'] = (bool)$r['is_datacenter'];
        $entries[] = $e;
    }
    $gen = gmdate('c', $now); $exp = gmdate('c', $now + $ttl);
    $pub = '';
    if (function_exists('sec_hub_pubkey_hex') || is_file(__DIR__ . '/hub.php')) { require_once __DIR__ . '/hub.php'; $pub = sec_hub_pubkey_hex(); }

    // ---- txt
    $txt  = "# PW Sentinel threat feed — sentinel.example.com\n";
    $txt .= "# Addresses this site is currently refusing: scanners, injection attempts, decoy trips,\n";
    $txt .= "# verdicts of the local analyst. Observed first-hand on sentinel.example.com and its fleet.\n";
    $txt .= "# generated: $gen\n# expires:   $exp  (re-fetch after this; entries age out on their own)\n";
    $txt .= "# entries:   " . count($entries) . "\n";
    $txt .= "# format:    ip ; label ; confidence ; expires\n";
    $txt .= "# signature: feed.sig is a detached Ed25519 signature over the bytes of this file; feed.pub is the key.\n";
    $txt .= "# about:     https://github.com/printedwicked/pw-sentinel\n";
    foreach ($entries as $e) $txt .= $e['ip'] . ' ; ' . $e['label'] . ' ; ' . $e['confidence'] . ' ; ' . ($e['expires'] ?? 'none') . "\n";
    $txt .= "# EOF\n";

    // ---- json (signed over the canonical body)
    $body = ['name' => 'pw-sentinel', 'source' => 'https://github.com/printedwicked/pw-sentinel', 'generated' => $gen, 'expires' => $exp,
             'ttl_s' => $ttl, 'count' => count($entries), 'entries' => $entries];
    $canon = json_encode($body, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
    $sigJson = ''; $sigTxt = '';
    $seed = function_exists('sec_hub_seed') ? sec_hub_seed() : null;
    if ($seed !== null && function_exists('sodium_crypto_sign_detached')) {
        try {
            $kp = sodium_crypto_sign_seed_keypair($seed); $sk = sodium_crypto_sign_secretkey($kp);
            $sigJson = bin2hex(sodium_crypto_sign_detached($canon, $sk));
            $sigTxt  = bin2hex(sodium_crypto_sign_detached($txt, $sk));
        } catch (\Throwable $e) { $sigJson = $sigTxt = ''; }
    }
    $json = json_encode(['feed' => $body, 'signing' => ['alg' => 'ed25519', 'pubkey' => $pub, 'sig' => $sigJson,
                         'note' => 'sig is over the canonical JSON of "feed" (no spaces, unescaped slashes/unicode)']],
                        JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_PRETTY_PRINT);
    $sig = $sigTxt !== '' ? $sigTxt . "\n" : '';
    $pubTxt = $pub !== '' ? "# PW Sentinel feed signing key (Ed25519, hex). Verify feed.sig against feed.txt, or signing.sig against the canonical \"feed\" object in feed.json.\n$pub\n" : '';
    return ['txt' => $txt, 'json' => $json, 'sig' => $sig, 'pub' => $pubTxt, 'generated' => $now, 'count' => count($entries)];
}

/** The feed documents, from the disk cache when fresh. Returns null if publishing is off or the DB is down. */
function sec_feed_publish(bool $force = false): ?array {
    $c = sec_cfg();
    if (empty($c['feed_public'])) return null;
    $ttl = max(60, (int)($c['feed_pub_cache_s'] ?? 300));
    $dir = sec_cache_dir('pw-sentinel-feed');
    $f = $dir !== '' ? $dir . '/feed.json.cache' : '';
    if (!$force && $f !== '' && is_file($f) && (time() - (int)@filemtime($f)) < $ttl) {
        $d = @json_decode((string)@file_get_contents($f), true);
        if (is_array($d) && isset($d['txt'])) return $d;
    }
    $db = sec_db();
    if (!$db) return null;
    try { $d = sec_feed_build($db); } catch (\Throwable $e) { return null; }
    if ($f !== '') { $tmp = $f . '.' . getmypid(); if (@file_put_contents($tmp, json_encode($d)) !== false) @rename($tmp, $f); }
    return $d;
}

/* ================================================================== report */

/** AbuseIPDB category ids for a block reason + the flags seen. */
function sec_abuse_categories(string $reason, string $flags): array {
    $cat = [];
    $r = strtolower($reason); $f = strtolower($flags);
    if (str_contains($r, 'decoy') || str_contains($r, 'honey')) $cat[] = 19;   // bad web bot
    if (str_contains($f, 'sqli'))                               $cat[] = 16;   // SQL injection
    if (str_contains($f, 'xss') || str_contains($f, 'cmdi') || str_contains($f, 'traversal')) $cat[] = 21; // web app attack
    if (str_contains($f, 'scanner') || str_contains($f, 'probe') || str_contains($r, 'scan'))  $cat[] = 14; // port scan / probing
    if (str_contains($f, 'brute') || str_contains($r, 'brute') || str_contains($r, 'login'))   $cat[] = 18; // brute force
    if (!$cat) $cat = [15, 21];                                                                  // hacking + web app attack
    return array_values(array_unique($cat));
}

/** POST one report. Returns [ok, message]. Never throws. */
function sec_abuse_report(PDO $db, string $ip, string $reason, string $flags = '', int $hits = 0, ?string $ts = null): array {
    $key = sec_abuse_key();
    if ($key === '' || empty(sec_cfg()['abuseipdb_report'])) return [false, 'reporting off'];
    if (!filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE) || sec_is_trusted($ip)) return [false, 'not reportable'];
    if (!function_exists('curl_init')) return [false, 'no curl'];
    [$label] = sec_feed_label($reason, 'block');
    $site = (string)(sec_cfg()['feed_site_name'] ?? 'sentinel.example.com');
    // No PII: our own site name, what was tried (shapes only), how often.
    $comment = "PW Sentinel on $site: blocked ($label)" . ($flags !== '' ? "; request shapes: $flags" : '') . ($hits > 0 ? "; $hits requests" : '') . '. Automated report.';
    $post = ['ip' => $ip, 'categories' => implode(',', sec_abuse_categories($reason, $flags)), 'comment' => mb_substr($comment, 0, 1024)];
    if ($ts) $post['timestamp'] = $ts;
    $ch = curl_init('https://api.abuseipdb.com/api/v2/report');
    curl_setopt_array($ch, [
        CURLOPT_RETURNTRANSFER => true, CURLOPT_TIMEOUT => 10, CURLOPT_CONNECTTIMEOUT => 5, CURLOPT_POST => true,
        CURLOPT_POSTFIELDS => http_build_query($post), CURLOPT_HTTPHEADER => ['Key: ' . $key, 'Accept: application/json'],
        CURLOPT_SSL_VERIFYPEER => true, CURLOPT_SSL_VERIFYHOST => 2,
    ]);
    $out = curl_exec($ch); $code = (int)curl_getinfo($ch, CURLINFO_HTTP_CODE); curl_close($ch);
    $j = $out === false ? [] : (json_decode((string)$out, true) ?: []);
    if ($code === 200 && isset($j['data'])) {
        try { $db->prepare('UPDATE sec_blocklist SET reported_at = NOW() WHERE ip_str = ?')->execute([$ip]); } catch (\Throwable $e) {}
        return [true, 'reported (score now ' . (int)($j['data']['abuseConfidenceScore'] ?? 0) . ')'];
    }
    $msg = isset($j['errors'][0]['detail']) ? (string)$j['errors'][0]['detail'] : "HTTP $code";
    // "already reported within 15 min" is not a failure worth retrying forever
    if ($code === 429 && stripos($msg, '15 minutes') !== false) {
        try { $db->prepare('UPDATE sec_blocklist SET reported_at = NOW() WHERE ip_str = ?')->execute([$ip]); } catch (\Throwable $e) {}
    }
    return [false, mb_substr($msg, 0, 160)];
}

/** Report the blocks added since $days ago that have not been reported. Returns [sent, failed, last_message]. */
function sec_abuse_report_due(PDO $db, int $max = 100, int $days = 2): array {
    $sent = $fail = 0; $last = '';
    if (sec_abuse_key() === '' || empty(sec_cfg()['abuseipdb_report'])) return [0, 0, 'reporting off'];
    try {
        $st = $db->prepare(
            'SELECT b.ip_str, b.reason, UNIX_TIMESTAMP(b.added) AS added, b.hits,
                    (SELECT GROUP_CONCAT(DISTINCT e.flags) FROM sec_events e WHERE e.ip_str = b.ip_str AND e.ts >= (NOW() - INTERVAL 7 DAY) AND e.flags IS NOT NULL) AS flags
               FROM sec_blocklist b
              WHERE b.reported_at IS NULL AND b.scope = "all" AND b.mode IN ("block","tarpit")
                AND b.added >= (NOW() - INTERVAL ? DAY) AND (b.expires IS NULL OR b.expires > NOW(3))
              ORDER BY b.added DESC LIMIT ' . max(1, min(500, $max)));
        $st->execute([$days]);
        foreach ($st->fetchAll() as $r) {
            $flags = implode(',', array_values(array_unique(array_filter(explode(',', (string)$r['flags'])))));
            [$ok, $msg] = sec_abuse_report($db, $r['ip_str'], (string)$r['reason'], $flags, (int)$r['hits'],
                                           $r['added'] ? gmdate('c', (int)$r['added']) : null);
            if ($ok) $sent++; else { $fail++; $last = $msg; if (str_contains($msg, 'Daily rate limit') || str_contains($msg, 'HTTP 429')) break; }
        }
    } catch (\Throwable $e) { $last = 'query failed'; }
    return [$sent, $fail, $last];
}
