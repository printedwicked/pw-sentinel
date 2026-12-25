<?php
/**
 * PW Sentinel — IP intelligence (GreyNoise on-demand + read ASN cache).
 *
 * Two sources, both landing in sec_ip_intel (hub/schema/schema.sql):
 *  - GreyNoise: "is this IP mass-scanning the internet, or focused on us?"
 *    Quota (docs.greynoise.io, 2026): 10 lookups/DAY without a key the API
 *    accepts, 50/WEEK with a key — and GreyNoise only issues keys to accounts
 *    registered with a business e-mail, so a Gmail account is "unauthenticated"
 *    even with its key sent. Used sparingly and ON DEMAND (a button on the
 *    dashboard / investigate), never per request.
 *    Cached for greynoise_cache_days (default 30). A 429 (quota hit) is handled
 *    gracefully: nothing is cached and the caller just gets the last known row.
 *  - ASN / datacenter: filled by an external job of your own (not part of
 *    this repository) and pushed here. Sentinel only READS those columns.
 *
 * All functions fail soft: no key or a dead API never breaks a page.
 */

if (!function_exists('sec_cfg')) {
    require_once __DIR__ . '/lib.php';
}

function sec_gn_key(): string { return trim((string)(sec_cfg()['greynoise_key'] ?? '')); }
function sec_gn_on(): bool { $k = sec_gn_key(); return $k !== '' && stripos($k, 'FILL') === false; }

/** Read cached intel (GreyNoise + ASN) for a set of IPs. No network. Map ip=>row. */
function sec_intel_cached(?PDO $db, array $ips): array {
    if (!$db) return [];
    $ips = array_values(array_filter(array_unique($ips), fn($i) => filter_var($i, FILTER_VALIDATE_IP)));
    if (!$ips) return [];
    try {
        $in = implode(',', array_fill(0, count($ips), '?'));
        $q = $db->prepare("SELECT * FROM sec_ip_intel WHERE ip_str IN ($in)");
        $q->execute($ips);
        $m = [];
        foreach ($q->fetchAll() as $r) { $r['verdict'] = sec_intel_verdict($r); $m[$r['ip_str']] = $r; }
        return $m;
    } catch (\Throwable $e) { return []; }
}

/**
 * One-line verdict from a stored intel row:
 *   benign      — GreyNoise RIOT (known good service)
 *   targeted    — hostile but NOT seen mass-scanning → likely focused on YOU
 *   noise       — mass-scanning the whole internet (not personal)
 *   datacenter  — from a hosting ASN with no GreyNoise read
 *   '' when there's nothing useful yet.
 */
function sec_intel_verdict(array $r): string {
    $haveGn = ($r['gn_checked_at'] ?? null) !== null;
    if ($haveGn) {
        if (!empty($r['gn_riot'])) return 'benign';
        $c = strtolower((string)($r['gn_class'] ?? ''));
        if ($c === 'malicious') return empty($r['gn_noise']) ? 'targeted' : 'malicious';
        if (empty($r['gn_noise']) && $c !== 'benign' && $c !== 'unobserved') return 'targeted';
        if (!empty($r['gn_noise'])) return 'noise';
        if ($c === 'benign') return 'benign';
    }
    if (!empty($r['is_datacenter'])) return 'datacenter';
    return '';
}

/** Normalize a GreyNoise Community API response. $code is the HTTP status. */
function sec_gn_normalize(array $j, int $code): ?array {
    if ($code === 404) {
        return ['noise'=>0,'riot'=>0,'class'=>'unobserved','name'=>null,'link'=>null,'last_seen'=>null];
    }
    if ($code !== 200) return null;   // 429 quota, 401 bad key, etc. — don't cache
    return [
        'noise'    => !empty($j['noise']) ? 1 : 0,
        'riot'     => !empty($j['riot'])  ? 1 : 0,
        'class'    => (string)($j['classification'] ?? 'unknown'),
        'name'     => isset($j['name'])      ? mb_substr((string)$j['name'], 0, 120) : null,
        'link'     => isset($j['link'])      ? mb_substr((string)$j['link'], 0, 255) : null,
        'last_seen'=> isset($j['last_seen']) ? mb_substr((string)$j['last_seen'], 0, 10) : null,
    ];
}

/** Low-level GreyNoise Community fetch. Returns [normalized|null, httpCode]. */
function sec_gn_fetch(string $ip): array {
    if (!sec_gn_on() || !filter_var($ip, FILTER_VALIDATE_IP) || !function_exists('curl_init')) return [null, 0];
    $ch = curl_init('https://api.greynoise.io/v3/community/' . rawurlencode($ip));
    curl_setopt_array($ch, [
        CURLOPT_RETURNTRANSFER => true, CURLOPT_TIMEOUT => 6, CURLOPT_CONNECTTIMEOUT => 3,
        CURLOPT_HTTPHEADER => ['key: ' . sec_gn_key(), 'Accept: application/json'],
    ]);
    $body = curl_exec($ch); $code = (int)curl_getinfo($ch, CURLINFO_HTTP_CODE); $err = curl_error($ch); curl_close($ch);
    $j = $body === false ? [] : (json_decode($body, true) ?: []);
    // remember what GreyNoise actually said, so a failed button can explain itself
    $GLOBALS['sec_gn_last'] = ['code' => $code, 'curl' => $err, 'plan' => $j['plan'] ?? null,
                               'rate_limit' => $j['rate-limit'] ?? null, 'message' => $j['message'] ?? null];
    if ($body === false) return [null, $code];
    return [is_array($j) && $j ? sec_gn_normalize($j, $code) : null, $code];
}

/** One line a human can act on, from the last sec_gn_fetch(). */
function sec_gn_explain(): string {
    $l = $GLOBALS['sec_gn_last'] ?? null;
    if (!$l) return 'no result';
    $code = (int)$l['code'];
    if ($code === 429) {
        $plan = (string)($l['plan'] ?? ''); $rl = (string)($l['rate_limit'] ?? '');
        $who  = $plan === 'unauthenticated' ? 'GreyNoise is NOT accepting the key (treating us as unauthenticated — keys only work for business-e-mail accounts)' : ('GreyNoise quota hit' . ($plan ? " ($plan plan)" : ''));
        return $who . ($rl ? " · limit $rl" : '') . ' · try again tomorrow';
    }
    if ($code === 401 || $code === 403) return "GreyNoise rejected the key (HTTP $code) — check greynoise_key in config.php";
    if ($code === 0)   return 'could not reach api.greynoise.io' . ($l['curl'] ? ' (' . $l['curl'] . ')' : '');
    return "GreyNoise answered HTTP $code" . ($l['message'] ? ': ' . $l['message'] : '');
}

/**
 * On-demand GreyNoise lookup with cache. Returns the stored row (with verdict)
 * or null. Spends one of the weekly lookups ONLY when the cache is stale/empty
 * and GreyNoise actually answers (200/404). A 429 leaves the cache untouched.
 */
function sec_gn_lookup(?PDO $db, string $ip, int $maxAgeDays = 0): ?array {
    if (!$db || !sec_gn_on() || !filter_var($ip, FILTER_VALIDATE_IP)) return null;
    $days = $maxAgeDays > 0 ? $maxAgeDays : max(1, (int)(sec_cfg()['greynoise_cache_days'] ?? 30));
    // fresh cache hit?
    try {
        $q = $db->prepare('SELECT * FROM sec_ip_intel WHERE ip_str = ? AND gn_checked_at > (NOW() - INTERVAL ? DAY)');
        $q->execute([$ip, $days]);
        if ($row = $q->fetch()) { $row['verdict'] = sec_intel_verdict($row); return $row; }
    } catch (\Throwable $e) {}
    // spend a lookup
    [$r, $code] = sec_gn_fetch($ip);
    if ($r === null) {   // 429 / error → hand back whatever we had, don't cache
        $had = sec_intel_cached($db, [$ip]);
        return $had[$ip] ?? null;
    }
    try {
        $db->prepare(
          'INSERT INTO sec_ip_intel (ip_str, gn_noise, gn_riot, gn_class, gn_name, gn_link, gn_last_seen, gn_checked_at)
           VALUES (?,?,?,?,?,?,?,NOW())
           ON DUPLICATE KEY UPDATE gn_noise=VALUES(gn_noise), gn_riot=VALUES(gn_riot), gn_class=VALUES(gn_class),
             gn_name=VALUES(gn_name), gn_link=VALUES(gn_link), gn_last_seen=VALUES(gn_last_seen), gn_checked_at=NOW()')
          ->execute([$ip, $r['noise'], $r['riot'], $r['class'], $r['name'], $r['link'], $r['last_seen']]);
    } catch (\Throwable $e) {}
    $got = sec_intel_cached($db, [$ip]);
    return $got[$ip] ?? null;
}
