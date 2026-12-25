<?php
/**
 * PW Sentinel — Sentinel Challenge (proof-of-work gate). No output on include.
 *
 * Sits between observe and block. seclog.php asks sec_challenge_due() before
 * the page runs; when the visitor's PRIOR crosses the line and they hold no
 * valid pass, the request gets a small self-contained page instead of the
 * real one. That page's script searches for a nonce whose SHA-256 over the
 * signed token has `difficulty` leading zero bits (Hashcash, the same idea
 * Anubis uses), POSTs it to admin/security/challenge.php, and on success the
 * browser receives a signed cookie (sentinel_pass, config challenge_cookie) and
 * reloads the page it wanted.
 * A scanner without a JS engine never gets past; a person waits a second or
 * two, once per challenge_ttl_h.
 *
 * The prior is built from what Sentinel already knows, cheaply:
 *   - this request's own shapes (sec_flags, no DB)
 *   - the reputation lists (feeds.php, one indexed query, memoised)
 *   - the IP's recent history (sec_ip_daily max over 'challenge_history_days' + today's live
 *     peak: two small indexed reads)
 *   - a per-IP 'challenge' row on sec_blocklist (the dashboard/analyst can
 *     put an address on "challenge" instead of "block")
 *   - optionally, a datacenter ASN (sec_ip_intel)
 * Nothing here can block: the worst outcome is a page that asks for a second
 * of CPU. Everything fails open — a dead DB means no challenge.
 *
 * Modes (config 'challenge'): 'off' | 'shadow' (tag the row would_challenge,
 * serve the page normally — tune thresholds on real traffic) | 'on'. It is
 * its own switch, independent of 'mode' (observe/enforce).
 *
 * Only top-level GET document loads are gated (not POST, not XHR/fetch, not
 * HEAD, not scripts/images/fonts by Sec-Fetch-Dest, not paths in
 * challenge_skip). Verified search crawlers (reverse+forward DNS) pass, and so
 * do link-preview / unfurl bots (by UA, so shared links keep their cards).
 */

if (defined('SEC_CHALLENGE')) { return; }
define('SEC_CHALLENGE', 1);

if (!function_exists('sec_cfg')) { require_once __DIR__ . '/lib.php'; }

// Defaults of config keys (read in sec_ch_cfg() below). They are examples:
// set your own in config.php (see config.sample.php).
const SEC_CH_COOKIE = 'sentinel_pass';     // 'challenge_cookie'
const SEC_CH_TOKEN_TTL = 300;        // 'challenge_token_ttl_s': a challenge token is good for 5 minutes
// 'challenge_dests': Sec-Fetch-Dest values that count as a page load (others skip)
const SEC_CH_DESTS = ['document'];
// 'challenge_preview_agents': link-preview / unfurl UA substrings (case-insensitive)
const SEC_CH_PREVIEW_AGENTS = [];   // none by default: list the unfurlers you want to let through
// 'challenge_bot_agents': search-crawler UA substrings (case-insensitive) worth a DNS check
const SEC_CH_BOT_AGENTS = ['Googlebot', 'bingbot'];
// 'challenge_bot_domains': the reverse-DNS host must be one of these or end in ".<one of these>"
const SEC_CH_BOT_DOMAINS = ['googlebot.com', 'search.msn.com'];

/** Config with defaults. */
function sec_ch_cfg(): array {
    static $c = null;
    if ($c !== null) return $c;
    $all = sec_cfg();
    // The mode comes from config.php, but a 'challenge_mode' row in
    // sec_settings (set from the Gate page, or by the autopilot in
    // sec/autopilot.php) overrides it, so shadow -> on never needs
    // an SSH edit. A value of 'config' (or no row) defers to config.php.
    $mode = in_array($all['challenge'] ?? 'off', ['off', 'shadow', 'on'], true) ? $all['challenge'] : 'off';
    if (function_exists('sec_setting')) {
        $ov = sec_setting('challenge_mode', null);
        if (is_string($ov) && in_array($ov, ['off', 'shadow', 'on'], true)) $mode = $ov;
    }
    // The difficulty curve's cap and step, the token life, the history
    // windows, the datacenter bonus, the cookie name, the request-shape skips
    // and the preview / crawler lists all come from config; the defaults below
    // are examples.
    $list = static function ($v, array $def): array {
        return is_array($v) ? array_values(array_filter(array_map('strval', $v), 'strlen')) : $def;
    };
    $dmax = max(8, min(24, (int)($all['challenge_difficulty_max'] ?? 22)));
    $cookie = (string)($all['challenge_cookie'] ?? SEC_CH_COOKIE);
    if (!preg_match('/^[A-Za-z0-9_-]{1,64}$/', $cookie)) $cookie = SEC_CH_COOKIE;   // PHP mangles "." and " " in $_COOKIE names
    $c = [
        'mode'       => $mode,
        'mode_cfg'   => in_array($all['challenge'] ?? 'off', ['off', 'shadow', 'on'], true) ? $all['challenge'] : 'off',
        'min'        => max(1, (int)($all['challenge_min_score'] ?? 25)),
        'difficulty' => max(8, min($dmax, (int)($all['challenge_difficulty'] ?? 18))),
        'diff_max'   => $dmax,
        'diff_step'  => max(1, min(255, (int)($all['challenge_difficulty_step'] ?? 25))),
        'token_ttl'  => max(60, min(3600, (int)($all['challenge_token_ttl_s'] ?? SEC_CH_TOKEN_TTL))),
        'hist_days'  => max(1, min(90, (int)($all['challenge_history_days'] ?? 14))),
        'recent_days'=> max(1, min(30, (int)($all['challenge_recent_days'] ?? 2))),
        'dc_bonus'   => max(0, min(100, (int)($all['challenge_datacenter_bonus'] ?? 15))),
        'bot_cache_s'=> max(1, min(90, (int)($all['challenge_bot_cache_days'] ?? 3))) * 86400,
        'cookie'     => $cookie,
        'skip_params'=> $list($all['challenge_skip_params'] ?? null, []),
        'skip_param_paths' => $list($all['challenge_skip_param_paths'] ?? null, []),
        'skip_dest'  => (bool)($all['challenge_skip_dest'] ?? false),
        'dests'      => array_map('strtolower', $list($all['challenge_dests'] ?? null, SEC_CH_DESTS)),
        'skip_xhr'   => (bool)($all['challenge_skip_xhr'] ?? false),
        'skip_accept'=> (bool)($all['challenge_skip_accept'] ?? false),
        'preview_agents' => $list($all['challenge_preview_agents'] ?? null, SEC_CH_PREVIEW_AGENTS),
        'bot_agents' => $list($all['challenge_bot_agents'] ?? null, SEC_CH_BOT_AGENTS),
        'bot_domains'=> array_map(static fn($d) => strtolower(trim($d, '.')), $list($all['challenge_bot_domains'] ?? null, SEC_CH_BOT_DOMAINS)),
        'ttl_h'      => max(1, min(720, (int)($all['challenge_ttl_h'] ?? 12))),
        'bind'       => in_array($all['challenge_bind'] ?? 'net', ['ip', 'net', 'fp'], true) ? $all['challenge_bind'] : 'net',
        'feeds'      => (array)($all['challenge_feeds'] ?? ['drop', 'abuseipdb', 'tor', 'custom']),
        'datacenter' => !empty($all['challenge_datacenter']),
        'skip'       => array_values(array_filter((array)($all['challenge_skip'] ?? []))),
        'bots'       => $all['challenge_bots'] ?? true,
        'preview'    => $all['challenge_preview_pass'] ?? true,
        'preview_extra' => array_values(array_filter((array)($all['challenge_preview_extra'] ?? []))),
        'secret'     => (string)($all['challenge_secret'] ?? ''),
    ];
    if ($c['secret'] === '' || stripos($c['secret'], 'FILL') !== false) {
        // derived, so a token/cookie minted here is still unforgeable without config.php
        // while there is something secret to derive from. With dash_token and
        // hub_sign_seed both blank (or still 'FILL IN') the old derivation was a
        // constant anyone with the source could compute, so a pass cookie could
        // be forged. Now the secret stays '' and the gate fails closed: no token
        // is issued, no pass is minted or accepted, the verifier answers 404, and
        // pages are served as if the challenge were off (sec_ch_enabled()).
        $seed = static function ($v): string { $v = (string)$v; return ($v === '' || stripos($v, 'FILL') !== false) ? '' : $v; };
        $dt = $seed($all['dash_token'] ?? ''); $hs = $seed($all['hub_sign_seed'] ?? '');
        $c['secret'] = ($dt === '' && $hs === '') ? '' : hash('sha256', 'pw-sentinel-challenge|' . $dt . '|' . $hs);
    }
    return $c;
}

/** Can the gate sign anything? False when no secret is configured or derivable (then it issues and accepts nothing). */
function sec_ch_enabled(): bool {
    return sec_ch_cfg()['secret'] !== '';
}

/* ================================================================ binding */

/** What a pass is tied to: the IP, its /24 or /64, or the header fingerprint. */
function sec_ch_bind_value(string $ip, ?string $fp): string {
    $how = sec_ch_cfg()['bind'];
    if ($how === 'fp') return 'fp:' . ($fp ?? '-') . '|' . sec_ch_net($ip);
    if ($how === 'ip') return 'ip:' . $ip;
    return 'net:' . sec_ch_net($ip);
}
function sec_ch_net(string $ip): string {
    $p = @inet_pton($ip);
    if ($p === false) return $ip;
    if (strlen($p) === 4) return inet_ntop(substr($p, 0, 3) . "\0") . '/24';
    return inet_ntop(substr($p, 0, 8) . str_repeat("\0", 8)) . '/64';
}
function sec_ch_bind_hash(string $ip, ?string $fp): string {
    return substr(hash_hmac('sha256', sec_ch_bind_value($ip, $fp), sec_ch_cfg()['secret']), 0, 24);
}

/* =================================================================== pass */

function sec_ch_sign(string $payload): string {
    return substr(hash_hmac('sha256', $payload, sec_ch_cfg()['secret']), 0, 32);
}
/** Mint the pass cookie value: base64url("v1|issued|bindhash").sig */
function sec_ch_pass_value(string $ip, ?string $fp): string {
    $payload = 'v1|' . time() . '|' . sec_ch_bind_hash($ip, $fp);
    return rtrim(strtr(base64_encode($payload), '+/', '-_'), '=') . '.' . sec_ch_sign($payload);
}
/**
 * Does the request carry a valid, unexpired pass bound to this visitor?
 * $maxAge > 0 (retaliation "suspect"): the pass also has
 * to be younger than that many seconds, whatever challenge_ttl_h allows.
 */
function sec_ch_has_pass(string $ip, ?string $fp, int $maxAge = 0): bool {
    if (!sec_ch_enabled()) return false;
    $v = (string)($_COOKIE[sec_ch_cfg()['cookie']] ?? '');
    if ($v === '' || strpos($v, '.') === false) return false;
    [$b, $sig] = explode('.', $v, 2);
    $payload = base64_decode(strtr($b, '-_', '+/'), true);
    if ($payload === false || !hash_equals(sec_ch_sign($payload), $sig)) return false;
    $parts = explode('|', $payload);
    if (count($parts) !== 3 || $parts[0] !== 'v1') return false;
    if (time() - (int)$parts[1] > sec_ch_cfg()['ttl_h'] * 3600) return false;
    if ($maxAge > 0 && time() - (int)$parts[1] > $maxAge) return false;
    return hash_equals(sec_ch_bind_hash($ip, $fp), $parts[2]);
}
function sec_ch_set_pass(string $ip, ?string $fp): void {
    if (!sec_ch_enabled()) return;
    $secure = (!empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off') || (($_SERVER['HTTP_X_FORWARDED_PROTO'] ?? '') === 'https');
    setcookie(sec_ch_cfg()['cookie'], sec_ch_pass_value($ip, $fp), [
        'expires' => time() + sec_ch_cfg()['ttl_h'] * 3600, 'path' => '/', 'secure' => $secure, 'httponly' => true, 'samesite' => 'Lax',
    ]);
}

/* ================================================================== token */

/** A challenge token the page must solve: base64url(json).sig — stateless, 10 min. */
function sec_ch_token(string $ip, ?string $fp, int $difficulty, string $return): string {
    if (!sec_ch_enabled()) return '';
    $j = json_encode(['v' => 1, 't' => time(), 'n' => bin2hex(random_bytes(8)), 'b' => sec_ch_bind_hash($ip, $fp), 'd' => $difficulty,
                      'r' => mb_substr($return, 0, 512)], JSON_UNESCAPED_SLASHES);
    $b = rtrim(strtr(base64_encode($j), '+/', '-_'), '=');
    return $b . '.' . sec_ch_sign($b);
}
/** Verify a token + nonce from the solver. Returns the token array or null. */
function sec_ch_verify(string $token, string $nonce, string $ip, ?string $fp): ?array {
    if (!sec_ch_enabled() || strpos($token, '.') === false || !preg_match('/^[0-9]{1,12}$/', $nonce)) return null;
    [$b, $sig] = explode('.', $token, 2);
    if (!hash_equals(sec_ch_sign($b), $sig)) return null;
    $j = json_decode((string)base64_decode(strtr($b, '-_', '+/'), true), true);
    if (!is_array($j) || ($j['v'] ?? 0) !== 1) return null;
    if (time() - (int)$j['t'] > sec_ch_cfg()['token_ttl']) return null;
    if (!hash_equals(sec_ch_bind_hash($ip, $fp), (string)$j['b'])) return null;
    $d = (int)$j['d'];
    if (!sec_ch_leading_zero_bits(hash('sha256', $token . ':' . $nonce, true), $d)) return null;
    return $j;
}
function sec_ch_leading_zero_bits(string $raw, int $bits): bool {
    $full = intdiv($bits, 8); $rem = $bits % 8;
    for ($i = 0; $i < $full; $i++) if ($raw[$i] !== "\0") return false;
    if ($rem === 0) return true;
    return (ord($raw[$full]) >> (8 - $rem)) === 0;
}

/* ================================================================== prior */

/**
 * Is the visitor on a verified search crawler? Reverse DNS must land in the
 * engine's domain and resolve forward to the same address. Cached
 * 'challenge_bot_cache_days'.
 */
function sec_ch_verified_bot(string $ip, string $ua): bool {
    // The crawler UA list, the domains their reverse DNS must land in, and the
    // cache life are config ('challenge_bot_agents', 'challenge_bot_domains',
    // 'challenge_bot_cache_days'): case-insensitive substring / domain-suffix.
    $c = sec_ch_cfg();
    $hit = false;
    foreach ($c['bot_agents'] as $needle) { if (stripos($ua, $needle) !== false) { $hit = true; break; } }
    if (!$hit) return false;
    $dir = sec_cache_dir('pw-sentinel-bots');
    $f = $dir !== '' ? $dir . '/' . sha1($ip) : '';
    if ($f !== '' && is_file($f) && (time() - (int)@filemtime($f)) < $c['bot_cache_s']) return @file_get_contents($f) === '1';
    $ok = false;
    try {
        $host = @gethostbyaddr($ip);
        if (is_string($host) && $host !== $ip) {
            $h = strtolower(rtrim($host, '.'));
            $good = false;
            foreach ($c['bot_domains'] as $d) { if ($d !== '' && ($h === $d || str_ends_with($h, '.' . $d))) { $good = true; break; } }
            if ($good) {
                $fwd = strpos($ip, ':') === false ? @gethostbyname($h) : null;
                if ($fwd === $ip) $ok = true;
                elseif (strpos($ip, ':') !== false) { foreach ((@dns_get_record($h, DNS_AAAA) ?: []) as $r) if (($r['ipv6'] ?? '') === $ip) { $ok = true; break; } }
            }
        }
    } catch (\Throwable $e) { $ok = false; }
    if ($f !== '') @file_put_contents($f, $ok ? '1' : '0');
    return $ok;
}

/**
 * Link-preview / unfurl agents (Slack, Discord, iMessage, Facebook, X, …) that
 * fetch OpenGraph/oEmbed metadata when a link is shared. They cannot run the
 * proof-of-work, so challenging them strips the preview card from a shared
 * link. Matched by UA only — they publish no verifiable reverse DNS — and let
 * past the CHALLENGE alone: every other layer (blocklist, score, enforce) still
 * applies, so a scanner spoofing one of these skips a puzzle and nothing more.
 * Extend from config with 'challenge_preview_extra' (array of case-insensitive
 * UA substrings) — no code change needed to welcome a new unfurler.
 */
function sec_ch_preview_agent(string $ua, array $extra = []): bool {
    if ($ua === '') return false;
    // The list is config 'challenge_preview_agents' (default SEC_CH_PREVIEW_AGENTS,
    // case-insensitive substring); 'challenge_preview_extra' adds to it.
    foreach (array_merge(sec_ch_cfg()['preview_agents'], $extra) as $needle) { if ($needle !== '' && stripos($ua, (string)$needle) !== false) return true; }
    return false;
}

/**
 * Decide. Returns null (nothing to do) or
 *   ['prior' => int, 'why' => 'history 40, feed:tor', 'difficulty' => int, 'row' => bool]
 * Cheap and fail-open: any failure is null. $ctx is seclog's context.
 *
 * $suspect (retaliation layer 2): the row from
 * sec_rt_lookup() (retaliation.php, not in this release) when this identity's level is
 * 'suspect', else null. A suspect is challenged on EVERY request: the
 * request-shape skips (method, Sec-Fetch-Dest, XHR, Accept, challenge_skip
 * paths and params) and the link-preview / verified-crawler passes do not
 * apply, and a pass only counts while it is younger than $suspect['pass_s'].
 * The admin pages (skip_prefix) stay exempt, so the verifier itself is never
 * challenged. seclog.php passes $trusted = false for a suspect on a "trust
 * this network" address; the VPN and trusted_ips never reach here as one.
 */
function sec_challenge_due(array $ctx, bool $trusted, ?array $suspect = null): ?array {
    $c = sec_ch_cfg();
    if ($c['mode'] === 'off' || $trusted || !sec_ch_enabled()) return null;
    $ip = (string)($ctx['ip'] ?? ''); if ($ip === '') return null;
    if ($suspect !== null) {
        $uri = (string)($ctx['uri'] ?? '');
        if (str_starts_with($uri, (string)(sec_cfg()['skip_prefix'] ?? '/admin/security/'))) return null;
        if (sec_ch_has_pass($ip, $ctx['fp'] ?? null, max(10, (int)($suspect['pass_s'] ?? 60)))) return null;
        sec_add_flags('suspect');
        $prior = max($c['min'], min(255, (int)($suspect['severity'] ?? 0)));
        $d = min($c['diff_max'], $c['difficulty'] + intdiv(max(0, $prior - $c['min']), $c['diff_step']));
        return ['prior' => $prior, 'why' => 'retaliation: suspect, severity ' . (int)($suspect['severity'] ?? 0), 'difficulty' => $d, 'row' => true];
    }
    $srv = $_SERVER;
    if (($srv['REQUEST_METHOD'] ?? '') !== 'GET') return null;
    // Optional skips for fetch/XHR/script/image requests. Each trusts a header
    // the client chooses, so each is a config switch, off by default
    // ('challenge_skip_dest' + 'challenge_dests', 'challenge_skip_xhr',
    // 'challenge_skip_accept').
    if ($c['skip_dest']) {
        $dest = strtolower((string)($srv['HTTP_SEC_FETCH_DEST'] ?? ''));
        if ($dest !== '' && !in_array($dest, $c['dests'], true)) return null;
        if ($dest === 'empty' && strtolower((string)($srv['HTTP_SEC_FETCH_MODE'] ?? '')) !== 'navigate') return null;
    }
    if ($c['skip_xhr'] && strcasecmp((string)($srv['HTTP_X_REQUESTED_WITH'] ?? ''), 'XMLHttpRequest') === 0) return null;
    $accept = strtolower((string)($srv['HTTP_ACCEPT'] ?? ''));
    if ($c['skip_accept'] && $accept !== '' && strpos($accept, 'text/html') === false && strpos($accept, '*/*') === false) return null;
    $uri = (string)($ctx['uri'] ?? '');
    foreach ($c['skip'] as $pre) if ($pre !== '' && str_starts_with($uri, $pre)) return null;
    if (str_starts_with($uri, (string)(sec_cfg()['skip_prefix'] ?? '/admin/security/'))) return null;
    // JSON views: the query params in 'challenge_skip_params' skip the gate,
    // but only under the path prefixes in 'challenge_skip_param_paths'
    // (default none, so no query param skips anywhere).
    $paramPathOk = false;
    foreach ($c['skip_param_paths'] as $pre) { if (str_starts_with($uri, $pre)) { $paramPathOk = true; break; } }
    if ($paramPathOk) { foreach ($c['skip_params'] as $prm) { if (isset($_GET[$prm])) return null; } }
    $fp = $ctx['fp'] ?? null;
    if (sec_ch_has_pass($ip, $fp)) return null;
    // Let link-preview / unfurl bots fetch the page's OpenGraph tags so shared
    // links keep their cards. Challenge layer only — other layers still apply.
    if ($c['preview'] && sec_ch_preview_agent((string)($ctx['ua'] ?? ''), $c['preview_extra'])) { sec_add_flags('preview_ok'); return null; }

    // ---- build the prior
    $why = []; $prior = 0;
    $flags = sec_flags($ctx);
    $now = sec_score($flags, null);
    if ($now > 0) { $prior = $now; $why[] = 'now ' . $now . ' (' . implode(',', $flags) . ')'; }
    $feedBonus = 0;
    try {
        require_once __DIR__ . '/feeds.php';
        $w = sec_feed_weights();
        foreach (sec_feed_flags($ip) as $f) {
            $name = substr($f, 5);
            if (in_array($name, $c['feeds'], true)) { $feedBonus += (int)($w[$f] ?? 0); $why[] = $f; }
        }
    } catch (\Throwable $e) {}
    $db = sec_db();
    $row = false; $hist = 0;
    if ($db) {
        try {
            $st = $db->prepare('SELECT mode FROM sec_blocklist WHERE ip_str = ? AND (expires IS NULL OR expires > NOW(3)) LIMIT 1');
            $st->execute([$ip]);
            if (($m = $st->fetchColumn()) === 'challenge') { $row = true; $why[] = 'listed: challenge'; }
        } catch (\Throwable $e) {}
        try {
            // the two history windows are config ('challenge_history_days',
            // 'challenge_recent_days'), bound as ints.
            $st = $db->prepare(
                'SELECT GREATEST(
                    COALESCE((SELECT MAX(max_score) FROM sec_ip_daily WHERE ip_str = ? AND day >= (CURRENT_DATE() - INTERVAL ? DAY)), 0),
                    COALESCE((SELECT MAX(score) FROM sec_events WHERE ip_str = ? AND ts >= (NOW() - INTERVAL ? DAY)), 0)) AS h');
            $st->execute([$ip, (int)$c['hist_days'], $ip, (int)$c['recent_days']]);
            $hist = (int)$st->fetchColumn();
            if ($hist > 0) $why[] = 'history ' . $hist;
        } catch (\Throwable $e) {}
        if ($c['datacenter']) {
            try {
                $st = $db->prepare('SELECT is_datacenter FROM sec_ip_intel WHERE ip_str = ?'); $st->execute([$ip]);
                if ((int)$st->fetchColumn() === 1) { $feedBonus += $c['dc_bonus']; $why[] = 'datacenter'; }   // 'challenge_datacenter_bonus'
            } catch (\Throwable $e) {}
        }
    }
    $prior = max($prior, $hist) + $feedBonus;
    if (!$row && $prior < $c['min']) return null;
    if ($c['bots'] && sec_ch_verified_bot($ip, (string)($ctx['ua'] ?? ''))) { sec_add_flags('bot_ok'); return null; }

    // harder the worse the prior: +1 bit per 'challenge_difficulty_step'
    // points over the line, capped at 'challenge_difficulty_max'.
    $d = min($c['diff_max'], $c['difficulty'] + intdiv(max(0, $prior - $c['min']), $c['diff_step']));
    return ['prior' => min(255, $prior), 'why' => mb_substr(implode(', ', $why), 0, 120), 'difficulty' => $d, 'row' => $row];
}

/* ================================================================== serve */

/**
 * where a solved challenge
 * sends the browser. Must be a same-site path: starts with exactly one "/",
 * not "//" (protocol-relative), so no scheme either; and now also no
 * backslash anywhere ("/\evil.example" is read by browsers as
 * "//evil.example") and no control characters (browsers drop tabs and
 * newlines, so "/<TAB>/evil.example" would become "//evil.example").
 * Anything else falls back to "/". Used here and by
 * admin/security/challenge.php.
 */
function sec_ch_safe_return(string $to): string {
    if ($to === '' || $to[0] !== '/' || str_starts_with($to, '//')) return '/';
    if (strpos($to, '\\') !== false || preg_match('/[\x00-\x1F\x7F]/', $to)) return '/';
    return $to;
}

/** Record a challenge row (issued / solved / failed). Returns the id or 0. */
function sec_ch_log(?PDO $db, array $ctx, array $due): int {
    if (!$db) return 0;
    try {
        $cut = static fn(?string $v, int $n) => $v === null ? null : mb_substr($v, 0, $n);
        $st = $db->prepare('INSERT INTO sec_challenge (ip_str, country, fp, uri, ua, prior, why, difficulty) VALUES (?,?,?,?,?,?,?,?)');
        $st->execute([$cut($ctx['ip'] ?? null, 45), $cut($ctx['country'] ?? null, 2), $cut($ctx['fp'] ?? null, 12),
                      $cut(($ctx['uri'] ?? '') . (($ctx['qs'] ?? '') !== '' && $ctx['qs'] !== null ? '?' . $ctx['qs'] : ''), 512),
                      $cut($ctx['ua'] ?? null, 512), (int)$due['prior'], $due['why'], (int)$due['difficulty']]);
        return (int)$db->lastInsertId();
    } catch (\Throwable $e) { return 0; }
}

/**
 * Serve the challenge page and exit. seclog has already registered its
 * logger, so the request is recorded with flag 'challenged'.
 */
function sec_challenge_serve(array &$ctx, array $due): void {
    $ip = (string)$ctx['ip']; $fp = $ctx['fp'] ?? null;
    $return = sec_ch_safe_return((string)($_SERVER['REQUEST_URI'] ?? '/'));
    $id = sec_ch_log(sec_db(), $ctx, $due);
    $token = sec_ch_token($ip, $fp, (int)$due['difficulty'], $return);
    sec_add_flags('challenged');
    $ctx['status'] = 200;
    if (!headers_sent()) {
        http_response_code(200);
        header('Content-Type: text/html; charset=utf-8');
        header('Cache-Control: no-store, private');
        header('X-Robots-Tag: noindex, nofollow');
        header('Referrer-Policy: no-referrer');
        header('X-PW-Challenge: ' . (int)$due['difficulty']);
    }
    $verify = (string)(sec_cfg()['skip_prefix'] ?? '/admin/security/') . 'challenge.php';
    echo sec_ch_page($token, (int)$due['difficulty'], $return, $verify, $id);
    exit;
}

/** The self-contained page: inline CSS + JS, no external requests. */
function sec_ch_page(string $token, int $difficulty, string $return, string $verify, int $id): string {
    $h = fn($s) => htmlspecialchars((string)$s, ENT_QUOTES, 'UTF-8');
    $est = max(1, (int)ceil(pow(2, $difficulty) / 800000));   // ~0.8 MH/s across a middling phone's cores
    return '<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="robots" content="noindex,nofollow">
<title>One moment</title>
<style>
:root{--bg:#04070d;--ink:#d6f6ff;--dim:#5f8698;--accent:#00e5ff;--ok:#1affc6;--bad:#ff7a2c;--glow:0,229,255}
*{box-sizing:border-box}html,body{height:100%}
body{margin:0;background:var(--bg);color:var(--ink);font:15px/1.5 ui-sans-serif,system-ui,-apple-system,Segoe UI,Roboto,sans-serif;display:grid;place-items:center;-webkit-font-smoothing:antialiased}
body::before{content:"";position:fixed;inset:0;pointer-events:none;background:linear-gradient(rgba(var(--glow),.06) 1px,transparent 1px) 0 0/46px 46px,linear-gradient(90deg,rgba(var(--glow),.06) 1px,transparent 1px) 0 0/46px 46px,radial-gradient(ellipse at 50% 0%,rgba(var(--glow),.16),transparent 60%)}
main{position:relative;width:min(92vw,520px);padding:28px 30px;border:1px solid #123a4e;border-radius:14px;background:rgba(10,19,28,.85);box-shadow:0 0 60px -20px var(--accent)}
h1{margin:0 0 4px;font-size:13px;letter-spacing:3px;text-transform:uppercase;color:var(--accent);text-shadow:0 0 12px rgba(var(--glow),.45)}
h1 b{color:var(--ink)}p{margin:8px 0;color:var(--dim)}p.big{color:var(--ink);font-size:17px;margin:14px 0 6px}
.bar{height:6px;border-radius:3px;background:#0a1b27;overflow:hidden;margin:16px 0 8px}.bar i{display:block;height:100%;width:0;background:var(--accent);box-shadow:0 0 12px var(--accent);transition:width .25s}
.mono{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:12px;color:var(--dim);word-break:break-all}
.st{font-size:12px;color:var(--dim);display:flex;justify-content:space-between;gap:10px}
.ok{color:var(--ok)}.bad{color:var(--bad)}button{margin-top:12px;background:#0a1b27;color:var(--ink);border:1px solid #123a4e;border-radius:8px;padding:8px 14px;font:inherit;cursor:pointer}
noscript p{color:var(--bad)}@media(prefers-reduced-motion:reduce){.bar i{transition:none}}
</style></head><body><main>
<h1>PW <b>Sentinel</b> · Sentinel Challenge</h1>
<p class="big">One moment — proving you are a browser.</p>
<p>Something about this address looked like a scanner, so your browser is asked to do a little arithmetic before the page loads. No tracking, nothing to click, no cookies beyond the pass this sets. It usually takes a second' . ($est > 1 ? ' or ' . $h($est) : '') . '.</p>
<div class="bar" role="progressbar" aria-label="verification progress"><i id="bar"></i></div>
<div class="st"><span id="st" role="status" aria-live="polite">starting…</span><span id="rate"></span></div>
<p class="mono" id="hash"></p>
<noscript><p role="alert">This one-time check runs a quick calculation in your browser — nothing is collected and there is nothing to click. It needs JavaScript: please turn it on and reload. If you are on a text-only or assistive browser that cannot run it, contact the site owner and we will allow your address through.</p></noscript>
<form id="f" method="post" action="' . $h($verify) . '" style="display:none"><input type="hidden" name="token" value="' . $h($token) . '"><input type="hidden" name="nonce" id="nonce"><input type="hidden" name="ms" id="ms"><input type="hidden" name="id" value="' . (int)$id . '"></form>
<button id="retry" style="display:none" onclick="location.reload()">try again</button>
</main>
<script>
(function(){
var TOKEN=' . json_encode($token) . ',D=' . (int)$difficulty . ',RET=' . json_encode($return) . ',V=' . json_encode($verify) . ',ID=' . (int)$id . ';
var bar=document.getElementById("bar"),st=document.getElementById("st"),rate=document.getElementById("rate"),hh=document.getElementById("hash");
// Pure-JS SHA-256 in a worker per core: SubtleCrypto costs a promise per hash,
// which makes anything past ~16 bits crawl; this does ~1 MH/s per thread.
var W=function(){
 var K=[0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2];
 var w=new Int32Array(64);
 function sha(bytes){ // bytes: Uint8Array, returns Int32Array(8)
  var l=bytes.length,n=((l+9+63)>>6)<<6,m=new Uint8Array(n);m.set(bytes);m[l]=0x80;var bl=l*8;m[n-4]=(bl>>>24)&255;m[n-3]=(bl>>>16)&255;m[n-2]=(bl>>>8)&255;m[n-1]=bl&255;
  var h0=0x6a09e667,h1=0xbb67ae85,h2=0x3c6ef372,h3=0xa54ff53a,h4=0x510e527f,h5=0x9b05688c,h6=0x1f83d9ab,h7=0x5be0cd19;
  for(var o=0;o<n;o+=64){
   for(var i=0;i<16;i++)w[i]=(m[o+i*4]<<24)|(m[o+i*4+1]<<16)|(m[o+i*4+2]<<8)|m[o+i*4+3];
   for(i=16;i<64;i++){var x=w[i-15],y=w[i-2];w[i]=(w[i-16]+(((x>>>7)|(x<<25))^((x>>>18)|(x<<14))^(x>>>3))+w[i-7]+(((y>>>17)|(y<<15))^((y>>>19)|(y<<13))^(y>>>10)))|0}
   var a=h0,b=h1,c=h2,d=h3,e=h4,f=h5,g=h6,h=h7;
   for(i=0;i<64;i++){var t1=(h+(((e>>>6)|(e<<26))^((e>>>11)|(e<<21))^((e>>>25)|(e<<7)))+((e&f)^(~e&g))+K[i]+w[i])|0,t2=((((a>>>2)|(a<<30))^((a>>>13)|(a<<19))^((a>>>22)|(a<<10)))+((a&b)^(a&c)^(b&c)))|0;h=g;g=f;f=e;e=(d+t1)|0;d=c;c=b;b=a;a=(t1+t2)|0}
   h0=(h0+a)|0;h1=(h1+b)|0;h2=(h2+c)|0;h3=(h3+d)|0;h4=(h4+e)|0;h5=(h5+f)|0;h6=(h6+g)|0;h7=(h7+h)|0}
  return [h0,h1,h2,h3,h4,h5,h6,h7]}
 function lz(r){var n=0;for(var i=0;i<8;i++){var v=r[i];if(v===0){n+=32;continue}n+=Math.clz32(v);break}return n}
 onmessage=function(ev){var p=ev.data,pre=new TextEncoder().encode(p.token+":"),D=p.d,n=p.start,step=p.step,buf=new Uint8Array(pre.length+12);buf.set(pre);
  for(;;){for(var k=0;k<4096;k++){var s=String(n),L=s.length;for(var i=0;i<L;i++)buf[pre.length+i]=s.charCodeAt(i);var r=sha(buf.subarray(0,pre.length+L));
    if(lz(r)>=D){var hx="";for(var j=0;j<8;j++)hx+=("00000000"+(r[j]>>>0).toString(16)).slice(-8);postMessage({found:n,hash:hx});return}n+=step}
   postMessage({n:4096})}}
};
var src="("+W.toString()+")()",url=URL.createObjectURL(new Blob([src],{type:"text/javascript"}));
var threads=Math.max(1,Math.min(8,(navigator.hardwareConcurrency||2))),workers=[],total=0,t0=performance.now(),done=false,target=Math.pow(2,D);
function tick(){if(done)return;var el=(performance.now()-t0)/1000;bar.style.width=Math.min(96,100*(1-Math.exp(-total/target)))+"%";st.textContent=total.toLocaleString()+" hashes · "+threads+" threads";rate.textContent=el>0.3?Math.round(total/el/1000)+" kH/s":"";}
function found(nonce,h){if(done)return;done=true;workers.forEach(function(w){w.terminate()});var ms=Math.round(performance.now()-t0);bar.style.width="100%";st.textContent="solved in "+(ms/1000).toFixed(2)+" s";st.className="ok";hh.textContent=h;
 var fd=new URLSearchParams({token:TOKEN,nonce:String(nonce),ms:String(ms),id:String(ID)});
 fetch(V,{method:"POST",body:fd,credentials:"same-origin",headers:{"Accept":"application/json"}}).then(function(r){return r.json()}).then(function(j){
  if(j&&j.ok){st.textContent="pass set — loading";location.replace(j.redirect||RET)}else{st.textContent="not accepted: "+(j&&j.err||"?");st.className="bad";document.getElementById("retry").style.display=""}
 }).catch(function(){document.getElementById("nonce").value=nonce;document.getElementById("ms").value=ms;document.getElementById("f").submit()})}
try{
 for(var i=0;i<threads;i++){var w=new Worker(url);w.onmessage=function(ev){if(ev.data.found!==undefined)found(ev.data.found,ev.data.hash);else{total+=ev.data.n;tick()}};w.onerror=function(e){st.textContent="worker failed: "+(e.message||e);st.className="bad";document.getElementById("retry").style.display=""};w.postMessage({token:TOKEN,d:D,start:i,step:threads});workers.push(w)}
}catch(e){st.textContent="this browser cannot run the check: "+e;st.className="bad"}
})();
</script></body></html>';
}
