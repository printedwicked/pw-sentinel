<?php
/**
 * PW Sentinel — Sentinel Challenge autopilot.
 *
 * Shadow first, watch the run, then engage by itself when
 * ready: while armed, the shadow run is
 * re-read every few minutes (from seclog's shutdown hook, after the response
 * is flushed, or from the sweep / CLI) and the gate is switched to 'on' by
 * writing the 'challenge_mode' setting — no config.php edit, no SSH.
 *
 * READY means all of these, read from the shadow window so far:
 *   - soaked   the run has lasted at least AP_MIN_SOAK_H hours
 *   - seen     at least AP_MIN_ROWS requests were tagged would_challenge, from
 *              at least AP_MIN_IPS addresses (there is something to gate)
 *   - sane     the share of logged requests that would be challenged is under
 *              AP_MAX_SHARE — a higher share means challenge_min_score is set
 *              too low, and turning on would puzzle too much of the traffic
 *   - bots ok  no would_challenge row is a VERIFIED search crawler (reverse+
 *              forward DNS). A spoofed crawler UA from a scanner should be
 *              challenged, so a bare UA match is not a fault; only a genuine,
 *              verifiable bot being gated — which would mean the exemption is
 *              misfiring and Google/Bing could be gated — holds the gate.
 *   - crypto   a token minted here, solved here and verified here passes, and
 *              a wrong nonce is refused (the page's solver path works)
 * At the deadline (armed_at + AP_DEADLINE_H) it engages on the blockers alone:
 * a quiet night (too few rows) is not a reason to stay in shadow. If a
 * blocker is still up at the deadline it HOLDS in shadow and says why; the
 * Gate page shows the state and the reason either way.
 *
 * State lives in sec_settings under 'challenge_autopilot':
 *   { armed_at, deadline_at, from: 'shadow', status: armed|engaged|held|cancelled|superseded,
 *     last_tick, last_report, engaged_at, note }
 * Arm from the Gate page (or a one-time SQL insert on deploy arms it).
 */

const AP_KEY        = 'challenge_autopilot';
const AP_TICK_S     = 600;    // re-evaluate at most every 10 minutes
const AP_MIN_SOAK_H = 6;      // never engage sooner than this
const AP_DEADLINE_H = 48;     // engage (if clean) or hold by then
const AP_MIN_ROWS   = 20;     // would_challenge rows needed before the deadline
const AP_MIN_IPS    = 5;
const AP_MAX_SHARE  = 0.05;   // would_challenge / all logged requests, untrusted
const AP_BOT_UA     = '/googlebot|bingbot|duckduckbot|applebot|yandexbot|baiduspider|slurp/i';

/** Current state, or null when never armed. */
function sec_autopilot_state(): ?array {
    if (!function_exists('sec_setting')) return null;
    $s = sec_setting(AP_KEY, null);
    return is_array($s) ? $s : null;
}

/** Arm: shadow now, watch, engage when ready. Returns the new state. */
function sec_autopilot_arm(string $by = ''): array {
    $now = time();
    $st = ['armed_at' => $now, 'deadline_at' => $now + AP_DEADLINE_H * 3600, 'from' => 'shadow', 'status' => 'armed',
           'last_tick' => 0, 'last_report' => null, 'engaged_at' => null, 'note' => 'armed by ' . ($by !== '' ? $by : 'gate')];
    sec_setting_set('challenge_mode', 'shadow', $by !== '' ? $by : 'autopilot');
    sec_setting_set(AP_KEY, $st, $by !== '' ? $by : 'autopilot');
    @touch(sec_autopilot_stamp(), 0);
    return $st;
}

/** Cancel (keeps whatever mode is current). */
function sec_autopilot_cancel(string $by = ''): ?array {
    $st = sec_autopilot_state();
    if (!$st) return null;
    $st['status'] = 'cancelled'; $st['note'] = 'cancelled by ' . ($by !== '' ? $by : 'gate');
    sec_setting_set(AP_KEY, $st, $by !== '' ? $by : 'autopilot');
    return $st;
}

function sec_autopilot_stamp(): string {
    $dir = sec_cache_dir('pw-sentinel-settings');
    return $dir !== '' ? $dir . DIRECTORY_SEPARATOR . 'autopilot.tick' : '';
}

/**
 * The rate-limited entry point: called from every request's shutdown hook and
 * from the sweep. One stat() when idle; a handful of indexed queries when due.
 */
function sec_autopilot_tick(bool $force = false): ?array {
    $stamp = sec_autopilot_stamp();
    if (!$force && $stamp !== '' && is_file($stamp) && (time() - (int)@filemtime($stamp)) < AP_TICK_S) return null;
    // Cheap check first: the settings cache says whether we're armed at all.
    $st = sec_autopilot_state();
    if (!$st || ($st['status'] ?? '') !== 'armed') { if ($stamp !== '') @touch($stamp); return $st; }
    if ($stamp !== '') @touch($stamp);
    return sec_autopilot_run($st);
}

/** Evaluate and act. Returns the stored state. */
function sec_autopilot_run(array $st, string $by = 'autopilot'): array {
    require_once __DIR__ . '/challenge.php';
    $now = time();
    $mode = sec_ch_cfg()['mode'];
    if ($mode !== 'shadow') {
        // Someone flipped it by hand (Gate page or config.php): stand down.
        $st['status'] = $mode === 'on' ? 'superseded' : 'cancelled';
        $st['note']   = "challenge is '$mode' — changed by hand, autopilot stood down";
        $st['last_tick'] = $now;
        sec_setting_set(AP_KEY, $st, $by);
        return $st;
    }
    $rep = sec_autopilot_report((int)$st['armed_at']);
    $st['last_tick'] = $now; $st['last_report'] = $rep;
    $deadline = $now >= (int)$st['deadline_at'];
    if ($rep['ready'] || ($deadline && !$rep['blockers'])) {
        sec_setting_set('challenge_mode', 'on', $by);
        $st['status'] = 'engaged'; $st['engaged_at'] = $now;
        $st['note'] = ($rep['ready'] ? 'ready: ' : 'deadline, no blockers: ') . $rep['summary'];
        sec_setting_set(AP_KEY, $st, $by);
        sec_autopilot_changelog($st, $rep);
        return $st;
    }
    if ($deadline) {
        $st['status'] = 'held';
        $st['note'] = 'deadline reached, HELD in shadow: ' . implode('; ', $rep['blockers']);
        sec_setting_set(AP_KEY, $st, $by);
        sec_autopilot_changelog($st, $rep);
        return $st;
    }
    $st['note'] = 'watching: ' . $rep['summary'] . ($rep['waiting'] ? ' — waiting on ' . implode(', ', $rep['waiting']) : '');
    sec_setting_set(AP_KEY, $st, $by);
    return $st;
}

/** Read the shadow window and decide. Pure read + crypto; nothing changes. */
function sec_autopilot_report(int $since): array {
    $db = sec_db();
    $q = static function (string $sql, array $a = []) use ($db): array {
        if (!$db) return [];
        try { $s = $db->prepare($sql); $s->execute($a); return $s->fetchAll(PDO::FETCH_ASSOC) ?: []; } catch (\Throwable $e) { return []; }
    };
    // Compare in the database's own clock (sec_events.ts is a DB-side
    // CURRENT_TIMESTAMP), not a PHP-formatted string in some other zone.
    $sinceTs = $since;
    $soakH = (time() - $since) / 3600;
    // Everything untrusted logged since arming vs. what would have been gated.
    $tot = $q('SELECT COUNT(*) n, COUNT(DISTINCT ip_str) ips FROM sec_events WHERE ts >= FROM_UNIXTIME(?)', [$sinceTs])[0] ?? ['n' => 0, 'ips' => 0];
    $wc  = $q('SELECT COUNT(*) n, COUNT(DISTINCT ip_str) ips, MAX(score) peak FROM sec_events WHERE ts >= FROM_UNIXTIME(?) AND FIND_IN_SET("would_challenge", COALESCE(flags,"")) > 0', [$sinceTs])[0] ?? ['n' => 0, 'ips' => 0, 'peak' => 0];
    $n = (int)$tot['n']; $wcN = (int)$wc['n']; $wcIps = (int)$wc['ips'];
    $share = $n > 0 ? $wcN / $n : 0.0;
    // Crawler agents among the would-be challenged. A spoofed "Googlebot" UA from
    // a scanner SHOULD be challenged, so a bare UA match is not a fault. The only
    // real problem is a would-be challenge whose IP actually VERIFIES as a search
    // crawler (reverse+forward DNS) — that means a genuine bot is being gated.
    // Count only those; spoofed UAs and unverifiable crawlers (e.g. Baidu) do not
    // hold the gate. Only the few crawler-UA rows are ever verified, and the
    // verification is cached 7 days, so this stays cheap.
    $bots = 0;
    foreach ($q('SELECT ip_str, ua FROM sec_events WHERE ts >= FROM_UNIXTIME(?) AND FIND_IN_SET("would_challenge", COALESCE(flags,"")) > 0 AND ua IS NOT NULL LIMIT 2000', [$sinceTs]) as $r) {
        $ua = (string)$r['ua'];
        if (!preg_match(AP_BOT_UA, $ua)) continue;
        if (sec_ch_verified_bot((string)$r['ip_str'], $ua)) $bots++;
    }
    // Who it would gate: the mix of reasons, for the record.
    $why = [];
    foreach ($q('SELECT flags FROM sec_events WHERE ts >= FROM_UNIXTIME(?) AND FIND_IN_SET("would_challenge", COALESCE(flags,"")) > 0 LIMIT 2000', [$sinceTs]) as $r) {
        foreach (explode(',', (string)$r['flags']) as $f) { $f = trim($f); if ($f !== '' && $f !== 'would_challenge') $why[$f] = ($why[$f] ?? 0) + 1; }
    }
    arsort($why);
    $crypto = sec_autopilot_selftest();

    $blockers = []; $waiting = [];
    if ($share > AP_MAX_SHARE && $n >= 50) $blockers[] = sprintf('would challenge %.0f%% of requests (limit %d%%) — challenge_min_score too low', $share * 100, AP_MAX_SHARE * 100);
    if ($bots > 0)        $blockers[] = "$bots verified search-crawler request(s) would be challenged — the verified-bot exemption is misfiring";
    if (!$crypto['ok'])   $blockers[] = 'solver self-test failed: ' . $crypto['why'];
    if ($soakH < AP_MIN_SOAK_H) $waiting[] = sprintf('soak %.1f h of %d', $soakH, AP_MIN_SOAK_H);
    if ($wcN < AP_MIN_ROWS || $wcIps < AP_MIN_IPS) $waiting[] = "$wcN rows from $wcIps addresses (need " . AP_MIN_ROWS . ' from ' . AP_MIN_IPS . ')';
    $ready = !$blockers && !$waiting;
    $summary = sprintf('%.1f h shadow, %d of %d requests from %d addresses would be challenged (%.1f%%), peak score %d, %d verified-crawler hits, solver %s',
        $soakH, $wcN, $n, $wcIps, $share * 100, (int)($wc['peak'] ?? 0), $bots, $crypto['ok'] ? 'ok ' . $crypto['ms'] . ' ms' : 'FAILED');
    return ['at' => time(), 'soak_h' => round($soakH, 2), 'requests' => $n, 'would' => $wcN, 'would_ips' => $wcIps, 'share' => round($share, 4),
            'peak' => (int)($wc['peak'] ?? 0), 'bot_hits' => $bots, 'why' => array_slice($why, 0, 8, true), 'crypto' => $crypto,
            'blockers' => $blockers, 'waiting' => $waiting, 'ready' => $ready, 'summary' => $summary];
}

/** Mint a token, solve it the way the page does, verify; then refuse a bad nonce. */
function sec_autopilot_selftest(): array {
    $t0 = microtime(true);
    try {
        $ip = '203.0.113.7'; $fp = 'selftest0000';
        $d = 12;   // enough to prove the path; the page asks 16+
        $token = sec_ch_token($ip, $fp, $d, '/');
        $nonce = null;
        for ($i = 0; $i < 200000; $i++) {
            if (sec_ch_leading_zero_bits(hash('sha256', $token . ':' . $i, true), $d)) { $nonce = (string)$i; break; }
        }
        if ($nonce === null) return ['ok' => false, 'why' => 'no nonce found in 200k tries', 'ms' => (int)((microtime(true) - $t0) * 1000)];
        $good = sec_ch_verify($token, $nonce, $ip, $fp);
        $bad  = sec_ch_verify($token, (string)((int)$nonce + 1), $ip, $fp);
        $far  = sec_ch_verify($token, $nonce, '198.51.100.9', $fp);   // another /24: must be refused
        if (!$good) return ['ok' => false, 'why' => 'valid nonce refused', 'ms' => (int)((microtime(true) - $t0) * 1000)];
        if ($bad)   return ['ok' => false, 'why' => 'wrong nonce accepted', 'ms' => (int)((microtime(true) - $t0) * 1000)];
        if ($far)   return ['ok' => false, 'why' => 'token accepted from another network', 'ms' => (int)((microtime(true) - $t0) * 1000)];
        return ['ok' => true, 'why' => '', 'ms' => (int)((microtime(true) - $t0) * 1000), 'tries' => (int)$nonce];
    } catch (\Throwable $e) {
        return ['ok' => false, 'why' => get_class($e) . ': ' . $e->getMessage(), 'ms' => (int)((microtime(true) - $t0) * 1000)];
    }
}

/** One Web change-log item per outcome, so it shows up where the owner reads. */
function sec_autopilot_changelog(array $st, array $rep): void {
    // The owner's install writes one line per outcome to the site's own change-log table here; that table is not part
    // of this release. Put your own notifier here if you want one ($st: the autopilot state, $rep: its report).
    return;
}
