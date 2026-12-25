<?php
/**
 * PW Sentinel — Cloudflare edge push.
 *
 * Mirrors sec_blocklist to Cloudflare *IP Access Rules* on your zone, so a
 * blocked IP is refused at Cloudflare's edge and never reaches the web host at all.
 * Loaded lazily by lib.php only when cf_push is true; never on a normal page.
 *
 * Needs in config.php:
 *   'cf_push'      => true,
 *   'cf_zone_id'   => '…',        // Cloudflare dashboard -> Overview -> Zone ID
 *   'cf_api_token' => '…',        // API token, permission: Zone -> Firewall Services -> Edit (this zone only)
 *   'cf_mode'      => 'block',    // or 'managed_challenge' for the gentler version
 *
 * Bookkeeping lives in sec_cf_rule (ip -> Cloudflare rule id) so unblocks and
 * expiries can delete the exact rule we created and nothing else. Rules you
 * add by hand in the Cloudflare dashboard are never touched.
 *
 * All calls are best-effort with short timeouts; a Cloudflare hiccup never
 * breaks a block (the origin blocklist still stands) and never breaks a page.
 */

if (defined('SEC_CF')) { return; }
define('SEC_CF', 1);

function sec_cf_ready(): bool {
    $c = sec_cfg();
    return !empty($c['cf_push']) && !empty($c['cf_zone_id']) && !empty($c['cf_api_token'])
        && function_exists('curl_init');
}

/** One API call. Returns the decoded JSON ('success' => bool) or null on transport failure. */
function sec_cf_api(string $method, string $path, ?array $body = null): ?array {
    $c = sec_cfg();
    $base = rtrim((string)($c['cf_api_base'] ?? ''), '/') ?: 'https://api.cloudflare.com/client/v4';
    $url = $base . '/zones/' . rawurlencode($c['cf_zone_id']) . $path;
    $ch = curl_init($url);
    $hdr = ['Authorization: Bearer ' . $c['cf_api_token'], 'Content-Type: application/json'];
    curl_setopt_array($ch, [
        CURLOPT_RETURNTRANSFER => true,
        CURLOPT_CUSTOMREQUEST  => $method,
        CURLOPT_HTTPHEADER     => $hdr,
        CURLOPT_CONNECTTIMEOUT => 4,
        CURLOPT_TIMEOUT        => 8,
        CURLOPT_USERAGENT      => 'pw-sentinel/3',
    ]);
    if ($body !== null) curl_setopt($ch, CURLOPT_POSTFIELDS, json_encode($body));
    $out = curl_exec($ch);
    curl_close($ch);
    if ($out === false) return null;
    $j = json_decode($out, true);
    return is_array($j) ? $j : null;
}

function sec_cf_note(string $note): string {
    return mb_substr('PW Sentinel: ' . $note, 0, 190);
}

/** Create (or find) the edge rule for an IP and remember its id. */
function sec_cf_block(PDO $db, string $ip, string $note): bool {
    if (!sec_cf_ready() || !filter_var($ip, FILTER_VALIDATE_IP)) return false;
    $mode = sec_cfg()['cf_mode'] ?? 'block';
    if (!in_array($mode, ['block', 'managed_challenge', 'js_challenge', 'challenge'], true)) $mode = 'block';

    // Already mirrored? Nothing to do.
    try {
        $s = $db->prepare('SELECT rule_id FROM sec_cf_rule WHERE ip_str = ?');
        $s->execute([$ip]);
        if ($s->fetchColumn()) return true;
    } catch (\Throwable $e) { /* table missing: still push, just no bookkeeping */ }

    $r = sec_cf_api('POST', '/firewall/access_rules/rules', [
        'mode'          => $mode,
        'configuration' => ['target' => strpos($ip, ':') !== false ? 'ip6' : 'ip', 'value' => $ip],
        'notes'         => sec_cf_note($note),
    ]);
    $id = $r['result']['id'] ?? null;

    // Cloudflare refuses a duplicate for the same IP: adopt the existing rule.
    if (!$id && !empty($r['errors'])) {
        $f = sec_cf_api('GET', '/firewall/access_rules/rules?per_page=5&configuration.value=' . rawurlencode($ip));
        foreach ($f['result'] ?? [] as $rule) {
            if (($rule['configuration']['value'] ?? '') === $ip) { $id = $rule['id']; break; }
        }
    }
    if (!$id) return false;
    try {
        $db->prepare('INSERT INTO sec_cf_rule (ip_str, rule_id) VALUES (?, ?)
                      ON DUPLICATE KEY UPDATE rule_id = VALUES(rule_id), created = CURRENT_TIMESTAMP(3)')
           ->execute([$ip, $id]);
    } catch (\Throwable $e) {}
    return true;
}

/** Delete the edge rule we created for an IP (and only that one). */
function sec_cf_unblock(PDO $db, string $ip): bool {
    if (!sec_cf_ready()) return false;
    $id = null;
    try {
        $s = $db->prepare('SELECT rule_id FROM sec_cf_rule WHERE ip_str = ?');
        $s->execute([$ip]);
        $id = $s->fetchColumn() ?: null;
    } catch (\Throwable $e) {}
    if (!$id) return true;                                    // never mirrored, nothing at the edge
    $r = sec_cf_api('DELETE', '/firewall/access_rules/rules/' . rawurlencode($id));
    $gone = !empty($r['success']) || (($r['errors'][0]['code'] ?? 0) == 10001 /* not found */);
    if ($gone) {
        try { $db->prepare('DELETE FROM sec_cf_rule WHERE ip_str = ?')->execute([$ip]); } catch (\Throwable $e) {}
    }
    return $gone;
}

/**
 * Reconcile: every ACTIVE 'block' row has an edge rule; every edge rule we
 * created whose IP is no longer blocked (or is now a tarpit row) is removed. Run from sweep.php (and
 * from the dashboard's "sync edge" button). Returns counts.
 */
function sec_cf_sync(PDO $db): array {
    $out = ['pushed' => 0, 'removed' => 0, 'failed' => 0, 'skipped' => !sec_cf_ready(), 'unshared' => 0];
    // Blocks made before sec_never_block() existed: lift any on shared
    // Cloudflare addresses (Workers egress, WARP) — origin row and edge rule.
    try {
        foreach ($db->query('SELECT ip_str FROM sec_blocklist')->fetchAll(PDO::FETCH_COLUMN) as $ip) {
            if (sec_never_block((string)$ip) && sec_unblock_ip($db, (string)$ip)) $out['unshared']++;
        }
    } catch (\Throwable $e) {}
    if (!sec_cf_ready()) return $out;
    $active = [];
    // Only 'block' rows belong at the edge: a 'tarpit' row must keep reaching
    // the origin to be held there, so it is treated as not-active for Cloudflare.
    foreach ($db->query('SELECT ip_str, reason FROM sec_blocklist
                          WHERE mode <> "tarpit" AND (expires IS NULL OR expires > NOW(3))') as $r) {
        $active[$r['ip_str']] = (string)$r['reason'];
    }
    $mirrored = [];
    try { foreach ($db->query('SELECT ip_str FROM sec_cf_rule') as $r) $mirrored[$r['ip_str']] = true; }
    catch (\Throwable $e) { return $out; }

    foreach ($active as $ip => $reason) {
        if (isset($mirrored[$ip]) || sec_is_trusted($ip) || sec_never_block($ip)) continue;
        sec_cf_block($db, $ip, $reason ?: 'blocklist') ? $out['pushed']++ : $out['failed']++;
    }
    foreach (array_keys($mirrored) as $ip) {
        if (isset($active[$ip])) continue;
        sec_cf_unblock($db, $ip) ? $out['removed']++ : $out['failed']++;
    }
    return $out;
}
