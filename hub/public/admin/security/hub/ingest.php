<?php
/**
 * PW Sentinel hub — telemetry ingest for remote agents.
 *
 *   POST /admin/security/hub/ingest.php
 *   X-Sentinel-Key: pws_<site>_<hex>
 *   Content-Type: application/json
 *   { "v": 1,
 *     "agent": { "ver": "1.0", "mode": "observe", "php": "8.1", "host": "www.example.gov", "policy_rev": "…" },
 *     "events": [ { "t": 1729600000.123, "ip": "203.0.113.9", "c": "US", "m": "GET", "h": "www.example.gov",
 *                   "u": "/path", "q": "a=1", "r": "https://…", "ua": "…", "s": 200, "d": 12, "fp": "<fingerprint>" }, … ] }
 *
 *   → { "ok": 1, "accepted": N, "dropped": M, "policy_rev": "…", "enforce": 0|1 }
 *
 * The agent sends raw request facts; THIS side tags signatures and scores them
 * (sec/hub.php → lib.php sec_flags / sec_score), so the agent carries
 * no detection logic. Rows go to sec_site_events, never sec_events.
 *
 * Fail-closed: multisite off, bad key, paused/revoked site, oversize body,
 * wrong method → plain 404. Under the auto-prepend skip_prefix, so never logged.
 */

if (!function_exists('sec_cfg')) { require_once __DIR__ . '/../../../includes/sec/lib.php'; }
require_once __DIR__ . '/../../../includes/sec/hub.php';

header('Cache-Control: no-store');
header('X-Robots-Tag: noindex, nofollow');

if (!sec_hub_enabled() || ($_SERVER['REQUEST_METHOD'] ?? '') !== 'POST') sec_hub_deny();
$db = sec_db();
if (!$db) sec_hub_deny();
$site = sec_hub_auth($db);
if (!$site) sec_hub_deny();

$len = (int)($_SERVER['CONTENT_LENGTH'] ?? 0);
if ($len > SEC_HUB_MAX_BODY) sec_hub_deny();
$raw = file_get_contents('php://input', false, null, 0, SEC_HUB_MAX_BODY + 1);
if ($raw === false || strlen($raw) > SEC_HUB_MAX_BODY) sec_hub_deny();
// A gzip body is capped once inflated too, at 8x the
// wire cap, so a small zip bomb can't balloon in memory; anything past the cap fails and gets the plain 404.
if (($_SERVER['HTTP_CONTENT_ENCODING'] ?? '') === 'gzip') { $raw = @gzdecode($raw, SEC_HUB_MAX_BODY * 8); if ($raw === false) sec_hub_deny(); }

$in = json_decode($raw, true);
if (!is_array($in)) sec_hub_deny();

header('Content-Type: application/json');
$agent  = is_array($in['agent'] ?? null) ? $in['agent'] : [];
$events = is_array($in['events'] ?? null) ? $in['events'] : [];
$rows = []; $dropped = 0; $GLOBALS['SEC_HUB_RAW'] = [];
foreach (array_slice($events, 0, SEC_HUB_MAX_BATCH) as $e) {
    if (!is_array($e)) { $dropped++; continue; }
    $r = sec_hub_event($site, $e);
    if ($r === null) { $dropped++; continue; }
    $rows[] = $r; $GLOBALS['SEC_HUB_RAW'][] = $e;
}
$dropped += max(0, count($events) - SEC_HUB_MAX_BATCH);

// A honeypot site (sec_sites.kind) carries no legitimate
// traffic: every event is tagged 'honey' before it is stored, and after the
// store each address is blocked fleet-wide and its capture kept (honey.php).
$isHoney = (($site['kind'] ?? 'site') === 'honeypot');
$kept = [];   // raw events in the same order as $rows, for the capture
if ($isHoney) {
    foreach ($rows as $i => &$r) {
        $f = array_values(array_unique(array_merge(array_filter(explode(',', (string)$r['flags'])), ['honey'])));
        $r['flags'] = implode(',', $f);
        $r['score'] = sec_score($f, $r['status']);
    }
    unset($r);
}
try {
    $n = sec_hub_store($db, (int)$site['id'], $rows);
    sec_hub_touch($db, (int)$site['id'], $agent, $n, isset($agent['policy_rev']) ? (string)$agent['policy_rev'] : null);
    if ($isHoney && $rows) {
        try { require_once __DIR__ . '/../../../includes/sec/honey.php'; sec_honey_handle($db, $site, $GLOBALS['SEC_HUB_RAW'] ?? [], $rows); } catch (\Throwable $e) {}
    }
    // Tell the agent the current policy rev so it re-pulls promptly after a block.
    $pol = sec_hub_policy($db, $site);
    echo json_encode(['ok' => 1, 'accepted' => $n, 'dropped' => $dropped, 'policy_rev' => $pol['rev'], 'enforce' => (int)$pol['enforce']]);
} catch (\Throwable $e) {
    http_response_code(500);
    echo json_encode(['ok' => 0, 'err' => 'store']);
}
