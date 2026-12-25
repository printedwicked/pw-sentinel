<?php
/**
 * PW Sentinel hub — signed block policy for one remote agent.
 *
 *   GET /admin/security/hub/policy.php
 *   X-Sentinel-Key: pws_<site>_<hex>
 *   If-None-Match: "<rev>"            (optional; 304 when unchanged)
 *
 *   → 200  { "p": "<base64 canonical JSON>", "s": "<hex ed25519 sig>", "h": "<hex hmac>" }
 *     304  (same rev as the agent already holds)
 *
 * The policy inside is just a list: { v, site, site_id, rev, issued, ttl,
 * max_age, enforce, tarpit_s, block:[{ip, mode, until, why}] }. The agent
 * verifies "s" with the hub's public key (or "h" with sha256(its key) when it
 * has no sodium), applies its own caps, and stops enforcing when the policy
 * is older than max_age. There is nothing else the hub can tell an agent to do.
 *
 * Fail-closed: multisite off, bad key, paused/revoked site → plain 404.
 */

if (!function_exists('sec_cfg')) { require_once __DIR__ . '/../../../includes/sec/lib.php'; }
require_once __DIR__ . '/../../../includes/sec/hub.php';

header('Cache-Control: no-store');
header('X-Robots-Tag: noindex, nofollow');

if (!sec_hub_enabled()) sec_hub_deny();
$db = sec_db();
if (!$db) sec_hub_deny();
$site = sec_hub_auth($db);
if (!$site) sec_hub_deny();

try {
    $pol = sec_hub_policy($db, $site);
} catch (\Throwable $e) {
    http_response_code(500); header('Content-Type: text/plain'); echo "error\n"; exit;
}

sec_hub_touch($db, (int)$site['id'], [], 0, null);

$etag = '"' . $pol['rev'] . '"';
header('ETag: ' . $etag);
$inm = trim((string)($_SERVER['HTTP_IF_NONE_MATCH'] ?? ''));
if ($inm !== '' && $inm === $etag) { http_response_code(304); exit; }

header('Content-Type: application/json');
echo sec_hub_envelope($pol, $site);
