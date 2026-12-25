<?php
/**
 * PW Sentinel — Sentinel Challenge verifier.
 *
 *   POST token=<signed token>&nonce=<int>[&ms=<solve ms>][&id=<sec_challenge id>]
 *   → JSON { ok:1, redirect:"/where/they/were/going" }  (Accept: application/json)
 *   → 303 to the same place                              (plain form post, no JS fetch)
 *   → JSON { ok:0, err:"…" } / 403 on failure
 *
 * Checks the token's HMAC, age (challenge_token_ttl_s) and binding to this visitor, then that
 * SHA-256(token ":" nonce) really has the asked-for leading zero bits. On
 * success sets the sentinel_pass cookie (signed, bound, challenge_ttl_h) and marks
 * the sec_challenge row solved. Under /admin/security/ (skip_prefix), so the
 * verifier is never itself challenged or logged. No key: the token IS the
 * credential. GET answers 404 like every other Sentinel endpoint.
 */

if (!function_exists('sec_cfg')) { require_once __DIR__ . '/../../includes/sec/lib.php'; }
require_once __DIR__ . '/../../includes/sec/challenge.php';

header('Cache-Control: no-store');
header('X-Robots-Tag: noindex, nofollow');

if (($_SERVER['REQUEST_METHOD'] ?? '') !== 'POST' || sec_ch_cfg()['mode'] === 'off' || !sec_ch_enabled()) {
    http_response_code(404); header('Content-Type: text/plain; charset=utf-8'); echo "Not found\n"; exit;
}

$wantsJson = stripos((string)($_SERVER['HTTP_ACCEPT'] ?? ''), 'application/json') !== false;
$ip = sec_client_ip($_SERVER);
$fp = sec_fingerprint($_SERVER);
$token = (string)($_POST['token'] ?? '');
$nonce = (string)($_POST['nonce'] ?? '');
$ms    = (int)($_POST['ms'] ?? 0);
$id    = (int)($_POST['id'] ?? 0);

$fail = function (string $err) use ($wantsJson, $id) {
    $db = sec_db();
    if ($db && $id > 0) { try { $db->prepare('UPDATE sec_challenge SET result = "failed" WHERE id = ? AND result = "issued"')->execute([$id]); } catch (\Throwable $e) {} }
    http_response_code(403);
    if ($wantsJson) { header('Content-Type: application/json'); echo json_encode(['ok' => 0, 'err' => $err]); }
    else { header('Content-Type: text/plain; charset=utf-8'); echo "Challenge not accepted: $err\n"; }
    exit;
};

if ($ip === '' || $token === '' || $nonce === '') $fail('missing');
$t = sec_ch_verify($token, $nonce, $ip, $fp);
if ($t === null) $fail('bad token or nonce');

sec_ch_set_pass($ip, $fp);
$db = sec_db();
if ($db) {
    try {
        if ($id > 0) $db->prepare('UPDATE sec_challenge SET result = "solved", solved_at = NOW(3), solve_ms = ? WHERE id = ? AND ip_str = ?')
                        ->execute([max(0, min(3600000, $ms)), $id, $ip]);
    } catch (\Throwable $e) {}
}
// the same-site check lives in
// sec_ch_safe_return() (sec/challenge.php) and now also refuses any
// backslash ("/\evil.example") and control characters; anything else is "/".
$to = sec_ch_safe_return((string)($t['r'] ?? '/'));
if ($wantsJson) { header('Content-Type: application/json'); echo json_encode(['ok' => 1, 'redirect' => $to]); exit; }
http_response_code(303);
header('Location: ' . $to);
echo "ok\n";
