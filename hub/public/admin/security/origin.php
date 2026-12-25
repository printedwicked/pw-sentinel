<?php
/**
 * PW Sentinel — origin diagnostic. What Apache sees for THIS request, so the
 * origin lockdown in /.htaccess can be written against facts, not guesses:
 * whether REMOTE_ADDR is a Cloudflare edge address (the lockdown's whole
 * premise), what the CF headers carry, and which hop terminated TLS.
 *
 * Same gate as the dashboard: dash_token, fails closed, wrong key = plain 404.
 * Under the auto-prepend skip_prefix, so never logged.
 *
 *   /admin/security/origin.php?key=DASH_TOKEN          (text)
 *   /admin/security/origin.php?key=DASH_TOKEN&fmt=json
 */
if (!function_exists('sec_cfg')) { require_once __DIR__ . '/../../includes/sec/lib.php'; }
$cfg = sec_cfg();
// 065: the dashboard token passes; a crew key (pwc_…) is sent to the Devices page; anyone else 404s.
if (!function_exists('sec_dash_gate')) { require_once __DIR__ . '/../../includes/sec/devices.php'; }
$ACTOR = sec_dash_gate($cfg);
$given = (string)($_REQUEST['key'] ?? '');
header('Cache-Control: no-store');
header('X-Robots-Tag: noindex, nofollow');

// one list for this diagnostic, sec_client_ip() and sec_never_block(). Keep the ORIGIN LOCKDOWN block in /.htaccess in step.
$ra = (string)($_SERVER['REMOTE_ADDR'] ?? '');
$inCf = sec_ip_is_cdn($ra);
$trusted = sec_is_trusted($ra);
$out = [
    'remote_addr'          => $ra,
    'remote_addr_is_cloudflare' => $inCf,
    'remote_addr_is_trusted'    => $trusted,
    'lockdown_would_allow' => $inCf || $trusted || in_array($ra, ['127.0.0.1', '::1'], true),
    'edge_client_ip'       => $_SERVER[(string)($cfg['edge_ip_header'] ?? '')] ?? null,
    'cf_ray'               => $_SERVER['HTTP_CF_RAY'] ?? null,
    'cf_visitor'           => $_SERVER['HTTP_CF_VISITOR'] ?? null,
    'x_forwarded_for'      => $_SERVER['HTTP_X_FORWARDED_FOR'] ?? null,
    'x_forwarded_proto'    => $_SERVER['HTTP_X_FORWARDED_PROTO'] ?? null,
    'https'                => $_SERVER['HTTPS'] ?? null,
    'server_addr'          => $_SERVER['SERVER_ADDR'] ?? null,
    'server_port'          => $_SERVER['SERVER_PORT'] ?? null,
    'server_software'      => $_SERVER['SERVER_SOFTWARE'] ?? null,
    'host'                 => $_SERVER['HTTP_HOST'] ?? null,
    'behind_cloudflare_cfg'=> !empty($cfg['behind_cloudflare']),
    // seclog.php has already checked and removed X-Sentinel-Origin by now; it
    // leaves the verdict here. Never echoes the key itself.
    'edge_key_configured'  => (string)($cfg['edge_key'] ?? '') !== '',
    'edge_key_mode'        => (string)($cfg['edge_key_mode'] ?? 'observe'),
    'edge_key_ok'          => $GLOBALS['SEC_EDGE_KEY_OK'] ?? null,
];
if (($_GET['fmt'] ?? '') === 'json') { header('Content-Type: application/json'); echo json_encode($out, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES); exit; }
header('Content-Type: text/plain; charset=utf-8');
foreach ($out as $k => $v) printf("%-28s %s\n", $k, is_bool($v) ? ($v ? 'yes' : 'no') : (string)($v ?? '-'));
