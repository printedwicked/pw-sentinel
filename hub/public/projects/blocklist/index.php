<?php
/**
 * /projects/blocklist/ — PW Sentinel's Threat Feed ENDPOINTS.
 *
 * /feed.txt (one address per line), /feed.json (detail), /feed.sig (detached
 * Ed25519 over feed.txt), /feed.pub (the key). Built from sec_blocklist by
 * sec/feeds.php, cached feed_pub_cache_s, so a crowd of pollers never
 * reaches the database. Only fleet-wide block and tarpit rows; no private
 * ranges, never a trusted address. The bare folder URL redirects to feed.txt.
 * feed_public = false in config turns the endpoints into a 404.
 */
require_once $_SERVER['DOCUMENT_ROOT'] . '/includes/sec/lib.php';
require_once $_SERVER['DOCUMENT_ROOT'] . '/includes/sec/feeds.php';
$cfg = sec_cfg();

if (empty($cfg['feed_public'])) { http_response_code(404); header('Content-Type: text/plain'); echo "Not found\n"; exit; }

$fmt = (string)($_GET['fmt'] ?? '');
$feed = sec_feed_publish();

/* ---- the four virtual files ---------------------------------------------- */
if (in_array($fmt, ['txt', 'json', 'sig', 'pub'], true)) {
    header('Cache-Control: public, max-age=' . max(60, (int)($cfg['feed_pub_cache_s'] ?? 300)));
    header('Access-Control-Allow-Origin: *');
    header('X-Robots-Tag: noindex');
    if ($feed === null) { http_response_code(503); header('Content-Type: text/plain; charset=utf-8'); header('Retry-After: 120'); echo "# feed temporarily unavailable\n"; exit; }
    $body = $feed[$fmt];
    if ($fmt !== 'txt' && $fmt !== 'json' && $body === '') { http_response_code(404); header('Content-Type: text/plain; charset=utf-8'); echo "# unsigned: no signing key on this hub\n"; exit; }
    $etag = '"' . substr(sha1($body), 0, 20) . '"';
    header('ETag: ' . $etag);
    header('Last-Modified: ' . gmdate('D, d M Y H:i:s', (int)$feed['generated']) . ' GMT');
    if (trim((string)($_SERVER['HTTP_IF_NONE_MATCH'] ?? '')) === $etag) { http_response_code(304); exit; }
    header('Content-Type: ' . ($fmt === 'json' ? 'application/json' : 'text/plain') . '; charset=utf-8');
    header('Content-Length: ' . strlen($body));
    echo $body;
    exit;
}

/* ---- anything else: send them to the text feed ----------- */
http_response_code(302);
header('Location: feed.txt');
header('Cache-Control: no-store');
echo "See feed.txt
";
