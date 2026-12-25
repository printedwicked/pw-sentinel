<?php
/**
 * PW Sentinel — honey domain page (EXAMPLE). A dark domain: nothing here is real and nothing
 * here pretends to be.
 *
 * Put this folder behind a throwaway hostname that has never served anything, enrol it on the
 * hub as a HONEYPOT site (Sites page, tick "honeypot"), load the site agent as
 * auto_prepend_file, and leave it. Nobody legitimate asks this host for anything, so whatever
 * arrives is a scanner or an attacker; the hub blocks the address across the fleet and keeps
 * the SHAPE of what was tried on the Honey page.
 *
 * What it does with a request:
 *   - sorts the path into a family (the "bait" column). The families below are a generic
 *     example; write your own
 *   - notes the method, the NAMES of posted form / JSON fields (never their values: no
 *     credential is read, kept or shipped), the body size and a few headers
 *   - hands that to the agent ($GLOBALS['PWS_EXTRA']['hp']), which ships it with the event
 *   - answers plainly: 404, or 403 for dotfiles. No fake login pages, no fake secrets.
 */

@ini_set('display_errors', '0');
$method = (string)($_SERVER['REQUEST_METHOD'] ?? 'GET');
$path   = strtolower((string)(parse_url((string)($_SERVER['REQUEST_URI'] ?? '/'), PHP_URL_PATH) ?? '/'));

/* ---- the shape of what they sent ---------------------------------------- */
$len = 0; $fields = [];
if (in_array($method, ['POST', 'PUT', 'PATCH'], true)) {
    $len = (int)($_SERVER['CONTENT_LENGTH'] ?? 0);
    $names = array_keys($_POST);
    if (!$names && $len > 0 && $len <= 65536) {
        $raw = (string)file_get_contents('php://input', false, null, 0, 65536);
        $j = json_decode($raw, true);
        if (is_array($j)) { $names = array_keys($j); } else { $tmp = []; parse_str($raw, $tmp); $names = array_keys($tmp); }
        unset($raw);                                    // values are never looked at
    }
    foreach (array_slice($names, 0, 12) as $n) {
        $n = preg_replace('/[^A-Za-z0-9_.:\-\[\]]/', '', (string)$n);
        if ($n !== '') $fields[] = mb_substr($n, 0, 40);
    }
}
$hdr = [];
foreach (['CONTENT_TYPE' => 'content-type', 'HTTP_REFERER' => 'referer', 'HTTP_ORIGIN' => 'origin'] as $k => $n) {
    if (!empty($_SERVER[$k])) $hdr[$n] = mb_substr((string)$_SERVER[$k], 0, 160);
}

/* ---- which family of thing were they looking for? (example families) ---- */
$bait = 'other';
if (preg_match('#^/wp-(login|admin)#', $path))      $bait = 'wp';
elseif (preg_match('#(^|/)\.[a-z]#', $path))        $bait = 'dotfile';
elseif (preg_match('#^/(admin|login)\b#', $path))   $bait = 'admin';
elseif ($path === '/' || $path === '/index.php')    $bait = 'index';

$GLOBALS['PWS_EXTRA'] = ['hp' => ['bait' => $bait, 'fields' => $fields ?: null, 'len' => $len ?: null, 'hdr' => $hdr ?: null]];

/* ---- answer plainly ------------------------------------------------------ */
header('X-Robots-Tag: noindex, nofollow, noarchive');
header('Cache-Control: no-store');
header('Content-Type: text/plain; charset=utf-8');
if ($bait === 'index')       { http_response_code(200); echo "\n"; }
elseif ($bait === 'dotfile') { http_response_code(403); echo "Forbidden\n"; }
else                         { http_response_code(404); echo "Not found\n"; }
