<?php
/**
 * Gate tests that need a config.php: the client-address rule and the challenge's fail-closed secret.
 *
 *   php tests/gate.php         exit 0 = all passed
 *
 * sec_cfg() reads includes/sec/config.php once, so each case copies includes/sec into a fresh temp
 * folder, writes the config it needs there and runs a small PHP script in a child process. Nothing in
 * the tree is written; no database, no network.
 *
 * 2026-12-24, job #731: added for the two release-gate findings the earlier review could not reach.
 *  - lib.php sec_client_ip(): the CDN's client-IP header is believed only when the socket peer is
 *    inside cdn_ranges; otherwise the socket address is the client.
 *  - challenge.php: with no challenge_secret, dash_token or hub_sign_seed there is nothing to sign
 *    with, so no token or pass is issued or accepted and pages are served as with the challenge off.
 */
error_reporting(E_ALL);
$root = dirname(__DIR__) . '/hub/public/includes/sec';

$fail = 0;
function check(string $what, bool $ok): void {
    global $fail;
    echo ($ok ? 'ok   ' : 'FAIL ') . $what . "\n";
    if (!$ok) $fail++;
}

/** Copy includes/sec to a temp folder with the given config; run $php there; return its decoded JSON. */
function run_case(array $config, string $php): array {
    global $root;
    $dir = rtrim(sys_get_temp_dir(), '/\\') . DIRECTORY_SEPARATOR . 'pw-sentinel-gate-' . bin2hex(random_bytes(6));
    mkdir($dir . '/sec', 0700, true);
    foreach (new RecursiveIteratorIterator(new RecursiveDirectoryIterator($root, FilesystemIterator::SKIP_DOTS), RecursiveIteratorIterator::SELF_FIRST) as $f) {
        $rel = substr($f->getPathname(), strlen($root));
        if ($f->isDir()) { @mkdir($dir . '/sec' . $rel, 0700, true); continue; }
        if (basename($rel) === 'config.php') continue;
        copy($f->getPathname(), $dir . '/sec' . $rel);
    }
    file_put_contents($dir . '/sec/config.php', '<?php return ' . var_export($config, true) . ';');
    // challenge.php trims strings with mb_substr; a test runner without mbstring gets a byte-wise stand-in, here only
    $shim = 'if (!function_exists(\'mb_substr\')) { function mb_substr(string $s, int $o, ?int $n = null): string { return $n === null ? substr($s, $o) : substr($s, $o, $n); } }';
    file_put_contents($dir . '/case.php', "<?php\nerror_reporting(E_ALL);\n$shim\nrequire '$dir/sec/lib.php';\nrequire '$dir/sec/challenge.php';\n" . $php);
    $out = (string)shell_exec(escapeshellarg(PHP_BINARY) . ' -d display_errors=stderr ' . escapeshellarg($dir . '/case.php') . ' 2>&1');
    // tidy up
    foreach (new RecursiveIteratorIterator(new RecursiveDirectoryIterator($dir, FilesystemIterator::SKIP_DOTS), RecursiveIteratorIterator::CHILD_FIRST) as $f) {
        $f->isDir() ? @rmdir($f->getPathname()) : @unlink($f->getPathname());
    }
    @rmdir($dir);
    $j = json_decode($out, true);
    if (!is_array($j)) { echo "     child output: " . trim($out) . "\n"; return []; }
    return $j;
}

// ---------------------------------------------------------------- client address (finding 7)
// The public build reads the CDN header named by config 'edge_ip_header'; the tests use a made-up one.
$cdnPeer = '198.51.100.7'; $cdn = ['198.51.100.0/24', '2001:db8:c0::/48'];
$ipCases = <<<'PHP'
$h = ['HTTP_X_EDGE_IP' => '203.0.113.9'];
echo json_encode([
    'via_cdn'      => sec_client_ip($h + ['REMOTE_ADDR' => '198.51.100.7']),
    'via_cdn_v6'   => sec_client_ip($h + ['REMOTE_ADDR' => '2001:db8:c0:1::5']),
    'direct'       => sec_client_ip($h + ['REMOTE_ADDR' => '192.0.2.4']),
    'direct_v6'    => sec_client_ip($h + ['REMOTE_ADDR' => '2001:db8:dead::1']),
    'no_header'    => sec_client_ip(['REMOTE_ADDR' => '198.51.100.7']),
    'bad_header'   => sec_client_ip(['REMOTE_ADDR' => '198.51.100.7', 'HTTP_X_EDGE_IP' => 'not an address']),
    'no_peer'      => sec_client_ip($h),
    'nb_cdn'       => sec_never_block('198.51.100.7'),
    'nb_other'     => sec_never_block('192.0.2.4'),
    'nb_listed'    => sec_never_block('192.0.2.200'),
    'is_cdn'       => sec_ip_is_cdn('198.51.100.7'),
    'ranges'       => sec_cdn_ranges(),
]);
PHP;
$r = run_case(['behind_cloudflare' => true, 'edge_ip_header' => 'HTTP_X_EDGE_IP', 'cdn_ranges' => $cdn, 'never_block' => ['192.0.2.200']], $ipCases);
check('behind the CDN, an edge peer: the header is the client', ($r['via_cdn'] ?? null) === '203.0.113.9');
check('behind the CDN, a v6 edge peer: the header is the client', ($r['via_cdn_v6'] ?? null) === '203.0.113.9');
check('a direct peer sending the header stays its socket address', ($r['direct'] ?? null) === '192.0.2.4');
check('a direct v6 peer sending the header stays its socket address', ($r['direct_v6'] ?? null) === '2001:db8:dead::1');
check('an edge peer without the header is the edge', ($r['no_header'] ?? null) === '198.51.100.7');
check('an edge peer with a malformed header is the edge', ($r['bad_header'] ?? null) === '198.51.100.7');
check('no socket address at all = no client', ($r['no_peer'] ?? null) === '');
check('CDN addresses are never blocked', ($r['nb_cdn'] ?? null) === true && ($r['is_cdn'] ?? null) === true);
check('other addresses can be blocked', ($r['nb_other'] ?? null) === false);
check('never_block still applies', ($r['nb_listed'] ?? null) === true);
check('cdn_ranges is part of the CDN list', is_array($r['ranges'] ?? null) && in_array('198.51.100.0/24', $r['ranges'], true));

$r = run_case(['behind_cloudflare' => false, 'edge_ip_header' => 'HTTP_X_EDGE_IP', 'cdn_ranges' => $cdn], $ipCases);
check('not behind a CDN: the header is ignored even from an edge peer', ($r['via_cdn'] ?? null) === '198.51.100.7');
check('not behind a CDN: nothing is exempt from blocking but cdn_ranges / never_block', ($r['nb_other'] ?? null) === false);

$r = run_case(['behind_cloudflare' => true, 'edge_ip_header' => 'HTTP_X_EDGE_IP', 'cdn_ranges' => []], $ipCases);
if (($r['ranges'] ?? null) === []) {
    // the public build: no bundled list, so with cdn_ranges empty no peer can be told from an edge
    check('CDN ranges unknown: the header is never trusted', ($r['via_cdn'] ?? null) === '198.51.100.7' && ($r['direct'] ?? null) === '192.0.2.4');
    check('CDN ranges unknown: nothing is blocked rather than guessing which peers are edges', ($r['nb_other'] ?? null) === true);
} else {
    check('a bundled CDN list is used when cdn_ranges is empty', ($r['nb_other'] ?? null) === false);
}

// ---------------------------------------------------------------- challenge secret (finding 3)
$chCases = <<<'PHP'
$ip = '203.0.113.7'; $fp = 'gatetest0000';
// a pass minted with the OLD derivation when every seed was blank: a constant anyone with the source knew
$oldSecret = hash('sha256', 'pw-sentinel-challenge||');
$payload = 'v1|' . time() . '|' . substr(hash_hmac('sha256', 'net:203.0.113.0/24', $oldSecret), 0, 24);
$_COOKIE[sec_ch_cfg()['cookie']] = rtrim(strtr(base64_encode($payload), '+/', '-_'), '=') . '.' . substr(hash_hmac('sha256', $payload, $oldSecret), 0, 32);
$token = sec_ch_token($ip, $fp, 8, '/');
$nonce = null; $wrong = null; $good = null; $badRefused = null;
if ($token !== '') {
    for ($i = 0; $i < 200000 && ($nonce === null || $wrong === null); $i++) {
        $hit = sec_ch_leading_zero_bits(hash('sha256', $token . ':' . $i, true), 8);
        if ($hit && $nonce === null) $nonce = (string)$i;
        if (!$hit && $wrong === null) $wrong = (string)$i;
    }
    if ($nonce !== null) $good = sec_ch_verify($token, $nonce, $ip, $fp) !== null;
    if ($wrong !== null) $badRefused = sec_ch_verify($token, $wrong, $ip, $fp) === null;
}
$_SERVER['REQUEST_METHOD'] = 'GET';
echo json_encode([
    'enabled'  => sec_ch_enabled(),
    'mode'     => sec_ch_cfg()['mode'],
    'token'    => $token !== '',
    'solved'   => $good,
    'bad'      => $badRefused,
    'forged'   => sec_ch_has_pass($ip, $fp),
    'due'      => sec_challenge_due(['ip' => $ip, 'fp' => $fp, 'uri' => '/', 'score' => 100], false),
]);
PHP;
$blank = ['challenge' => 'on', 'challenge_secret' => '', 'dash_token' => '', 'hub_sign_seed' => ''];
$r = run_case($blank, $chCases);
check('no secret anywhere: the gate is disabled although challenge = on', ($r['enabled'] ?? null) === false && ($r['mode'] ?? null) === 'on');
check('no secret: no token is issued', ($r['token'] ?? null) === false);
check('no secret: a pass forged with the old constant derivation is refused', ($r['forged'] ?? null) === false);
check('no secret: no page is challenged', array_key_exists('due', $r) && $r['due'] === null);

$r = run_case(['challenge' => 'on', 'challenge_secret' => 'FILL IN', 'dash_token' => 'FILL IN', 'hub_sign_seed' => ''], $chCases);
check("'FILL IN' placeholders count as blank", ($r['enabled'] ?? null) === false && ($r['token'] ?? null) === false);

$r = run_case(['challenge' => 'on', 'challenge_secret' => '', 'dash_token' => 'd3adb33f', 'hub_sign_seed' => ''], $chCases);
check('a dash_token alone still derives a secret (as before)', ($r['enabled'] ?? null) === true && ($r['token'] ?? null) === true);
check('derived secret: a solved token verifies', ($r['solved'] ?? null) === true);
check('derived secret: a wrong nonce is refused', ($r['bad'] ?? null) === true);
check('derived secret: a pass forged with the blank-seed constant is refused', ($r['forged'] ?? null) === false);

$r = run_case(['challenge' => 'on', 'challenge_secret' => str_repeat('ab', 32), 'dash_token' => '', 'hub_sign_seed' => ''], $chCases);
check('an explicit challenge_secret works with every seed blank', ($r['enabled'] ?? null) === true && ($r['solved'] ?? null) === true);

// the verifier endpoint answers 404 when the gate cannot sign
$verifier = (string)@file_get_contents(dirname(__DIR__) . '/hub/public/admin/security/challenge.php');
check('the verifier 404s without a secret', strpos($verifier, "|| !sec_ch_enabled()) {") !== false);

echo $fail ? "$fail failed\n" : "all passed\n";
exit($fail ? 1 : 0);
