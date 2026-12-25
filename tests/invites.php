<?php
/**
 * Invite bounds: how many uses and days the dashboard can grant, and how many join scripts
 * (each minting a one-hour VPN pre-auth key) one live invite may fetch.
 *
 *   php tests/invites.php      exit 0 = all passed
 *
 * The functions under test take a PDO; a small stand-in plays the database here (no server,
 * no network). It answers the budget statement the way MariaDB does with the `mints` column,
 * and once as a database where the column does not exist yet.
 *
 * 2026-12-24, job #731: the release-gate review's one MEDIUM, see sec_dev_invite_mint_ok().
 */
error_reporting(E_ALL);
$root = dirname(__DIR__) . '/hub/public/includes/sec';
if (!function_exists('mb_substr')) { function mb_substr(string $s, int $o, ?int $n = null): string { return $n === null ? substr($s, $o) : substr($s, $o, $n); } }
require $root . '/lib.php';
require $root . '/devices.php';

$fail = 0;
function check(string $what, bool $ok): void {
    global $fail;
    echo ($ok ? 'ok   ' : 'FAIL ') . $what . "\n";
    if (!$ok) $fail++;
}

/** One invite row's state, and every statement run against it. */
final class FakeDb extends PDO {
    public array $rows = [];          // id => ['uses_left' => n, 'mints' => n, 'live' => bool]
    public array $log = [];           // [sql, params]
    public bool $hasMints = true;     // false = database schema is out of date (reload hub/schema/schema.sql)
    public function __construct() {}
    #[\ReturnTypeWillChange]
    public function prepare($sql, $options = []) { return new FakeStmt($this, (string)$sql); }
}
final class FakeStmt extends PDOStatement {
    private int $rows = 0;
    public function __construct(private FakeDb $db, private string $sql) {}
    #[\ReturnTypeWillChange]
    public function execute($params = null) {
        $this->db->log[] = [$this->sql, $params];
        if (strpos($this->sql, 'mints = mints + 1') !== false) {
            if (!$this->db->hasMints) throw new PDOException("Unknown column 'mints' in 'SET'");
            $r = &$this->db->rows[(int)$params[0]];
            if ($r && $r['live'] && $r['uses_left'] > 0 && $r['mints'] < $r['uses_left'] * (int)$params[1]) { $r['mints']++; $this->rows = 1; }
            else $this->rows = 0;
        }
        return true;
    }
    #[\ReturnTypeWillChange]
    public function rowCount() { return $this->rows; }
}

// ---------------------------------------------------------------- the fetch budget
$db = new FakeDb();
$db->rows[7] = ['uses_left' => 2, 'mints' => 0, 'live' => true];
$inv = ['id' => 7, 'label' => 'test', 'hs_user' => null];
$allowed = 0;
for ($i = 0; $i < 30; $i++) { if (sec_dev_invite_mint_ok($db, $inv)) $allowed++; }
check('a two-use invite fetches 5 scripts per use, then no more', $allowed === 2 * SEC_DEV_INVITE_MINTS_PER_USE && $db->rows[7]['mints'] === $allowed);
check('the statement counts and checks in one update (no read-then-write race)',
    count($db->log) === 30 && strpos($db->log[0][0], 'SET mints = mints + 1') !== false && strpos($db->log[0][0], 'AND mints < uses_left * ?') !== false
    && $db->log[0][1] === [7, SEC_DEV_INVITE_MINTS_PER_USE]);
check('the budget statement only touches live invites', strpos($db->log[0][0], 'uses_left > 0 AND expires_at > NOW()') !== false);

$db->rows[8] = ['uses_left' => 1, 'mints' => 0, 'live' => true];
$one = 0; for ($i = 0; $i < 20; $i++) { if (sec_dev_invite_mint_ok($db, ['id' => 8])) $one++; }
check('a one-use invite gets 5 fetches', $one === SEC_DEV_INVITE_MINTS_PER_USE);

$db->rows[9] = ['uses_left' => 0, 'mints' => 0, 'live' => true];
check('a spent invite gets none', !sec_dev_invite_mint_ok($db, ['id' => 9]));
$db->rows[10] = ['uses_left' => 2, 'mints' => 0, 'live' => false];
check('an expired invite gets none', !sec_dev_invite_mint_ok($db, ['id' => 10]));

$old = new FakeDb(); $old->hasMints = false; $old->rows[7] = ['uses_left' => 2, 'mints' => 0, 'live' => true];
check('before migration 093 (no mints column) a fetch is allowed as before, nothing breaks', sec_dev_invite_mint_ok($old, $inv) === true);

// ---------------------------------------------------------------- uses and days are clamped when an invite is minted
$db = new FakeDb();
$code = sec_dev_invite_new($db, 'big', null, 999, 99999);
[$sql, $p] = $db->log[0];
check('the invite code has the documented shape', preg_match('/^pwi_[0-9a-f]{6}_[0-9a-f]{24}$/', $code) === 1);
check('uses are capped at ' . SEC_DEV_INVITE_MAX_USES, strpos($sql, 'INSERT INTO sec_device_invites') !== false && $p[4] === SEC_DEV_INVITE_MAX_USES);
check('days are capped at ' . SEC_DEV_INVITE_MAX_DAYS, $p[5] === SEC_DEV_INVITE_MAX_DAYS);
$db = new FakeDb();
sec_dev_invite_new($db, 'tiny', null, 0, -4);
check('uses and days are at least 1', $db->log[0][1][4] === 1 && $db->log[0][1][5] === 1);
$db = new FakeDb();
sec_dev_invite_new($db, 'default', 3, 2, 7);
check('the defaults (2 uses, 7 days) pass through unchanged', $db->log[0][1][4] === 2 && $db->log[0][1][5] === 7 && $db->log[0][1][3] === 3);
check('the caps are sane', SEC_DEV_INVITE_MAX_USES <= 10 && SEC_DEV_INVITE_MAX_DAYS <= 30 && SEC_DEV_INVITE_MINTS_PER_USE <= 5);

// ---------------------------------------------------------------- both join scripts ask before minting a key
$device = (string)@file_get_contents(dirname(__DIR__) . '/hub/public/admin/security/hub/device.php');
foreach (['sec_dev_winjoin', 'sec_dev_linuxjoin'] as $fn) {
    $pos = strpos($device, "function $fn(");
    $body = $pos === false ? '' : substr($device, $pos, 1400);
    $gate = strpos($body, 'if (!sec_dev_invite_mint_ok($db, $inv))');
    $mint = strpos($body, 'sec_dev_invite_hskey($inv, $cfg)');
    check("$fn checks the budget before it mints a VPN key", $gate !== false && $mint !== false && $gate < $mint);
}
check('no join script fetch still stamps last_used on its own (the budget statement does)', strpos($device, 'SET last_used = NOW() WHERE id = ?') === false);

echo $fail ? "$fail failed\n" : "all passed\n";
exit($fail ? 1 : 0);
