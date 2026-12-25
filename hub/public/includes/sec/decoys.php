<?php
/**
 * PW Sentinel — decoy catalogue (EXAMPLE). Returned to admin/security/decoy.php.
 *
 * This is a generic example, not a production list. Pick your own bait paths: things nobody
 * legitimate ever asks YOUR site for, that scanners do ask for. Keep the real list private
 * (an attacker who reads it simply avoids it), route those paths to decoy.php with a rewrite
 * (see docs/decoy.htaccess.example), and fill the bodies with values that are FAKE but
 * plausible. Put canary tokens in them (e.g. from canarytokens.org) so you hear about it the
 * moment someone tries to USE what they found.
 *
 * Config (includes/sec/config.php):
 *   'decoy_values' => ['canary_url' => 'https://…', 'fake_key' => '…', 'fake_db_pass' => '…'],
 * Missing values fall back to obvious placeholders.
 *
 * Returns: fn(string $path): ?array  =>  ['type' => mime, 'body' => string]
 *   or null when the path is not a decoy (decoy.php then answers a plain 404).
 */

$V = (array)(sec_cfg()['decoy_values'] ?? []) + [
    'canary_url'   => 'https://canary.example.com/your-token',
    'fake_key'     => 'EXAMPLE-NOT-A-REAL-KEY',
    'fake_db_host' => 'db.internal.example',
    'fake_db_user' => 'app',
    'fake_db_pass' => 'example-password',  // pragma: allowlist secret (decoy bait example)
];

return function (string $path) use ($V): ?array {
    $p = '/' . ltrim(strtolower($path), '/');

    // Example 1: a leftover environment file.
    if ($p === '/bait-example.env') {
        return ['type' => 'text/plain', 'body' =>
            "APP_ENV=production\nDB_HOST={$V['fake_db_host']}\nDB_USERNAME={$V['fake_db_user']}\n"
          . "DB_PASSWORD={$V['fake_db_pass']}\nSTORAGE_KEY={$V['fake_key']}\nBACKUP_WEBHOOK={$V['canary_url']}\n"];
    }

    // Example 2: a database dump that only exists to be found.
    if ($p === '/backup-example.sql') {
        return ['type' => 'application/sql', 'body' =>
            "-- example dump\n-- restore notes: {$V['canary_url']}\n"
          . "CREATE TABLE settings (k varchar(64) PRIMARY KEY, v text);\n"
          . "INSERT INTO settings VALUES ('storage_key', '{$V['fake_key']}');\n"];
    }

    return null;
};
