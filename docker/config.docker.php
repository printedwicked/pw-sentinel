<?php
/**
 * Hub config for the local Docker quickstart only (docker-compose.yml mounts it as
 * includes/sec/config.php). Demo values: never use them on a machine anyone else can reach.
 * For a real install copy includes/sec/config.sample.php instead.
 */
return [
    'db_dsn'      => 'mysql:host=db;dbname=sentinel;charset=utf8mb4',
    'db_user'     => 'sentinel',
    'db_pass'     => 'sentinel-demo',  // pragma: allowlist secret (demo only)
    'mode'        => 'observe',
    'dash_token'  => 'demo-dashboard-key',
    'sweep_token' => 'demo-sweep-key',
    'cache_dir'   => '/var/cache/sentinel',
    'dash_tz'     => 'UTC',
    'decoys'      => false,
    'feed_public' => true,
    'trusted_ips' => [],
];
