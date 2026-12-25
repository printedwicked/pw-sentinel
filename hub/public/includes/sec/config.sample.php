<?php
/**
 * PW Sentinel hub config. COPY this file to includes/sec/config.php and fill it in.
 * config.php holds secrets: keep it out of version control (it is in .gitignore).
 *
 * Generate tokens and seeds locally:
 *   php -r "echo bin2hex(random_bytes(24)), PHP_EOL;"     (tokens)
 *   php -r "echo bin2hex(random_bytes(32)), PHP_EOL;"     (hub_sign_seed, 64 hex)
 *
 * Every key is optional; lib.php supplies a default for anything missing. Numbers below are
 * starting points for a small site, not recommendations: watch a few days of your own traffic
 * in observe mode and tune them.
 */
return [

    // --- Database (MariaDB 10.5+ / MySQL 8, schema in hub/schema/schema.sql) ---------------
    'db_dsn'  => 'mysql:host=127.0.0.1;dbname=sentinel;charset=utf8mb4',
    'db_user' => 'sentinel',
    'db_pass' => 'change-me',  // pragma: allowlist secret (placeholder)

    // --- Mode -------------------------------------------------------------------------------
    // 'observe' = log + score only; nothing is ever blocked. START HERE.
    // 'enforce' = additionally refuse (429) IPs on the blocklist, and apply geo rules.
    'mode' => 'observe',

    // --- Access -----------------------------------------------------------------------------
    // Blank = locked: every request gets a plain 404 until you set a long random value here,
    // e.g. the output of  php -r 'echo bin2hex(random_bytes(24));'
    'dash_token'  => '',               // /admin/security/?key=THIS   (blank = everyone gets 404)
    'sweep_token' => '',               // admin/security/sweep.php?key=THIS (daily web cron; blank = 404, CLI still runs)
    'skip_prefix' => '/admin/security/',   // never logged, never enforced: the dashboard can't lock itself out

    // --- Behind a CDN / reverse proxy -------------------------------------------------------
    // Only when the site really sits behind the CDN: trust its client-IP header. edge_ip_header
    // is the $_SERVER key of that header (for Cloudflare, its connecting-IP header with the
    // HTTP_ prefix, upper case, dashes as underscores). Leaving it off behind a CDN makes every
    // visitor look like the CDN.
    'behind_cloudflare' => false,
    'edge_ip_header'    => '',
    // The CDN's own published address ranges (for Cloudflare: cloudflare.com/ips). The header is
    // believed only when the socket peer is in one of them: a request that reaches the origin
    // directly is its socket address, whatever header it sends. Addresses in them are shared by
    // many users (workers, VPN egress) and are never blocked. Behind a CDN with this list empty
    // the header is never trusted and nothing is blocked (every peer may be an edge): fill it in.
    'cdn_ranges'  => [],
    'never_block' => [],
    // Optional origin key: a secret header your CDN adds to every request (name: edge_key_header).
    // Requests that reach PHP without it did not come through your zone. 'observe' flags,
    // 'enforce' = 403.
    'edge_key'        => '',
    'edge_key_mode'   => 'observe',
    'edge_key_header' => 'X-Sentinel-Origin',

    // --- Your own addresses -----------------------------------------------------------------
    // Logged but never scored hostile and never blocked. Single addresses or CIDRs; for a home
    // IPv6 connection trust the /64. The dashboard's "trust this network" button adds more.
    'trusted_ips' => [
        // '203.0.113.7',
        // '2001:db8:1234:5678::/64',
    ],

    // --- Retention, time zone, caches ---------------------------------------------------------
    'retain_days' => 30,
    'dash_tz'     => 'UTC',            // Views buckets its heat maps in this zone
    'cache_dir'   => '',               // '' = <site root>/cache, then the system temp dir
    'showcase_origin' => ['lat' => 0.0, 'lng' => 0.0, 'label' => 'origin'],   // where the Views globe's arcs land

    // --- Scoring -----------------------------------------------------------------------------
    // Weights per signature flag, merged over the defaults in lib.php sec_score(). Score = sum,
    // capped at 100. Example: 'score_weights' => ['probe' => 10, 'scanner' => 40],
    'score_weights' => [],
    // What counts as a probe path / a scanner user-agent (PCRE). The built-in lists are short
    // examples; write your own from what your logs show.
    'probe_re'      => '',             // e.g. '#(wp-login|/\.env|/\.git)#i'
    'scanner_ua_re' => '',             // e.g. '/(sqlmap|nikto|nmap)/i'
    // Paths of your own that look like probes (e.g. a /vendor/ folder you serve on purpose).
    'probe_allow'   => [],
    // The injection patterns (PCRE); '' = the generic examples in lib.php. A broken pattern falls
    // back to the example. Tune them to your own traffic.
    'sqli_re'       => '',
    'xss_re'        => '',
    'traversal_re'  => '',
    'cmdi_re'       => '',
    // The dashboards' "hostile" line: a request scoring at least this much counts as hostile.
    'hostile_min_score' => 20,
    // Nightly auto-block of IPs whose daily peak reached autoblock_score (enforce only); each
    // block expires after autoblock_ttl_days.
    'autoblock'          => false,
    'autoblock_score'    => 999,
    'autoblock_ttl_days' => 2,

    // --- Tarpit (enforce only) --------------------------------------------------------------------
    // Hold a blocked request open and drip a byte every tarpit_drip_ms for up to tarpit_seconds,
    // in at most tarpit_max_concurrent slots so a flood never pins every PHP worker.
    'tarpit'                => false,
    'tarpit_seconds'        => 15,
    'tarpit_drip_ms'        => 500,
    'tarpit_max_concurrent' => 2,

    // --- Decoys ---------------------------------------------------------------------------------
    // Bait paths routed to admin/security/decoy.php (docs/decoy.htaccess.example) serve fake
    // content from includes/sec/decoys.php. Write your own catalogue; keep it private.
    'decoys'           => false,
    'decoy_autoblock'  => false,
    'decoy_block_days' => 3,
    'decoy_delay_s'    => 2,
    'decoy_values'     => [
        // 'canary_url' => 'https://…',     a canary token URL of your own
        // 'fake_key'   => '…',
    ],

    // --- CDN edge push (Cloudflare IP Access Rules) ---------------------------------------------
    'cf_push'      => false,
    'cf_zone_id'   => '',
    'cf_api_token' => '',              // permission: Zone / Firewall Services / Edit, this zone only
    'cf_mode'      => 'block',         // or 'managed_challenge'

    // --- Optional analyst ------------------------------------------------------------------------
    // The dashboard shows rows an external analyst writes into sec_ai_brief / sec_ai_action.
    // Nothing in this repository writes them; these only shape the dashboard's buttons.
    'ai_auto_apply'           => false,
    'ai_auto_apply_min_conf'  => 90,
    'ai_auto_apply_min_score' => 50,
    'ai_block_ttl_days'       => 3,    // also the default length of a block from the dashboard

    // --- IP intel ------------------------------------------------------------------------------------
    'greynoise_key'        => '',      // on-demand lookups from the dashboard; '' = off
    'greynoise_cache_days' => 30,

    // --- Hub / multi-site ------------------------------------------------------------------------------
    // Other servers report through the site agent (docs/site-agent.md). Both lines must be set or
    // hub/ingest.php and hub/policy.php answer 404.
    'multisite'            => false,
    'hub_sign_seed'        => '',      // 64 hex; policies are Ed25519-signed with it
    'hub_policy_ttl_s'     => 60,
    'hub_policy_max_age_s' => 3600,
    'hub_tarpit_s'         => 0,
    'hub_retain_days'      => 0,       // 0 = retain_days

    // --- Threat feeds ------------------------------------------------------------------------------------
    'feeds'            => ['drop', 'tor'],          // add 'abuseipdb' with a key
    'feeds_custom'     => [],                       // ['name' => 'https://example.org/list.txt']
    'feeds_score'      => true,
    'feed_w_drop'      => 25,
    'feed_w_abuseipdb' => 25,
    'feed_w_tor'       => 5,
    'feed_w_custom'    => 15,
    'feed_block'       => [],                       // lists refused outright in enforce mode
    'feed_public'      => false,                    // publish the blocklist at /projects/blocklist/feed.txt
    'feed_pub_cache_s' => 300,
    'feed_pub_ttl_s'   => 3600,
    'feed_site_name'   => 'sentinel.example.com',
    'abuseipdb_key'    => '',
    'abuseipdb_report' => false,

    // --- Proof-of-work challenge -----------------------------------------------------------------------
    // 'off' | 'shadow' (tag would_challenge, serve normally) | 'on'. Independent of 'mode'.
    'challenge'               => 'off',
    'challenge_min_score'     => 25,
    'challenge_difficulty'    => 18,    // leading zero bits
    'challenge_difficulty_step' => 25,  // +1 bit per this many score points over the line...
    'challenge_difficulty_max'  => 22,  // ...up to this
    'challenge_ttl_h'         => 12,    // how long a solved challenge's pass lasts
    'challenge_token_ttl_s'   => 300,   // how long a served challenge can be solved
    'challenge_cookie'        => 'sentinel_pass',
    'challenge_history_days'  => 14,
    'challenge_recent_days'   => 2,
    'challenge_bind'          => 'net', // 'net' (/24, /64) | 'ip' | 'fp'
    'challenge_feeds'         => ['drop', 'abuseipdb', 'tor', 'custom'],
    'challenge_datacenter'    => false,
    'challenge_datacenter_bonus' => 15,
    'challenge_skip'          => [],    // path prefixes never challenged, e.g. ['/api/']
    // Query params that skip the gate (e.g. ['fmt'] for JSON views), only under these path prefixes.
    'challenge_skip_params'      => [],
    'challenge_skip_param_paths' => [],
    // Skip a request by headers the client chooses (any client can send them, so off by default;
    // turn one on only if your own fetch/XHR calls get challenged).
    'challenge_skip_dest'     => false, // Sec-Fetch-Dest outside challenge_dests (default ['document'])
    'challenge_skip_xhr'      => false, // X-Requested-With: XMLHttpRequest
    'challenge_skip_accept'   => false, // Accept without text/html or */*
    'challenge_bots'          => true,  // verified search crawlers pass (challenge_bot_agents / _domains)
    'challenge_bot_cache_days' => 3,
    'challenge_preview_pass'  => true,  // link-preview bots pass
    'challenge_preview_extra' => [],
    'challenge_secret'        => '',    // '' = derived from dash_token + hub_sign_seed; all three blank = no gate

    // --- Honey domains ----------------------------------------------------------------------------------------
    'honey_block_days' => 14,

    // --- Device fleet ----------------------------------------------------------------------------------------------
    // Shared secret for guard/pw-guard.py and guard/sentinel-agent-gw.py (32+ chars); '' = off.
    // Accepted only from this machine or the VPN's address space.
    'guard_token'            => '',
    'endpoint_autoenrol'     => true,   // a VPN node's first agent report creates its card
    'endpoint_policy'        => [],     // site-wide agent policy: pw_dns, doh_off, firewall, defender_rt, auto_update, report_s
    'device_enforce_after_h' => 72,     // soak window: new devices monitor this long, then enforce
    'device_upload_s'        => 900,
    'device_inventory_s'     => 86400,
    'device_keep_days'       => 30,
    'device_apk_dir'         => '',     // where a phone app's release.json + APK live (outside the web root)
    'device_crumb_url'       => '',
    'agent_gateway'          => 'http://sentinel-gw:8787',   // what the join scripts point agents at

    // VPN control server (a self-hosted Tailscale-compatible coordination server with the v1
    // REST API): pre-auth keys for joining devices, and node tags for trust tiers.
    'vpn_control_url'      => 'https://vpn.example.com',
    'vpn_api_key_file'     => '/etc/pw-sentinel/vpn-api.key',   // outside the web root, readable by PHP only
    'tailnet_default_user' => 1,
    'tailnet_users'        => [],       // device id => VPN user id
];
