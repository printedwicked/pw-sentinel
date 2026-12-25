<?php
/**
 * PW Sentinel — auto_prepend_file entry point.
 *
 * Runs at the very top of every PHP request on the document root (set via
 * .user.ini, see .user.ini.example). Its job: capture the request, score it,
 * log it at shutdown, and — only in enforce mode — stop an IP that is on the
 * blocklist. It must NEVER break a page: the whole body is wrapped so any
 * failure is swallowed and the request proceeds untouched.
 *
 * It does not attack, probe, or reach out to anyone. It reads the inbound
 * request to your own server and writes a row to your own database.
 */

(function () {
    // Never run under CLI (that's sweep.php's world) and never double-fire.
    if (PHP_SAPI === 'cli' || defined('SEC_PREPEND')) return;
    define('SEC_PREPEND', 1);

    try {
        require __DIR__ . '/lib.php';
        $c   = sec_cfg();
        $srv = $_SERVER;

        $uriFull = $srv['REQUEST_URI'] ?? '';
        $uriPath = parse_url($uriFull, PHP_URL_PATH) ?? $uriFull;

        // ---- Edge key -------------------------------------------------------
        // An origin that admits any CDN edge address also admits SOMEONE ELSE'S
        // CDN zone pointed at the origin IP, and that path skips the zone's WAF
        // and rate limits. A rule on your zone can stamp every request with a
        // secret header ('edge_key_header'); a request that reaches PHP without
        // the right value did not come through your zone.
        // Empty edge_key = off. edge_key_mode 'observe' only flags the row
        // ('edge_bypass'); 'enforce' answers 403. Loopback and trusted_ips are
        // exempt so direct checks from home and on-box cron still work.
        // Runs before skip_prefix on purpose: /admin/ is the prize.
        // The header's name is config ('edge_key_header', default
        // X-Sentinel-Origin). $c is lib.php's sec_cfg(), loaded just above.
        // Anything that is not a plain X- header name falls back to the
        // default, so a typo
        // can never make us strip a real header such as Host or Cookie.
        $ekHeader = (string)($c['edge_key_header'] ?? 'X-Sentinel-Origin');
        if (!preg_match('/^X-[A-Za-z0-9-]{1,62}$/i', $ekHeader)) $ekHeader = 'X-Sentinel-Origin';
        $ekVar = 'HTTP_' . strtoupper(str_replace('-', '_', $ekHeader));
        $edgeKey = (string)($c['edge_key'] ?? '');
        if ($edgeKey !== '') {
            $ra   = (string)($srv['REMOTE_ADDR'] ?? '');
            $sent = (string)($srv[$ekVar] ?? '');
            $GLOBALS['SEC_EDGE_KEY_OK'] = ($sent !== '' && hash_equals($edgeKey, $sent));
            if (!$GLOBALS['SEC_EDGE_KEY_OK']
                && !in_array($ra, ['127.0.0.1', '::1'], true) && !sec_is_trusted($ra)) {
                if (($c['edge_key_mode'] ?? 'observe') === 'enforce') {
                    http_response_code(403);
                    header('Content-Type: text/plain; charset=utf-8');
                    header('Cache-Control: no-store');
                    echo "Forbidden\n";
                    exit;
                }
                sec_add_flags('edge_bypass');
            }
        }
        // Never hand the key on to page code, logs or error pages.
        unset($_SERVER[$ekVar]);
        $srv = $_SERVER;

        // Our own admin pages are exempt from logging AND enforcement, so the
        // dashboard can never lock itself out and never floods the log.
        $skip = $c['skip_prefix'] ?? '';
        if ($skip !== '' && str_starts_with($uriPath, $skip)) return;

        $ip      = sec_client_ip($srv);
        $trusted = sec_is_trusted($ip);          // exact or CIDR (see lib.php)

        // ---- Gate sites (lib.php) ------------------------------------------
        // Other domains served from this web root (e.g. shop.example.com) are
        // gate sites: this one gate judges them; the request
        // is only labelled with the site it belongs to (by Host, or by the
        // X-PW-Front-Host a front door sent with the origin-lock secret) and
        // logged once with that site_id. No gate sites (or an older schema) = no label
        // and the raw Host header, exactly as before.
        $gate = ['site' => null, 'host' => null];
        try { $gate = sec_gate_site($srv); } catch (\Throwable $e) {}

        // ---- Build the context now; finish it at shutdown ------------------
        $ctx = [
            'ip'      => $ip,
            'country' => $srv['HTTP_CF_IPCOUNTRY'] ?? null,
            // Present only when Cloudflare's "Add visitor location headers"
            // managed transform is on (free plan). Feeds the Views globe.
            'city'    => $srv['HTTP_CF_IPCITY'] ?? null,
            'region'  => $srv['HTTP_CF_REGION'] ?? null,
            'lat'     => isset($srv['HTTP_CF_IPLATITUDE'])  && is_numeric($srv['HTTP_CF_IPLATITUDE'])  ? (float)$srv['HTTP_CF_IPLATITUDE']  : null,
            'lon'     => isset($srv['HTTP_CF_IPLONGITUDE']) && is_numeric($srv['HTTP_CF_IPLONGITUDE']) ? (float)$srv['HTTP_CF_IPLONGITUDE'] : null,
            'cf_ray'  => $srv['HTTP_CF_RAY'] ?? null,
            'method'  => $srv['REQUEST_METHOD'] ?? null,
            'host'    => $gate['host'] ?? ($srv['HTTP_HOST'] ?? null),   // the visitor's host when a front door forwarded it to a gate site
            'site_id' => isset($gate['site']['id']) ? (int)$gate['site']['id'] : null,   // NULL = this hub's own traffic
            'uri'     => $uriPath,
            'qs'      => $srv['QUERY_STRING'] ?? null,
            'referer' => $srv['HTTP_REFERER'] ?? null,
            'ua'      => $srv['HTTP_USER_AGENT'] ?? null,
            'fp'      => sec_fingerprint($srv),       // stable client hash (IP-rotation-proof)
            'sid'     => null,
            'status'  => null,
            'dur_ms'  => null,
            'score'   => 0,
            'flags'   => null,
            '_t0'     => microtime(true),
            '_trusted'=> $trusted,
        ];

        // Record at the end of the request so we have the final status, and
        // flush to the browser first so logging adds no latency the user feels.
        register_shutdown_function(function () use (&$ctx) {
            try {
                if (function_exists('fastcgi_finish_request')) fastcgi_finish_request();

                $ctx['status'] = $ctx['status'] ?? (http_response_code() ?: null);
                $ctx['dur_ms'] = (int) round((microtime(true) - $ctx['_t0']) * 1000);
                if (session_status() === PHP_SESSION_ACTIVE) {
                    $ctx['sid'] = session_id() ?: null;
                }
                $flags = sec_flags($ctx);
                // Reputation prior: is this IP on a public list we pull
                // (Spamhaus DROP, Tor exits, AbuseIPDB)? One indexed query,
                // after the response is flushed, never for trusted IPs.
                if (!$ctx['_trusted'] && $ctx['ip'] !== '') {
                    try {
                        require_once __DIR__ . '/feeds.php';
                        $flags = array_merge($flags, sec_feed_flags($ctx['ip']));
                    } catch (\Throwable $e) {}
                }
                // Flags a page added itself (decoy trips, 'blocked'/'tarpit'
                // from sec_refuse) ride along on the same row.
                $extra = (array)($GLOBALS['SEC_EXTRA_FLAGS'] ?? []);
                if ($extra) $flags = array_values(array_unique(array_merge($flags, $extra)));
                $ctx['flags'] = $flags ? implode(',', $flags) : null;
                // Trusted IPs are logged but never carry a hostile score.
                $ctx['score'] = $ctx['_trusted'] ? 0 : sec_score($flags, $ctx['status']);

                sec_record($ctx);

                // Challenge autopilot (sec/autopilot.php): while it is
                // armed, re-evaluate the shadow run at most every 10 minutes,
                // after the response is flushed. Cheap when idle (one stat()).
                try {
                    require_once __DIR__ . '/autopilot.php';
                    sec_autopilot_tick();
                } catch (\Throwable $e) {}

                // Retaliation upkeep (retaliation.php, not part of
                // this release): at most once per
                // retaliation_tick_s, refresh the budget / suspect rows of the
                // current validated attackers and expire the recovered ones.
                // One stat() when not due. is_file: a build without it still logs.
                try {
                    if (is_file(__DIR__ . '/retaliation.php')) {
                        require_once __DIR__ . '/retaliation.php';
                        sec_retaliation_tick();
                    }
                } catch (\Throwable $e) {}
            } catch (\Throwable $e) {
                // Logging must never surface. Swallow.
            }
        });

        // ---- Retaliation lookup (retaliation.php, not in this release) -----
        // Is this identity (fingerprint, or IP
        // when there is none) a validated attacker under a budget, or at the
        // 'suspect' level? Reads one small file written by the upkeep tick;
        // no database here. null for nearly everyone, and always for the PW
        // VPN, trusted_ips, loopback and shared ranges (sec_rt_hard_exempt).
        // A "trust this network" address can still get a row: the budget below
        // skips it ($trusted), only the suspect gate further down does not.
        $rt = null;
        if ($ip !== '' && is_file(__DIR__ . '/retaliation.php')) {
            try {
                require_once __DIR__ . '/retaliation.php';
                $rt = sec_rt_lookup($ip, $ctx['fp']);
            } catch (\Throwable $e) { $rt = null; }
        }

        // ---- Enforce mode: stop blocklisted IPs before the page runs -------
        // Registered AFTER the logger so a refused request is still recorded
        // (flag 'blocked', plus 'tarpit' when it was held).
        if (($c['mode'] ?? 'observe') === 'enforce' && !$trusted && $ip !== '') {
            $db = sec_db();
            if ($db && ($hit = sec_blocked($db, $ip))) {
                // Gate sites: a block scoped to a gate
                // site only applies to that site's requests, and only once the
                // site is switched to enforce on the Sites page; until then the
                // row is marked 'site_would_block' and the request goes on.
                // Fleet-wide rows and every row that is not scoped to a gate
                // site are 'enforce' here, which is what they always were.
                $verdict = 'enforce';
                try { $verdict = sec_gate_block_verdict($hit, $gate['site'], sec_gate_sites()); } catch (\Throwable $e) {}
                if ($verdict === 'monitor') {
                    sec_add_flags('site_would_block');
                } elseif ($verdict === 'enforce' && ($hit['mode'] ?? '') !== 'challenge') {
                    // A 'challenge' row is handled by the gate below (served the
                    // puzzle, never refused); block/tarpit rows are refused here.
                    sec_refuse($db, $ip, $ctx, $hit);     // never returns
                }
            }
            // Retaliation layer 1: over its per-minute
            // budget, a validated attacker is refused the same way (429, or
            // the tarpit when it is on; flags 'blocked' + 'budget'). Any
            // database error = the request goes through.
            if ($db && $rt !== null) {
                try { sec_rt_enforce($db, $ctx, $rt, true); } catch (\Throwable $e) {}      // returns only when within budget
            }
            // feed_block: refuse members of chosen reputation lists outright
            // (e.g. Spamhaus DROP — netblocks that should never reach anyone).
            if ($db && !empty($c['feed_block'])) {
                require_once __DIR__ . '/feeds.php';
                if (($feed = sec_feed_block_hit($ip)) !== null) {
                    sec_add_flags('feed:' . (strpos($feed, 'custom:') === 0 ? 'custom' : $feed));
                    sec_refuse($db, $ip, $ctx, ['ip_str' => $ip, 'mode' => 'block']);   // never returns
                }
            }
        } elseif ($rt !== null && !$trusted) {
            // Observe mode: count the same budget but
            // refuse nothing; an over-budget row is only tagged 'budget_would',
            // like geo_would, so the budget can be watched before it bites.
            try { $db = sec_db(); if ($db) sec_rt_enforce($db, $ctx, $rt, false); } catch (\Throwable $e) {}
        }

        // ---- Geographic rules (sec/geo.php) --------
        // Block / tarpit / watch inbound traffic by territory. Trusted IPs and
        // the VPN are already excluded; Cloudflare-shared ranges are excluded
        // here (sec_never_block) so a continent-wide rule never shuts out our
        // own Workers or WARP users, and /admin/security/ returned long ago, so
        // a rule can never lock the dashboard out. Refuses only in enforce mode;
        // in observe mode a would-block rule just tags the row ('geo_would') so
        // a rule can be trialled before it bites. Fail-soft.
        if ($ip !== '' && !$trusted && !sec_never_block($ip)) {
            try {
                require_once __DIR__ . '/geo.php';
                $grules = sec_geo_rules_all();
                if ($grules) {
                    $gm = sec_geo_match($ctx, $grules);
                    if ($gm !== null) {
                        $geoEnforce = (($c['mode'] ?? 'observe') === 'enforce');
                        if ($gm['action'] === 'block' || $gm['action'] === 'tarpit') {
                            if ($geoEnforce) {
                                $db = $db ?? sec_db();
                                if ($db) {
                                    sec_geo_bump_hit($gm['id']);
                                    sec_add_flags('geo');
                                    sec_refuse($db, $ip, $ctx, ['ip_str' => $ip, 'mode' => $gm['action'] === 'tarpit' ? 'tarpit' : 'block']);   // never returns
                                }
                            } else {
                                sec_geo_bump_hit($gm['id'], true);
                                sec_add_flags('geo_would');     // observe mode: what WOULD be refused
                            }
                        } elseif ($gm['action'] === 'watch') {
                            sec_geo_bump_hit($gm['id'], true);
                            sec_add_flags('geo_watch');
                        }
                    }
                }
            } catch (\Throwable $e) {}
        }

        // ---- Sentinel Challenge (sec/challenge.php) -----------------
        // Its own switch ('challenge' => off|shadow|on), independent of mode:
        // a top-level page load from an address whose prior crosses the line,
        // with no pass cookie, is answered with a proof-of-work page instead
        // (or, in shadow, just tagged would_challenge and served normally).
        // The mode is config.php's 'challenge', overridden by a
        // 'challenge_mode' setting (Gate page / autopilot) — see sec_ch_cfg().
        // Retaliation layer 2: a 'suspect' identity (retaliation.php)
        // is challenged on every request and loses the "trust this network"
        // exemption here. The VPN and trusted_ips keep theirs: for those
        // sec_rt_lookup() returned null, so $rtSuspect is false. Same gate
        // switch as everyone else (challenge off = no effect).
        $rtSuspect = ($rt !== null && ($rt['level'] ?? '') === 'suspect');
        if ((!$trusted || $rtSuspect) && $ip !== '' && (($c['challenge'] ?? 'off') !== 'off' || (function_exists('sec_setting') && sec_setting('challenge_mode', null) !== null))) {
            require_once __DIR__ . '/challenge.php';
            $chMode = sec_ch_cfg()['mode'];
            if ($chMode !== 'off') {
                $due = $rtSuspect ? sec_challenge_due($ctx, false, $rt) : sec_challenge_due($ctx, $trusted);
                if ($due !== null) {
                    if ($chMode === 'on') sec_challenge_serve($ctx, $due);   // never returns
                    sec_add_flags('would_challenge');
                }
            }
        }

        // ---- Payload layers (payloads.php, not in this release) -----
        // Canary / nonce tracing of
        // validated (tier 2) attackers. Placed after every gate on purpose: a
        // refused or challenged request has already stopped above and never
        // gets here. Trusted clients never enter. Its own try, and payloads.php
        // is fail-soft throughout: switched off (pw_payloads_enabled), not
        // migrated yet, or not an attacker = the request is left exactly as is.
        // is_file first: a failed require is a fatal error no try can catch,
        // and a build that leaves payloads.php out must still serve pages.
        if (!$trusted && $ip !== '' && is_file(__DIR__ . '/payloads.php')) {
            try {
                require_once __DIR__ . '/payloads.php';
                sec_payload_hook($ctx, $trusted);
            } catch (\Throwable $e) {}
        }
    } catch (\Throwable $e) {
        // Anything at all goes wrong setting up: behave as if not installed.
    }
})();
