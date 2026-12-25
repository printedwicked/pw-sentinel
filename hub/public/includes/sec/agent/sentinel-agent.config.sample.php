<?php
/**
 * PW Sentinel agent config — COPY to sentinel-agent.config.php beside the
 * agent and fill in. The hub's Sites page prints this whole file, filled in,
 * when a site is created or its key rotated.
 */
return [
    // The hub's endpoint folder (must be https). Ends in /admin/security/hub/
    'hub_url'     => 'https://sentinel.example.com/admin/security/hub/',

    // This site's key, from the hub's Sites page. Shown once there; only its
    // hash is kept on the hub. pws_<site id>_<40 hex>
    'site_key'    => 'FILL IN',

    // The hub's Ed25519 public key (64 hex), from the Sites page. With it, the
    // agent accepts only policies signed by that hub. Leave '' to fall back to
    // an HMAC keyed by this site's key (weaker; fine for a first install).
    'hub_pubkey'  => '',

    // 'observe' = report only; nothing is ever refused. START HERE.
    // 'enforce' = refuse (429) IPs on the signed policy — but only when the
    //             hub's per-site enforce switch is ALSO on. Either side alone
    //             is observe.
    'mode'        => 'observe',

    // Never refused by this agent whatever the policy says. Single addresses
    // or CIDRs: your office egress, monitoring, the load balancer's health
    // checker. Private/loopback ranges are always exempt without listing.
    'trusted_ips' => [],

    // Request paths that are never reported (health checks, status pages).
    'skip_prefix' => [],

    // Behind YOUR OWN reverse proxy / load balancer? Then REMOTE_ADDR is the
    // proxy and the client is in a header. Only turn this on if the proxy
    // overwrites the header (otherwise anyone can forge their address).
    'behind_proxy'  => false,
    'proxy_header'  => 'HTTP_X_FORWARDED_FOR',   // or your CDN's connecting-IP header, HTTP_X_REAL_IP

    // Privacy knobs. The hub scores query strings for SQLi/XSS shapes; with
    // strip_query the string never leaves this server (and the hub cannot see
    // what was tried, only that a path was hit). With anon_ip addresses leave
    // as a salted hash — grouping still works, blocking cannot (there is no
    // address to refuse), so pair it with 'observe'.
    'strip_query' => false,
    'anon_ip'     => false,

    // Where the spool and the cached policy live. Must be writable by the PHP
    // user; outside the web root. '' = <system temp>/pw-sentinel-agent
    'spool_dir'   => '',

    // Shipping cadence: send when the spool is flush_s old or flush_n lines.
    'flush_s'     => 10,
    'flush_n'     => 50,
    // Re-pull the policy every policy_s (the hub also nudges after a block).
    'policy_s'    => 60,
    // Hard cap on honoured policy rows, whatever the hub sends.
    'max_blocks'  => 1000,
    // Seconds any single call to the hub may take. Shipping happens after the
    // response is flushed, so the visitor never waits on it.
    'timeout'     => 2,
];
