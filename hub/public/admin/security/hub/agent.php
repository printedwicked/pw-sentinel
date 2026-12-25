<?php
/**
 * PW Sentinel hub — serves the agent files to an enrolled agent.
 *
 *   GET /admin/security/hub/agent.php?f=agent     -> sentinel-agent.php
 *   GET /admin/security/hub/agent.php?f=shipper   -> shipper.php
 *   GET /admin/security/hub/agent.php?f=sample    -> sentinel-agent.config.sample.php
 *   X-Sentinel-Key: pws_<site>_<hex>
 *
 * The files live in sec/agent/ (denied to the web) — that copy of
 * sentinel-agent.php is the one source; sentinel-agent/ in the repo is
 * generated from it (sentinel-agent/build.php). They carry no
 * detection logic and no secrets; the key gate is so the hub is not a public
 * download, not because the content is sensitive. The installer uses this
 * to fetch the agent, and an existing agent could re-fetch to upgrade.
 * Fail-closed: multisite off, bad key -> 404.
 */
if (!function_exists('sec_cfg')) { require_once __DIR__ . '/../../../includes/sec/lib.php'; }
require_once __DIR__ . '/../../../includes/sec/hub.php';
header('Cache-Control: no-store');
header('X-Robots-Tag: noindex, nofollow');
if (!sec_hub_enabled()) sec_hub_deny();
$db = sec_db();
if (!$db || !sec_hub_auth($db)) sec_hub_deny();
// One agent source. The
// path comes from sec_hub_agent_file() in sec/hub.php, the same
// lookup the connector uses, so both hand out the very same bytes.
$path = is_string($_GET['f'] ?? null) ? sec_hub_agent_file($_GET['f']) : '';
if ($path === '') sec_hub_deny();
header('Content-Type: text/plain; charset=utf-8');
// this sha256 is a transfer check, not a trust
// anchor. These are the PHP site-agent files, fetched over HTTPS with the site key (the TLS
// certificate is what vouches for them). The device agents (Windows/Linux) do not come from here:
// they update from sentinel-agent-gw.py and check an Ed25519 .sig (go/internal/updsig).
header('X-Sentinel-Agent-Sha256: ' . hash_file('sha256', $path));
readfile($path);
