# PW Sentinel

Self-hosted security telemetry for small fleets: a PHP **hub** that logs, scores and (when you
say so) blocks hostile web requests, a **multi-site** control plane for other servers, and a
**device fleet** monitor with agents for Windows, Linux and iOS plus a DNS guard for everything
on your VPN. One person runs it; nothing in it phones home.

Licensed under the GNU AGPL-3.0 (see `LICENSE`). Copyright (c) 2026 Printed Wicked.

## What it does

**Web requests (the hub)**
- `hub/public/includes/sec/seclog.php` runs as PHP's `auto_prepend_file` on every request: it tags attack
  shapes (SQLi, XSS, traversal, command injection, scanners, probes), adds reputation priors
  (Spamhaus DROP, Tor exits, AbuseIPDB), scores 0-100 and writes one row after the response is
  flushed. It never breaks a page: every failure means "behave as if not installed".
- **Observe first.** `mode => 'observe'` logs and scores only. `enforce` refuses blocklisted
  addresses with a 429 (optionally a tarpit that holds scanner threads), applies geographic rules,
  and mirrors blocks to Cloudflare IP Access Rules if you want.
- **Sentinel Challenge**: a proof-of-work gate (SHA-256 hashcash in a web worker) between
  "observe" and "block", with a shadow mode and an autopilot that switches it on once the shadow
  run looks sane. Verified search crawlers and link-preview bots pass.
- **Decoys and honey domains**: bait paths that serve fake content with your canary tokens, and
  throwaway hostnames whose every visitor is blocked fleet-wide. This repository ships generic
  EXAMPLE bait only; write your own and keep it private.
- **Threat feed out**: the active blocklist published as an Ed25519-signed feed.
- Dashboards: live dashboard, Views (heat map, attack matrix, attack globe, campaigns grouped by
  client fingerprint, /24 neighbourhoods), Intel, Gate, Honey, Geo, Sites, Devices.

**Other servers (multi-site)**
- A thin agent (`hub/public/includes/sec/agent/`, PHP 7.2+, or a log shipper for nginx/Apache/IIS) ships
  request facts to the hub and pulls back a **signed** list of IPs. All detection stays on the hub.
  Enforcement needs both the agent's config and the hub's per-site switch. See `docs/site-agent.md`.

**Devices (the fleet)**
- Windows agent (`agents/windows`, Go, x64 + ARM64): a service with a tray icon and a WebView2
  window; reports posture (firewall, Defender, BitLocker, UAC, SMBv1, updates, admins, open ports),
  network and installed apps, and keeps a policy applied (filtered DNS, browser DoH off, firewall,
  Defender real-time, self-update). Monitor mode changes nothing on the machine.
- Linux agent (`agents/linux`, POSIX sh, runs on OpenWrt's busybox too): posture and packages,
  monitor-only apart from self-update.
- iOS app (`agents/ios`, SwiftUI): the dashboard plus posture / network / opt-in location reports.
- PW Guard (`guard/`): AdGuard Home on the VPN filters every device's DNS; `pw-guard.py` reports
  each device's lookups and refusals and applies per-device rules and the signed threat feed.
- Agent gateway (`guard/sentinel-agent-gw.py`): agents report over the VPN only; the gateway
  identifies a machine by its WireGuard address, so no key lives on the machine.
- New devices enrol in **monitor** and auto-promote to **enforce** after a soak window
  (`device_enforce_after_h`). Trust tiers (trusted / member / guest / quarantine) are node tags on
  the VPN control server; the VPN policy grants access by tag (`vpn/policy.example.hujson`).
- Crew keys (`pwc_…`) give a friend a Devices page that shows only their own VPN user's devices;
  everything fleet-wide or trust-related needs the dashboard token.

## Architecture

```
 visitors ──► your PHP site ──(auto_prepend: seclog.php)──► MariaDB  ◄── hub pages /admin/security/
                                                                ▲
 other servers: site agent ──HTTPS (key, signed policy back)────┘ hub/ingest.php, hub/policy.php

 PCs / Linux boxes: agent ──VPN only──► sentinel-agent-gw.py ──► hub/endpoint.php
 any VPN device: DNS ──► AdGuard Home ──query log──► pw-guard.py ──► hub/device.php / hub/guard.php
 iOS app ─────────────────────────────────────────────────────────► hub/device.php
```

Everything answers a plain **404** to anyone without the right key: a wrong dashboard token, a
revoked device key and a missing feature look the same from outside.

## Quickstart (Docker, about two minutes)

Needs Docker with Compose.

```sh
git clone https://github.com/printedwicked/pw-sentinel && cd pw-sentinel
docker compose up -d                      # MariaDB loads hub/schema/schema.sql on first start
```

- Watched demo page: <http://localhost:8080/>. Make some noise:
  `curl "http://localhost:8080/index.php?q=1'+union+select+1--"` and
  `curl -A sqlmap/1.7 http://localhost:8080/index.php`
- Dashboard: <http://localhost:8080/admin/security/?key=demo-dashboard-key> (the requests above
  appear within a few seconds, scored and tagged).
- Without the key, `/admin/security/` is a plain 404.
- Daily rollup: `docker compose exec hub php /var/www/html/admin/security/sweep.php`
- The Views globe needs three browser libraries: `sh scripts/fetch-vendor.sh` (everything else
  works without them).

The demo config is `docker/config.docker.php` (observe mode, demo keys). Stop with
`docker compose down` (add `-v` to drop the database).

## Install on a server (PHP + MariaDB)

1. PHP 8.1+ with `pdo_mysql` (and `sodium` for signed policies and feeds), Apache or nginx.
2. Make `hub/public/` the document root, or copy `hub/public/admin/security/`,
   `hub/public/includes/sec/` and `hub/public/projects/blocklist/` into your existing site.
   `/includes/` must not be served: `includes/sec/.htaccess` denies that folder on Apache; on
   nginx add `location ^~ /includes/ { deny all; }`.
3. Create a database and load the schema:
   `mariadb -u root -e "CREATE DATABASE sentinel; CREATE USER sentinel@localhost IDENTIFIED BY '…'; GRANT ALL ON sentinel.* TO sentinel@localhost"`
   then `mariadb -u sentinel -p sentinel < hub/schema/schema.sql`.
4. `cp hub/public/includes/sec/config.sample.php hub/public/includes/sec/config.php` and fill in
   the database, `dash_token`, `sweep_token`. Both tokens ship blank, and a blank token answers
   every request with a plain 404: set each to a long random value
   (`php -r 'echo bin2hex(random_bytes(24));'`). Keep `mode => 'observe'`.
5. Prepend Sentinel to every request: `hub/public/.user.ini.example` (PHP-FPM), or
   `auto_prepend_file` in `php.ini`.
6. Run the sweep daily: `php hub/public/admin/security/sweep.php` from cron (or
   `…/sweep.php?key=<sweep_token>` from a web cron).
7. Open `/admin/security/?key=<dash_token>`, put your own addresses in `trusted_ips` (or press
   "trust this network"), watch a few days, then tune `score_weights`, `challenge_min_score` and
   friends, and only then consider `enforce`.

Optional pieces, each off until configured: Cloudflare edge push (`cf_*`), threat feeds and
AbuseIPDB reporting (`feeds`, `abuseipdb_*`), the challenge (`challenge`), geo rules (Geo page),
decoys (`decoys`, your own `hub/public/includes/sec/decoys.php`), multi-site (`multisite`, `hub_sign_seed`),
honey domains (`hub/honeypot/`).

## Devices

1. A Tailscale-compatible VPN with a self-hosted control server (REST API v1 for pre-auth keys
   and node tags). Put its URL in `vpn_control_url` and an API key in a file outside the web root
   (`vpn_api_key_file`), readable only by PHP.
2. On one machine on the VPN: AdGuard Home + `guard/` (see `guard/README.md`).
3. Windows: `cd agents/windows && bash build.sh` (Go 1.24+), set your gateway in
   `go/internal/paths/paths.go` (`DefaultGateway`, `SentinelURL`) and
   `go/cmd/pwsentinel-tray/window.go` (`adminBase`) first, or pass `-gateway` at install. Then
   `pwsentinel.exe install` from an elevated prompt on a machine on the VPN.
4. Linux: `sh agents/linux/install.sh` as root (gateway URL via `PW_SENTINEL_GATEWAY`).
5. iOS: `agents/ios/README.md` (XcodeGen; the workflow in `.github/workflows/ios.yml` builds it).
6. Invites (`pwi_…`) on the Devices page give a new person a join page with one-liners for
   Windows and Linux that join the VPN and install the agent.

## Tests

```sh
php tests/smoke.php                                    # hub: signatures, scoring, CIDR, decoy example
cd agents/windows/go && go vet ./... && go test ./...  # Windows agent
```

## Known limits

- **A dead database looks like a quiet day.** When the hub cannot reach MariaDB, the dashboard
  pages show zeros and empty lists with no warning, and `seclog.php` stops logging silently (by
  design: it never breaks a page). The daily sweep does notice: it exits 1 on the CLI and answers
  503 over HTTP, so watch your cron mail or web-cron status.
- **The quickstart's database has no health check.** `docker compose up -d` starts the hub as soon
  as the MariaDB container starts, not when it is ready; the first requests after a fresh start
  (while MariaDB loads the schema) are not logged. Wait a few seconds, or reload.
- **`scripts/fetch-vendor.sh` does not verify what it downloads.** It pins versions on unpkg but
  checks no hash. Compare the files against hashes you trust, or vendor them yourself.

## Not in this repository

- The Android app the hub's device endpoints were first built for (`hub/public/admin/security/hub/device.php` keeps its
  protocol, update channel and join flow).
- The local-LLM analyst that writes daily briefs and block recommendations (the dashboard shows
  them when something fills `sec_ai_brief` / `sec_ai_action`), and its ingest endpoints.
- A public showcase page and visitor-facing pages built on the same data.
- Live decoy paths, bait content, thresholds and block lists: the values here are examples.

## Layout

```
hub/public/admin/security/   dashboard pages + hub/ endpoints (device, endpoint, guard, ingest, policy, install, agent)
hub/public/includes/sec/     the library: lib, seclog, hub, devices, trust, challenge, feeds, geo, …
hub/public/projects/blocklist/  the signed public feed (feed.txt / .json / .sig / .pub)
hub/schema/schema.sql        the whole database
hub/honeypot/                an example honey-domain page
agents/windows|linux|ios     device agents
guard/                       PW Guard bridge, agent gateway, AdGuard Home example config
vpn/                         example VPN access policy for the trust tiers
docker/, docker-compose.yml  local quickstart
docs/                        site agent guide, decoy rewrite example
```
