# PW Sentinel agent

The piece of Sentinel that goes on **someone else's server**. It is deliberately
dumb: it collects request facts, ships them to the hub, pulls a signed list of
IPs back, and (only if told to by both sides) refuses those IPs. All detection,
scoring, the analyst and the dashboards stay on the hub and are never shipped.

Three ways in, all ending in the same observe-mode install: a one-command
install minted on the hub, a one-command **self-enrol** from the other box,
or a single downloadable **connector** file. Pick by what the other box has.

The agent files live in `hub/public/includes/sec/agent/` (denied to the web; the
hub serves them to enrolled agents through `hub/agent.php`):

- `sentinel-agent.php` — the prepend agent, one file, PHP 7.2+
- `shipper.php` — log-shipper mode for IIS / nginx / Apache hosts that are not PHP
- `sentinel-agent.config.sample.php` — documented config

Read `sentinel-agent.php` before you install it anywhere — it is one file, and
the whole trust model is in its header comment.

## Install: one command

On the hub, Sites → **+ add a site**. The dialog gives you a command like

```
curl -fsSL "https://sentinel.example.com/admin/security/hub/install.php?t=enr_…" | bash -s -- /path/to/docroot
```

Run it on the other server, as the user that owns the site, with the site's
document root as the argument. It:

1. fetches `sentinel-agent.php` + `shipper.php` from the hub and checks their sha256
2. writes `sentinel-agent.config.php` (observe mode) with the site's key and the hub's public key — the key is minted inside this one response and never shown anywhere
3. appends `auto_prepend_file = …` to `<docroot>/.user.ini` (or tells you the `php.ini` / `.htaccess` line if a prepend is already set)
4. checks the box can reach the hub, and reports PHP version / docroot / mode back so the site's card fills in

The command is single-use and expires after 24 h. Running it again later
("install command" on the site's page) mints a **new** key, so use that for a
move or a fresh box, not for a look.

Options after the docroot:

| flag | what |
|---|---|
| `--dir=/opt/sentinel-agent` | install dir (default `~/sentinel-agent/<slug>`; keep it outside the web root) |
| `--log=/var/log/nginx/access.log` | **shipper mode**: tail this log instead of hooking PHP (IIS W3C logs are auto-detected by path) |
| `--mode=shipper` | shipper mode without a log yet |

Env `SENTINEL_DIR` does the same as `--dir`.

## Install: from the other box, no click on the hub

Sites → **self-enrol** → generate a **fleet secret** (`pwe_…`, shown once;
24 h / 7 d / 30 d / no expiry). Then on any new server:

```
curl -fsSL -H "X-Sentinel-Enrol: pwe_…" "https://sentinel.example.com/admin/security/hub/install.php?name=agency" | bash -s -- /path/to/docroot
```

The box creates its own site row (`name=` becomes the name and slug; add
`&host=www.example.com`), gets a key minted and runs the same installer. The
secret can do exactly that and nothing else: it reads nothing, blocks
nothing, cannot touch an existing site, and self-enrols are capped at 20 an
hour. It is kept hashed in `sec_settings` (`hub_enrol`); revoke or rotate it
on the Sites page when the onboarding round is over.

## Install: one downloadable file (Windows / IIS too)

Every install dialog has **download connector**, and each site's page has a
**connector** button. It gives you `sentinel-connect-<slug>.php`: one PHP
file with the site's key, the hub's public key, the agent and the shipper
baked in (sha256-checked when it runs). Copy it to the box and

```
php sentinel-connect-<slug>.php /path/to/docroot            # PHP site
php sentinel-connect-<slug>.php --log=C:\inetpub\logs\LogFiles\W3SVC1\u_ex.log   # not PHP: shipper
```

No curl, no bash — anywhere PHP 7.2+ runs. It does the same four steps as the
bash installer and then offers to delete itself, because **the file is the
key**: keep it like one until then, and if it leaks, revoke or rotate the
site on the hub. Served over the web it answers 404 and does nothing.

Downloading a connector mints a **new** key for that site (same as a new
install command), so an agent already running there stops reporting until it
is reinstalled with this file. The self-enrol secret can fetch one too:
append `&fmt=connector` and `-o sentinel-connect.php` instead of piping to
bash — the Sites dialog shows that variant ready to copy.

PHP re-reads `.user.ini` every 5 minutes (`user_ini.cache_ttl`), so a busy
folder can take that long to start reporting. Static pages never run PHP, so
on a mostly-static site the agent only sees the PHP paths (forms, APIs, 404
handlers) — which is where anything hostile goes anyway.

## Shipper mode (non-PHP hosts)

The installer writes `run-shipper.sh` beside the agent. Run it as a service, or
every minute from cron with `--once`. It tails the log from where it left off,
survives rotation, ships batches, pulls the policy, and writes deny includes
beside the spool:

- nginx: `include <dir>/spool/deny.nginx.conf;` inside `server {}`, reload when it changes
- Apache: `Include <dir>/spool/deny.apache.conf`, graceful reload
- IIS: feed `<dir>/spool/deny.ips.txt` to IP Address and Domain Restrictions

The deny files are **empty** unless both sides are in enforce.

## What leaves the server

One JSON line per request: timestamp, client IP, method, host, path, query
string, referer, user-agent, status, duration, and a 12-hex hash of the UA +
Accept headers. Nothing from the request body, no cookies, no session ids.
Outbound HTTPS to one host; no inbound connections.

Privacy knobs in the config: `strip_query` (query strings never leave),
`anon_ip` (addresses leave as a salted hash; blocking then impossible),
`skip_prefix` (paths never reported).

## What the hub can make the agent do

Exactly one thing: refuse a list of IP addresses. The policy is Ed25519-signed
by the hub (public key in the config); unsigned, mis-signed or stale policies
are ignored. Private ranges and `trusted_ips` are never refused; the list is
capped at `max_blocks`; enforce needs `mode => 'enforce'` here **and** the hub's
per-site switch. There is no code path for the hub to send code, commands or
configuration — a reinstall is the only way new agent code reaches the box,
and that needs a fresh install command from the Sites page.

Where the agent code itself comes from: the installer fetches these files from the hub over HTTPS
with the site's key, and the `X-Sentinel-Agent-Sha256` it checks is a transfer
check on that same TLS response, not a signature: the hub's certificate is the
trust. This is a different path from the device agents (Windows
`pwsentinel.exe`, Linux `pw-sentinel-agent.sh`), which self-update over the PW
VPN from `sentinel-agent-gw.py` and check an Ed25519 `.sig` (unsigned builds only
while their flag `allow_unsigned_updates` is on; see *Update trust*
in `agents/windows/README.md`).

If the hub disappears: the agent keeps spooling (bounded), stops enforcing once
the cached policy ages out, and the site runs exactly as it did before.

## By hand

The Sites dialog also has "install by hand": the raw key and a filled config.
Copy the three agent files from `hub/public/includes/sec/agent/`, drop the config
beside them, add the `auto_prepend_file` line yourself.
