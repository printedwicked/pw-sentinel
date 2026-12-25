# PW Sentinel agent for Windows

PCs, laptops and tablets on the VPN report to Sentinel and keep a policy applied.
Since 2.0 the agent is **pwsentinel.exe** — a Windows service with a tray icon — built for
x64 and ARM64 (ARM64 tablets run the native ARM64 build).

```
PC  ── pwsentinel.exe  service "PW Sentinel Agent" (SYSTEM, delayed auto-start)
     │   every 15 min (policy report_s), or "Check in now" from the tray / CLI
     │   collect.ps1 (embedded) does the Windows-side checks and enforcement
     │   HTTP over the VPN only → sentinel-gw:8787
     ├── pwsentinel-tray.exe  per-user tray icon (HKLM Run) ⇄ service over \\.\pipe\PWSentinel
     ▼
the server  sentinel-agent-gw.py  (bound to the VPN address; identifies the node from the
     │                      WireGuard source address — no key on the PC)
     ▼
Sentinel  hub/endpoint.php → Devices page card (posture, network, apps, policy)
```

PW Guard (DNS filtering on the server) already covers every VPN device; the agent adds
posture/network/app inventory and enforcement, and makes the device's card appear.

## What the exe adds over the 1.x script

| | 1.x `PWSentinelAgent.ps1` | 2.x `pwsentinel.exe` |
|---|---|---|
| runs as | scheduled task every 5 min | Windows service, SCM restarts it if it dies |
| visible to the user | nothing | tray icon + a PW Sentinel window (this device + the fleet), Start-menu entry |
| local control | none | `pwsentinel status / report / log / dryrun` |
| off-VPN | silent | silent, retries every 5 min, keeps undelivered events for the next report |
| monitor mode | all items "off" | items evaluated as *would apply*, nothing changed, DoH policy reverted |
| self-update | replaces the script | replaces both exes (Ed25519-signed; sha256 only where allowed), restarts itself through the SCM |
| events | – | writes to the Application event log (source "PW Sentinel") |

The checks themselves are unchanged — `go/internal/agent/collect.ps1` is the 1.x collector
with state, scheduling and networking taken out — so the Devices page sees the same fields.

## Install

Elevated PowerShell on the machine, with the Tailscale app signed in to the VPN:

```powershell
iwr http://sentinel-gw:8787/agent/install.ps1 -UseBasicParsing | iex   # over the VPN
# or with the exes on hand (zip from build.sh, or go\dist\win\<arch>\):
.\pwsentinel.exe install
```

Machines still on the 1.x script migrate by themselves: script 1.1.0 (not included in this release;
new machines use `legacy/Install-PWSentinelAgent.ps1`, see guard/README.md) sees
the gateway advertise an exe for its CPU, downloads it, runs `pwsentinel install -quiet`
and retires its own scheduled task. `state.json` carries over, so the policy and the posture
baseline survive the switch (no spurious "x -> y" events).

Remove: `pwsentinel uninstall` (stops the service, removes the tray, undoes the browser
DNS policies). The device card stays on the Devices page until you forget it there.

## The window

**Start menu → PW Sentinel**, or the tray menu's *Open PW Sentinel*, opens a WebView2
window (`pwsentinel-tray.exe window`; the Edge runtime that ships with Windows 11, native
on ARM64). The sidebar has every Sentinel section:

- **This device** — the phone app's Guard tab, stacked: the *Protected · VPN* headline,
  then **Sentinel** (reporting state, device #, mode, next check-in), **VPN** (Tailscale
  state, node, control server, whether the hub is reachable and how, DNS through PW Guard,
  peers, exit node, *Reconnect / Disconnect*), **PW Guard** (on/off as the server sees the
  node, 24 h lookups / refused / feed hits), then posture findings, policy results, the
  agent log and *Check in now*.
- **Dashboard, Views (globe, heat maps), Sites (fleet), Devices
  (node · network), Intel, Gate, Honey, Geo** — the Sentinel admin pages themselves,
  loaded in the window with a section strip along the bottom to move between them.
  They open with the dashboard key (`?key=`), entered once via *Sentinel key…* and held by
  the service for the whole machine (`C:\ProgramData\PWSentinel\dash.bin`, DPAPI machine
  scope, SYSTEM + Administrators) — it survives agent updates and is the same for every
  account. `pwsentinel-tray key check|set VALUE|clear` manages it from a prompt. The pages'
  own state lives in the window's profile (`%LOCALAPPDATA%\PWSentinel\webview`).

The tray menu stacks the same three lines (Sentinel / VPN / PW Guard) under the
headline, with *Reconnect VPN* when Tailscale is down. `pwsentinel vpn up|down` does
the same from a prompt. The exes carry the shield icon, and the tray asks Windows 11 for
a visible taskbar spot instead of the overflow.

## Day to day

```
pwsentinel status           what the service is doing, findings, policy results
pwsentinel report           check in now and show the result
pwsentinel log -n 50        tail C:\ProgramData\PWSentinel\agent.log
pwsentinel dryrun [-apps]   run the collector, print the report, change and send nothing
```

Tray icon: green = reporting and clean, amber = posture findings, red = a "bad" finding
(firewall/AV/UAC/SMBv1), grey = can't report (VPN down, refused, service stopped), blue = checking in.
"Hide tray icon" only hides it; the service keeps running and the icon returns at sign-in.

## Policy (Devices page → the card → Policy)

| item | what the agent keeps true |
|---|---|
| pw_dns | Tailscale "Use Tailscale DNS" on → PW Guard filters every lookup |
| doh_off | Chrome / Edge / Brave / Firefox machine policy: browser secure DNS off |
| firewall | Windows Firewall on for Domain, Private, Public |
| defender_rt | Defender real-time protection on (skipped when another AV is active) |
| auto_update | newer agent build from the server, signature-checked (see *Update trust*) |
| report_s | check-in interval, 5–60 min |

Each is reported back as ok / applied / failed / off (monitor mode: `monitor: would apply`).
Site-wide defaults: config `endpoint_policy`; a card's override wins.

## Building and deploying

```
agents/windows/build.sh            # Go 1.24+, no cgo → go/dist/win/{amd64,arm64}/
```

produces `pwsentinel.exe`, `pwsentinel-tray.exe`, `version.json` and `SHA256SUMS` per arch
(`go/dist/` is not committed; the GitHub workflow builds the same on every push to the folder).
On the gateway machine, copy `go/dist/win/<arch>/*` into the gateway's agent directory
(`win/<arch>/`, see guard/README.md) and restart it:

```
sudo systemctl restart sentinel-agent-gw
```

The gateway then answers `/agent/version?os=windows&arch=arm64` with the build, serves
`/agent/win/<arch>/pwsentinel.exe`, and adds that build to every exe report's reply (the
self-update path). Bump `const Version` in `go/internal/agent/agent.go` for a release.

## Update trust (signed builds)

The gateway is plain HTTP inside the VPN, so
the build's integrity can't come from the connection or from a hash in the same reply. Before a
self-update (and in `legacy/Install-PWSentinelAgent.ps1` before an install) the agent:

1. refuses a gateway whose host is not (or does not resolve only to) addresses inside the VPN
   ranges, default `100.64.0.0/10` and `fd7a:115c:a1e0::/48`; the download's dialer checks
   every connection again;
2. checks the sha256 from the hub reply (the `X-Agent-Sha256` response header is no longer read);
3. with a public key compiled in and a `.sig` beside the build: the signature must verify, or
   the update is refused whatever the flag below says;
4. with no `.sig`, or no key compiled in yet: takes the build only when
   `allow_unsigned_updates` is on and the reply's sha256 matched.

**Flag `allow_unsigned_updates`** (default **off**): when on, accepts unsigned builds verified
only by the sha256 from the hub reply. Turn it on only for a fleet you build without a signing
key, and off again once every build ships a `.sig`. Where it lives:

The reply's sha256 is computed by the same gateway from the same files it serves: it catches a
broken download, not a hostile gateway. Until a key is compiled in **and** the flag is off,
auto-update trusts the gateway completely, and a gateway that answers 404 for the `.sig` can fall
back to the unsigned path. Only a verified signature with the flag off is an independent check.

| | default | override on one machine |
|---|---|---|
| service self-update | `DefaultAllowUnsignedUpdates` in `go/internal/agent/pubkey.go` | `C:\ProgramData\PWSentinel\config.json` `"allow_unsigned_updates": true`, or `pwsentinel install -allow-unsigned-updates on` |
| installer download | `-AllowUnsignedUpdates off` in `legacy/Install-PWSentinelAgent.ps1` | `-AllowUnsignedUpdates on` (also handed to `pwsentinel install`) |
| VPN ranges | `DefaultVPNRanges` in `pubkey.go` | `"vpn_ranges": ["100.64.0.0/10", ...]` / `-vpn-ranges "..."` / `-VpnRanges "..."` |

**Format** (one for every agent; details in `go/internal/updsig/updsig.go`): the public key is
one line of base64 (the raw 32-byte Ed25519 key); `<build>.sig` is one line of base64 of the
64-byte Ed25519 signature over the file's raw bytes. openssl 3 checks the same file
(`openssl pkeyutl -verify -pubin -inkey pub.pem -rawin ...`), which is what the Linux agent does.

**Keys and signing** (`go/cmd/pw-sign`, run on the build machine; the private key never goes
into git or onto the server; `.gitignore` here keeps `*.key` / `pw-agent-signing*` out):

```
cd agents/windows/go
go run ./cmd/pw-sign keygen ~/keys/pw-agent-signing.key     # prints the public key to paste
PW_AGENT_SIGNING_KEY_FILE=~/keys/pw-agent-signing.key ../build.sh   # every exe gets a .sig
go run ./cmd/pw-sign verify <public key> dist/win/amd64/pwsentinel.exe
```

The public key goes into `UpdatePublicKey` in `go/internal/agent/pubkey.go` (or
`-ldflags "-X github.com/printedwicked/pw-sentinel/agents/windows/go/internal/agent.UpdatePublicKey=<key>"`),
`$UpdatePublicKey` in `legacy/Install-PWSentinelAgent.ps1`, and `UPDATE_PUBKEY` in both Linux scripts.
It ships empty: generate your own key (`pw-sign keygen`) before you roll out builds. Without a key
`build.sh` prints `unsigned build`, and agents refuse those unless `allow_unsigned_updates` is on.

**One machine first.** `/etc/pw-guard/agent/canary/` on the server is a full copy of `agent/` with
the next build, served only to the node names in its `nodes.json` (`["the analyst PC"]`). When that
machine has taken the build and still updates, copy it into `agent/win/<arch>/` for everyone
(guard/README.md) and remove `canary/`.

The installer verifies Ed25519 itself (a small RFC 8032 verifier compiled with Add-Type on
first use, since Windows PowerShell 5.1 has none); it only runs once `$UpdatePublicKey` is set.
An `iwr ... | iex` install still trusts the installer script it was handed: for a first install
from somewhere you do not trust, take the installer from the repo instead.

**HTTP vs HTTPS.** On the VPN the gateway speaks plain HTTP, but only inside WireGuard: the
tunnel encrypts it and authenticates both ends by their node keys, and the gateway is bound to
the VPN address. The signature is what makes a build trustworthy either way. If you run the
gateway somewhere without that tunnel, put it behind TLS (e.g. a Caddy vhost) and give the
agents an `https://` gateway URL (`-gateway https://...`, `/etc/pw-sentinel/gateway`); the
agents use the system's certificate store, and the VPN-range check still applies to the
address the name resolves to (set `vpn_ranges` to match your network).

The exes are not code-signed: the first run of a freshly downloaded copy may show a
SmartScreen prompt. The install path (`iwr | iex`, or the script's own migration) never
double-clicks anything, so it does not hit that prompt.

## Files

- `C:\Program Files\PW Sentinel\` — `pwsentinel.exe`, `pwsentinel-tray.exe`
- `C:\ProgramData\PWSentinel\` (SYSTEM + Administrators) — `state.json`, `agent.log`, `collect.ps1`, `config.json` (custom gateway, `allow_unsigned_updates`, `vpn_ranges`)
- `C:\ProgramData\PWSentinel\public\status.json` (Users may read) — what the tray shows while the service restarts

## Limits

- An administrator on the machine can stop the service or leave the VPN. Sentinel then
  sees the card go silent — the defence is noticing, not locking.
- Internet traffic is filtered at DNS (PW Guard). Blocking by address needs the server as the
  exit node.
- `auto_update` means the server can change what runs as SYSTEM on enrolled machines. Once
  builds are signed and `allow_unsigned_updates` is off, that takes the signing key, not just
  the server; until then, turn it off per device if that matters more than convenience.
