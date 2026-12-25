# PW Guard and the agent gateway

Two small Python services (standard library only, plus PyNaCl for the feed signature) that run on
one machine on the VPN, next to an AdGuard Home instance:

| file | what |
|---|---|
| `pw-guard.py` | reads AdGuard Home's query log every minute and reports each VPN device's DNS lookups and refusals to the hub (`hub/device.php`, or `hub/guard.php` with the shared `guard_token`). Rules written on the Devices page come back and become per-client AdGuard rules; the hub's signed threat feed becomes rules that refuse any answer pointing at a listed address. |
| `sentinel-agent-gw.py` | the HTTP gateway the Windows and Linux agents report to. Bound to the VPN address only. It knows which device is talking from the WireGuard source address (the VPN already authenticated it), so no key lives on the machines. It forwards reports to `hub/endpoint.php` and serves agent builds for self-update. |
| `AdGuardHome.example.yaml` | AdGuard Home config: listens on the VPN address only, threat-intel blocklists on. |
| `bridge.example.json` | the shared config both services read (`/etc/pw-guard/bridge.json`, mode 0600). |
| `*.service` | systemd units. |

## Requirements

- A Tailscale-compatible VPN with a self-hosted control server that has a CLI or API able to
  list nodes as JSON (fields `id`, `name` / `given_name`, `ip_addresses`, `online`,
  `user.id`, `user.name`). Point `VPN_NODES_CMD` at that command, e.g. a `docker exec` into the
  control server's container. Trust tiers (`hub/public/includes/sec/trust.php`) also use the control
  server's REST API v1 (`/api/v1/node`, `/api/v1/preauthkey`) with an API key kept outside the web
  root (`vpn_api_key_file`).
- AdGuard Home on the same machine, Python 3.9+, `pip install pynacl`.

## Install

```sh
sudo install -d -m 0755 /opt/pw-guard && sudo install -d -m 0700 /etc/pw-guard /etc/pw-guard/agent
sudo cp pw-guard.py sentinel-agent-gw.py /opt/pw-guard/
sudo cp bridge.example.json /etc/pw-guard/bridge.json && sudo chmod 0600 /etc/pw-guard/bridge.json
sudoedit /etc/pw-guard/bridge.json            # AdGuard login, hub URLs, guard_token, feed key
sudo cp pw-guard.service sentinel-agent-gw.service /etc/systemd/system/
sudoedit /etc/systemd/system/pw-guard.service /etc/systemd/system/sentinel-agent-gw.service
sudo systemctl daemon-reload && sudo systemctl enable --now pw-guard sentinel-agent-gw
```

Both units ship a **placeholder** `VPN_NODES_CMD=vpn-control nodes list -o json`: no command
called `vpn-control` exists. Before you start them, replace it in both files with the command that
prints your control server's node list as JSON (see Requirements). Left as it is, neither service
can map a VPN address to a device.

Then point the VPN's global DNS server at the guard's VPN address, and allow the gateway port
(8787) only on the VPN interface (`ufw allow in on tailscale0 to any port 8787`).

### Agent files the gateway serves

Copy into `/etc/pw-guard/agent/`:

- `agents/windows/legacy/Install-PWSentinelAgent.ps1` (it installs the signed 2.x `pwsentinel.exe`; the 1.x
  `PWSentinelAgent.ps1` script is not part of this release)
- `agents/linux/pw-sentinel-agent.sh`, and `agents/linux/install.sh` as `install-linux.sh`
- the Windows builds from `agents/windows/build.sh`: `go/dist/win/<arch>/*` into `win/<arch>/`

### A phone without the app

```sh
echo "$DASH_KEY" | sudo python3 /opt/pw-guard/pw-guard.py enrol <vpn node name> "the phone"
sudo python3 /opt/pw-guard/pw-guard.py status
```

Or link the phone's node on the Devices page ("VPN node") when the hub can reach `hub/guard.php`
with the `guard_token`; then no per-phone key is needed.
