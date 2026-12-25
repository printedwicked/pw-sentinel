# PW Sentinel agent for Linux

Servers, OpenWrt routers, any Linux box on the VPN.
The sibling of `agents/windows`: same gateway, same Devices card.

```
box  ── pw-sentinel-agent.sh (root, every 5 min; reports every 15 min by default)
  │      HTTP over the VPN only → sentinel-gw:8787
  ▼
the server  sentinel-agent-gw.py  (identifies the node from its WireGuard address - no key on the box)
  ▼
Sentinel  hub/endpoint.php → Devices page card (posture, network, packages)
```

Plain POSIX sh, so it runs on Ubuntu's dash and OpenWrt's busybox. Needs `curl` or `wget`,
`gzip`, `sha256sum`, and `openssl` 3 (for signed updates, once they are on); uses `jq`,
`ss`/`netstat`, `tailscale`, `docker` when present. On OpenWrt: `opkg install openssl-util`.

## Install

As root, on a box already signed in to the VPN:

```sh
curl -fsS http://sentinel-gw:8787/agent/install.sh | sh     # wget -qO- … | sh on OpenWrt
sh install.sh                                              # or from this folder
sh install.sh --uninstall
```

systemd boxes get `pw-sentinel-agent.timer`; OpenWrt gets a root crontab line.
Test without sending anything: `pw-sentinel-agent --dry-run`. Log: `/var/lib/pw-sentinel/agent.log`.

The gateway serves these files from `/etc/pw-guard/agent/` (`pw-sentinel-agent.sh`,
`install-linux.sh`); copy them there from this folder (guard/README.md).

## What it reports

| posture key | meaning |
|---|---|
| firewall | ufw / firewalld / OpenWrt fw / an nftables-iptables drop policy is active |
| updates_pending, security_updates | apt (or dnf / opkg) upgrades waiting |
| last_update_d | days since the package database last changed |
| auto_upgrades | unattended-upgrades enabled |
| reboot_pending | `/var/run/reboot-required` |
| ssh_root, ssh_password | sshd's effective PermitRootLogin / PasswordAuthentication (dropbear on OpenWrt) |
| fail2ban, apparmor | running / enabled |
| admins, password_users | root + sudo/admin/wheel members; other accounts with a usable password |
| pw_dns | the box uses the VPN's DNS |
| listening | ports open to the network (not loopback, not the VPN), with the process |
| containers | running Docker containers |

Once a day: installed packages (dpkg / opkg / rpm / snap) and running Docker images.

## Policy

Monitor-only on Linux, except `auto_update` (newer agent from the gateway, signature-checked;
see below) and `report_s`. The agent never turns a firewall on or rewrites sshd by itself - on a
remote server that is how you lock yourself out. Sentinel flags it; you fix it.

## Update trust (signed builds)

The same rules as the Windows agent (its README,
*Update trust*), in `pw-sentinel-agent.sh` ("update trust" helpers) and, for the download it
makes, in `install.sh`:

1. the gateway host must be (or resolve only to) addresses inside `VPN_RANGES`
   (`100.64.0.0/10 fd7a:115c:a1e0::/48`), else no update and the log says why;
2. the sha256 from the hub reply must match (for `install.sh`: from `/agent/version?os=linux`);
3. with a key in `UPDATE_PUBKEY` and `pw-sentinel-agent.sh.sig` on the gateway, the signature
   must verify (`openssl pkeyutl -verify -rawin`, OpenSSL 3), whatever the flag says;
4. with no `.sig`, or no key yet, only `allow_unsigned_updates` on plus a matching sha256 lets
   the new script in.

**Flag `allow_unsigned_updates`** (default **off**): when on, accepts unsigned builds verified
only by the sha256 from the hub reply. Turn it on only for a fleet you build without a signing
key, and off again once every build ships a `.sig`.

The reply's sha256 is computed by the same gateway from the same files it serves: it catches a
broken download, not a hostile gateway. Until a key is compiled in **and** the flag is off,
auto-update trusts the gateway completely, and a gateway that answers 404 for the `.sig` can fall
back to the unsigned path. Only a verified signature with the flag off is an independent check.

| | default | override on one box |
|---|---|---|
| agent self-update | `ALLOW_UNSIGNED_UPDATES=off` in `pw-sentinel-agent.sh` | `echo on > /etc/pw-sentinel/allow_unsigned_updates` |
| `install.sh` download | `off` | `PW_SENTINEL_ALLOW_UNSIGNED_UPDATES=on` (also written to the file above) |
| VPN ranges | `VPN_RANGES` in both scripts | `/etc/pw-sentinel/vpn_ranges` / `PW_SENTINEL_VPN_RANGES="CIDR ..."` |

`UPDATE_PUBKEY` is the same line in both scripts, the one
`pw-sign keygen` prints (format: `agents/windows/go/internal/updsig`). With a
signing key in the env, `agents/windows/build.sh` writes the signed copy to
`go/dist/linux/pw-sentinel-agent.sh` + `.sig`; those two go to `/etc/pw-guard/agent/` together.
Sign the exact bytes that are deployed: a `.sig` from an older copy of the script makes every box
refuse the update (safe, but nothing updates until it is re-signed).

**HTTP vs HTTPS.** On the VPN the gateway speaks plain HTTP, but
only inside WireGuard, which encrypts it and authenticates both ends; the signature is what makes
a build trustworthy either way. A gateway reached without that tunnel belongs behind TLS (e.g. a
Caddy vhost): put an `https://` URL in `/etc/pw-sentinel/gateway` (or `PW_SENTINEL_GATEWAY` for
`install.sh`); curl and wget then check the certificate against the system store. Unlike the
Windows agent, whose dialer re-checks every connection, these scripts check the gateway's name
once and do not pin the address, and wget (no curl) follows redirects: on Linux only a verified
signature with the flag off guards against a DNS answer that changes in between.
The VPN-range check still applies to the address the name resolves to: set
`/etc/pw-sentinel/vpn_ranges` (or `PW_SENTINEL_VPN_RANGES` for `install.sh`) to cover it.
