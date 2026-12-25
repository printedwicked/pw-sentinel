#!/bin/sh
# PW Sentinel agent for Linux - servers (the server), routers (OpenWrt), any box on the VPN.
#
# The Linux sibling of PWSentinelAgent.ps1. Runs as root every 5 minutes (systemd timer, or
# cron on OpenWrt) and reports when its check-in interval is due (15 min by default):
#
#   1. collects posture (firewall, pending/security updates, reboot pending, unattended
#      upgrades, sshd root/password login, fail2ban, AppArmor, sudo admins, open ports,
#      containers; on Proxmox VE the PVE version, running VMs/CTs, repo state), network
#      (addresses, VPN state) and once a day the package inventory
#      (dpkg / opkg / rpm, plus the images of running Docker containers);
#   2. reports over the VPN ONLY, to the agent gateway on the server's VPN address. The
#      WireGuard key identifies the box, so there is no Sentinel key here;
#   3. takes a newer agent from the gateway when the policy allows (signature-checked; sha256 only where allow_unsigned_updates is on).
#
# Policy is monitor-only on Linux except auto_update: the agent never switches a firewall on
# or changes sshd by itself - on a server that is how you lock yourself out. Sentinel flags it.
#
# Needs: sh, curl or wget, gzip, sha256sum; openssl 3 for signed updates. Optional: jq, ss/netstat, tailscale, docker.
# Files: /usr/local/sbin/pw-sentinel-agent (this; /usr/sbin on OpenWrt), /var/lib/pw-sentinel/
#        (state, agent.log - root only), /etc/pw-sentinel/{gateway,allow_unsigned_updates,vpn_ranges} (overrides).
#
# Usage: pw-sentinel-agent [--dry-run] [--force]
#   --dry-run  collect and print the report, send nothing, change nothing
#   --force    report now even if the interval isn't due

AGENT_VERSION='1.2.1'
GATEWAY='http://sentinel-gw:8787'
# signed self-updates.
# UPDATE_PUBKEY: base64 of the 32-byte Ed25519 public key agent builds are signed with (format:
# agents/windows/go/internal/updsig). Your fleet key goes here, the same text as
# internal/agent/pubkey.go and the Linux installer; this release ships it blank.
UPDATE_PUBKEY=''
# allow_unsigned_updates (on|off, override in /etc/pw-sentinel/allow_unsigned_updates).
# Off by default: an unsigned build is refused. On accepts a build verified only by the sha256
# from the hub reply (only for a fleet built without a signing key). A .sig that is there is always
# checked (with a key in UPDATE_PUBKEY), and a bad one is refused whatever this says.
ALLOW_UNSIGNED_UPDATES=off
# the gateway host must resolve inside these before any update is fetched (the VPN control server/Tailscale
# ranges; override in /etc/pw-sentinel/vpn_ranges, space-separated CIDRs)
VPN_RANGES='100.64.0.0/10 fd7a:115c:a1e0::/48'
DIR=/var/lib/pw-sentinel
LOG="$DIR/agent.log"
PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:$PATH
LC_ALL=C
export PATH LC_ALL

DRY=0; FORCE=0
for a in "$@"; do case "$a" in
  --dry-run|-n) DRY=1 ;;
  --force|-f) FORCE=1 ;;
  --version) echo "$AGENT_VERSION"; exit 0 ;;
  *) sed -n '2,24p' "$0"; exit 2 ;;
esac; done

[ "$(id -u)" = 0 ] || { echo 'run as root' >&2; exit 1; }
umask 077
mkdir -p "$DIR" /etc/pw-sentinel
[ -s /etc/pw-sentinel/gateway ] && GATEWAY="$(head -1 /etc/pw-sentinel/gateway)"
[ -s /etc/pw-sentinel/allow_unsigned_updates ] && ALLOW_UNSIGNED_UPDATES="$(head -1 /etc/pw-sentinel/allow_unsigned_updates)"
[ -s /etc/pw-sentinel/vpn_ranges ] && VPN_RANGES="$(head -1 /etc/pw-sentinel/vpn_ranges)"
have() { command -v "$1" >/dev/null 2>&1; }
now() { date +%s; }

log() {
  if [ -f "$LOG" ] && [ "$(wc -c <"$LOG")" -gt 1048576 ]; then mv -f "$LOG" "$LOG.1"; fi
  echo "$(date '+%Y-%m-%d %H:%M:%S') $*" >>"$LOG"
  [ "$DRY" = 1 ] && echo "$*" >&2
  return 0
}

# one run at a time; a lock older than 30 min is left over from a killed run
LOCK="$DIR/.lock"
if ! mkdir "$LOCK" 2>/dev/null; then
  if [ -n "$(find "$LOCK" -maxdepth 0 -mmin +30 2>/dev/null)" ]; then
    rmdir "$LOCK" 2>/dev/null; mkdir "$LOCK" 2>/dev/null || exit 0
  else exit 0; fi
fi
TMP="$DIR/.run.$$"; mkdir -p "$TMP"
trap 'rm -rf "$TMP"; rmdir "$LOCK" 2>/dev/null' EXIT
trap 'exit 1' INT TERM HUP

st_get() { if [ -f "$DIR/$1" ]; then head -1 "$DIR/$1"; else echo "$2"; fi; }
st_set() { echo "$2" >"$DIR/$1.tmp" && mv -f "$DIR/$1.tmp" "$DIR/$1"; }

# ------------------------------------------------------------------ JSON helpers

js() {   # one JSON string
  printf '"%s"' "$(printf '%s' "$1" | tr '\t\r\n' '   ' | tr -d '\000-\037' | sed -e 's/\\/\\\\/g' -e 's/"/\\"/g')"
}
jb() { if [ "$1" = 1 ] || [ "$1" = true ]; then printf true; else printf false; fi; }
jn() { case "$1" in ''|*[!0-9]*) printf null ;; *) printf '%s' "$1" ;; esac; }
jarr() {   # stdin lines -> JSON array of strings
  _f=1; printf '['
  while IFS= read -r _l; do
    [ -n "$_l" ] || continue
    [ $_f = 1 ] || printf ','; _f=0; js "$_l"
  done
  printf ']'
}
# posture is kept as "key<TAB>json value" lines, so each run can be diffed against the last
P="$TMP/posture"; : >"$P"
TAB="$(printf '\t')"
pset() { printf '%s\t%s\n' "$1" "$2" >>"$P"; }
jget() {   # jget FILE key [subkey] -> scalar (jq when present; sed fallback is flat-key only)
  if have jq; then   # not "// empty": that would also swallow a real false
    jq -r --arg a "$2" --arg b "$3" 'if $b == "" then .[$a] else (.[$a] // {})[$b] end | if . == null then empty else . end' "$1" 2>/dev/null
    return
  fi
  _k="${3:-$2}"
  sed -n "s/.*\"$_k\"[[:space:]]*:[[:space:]]*\"\{0,1\}\([^\",}]*\).*/\1/p" "$1" | head -1
}
vgt() {   # vgt A B -> success when version A > B
  awk -v a="$1" -v b="$2" 'BEGIN{n=split(a,x,".");m=split(b,y,".");if(m>n)n=m;
    for(i=1;i<=n;i++){if((x[i]+0)>(y[i]+0))exit 0;if((x[i]+0)<(y[i]+0))exit 1};exit 1}'
}

# ------------------------------------------------------------------ update trust
# The same rules as the Windows agent (trust.go):
#   - the gateway host is (or resolves only to) addresses inside VPN_RANGES, else no update;
#   - the sha256 from the hub reply must match;
#   - a key in UPDATE_PUBKEY and a .sig on the gateway: the signature must verify (openssl 3);
#   - no .sig, or no key yet: only ALLOW_UNSIGNED_UPDATES=on plus a matching sha256 lets it in.
# The Linux installer carries a copy of these helpers: keep the two in step.

fetch() {   # fetch URL FILE (fails on an HTTP error)
  if have curl; then curl -fsS -m 60 -o "$2" "$1"; else wget -q -T 60 -O "$2" "$1"; fi
}
in_ranges() {   # in_ranges IP "CIDR CIDR ..." -> success when IP (v4 or v6) is inside one of them
  awk -v ip="$1" -v ranges="$2" '
    function bin(n, w,   s, i) { s = ""; for (i = 0; i < w; i++) { s = (n % 2) s; n = int(n / 2) }; return s }
    function hexn(h,   i, n) { n = 0; for (i = 1; i <= length(h); i++) n = n * 16 + index("0123456789abcdef", substr(h, i, 1)) - 1; return n }
    function grp(g) { return g ~ /^[0-9a-f][0-9a-f]?[0-9a-f]?[0-9a-f]?$/ }
    function bits4(a,   p, i, s) {   # dotted quad -> 32 "0"/"1" characters, or "" when it is not one
      if (split(a, p, ".") != 4) return ""
      s = ""
      for (i = 1; i <= 4; i++) { if (p[i] !~ /^[0-9]+$/ || p[i] + 0 > 255) return ""; s = s bin(p[i] + 0, 8) }
      return s
    }
    function bits6(a,   at, l, r, nl, nr, L, R, i, s, miss) {   # IPv6 (with :: shorthand) -> 128 characters
      a = tolower(a); sub(/%.*/, "", a)
      if (a !~ /^[0-9a-f:]+$/) return ""
      at = index(a, "::"); l = a; r = ""
      if (at) { l = substr(a, 1, at - 1); r = substr(a, at + 2); if (index(r, "::")) return "" }
      nl = (l == "") ? 0 : split(l, L, ":"); nr = (r == "") ? 0 : split(r, R, ":")
      miss = 8 - nl - nr
      if (at && miss < 1) return ""
      if (!at && miss != 0) return ""
      s = ""
      for (i = 1; i <= nl; i++) { if (!grp(L[i])) return ""; s = s bin(hexn(L[i]), 16) }
      for (i = 1; i <= miss; i++) s = s bin(0, 16)
      for (i = 1; i <= nr; i++) { if (!grp(R[i])) return ""; s = s bin(hexn(R[i]), 16) }
      return s
    }
    function bits(a) { return index(a, ":") ? bits6(a) : bits4(a) }
    BEGIN {
      ib = bits(ip); if (ib == "") exit 1
      n = split(ranges, rs, /[ \t,]+/)
      for (k = 1; k <= n; k++) {
        if (split(rs[k], c, "/") != 2 || c[2] !~ /^[0-9]+$/) continue
        nb = bits(c[1]); if (nb == "" || length(nb) != length(ib) || c[2] + 0 > length(nb)) continue
        if (substr(ib, 1, c[2] + 0) == substr(nb, 1, c[2] + 0)) exit 0
      }
      exit 1
    }'
}
gw_host() {   # gw_host URL -> its host (an IPv6 literal without the brackets)
  _u="$(printf '%s\n' "$1" | sed -e 's|^[A-Za-z][A-Za-z0-9+.-]*://||' -e 's|[/?#].*||' -e 's|^.*@||')"
  case "$_u" in
    \[*) printf '%s\n' "$_u" | sed 's|^\[\([^]]*\)\].*|\1|' ;;
    *) printf '%s\n' "$_u" | sed 's|:[0-9]*$||' ;;
  esac
}
resolve_host() {   # resolve_host NAME -> its addresses, one per line (getent, OpenWrt resolveip, or nslookup)
  if have getent; then getent ahosts "$1" 2>/dev/null | awk '{print $1}'
  elif have resolveip; then resolveip "$1" 2>/dev/null
  elif have nslookup; then nslookup "$1" 2>/dev/null | awk '/^Name:/ {n = 1; next} n && /^Address/ {sub(/^Address[^:]*:[ \t]*/, ""); sub(/[ \t].*/, ""); print}'
  fi | sort -u
}
gateway_in_vpn() {   # gateway_in_vpn URL -> success when its host is inside VPN_RANGES; else prints why
  _h="$(gw_host "$1")"
  [ -n "$_h" ] || { echo "gateway $1 has no host"; return 1; }
  if in_ranges "$_h" '0.0.0.0/0 ::/0'; then _as="$_h"; else _as="$(resolve_host "$_h")"; fi   # IP literal, or a name
  [ -n "$_as" ] || { echo "gateway host $_h does not resolve"; return 1; }
  for _a in $_as; do
    in_ranges "$_a" "$VPN_RANGES" || { echo "gateway host $_h is $_a, outside the VPN ranges ($VPN_RANGES)"; return 1; }
  done
  return 0
}
script_version() {   # script_version FILE -> the AGENT_VERSION the script says it is ("" when none)
  sed -n "s/^AGENT_VERSION='\([0-9][0-9.]*\)'.*/\1/p" "$1" | head -1
}

verify_sig() {   # verify_sig FILE SIGFILE -> success when SIGFILE is FILE's signature under UPDATE_PUBKEY
  have openssl || return 1
  printf '%s\n' '-----BEGIN PUBLIC KEY-----' "MCowBQYDK2VwAyEA$UPDATE_PUBKEY" '-----END PUBLIC KEY-----' >"$TMP/upd.pem"
  tr -d ' \r\n' <"$2" | openssl base64 -d -A >"$TMP/upd.sig" 2>/dev/null || return 1
  [ "$(wc -c <"$TMP/upd.sig" | tr -d ' ')" = 64 ] || return 1
  openssl pkeyutl -verify -pubin -inkey "$TMP/upd.pem" -rawin -in "$1" -sigfile "$TMP/upd.sig" >/dev/null 2>&1
}
check_build() {   # check_build FILE WANT_SHA256 SIGFILE -> success (prints how) or failure (prints why)
  _got="$(sha256sum "$1" 2>/dev/null | cut -d' ' -f1)"
  _want="$(printf '%s' "$2" | tr 'A-F' 'a-f')"
  if [ -n "$_want" ] && [ "$_got" != "$_want" ]; then echo 'sha256 mismatch'; return 1; fi
  if [ -n "$UPDATE_PUBKEY" ] && [ -s "$3" ]; then
    if verify_sig "$1" "$3"; then echo signed; return 0; fi
    echo 'signature does not verify (or no openssl 3 here)'; return 1
  fi
  case "$ALLOW_UNSIGNED_UPDATES" in
    on|1|true|yes) ;;
    *) echo 'unsigned build refused (allow_unsigned_updates is off)'; return 1 ;;
  esac
  [ -n "$_want" ] || { echo 'unsigned build refused: no sha256 in the hub reply'; return 1; }
  echo 'unsigned (allow_unsigned_updates on, sha256 from the hub reply)'
}

# ------------------------------------------------------------------ VPN

VPN_UP=0; VPN_IP=''; VPN_CONTROL=''; VPN_DNS=''
if have tailscale; then
  _s="$(tailscale status --json 2>/dev/null)"
  case "$_s" in *'"BackendState"'*'"Running"'*) VPN_UP=1 ;; esac
  VPN_IP="$(tailscale ip -4 2>/dev/null | head -1)"
  _p="$(tailscale debug prefs 2>/dev/null)"
  VPN_CONTROL="$(printf '%s' "$_p" | sed -n 's/.*"ControlURL"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' | head -1)"
  case "$_p" in *'"CorpDNS"'*true*) VPN_DNS=1 ;; *'"CorpDNS"'*) VPN_DNS=0 ;; esac
fi

# ------------------------------------------------------------------ policy (cached from the last check-in)

POL="$DIR/policy.json"
REPORT_S="$(jget "$POL" report_s 2>/dev/null)"; [ -n "$REPORT_S" ] || REPORT_S=900
AUTO_UPDATE="$(jget "$POL" auto_update 2>/dev/null)"; [ -n "$AUTO_UPDATE" ] || AUTO_UPDATE=true
case "$REPORT_S" in ''|*[!0-9]*) REPORT_S=900 ;; esac

LAST="$(st_get last_report 0)"
if [ "$DRY" = 0 ] && [ "$FORCE" = 0 ] && [ $(( $(now) - LAST )) -lt $(( REPORT_S - 60 )) ]; then exit 0; fi

# ------------------------------------------------------------------ device

OSN=''; [ -r /etc/os-release ] && OSN="$(. /etc/os-release; echo "${PRETTY_NAME:-$NAME $VERSION}")"
[ -z "$OSN" ] && [ -r /etc/openwrt_release ] && OSN="$(. /etc/openwrt_release; echo "$DISTRIB_DESCRIPTION")"
OS_VER="$OSN (kernel $(uname -r))"
# Proxmox VE: say so (the host is plain Debian underneath)
PVE=''; have pveversion && PVE="$(pveversion 2>/dev/null | sed -n 's#^pve-manager/\([0-9.]*\).*#\1#p')"
[ -n "$PVE" ] && OS_VER="Proxmox VE $PVE on $OS_VER"
MODEL=''
if [ -r /sys/class/dmi/id/product_name ]; then
  MODEL="$(cat /sys/class/dmi/id/sys_vendor 2>/dev/null) $(cat /sys/class/dmi/id/product_name 2>/dev/null)"
elif [ -r /tmp/sysinfo/model ]; then MODEL="$(cat /tmp/sysinfo/model)"
elif [ -r /proc/device-tree/model ]; then MODEL="$(tr -d '\000' </proc/device-tree/model)"; fi
MODEL="$(echo "$MODEL" | tr -s ' ' | sed 's/^ //;s/ $//')"
VIRT=''; have systemd-detect-virt && VIRT="$(systemd-detect-virt 2>/dev/null)"
[ "$VIRT" = none ] && VIRT=''
[ -n "$VIRT" ] && MODEL="${MODEL:-virtual machine} ($VIRT)"
HOST="$(hostname 2>/dev/null || cat /proc/sys/kernel/hostname)"
UPTIME="$(cut -d. -f1 /proc/uptime 2>/dev/null)"
DEVICE="{\"hostname\":$(js "$HOST"),\"platform\":\"linux\",\"model\":$(js "$MODEL"),\"os_ver\":$(js "$OS_VER"),\"arch\":$(js "$(uname -m)"),\"uptime_s\":$(jn "$UPTIME")}"

# ------------------------------------------------------------------ posture

# firewall: ufw, then firewalld, then OpenWrt fw3/fw4, then a raw nftables/iptables ruleset
FW=''
if have ufw; then
  case "$(ufw status 2>/dev/null | head -1)" in *inactive*) FW=0 ;; *active*) FW=1 ;; esac
fi
if [ -z "$FW" ] && have firewall-cmd; then [ "$(firewall-cmd --state 2>/dev/null)" = running ] && FW=1 || FW=0; fi
if [ -z "$FW" ] && [ -x /etc/init.d/firewall ] && [ -r /etc/openwrt_release ]; then /etc/init.d/firewall enabled && FW=1 || FW=0; fi
if [ -z "$FW" ] && have nft; then nft list ruleset 2>/dev/null | grep -Eq 'policy (drop|reject)|(drop|reject)$' && FW=1 || FW=0; fi
if [ -z "$FW" ] && have iptables; then iptables -S INPUT 2>/dev/null | grep -Eq '^-P INPUT (DROP|REJECT)|-j (DROP|REJECT)' && FW=1 || FW=0; fi
[ -n "$FW" ] && pset firewall "$(jb "$FW")"

# updates: the pending count is cheap with apt (no refresh - unattended-upgrades keeps the lists)
if have apt-get; then
  apt-get -s -o Debug::NoLocking=1 dist-upgrade 2>/dev/null | grep '^Inst ' >"$TMP/upg"
  pset updates_pending "$(wc -l <"$TMP/upg" | tr -d ' ')"
  pset security_updates "$(grep -c -- '-security' "$TMP/upg")"
  [ -f /var/lib/dpkg/status ] && pset last_update_d $(( ($(now) - $(date -r /var/lib/dpkg/status +%s)) / 86400 ))
  _u="$(apt-config dump 2>/dev/null | sed -n 's/^APT::Periodic::Unattended-Upgrade "\(.*\)";/\1/p' | tail -1)"
  [ -n "$_u" ] && pset auto_upgrades "$( [ "$_u" != 0 ] && have unattended-upgrade && echo true || echo false)"
elif have dnf; then
  pset updates_pending "$(dnf -q check-update 2>/dev/null | grep -c '^[[:alnum:]]')"
elif have opkg && [ -n "$(ls /var/opkg-lists 2>/dev/null)" ]; then
  pset updates_pending "$(opkg list-upgradable 2>/dev/null | wc -l | tr -d ' ')"
fi
pset reboot_pending "$(jb "$( [ -f /var/run/reboot-required ] && echo 1)")"

# sshd: root login and password login, as sshd itself resolves them
SSHD="$(command -v sshd || ls /usr/sbin/sshd 2>/dev/null)"
if [ -n "$SSHD" ]; then
  "$SSHD" -T 2>/dev/null >"$TMP/sshd"
  _r="$(sed -n 's/^permitrootlogin //p' "$TMP/sshd")"
  [ -n "$_r" ] && pset ssh_root "$(js "$_r")"
  _pa="$(sed -n 's/^passwordauthentication //p' "$TMP/sshd")"
  [ -n "$_pa" ] && pset ssh_password "$(jb "$( [ "$_pa" = yes ] && echo 1)")"
elif [ -r /etc/config/dropbear ]; then   # OpenWrt
  grep -q "PasswordAuth.*'off'" /etc/config/dropbear && pset ssh_password false || pset ssh_password true
fi

if have systemctl; then
  systemctl list-unit-files fail2ban.service >/dev/null 2>&1 && \
    pset fail2ban "$(jb "$( [ "$(systemctl is-active fail2ban 2>/dev/null)" = active ] && echo 1)")"
fi
if [ -r /sys/module/apparmor/parameters/enabled ]; then
  pset apparmor "$(jb "$( [ "$(cat /sys/module/apparmor/parameters/enabled)" = Y ] && echo 1)")"
fi

# administrators: root plus members of sudo / admin / wheel
ADM="$( { echo root; for g in sudo admin wheel; do getent group "$g" 2>/dev/null || grep "^$g:" /etc/group; done | cut -d: -f4 | tr ',' '\n'; } | grep -v '^$' | sort -u | wc -l | tr -d ' ')"
pset admins "$ADM"
_pw="$(awk -F: '$1!="root" && ($2!~/^[!*]/ && $2!="") {n++} END{print n+0}' /etc/shadow 2>/dev/null)"
[ -n "$_pw" ] && pset password_users "$_pw"

[ -n "$VPN_DNS" ] && pset pw_dns "$(jb "$( [ "$VPN_UP" = 1 ] && [ "$VPN_DNS" = 1 ] && echo 1)")"

# ports open to the network (not loopback, not the VPN): port/process
if have ss; then
  ss -Hltnp 2>/dev/null | awk '{a=$4; sub(/:[0-9]+$/,"",a); p=$4; sub(/.*:/,"",p);
      n=$0; if (match(n,/\("[^"]+"/)) n=substr(n,RSTART+2,RLENGTH-3); else n="?";
      print a"\t"p"/"n}'
elif have netstat; then
  netstat -ltnp 2>/dev/null | awk '/^tcp/ {a=$4; sub(/:[0-9]+$/,"",a); p=$4; sub(/.*:/,"",p);
      n=$7; sub(/^[0-9]+\//,"",n); print a"\t"p"/"n}'
fi | grep -Ev '^(127\.|\[?::1\]?|100\.(6[4-9]|[7-9][0-9]|1[01][0-9]|12[0-7])\.|\[?fd7a:)' | cut -f2 | sort -u | sort -t/ -k1,1n | head -25 >"$TMP/listen"
pset listening "$(jarr <"$TMP/listen")"

if have docker; then
  _c="$(docker ps -q 2>/dev/null | wc -l | tr -d ' ')"
  [ -n "$_c" ] && pset containers "$_c"
fi
# Proxmox VE: running VMs and containers, and whether the host still points at the enterprise repo without a subscription
if [ -n "$PVE" ]; then
  have qm && pset vms_running "$(qm list 2>/dev/null | awk 'NR>1 && $3=="running"' | wc -l | tr -d ' ')"
  have pct && pset cts_running "$(pct list 2>/dev/null | awk 'NR>1 && $2=="running"' | wc -l | tr -d ' ')"
  if grep -qs '^deb.*enterprise.proxmox.com' /etc/apt/sources.list.d/*.list /etc/apt/sources.list.d/*.sources 2>/dev/null \
     && ! { have pvesubscription && pvesubscription get 2>/dev/null | grep -q 'status: *[Aa]ctive'; }; then
    pset pve_repo_unsubscribed 1
  fi
fi

# ------------------------------------------------------------------ network

ip -4 -o addr show 2>/dev/null | awk '{sub(/\/.*/,"",$4); print $4}' \
  | grep -Ev '^(127\.|169\.254\.|100\.(6[4-9]|[7-9][0-9]|1[01][0-9]|12[0-7])\.|172\.(1[6-9]|2[0-9]|3[01])\.)' | head -6 >"$TMP/ips"
NTYPE=ethernet
for w in /sys/class/net/*/wireless; do [ -d "$w" ] && NTYPE=wifi && break; done
ls /sys/class/net 2>/dev/null | grep -q '^wwan' && NTYPE=cellular
NET="{\"hostname\":$(js "$HOST"),\"type\":\"$NTYPE\",\"ips\":$(jarr <"$TMP/ips"),\"vpn_up\":$(jb "$VPN_UP")"
[ -n "$VPN_CONTROL" ] && NET="$NET,\"control\":$(js "$VPN_CONTROL")"
NET="$NET}"

# ------------------------------------------------------------------ events (posture changes since the last run)

EV="$TMP/events"; : >"$EV"
T="$(now)"
if [ -f "$DIR/posture" ]; then
  while IFS="$TAB" read -r k v; do
    case "$k" in listening|last_update_d|updates_pending|security_updates|containers) continue ;; esac
    o="$(grep "^$k$TAB" "$DIR/posture" | cut -f2-)"
    [ -n "$o" ] && [ "$o" != "$v" ] && \
      printf '{"k":"posture","w":%s,"t":%s}\n' "$(js "$k: $(echo "$o" | tr -d '"') -> $(echo "$v" | tr -d '"')")" "$T" >>"$EV"
  done <"$P"
fi
NOTE="$(st_get update_note '')"
case "$NOTE" in applied*|failed*)
  [ "$(st_get update_note_sent '')" = "$NOTE" ] || printf '{"k":"guard","a":"policy","w":%s,"t":%s}\n' "$(js "auto_update: $NOTE")" "$T" >>"$EV" ;;
esac

# ------------------------------------------------------------------ apps (once a day)

WITH_APPS=0
[ "$DRY" = 1 ] || [ $(( $(now) - $(st_get last_inventory 0) )) -gt 86400 ] && WITH_APPS=1
APPS=''
if [ "$WITH_APPS" = 1 ]; then
  {
    if have dpkg-query; then
      dpkg-query -W -f='${db:Status-Abbrev}\t${Package}\t${Version}\tdeb\t${Maintainer}\n' 2>/dev/null | awk -F'\t' '$1 ~ /^ii/' | cut -f2-
    elif have opkg; then
      opkg list-installed 2>/dev/null | awk -F' - ' '{print $1"\t"$2"\topkg\t"}'
    elif have rpm; then
      rpm -qa --qf '%{NAME}\t%{VERSION}-%{RELEASE}\trpm\t%{VENDOR}\n' 2>/dev/null
    fi
    have snap && snap list 2>/dev/null | awk 'NR>1 {print $1"\t"$2"\tsnap\t"$5}'
    have docker && docker ps --format '{{.Image}}' 2>/dev/null | sort -u | awk '{i=$0; v="latest"; if (match(i,/:[^:\/]+$/)) {v=substr(i,RSTART+1); i=substr(i,1,RSTART-1)} print "docker." i "\t" v "\tdocker\t"}'
  } | head -3000 >"$TMP/apps"
  APPS="$(
    printf '['; _f=1
    while IFS="$TAB" read -r name ver inst pub; do
      [ -n "$name" ] || continue
      pkg="$(echo "$name" | tr 'A-Z' 'a-z' | sed 's/[^a-z0-9.]\{1,\}/./g;s/^\.//;s/\.$//' | cut -c1-120)"
      [ $_f = 1 ] || printf ','; _f=0
      printf '{"pkg":%s,"label":%s,"ver":%s,"inst":"linux:%s","sys":false,"pub":%s}' \
        "$(js "$pkg")" "$(js "$name")" "$(js "$ver")" "$inst" "$(js "$pub")"
    done <"$TMP/apps"
    printf ']'
  )"
fi

# ------------------------------------------------------------------ report

POSTURE="{$(awk -F'\t' 'BEGIN{ORS=""} {if (NR>1) print ","; printf "\"%s\":%s", $1, $2}' "$P")}"
EVENTS="[$(paste -sd, "$EV")]"
FWSTATE=ok; [ "$FW" = 0 ] && FWSTATE='monitor: firewall inactive'
PSTATE="{\"firewall\":$(js "$FWSTATE"),\"auto_update\":$(js "$( [ "$AUTO_UPDATE" = false ] && echo off || echo "${NOTE:-ok}")"),\"report_s\":$REPORT_S,\"pw_dns\":\"n/a\",\"doh_off\":\"n/a\",\"defender_rt\":\"n/a\"}"
{
  printf '{"v":1,"agent_ver":%s,"device":%s,"posture":%s,"net":%s,"policy_state":%s,"events":%s' \
    "$(js "$AGENT_VERSION")" "$DEVICE" "$POSTURE" "$NET" "$PSTATE" "$EVENTS"
  [ -n "$APPS" ] && printf ',"apps":%s' "$APPS"
  printf '}'
} >"$TMP/report.json"

if [ "$DRY" = 1 ]; then
  if have jq; then jq 'if .apps then .apps |= (length|tostring) + " packages" else . end' "$TMP/report.json"
  else cat "$TMP/report.json"; echo; fi
  echo "--- $(wc -c <"$TMP/report.json" | tr -d ' ') bytes, VPN $( [ "$VPN_UP" = 1 ] && echo "up $VPN_IP" || echo down), gateway $GATEWAY" >&2
  exit 0
fi

cp "$P" "$DIR/posture"
[ "$VPN_UP" = 1 ] || { log 'VPN down - not reporting'; exit 0; }

gzip -c "$TMP/report.json" >"$TMP/report.gz"
if have curl; then
  curl -sS -m 60 -o "$TMP/res.json" -X POST -H 'Content-Type: application/json' -H 'Content-Encoding: gzip' \
    --data-binary @"$TMP/report.gz" "$GATEWAY/report" 2>"$TMP/err"
else
  wget -q -T 60 -O "$TMP/res.json" --header='Content-Type: application/json' --header='Content-Encoding: gzip' \
    --post-file="$TMP/report.gz" "$GATEWAY/report" 2>"$TMP/err"
fi
[ -s "$TMP/res.json" ] || { log "report failed: $(head -c 200 "$TMP/err")"; exit 1; }
if ! grep -q '"ok"[[:space:]]*:[[:space:]]*1' "$TMP/res.json"; then log "report refused: $(head -c 200 "$TMP/res.json")"; exit 1; fi

st_set last_report "$(now)"
[ "$WITH_APPS" = 1 ] && st_set last_inventory "$(now)"
case "$NOTE" in applied*|failed*) st_set update_note_sent "$NOTE" ;; esac
if have jq; then jq -c '.policy // empty' "$TMP/res.json" >"$TMP/pol" 2>/dev/null
else sed -n 's/.*"policy"[[:space:]]*:[[:space:]]*\({[^}]*}\).*/\1/p' "$TMP/res.json" >"$TMP/pol"; fi
[ -s "$TMP/pol" ] && mv -f "$TMP/pol" "$POL"
log "reported as device #$(jget "$TMP/res.json" id) ($(jget "$TMP/res.json" name))$(grep -q '"created"[[:space:]]*:[[:space:]]*\(true\|1\)' "$TMP/res.json" && echo ', new card'): $(jget "$TMP/res.json" accepted) events$( [ "$WITH_APPS" = 1 ] && echo ", $(jget "$TMP/res.json" apps) apps")"

# ------------------------------------------------------------------ self-update
# was "sha256 from the same reply" only. Now the
# gateway must be inside the VPN ranges and the build passes check_build (signature, or the
# unsigned-updates rule); the .sig sits beside the script on the gateway (404 = unsigned).

AUTO_UPDATE="$(jget "$POL" auto_update 2>/dev/null)"
NV="$(jget "$TMP/res.json" agent ver)"; NS="$(jget "$TMP/res.json" agent sha256)"
if [ "$AUTO_UPDATE" != false ] && [ -n "$NV" ] && vgt "$NV" "$AGENT_VERSION"; then
  SELF="$(readlink -f "$0" 2>/dev/null || echo "$0")"
  if ! WHY="$(gateway_in_vpn "$GATEWAY")"; then
    st_set update_note "failed: $WHY"; log "agent update skipped: $WHY"
  elif ! fetch "$GATEWAY/agent/pw-sentinel-agent.sh" "$SELF.new" 2>"$TMP/err"; then
    rm -f "$SELF.new"; st_set update_note 'failed: download'; log "agent update failed: $(head -c 200 "$TMP/err")"
  else
    fetch "$GATEWAY/agent/pw-sentinel-agent.sh.sig" "$TMP/agent.sig" 2>/dev/null || rm -f "$TMP/agent.sig"
    if ! HOW="$(check_build "$SELF.new" "$NS" "$TMP/agent.sig")"; then
      rm -f "$SELF.new"; st_set update_note "failed: $HOW"; log "agent update refused: $HOW"
    # at a genuine, signed, *older* script. The signed bytes must say they are the version the hub
    # promised, and newer than this one.
    elif SV="$(script_version "$SELF.new")"; [ "$SV" != "$NV" ] || ! vgt "$SV" "$AGENT_VERSION"; then
      rm -f "$SELF.new"; WHY="build says ${SV:-no version}, hub said $NV, running $AGENT_VERSION"
      st_set update_note "failed: $WHY"; log "agent update refused: $WHY"
    else
      chmod 0755 "$SELF.new" && mv -f "$SELF.new" "$SELF"
      st_set update_note "applied: $AGENT_VERSION -> $NV"; log "updated agent $AGENT_VERSION -> $NV ($HOW)"
    fi
  fi
elif [ -n "$NV" ] && [ "$NV" = "$AGENT_VERSION" ]; then
  case "$NOTE" in applied*) st_set update_note "ok: $AGENT_VERSION" ;; esac
fi
exit 0
