#!/bin/sh
# Install / remove the PW Sentinel agent for Linux (servers, OpenWrt routers).
#
# As root, on a box already signed in to the VPN: fetch this script from the gateway (its route
# is in AGENT_FILES in guard/sentinel-agent-gw.py) and pipe it to sh,
#   curl -fsS http://sentinel-gw:8787/agent/<this script> | sh       # over the VPN, nothing copied
#   wget -qO- http://sentinel-gw:8787/agent/<this script> | sh       # OpenWrt (no curl)
# or run it with sh from this folder; add --uninstall to remove the agent.
#
# systemd: pw-sentinel-agent.timer runs the agent every 5 min. No systemd (OpenWrt): a root
# crontab line does. The agent reports when its interval is due (15 min by default).
#
# A downloaded agent is checked like a self-update (see "update trust" in pw-sentinel-agent.sh):
# the gateway must be inside the VPN ranges, and the agent's .sig must verify once UPDATE_PUBKEY
# is filled in. Env PW_SENTINEL_ALLOW_UNSIGNED_UPDATES=on|off and PW_SENTINEL_VPN_RANGES="CIDR ..."
# override the defaults below, and are kept for the agent in /etc/pw-sentinel/.
set -eu
GW="${PW_SENTINEL_GATEWAY:-http://sentinel-gw:8787}"
say() { echo "[PW Sentinel] $*"; }
have() { command -v "$1" >/dev/null 2>&1; }
fetch() { if have curl; then curl -fsS -m 60 -o "$2" "$1"; else wget -q -T 60 -O "$2" "$1"; fi; }

# the agent this downloads is checked the way the
# agent checks its own updates. UPDATE_PUBKEY: the same one-line base64 Ed25519 public key as in
# pw-sentinel-agent.sh.
UPDATE_PUBKEY=''
# Off by default: an unsigned build is refused. On accepts a build verified only by the sha256
# from the hub reply (only for a fleet built without a signing key).
ALLOW_UNSIGNED_UPDATES="${PW_SENTINEL_ALLOW_UNSIGNED_UPDATES:-off}"
VPN_RANGES="${PW_SENTINEL_VPN_RANGES:-100.64.0.0/10 fd7a:115c:a1e0::/48}"
# --- a copy of the update-trust helpers in pw-sentinel-agent.sh: keep the two in step ---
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
# --- end of the copy ---

[ "$(id -u)" = 0 ] || { say 'run as root'; exit 1; }
if [ -d /run/systemd/system ]; then MODE=systemd; BIN=/usr/local/sbin/pw-sentinel-agent
else MODE=cron; BIN=/usr/sbin/pw-sentinel-agent; fi
CRON_LINE="*/5 * * * * $BIN >/dev/null 2>&1"

if [ "${1:-}" = --uninstall ]; then
  if [ "$MODE" = systemd ]; then
    systemctl disable --now pw-sentinel-agent.timer >/dev/null 2>&1 || true
    rm -f /etc/systemd/system/pw-sentinel-agent.timer /etc/systemd/system/pw-sentinel-agent.service
    systemctl daemon-reload
  else
    crontab -l 2>/dev/null | grep -vF "$BIN" | crontab - || true
    [ -x /etc/init.d/cron ] && /etc/init.d/cron restart >/dev/null 2>&1 || true
  fi
  rm -f "$BIN"; rm -rf /var/lib/pw-sentinel /etc/pw-sentinel
  say 'removed (the card stays in Sentinel until you delete it there)'
  exit 0
fi

for t in gzip sha256sum; do have "$t" || { say "missing $t"; exit 1; }; done
have curl || have wget || { say 'need curl or wget'; exit 1; }
have tailscale || say 'warning: tailscale not found - the agent reports only over the VPN'

HERE="$(cd "$(dirname "$0")" 2>/dev/null && pwd || echo .)"
TMPF="$(mktemp)"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"; rm -f "$TMPF"' EXIT
if [ -f "$HERE/pw-sentinel-agent.sh" ]; then
  cp "$HERE/pw-sentinel-agent.sh" "$TMPF"; say "agent from $HERE"
else
  # gateway inside the VPN ranges, then the
  # agent's sha256 (from /agent/version) and .sig through check_build
  WHY="$(gateway_in_vpn "$GW")" || { say "refusing $GW: $WHY"; exit 1; }
  fetch "$GW/agent/pw-sentinel-agent.sh" "$TMPF" || { say "can't reach $GW - is this box on the VPN?"; exit 1; }
  fetch "$GW/agent/version?os=linux" "$TMP/ver" 2>/dev/null || : >"$TMP/ver"
  NS="$(sed -n 's/.*"sha256"[[:space:]]*:[[:space:]]*"\([0-9a-fA-F]*\)".*/\1/p' "$TMP/ver" | head -1)"
  fetch "$GW/agent/pw-sentinel-agent.sh.sig" "$TMP/agent.sig" 2>/dev/null || rm -f "$TMP/agent.sig"
  HOW="$(check_build "$TMPF" "$NS" "$TMP/agent.sig")" || { say "refusing the download: $HOW"; exit 1; }
  say "agent downloaded from $GW ($HOW)"
fi
head -1 "$TMPF" | grep -q '^#!/bin/sh' || { say 'download is not the agent'; exit 1; }
install -d -m 0755 "$(dirname "$BIN")"
mv -f "$TMPF" "$BIN"; chmod 0755 "$BIN"; chown root:root "$BIN" 2>/dev/null || true
mkdir -p /etc/pw-sentinel; chmod 0700 /etc/pw-sentinel
[ "$GW" = http://sentinel-gw:8787 ] || echo "$GW" >/etc/pw-sentinel/gateway
[ -z "${PW_SENTINEL_ALLOW_UNSIGNED_UPDATES:-}" ] || echo "$ALLOW_UNSIGNED_UPDATES" >/etc/pw-sentinel/allow_unsigned_updates
[ -z "${PW_SENTINEL_VPN_RANGES:-}" ] || echo "$VPN_RANGES" >/etc/pw-sentinel/vpn_ranges

if [ "$MODE" = systemd ]; then
  cat >/etc/systemd/system/pw-sentinel-agent.service <<UNIT
[Unit]
Description=PW Sentinel agent (posture report over the VPN)
After=network-online.target tailscaled.service
Wants=network-online.target

[Service]
Type=oneshot
ExecStart=$BIN
Nice=10
IOSchedulingClass=idle
TimeoutStartSec=600
UNIT
  cat >/etc/systemd/system/pw-sentinel-agent.timer <<UNIT
[Unit]
Description=PW Sentinel agent every 5 minutes

[Timer]
OnBootSec=2min
OnUnitActiveSec=5min
RandomizedDelaySec=30
Persistent=true

[Install]
WantedBy=timers.target
UNIT
  systemctl daemon-reload
  systemctl enable --now pw-sentinel-agent.timer >/dev/null
  say "agent $("$BIN" --version) installed: $BIN, systemd timer pw-sentinel-agent.timer"
else
  { crontab -l 2>/dev/null | grep -vF "$BIN"; echo "$CRON_LINE"; } | crontab -
  [ -x /etc/init.d/cron ] && { /etc/init.d/cron enable; /etc/init.d/cron restart; } >/dev/null 2>&1 || true
  say "agent $("$BIN" --version) installed: $BIN, root crontab every 5 min"
fi

say 'first report...'
"$BIN" --force || true
tail -1 /var/lib/pw-sentinel/agent.log 2>/dev/null | sed 's/^/[PW Sentinel] /'
