#!/bin/bash
# Build pwsentinel.exe + pwsentinel-tray.exe for x64 and ARM64 into go/dist/win/<arch>/,
# with version.json (what the gateway advertises) and sha256 files. Needs Go 1.24+; no cgo.
#
#   agents/windows/build.sh            # both arches
#   agents/windows/build.sh arm64      # one
#
# Signing: with PW_AGENT_SIGNING_KEY_FILE (a
# path) or PW_AGENT_SIGNING_KEY set, every built exe gets a <file>.sig beside it (go/cmd/pw-sign),
# and the Linux agent is copied with its .sig to go/dist/linux/. Without a key the build still
# works and says "unsigned build": agents take it only where allow_unsigned_updates is on.
#
# Then copy go/dist/win/<arch>/* into the gateway's agent directory (guard/README.md).
set -eu
cd "$(dirname "$0")/go"
export GOTOOLCHAIN=local CGO_ENABLED=0 GOOS=windows
VER=$(sed -n 's/^const Version = "\([^"]*\)".*/\1/p' internal/agent/agent.go)
[ -n "$VER" ] || { echo "no Version in internal/agent/agent.go"; exit 1; }
go vet ./... >/dev/null

SIGN=0
if [ -n "${PW_AGENT_SIGNING_KEY_FILE:-}" ] || [ -n "${PW_AGENT_SIGNING_KEY:-}" ]; then SIGN=1; fi
pw_sign() { GOOS= GOARCH= go run ./cmd/pw-sign "$@"; }   # pw-sign for this machine, not for Windows

for arch in ${1:-amd64 arm64}; do
  out="dist/win/$arch"; mkdir -p "$out"
  rm -f "$out"/*.sig   # never leave a .sig from an older build beside a new exe
  GOARCH=$arch go build -trimpath -ldflags "-s -w" -o "$out/pwsentinel.exe" ./cmd/pwsentinel
  GOARCH=$arch go build -trimpath -ldflags "-s -w -H windowsgui" -o "$out/pwsentinel-tray.exe" ./cmd/pwsentinel-tray
  printf '{"kind":"exe","ver":"%s","arch":"%s","built":"%s"}\n' "$VER" "$arch" "$(date -u +%FT%TZ)" > "$out/version.json"
  (cd "$out" && sha256sum pwsentinel.exe pwsentinel-tray.exe > SHA256SUMS)
  if [ "$SIGN" = 1 ]; then
    pw_sign sign "$out/pwsentinel.exe" "$out/pwsentinel-tray.exe" >/dev/null
    signed=", signed"
  else
    signed=""
  fi
  echo "$arch: $VER  $(du -h "$out/pwsentinel.exe" | cut -f1) / $(du -h "$out/pwsentinel-tray.exe" | cut -f1)$signed"
done

# the Linux agent ships as a script; sign the exact bytes and keep them together
if [ "$SIGN" = 1 ]; then
  mkdir -p dist/linux
  cp ../../linux/pw-sentinel-agent.sh dist/linux/
  pw_sign sign dist/linux/pw-sentinel-agent.sh >/dev/null
  echo "linux: $(sed -n "s/^AGENT_VERSION='\([^']*\)'.*/\1/p" dist/linux/pw-sentinel-agent.sh)  dist/linux/pw-sentinel-agent.sh, signed"
else
  rm -rf dist/linux   # no signed Linux copy from an older build left for the gateway copy step to find
  echo "WARNING: unsigned build: no PW_AGENT_SIGNING_KEY_FILE / PW_AGENT_SIGNING_KEY, so no .sig files."
  echo "         Agents take these builds only while allow_unsigned_updates is on."
fi
