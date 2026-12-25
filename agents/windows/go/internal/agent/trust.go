package agent

// what a downloaded build has to pass before it
// may replace the running agent.
//
//  1. The gateway host must resolve inside the VPN ranges (config vpn_ranges, default the
//     the VPN control server/Tailscale ranges). Checked up front for a clear log line, and again on every
//     connection the download makes (the dialer refuses any address outside them), so a name
//     that changes its answer between the two does not get through either.
//  2. The sha256 from the hub reply must match when the reply has one.
//  3. A public key compiled in (UpdatePublicKey) and a <build>.sig on the gateway: the
//     signature must verify, whatever allow_unsigned_updates says.
//  4. Otherwise (no .sig, or no key compiled in yet): only with allow_unsigned_updates on AND a
//     matching sha256 from the reply. That is the unsigned-updates rule (off by default).
//
// The X-Agent-Sha256 response header is no longer read: a hash from the same response as the
// file proves nothing. (The gateway still sends it for the 2.2.4-and-older agents in the field.)
//
// Be plain about what the unsigned-updates rule buys: the reply's sha256 is computed by the same
// gateway from the same files it serves, so it catches a corrupt download, not a hostile
// gateway. Until a key is compiled in AND allow_unsigned_updates is off, auto-update trusts the
// gateway completely, and a gateway that answers 404 for the .sig can downgrade to the unsigned
// path. Only the signature (step 3) with the flag off is an independent check.

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"syscall"
	"time"

	"github.com/printedwicked/pw-sentinel/agents/windows/go/internal/updsig"
)

// UpdatePolicy: the rules one update runs under (from the compiled-in key and config.json).
type UpdatePolicy struct {
	PublicKey     string   // base64 Ed25519 key (UpdatePublicKey); "" = none compiled in yet
	AllowUnsigned bool     // config allow_unsigned_updates
	VPNRanges     []string // CIDRs the gateway must resolve inside
	// 2.2.7: what the build's own stamp must say (CheckStamp). WantVer "" skips the check,
	// for callers that are not installing (tests, tooling); maybeUpdate always sets both.
	WantVer  string
	WantArch string
}

// How a build was accepted, for the log and the update note.
const (
	TrustSigned   = "signed"
	TrustUnsigned = "unsigned (allow_unsigned_updates on, sha256 from the hub reply)"
)

// CheckBuild decides whether data (a downloaded build) may be installed.
//
//	want  sha256 hex from the hub reply ("" when the reply had none)
//	sig   the content of <build>.sig; nil when the gateway has none (404)
func (p UpdatePolicy) CheckBuild(data []byte, want string, sig []byte) (string, error) {
	sum := sha256.Sum256(data)
	got := hex.EncodeToString(sum[:])
	if want != "" && !strings.EqualFold(got, want) {
		return "", errors.New("sha256 mismatch")
	}
	if p.PublicKey != "" {
		pub, err := updsig.ParsePublicKey(p.PublicKey)
		if err != nil {
			return "", fmt.Errorf("compiled-in update key is unusable: %v", err) // fail closed
		}
		if sig != nil {
			if err := updsig.Verify(pub, data, sig); err != nil {
				return "", fmt.Errorf("build refused: %v", err)
			}
			return TrustSigned, nil
		}
	}
	// nothing to check a signature against: the unsigned-updates rule
	if !p.AllowUnsigned {
		return "", errors.New("unsigned build refused (allow_unsigned_updates is off)")
	}
	if want == "" {
		return "", errors.New("unsigned build refused: no sha256 in the hub reply")
	}
	return TrustUnsigned, nil
}

// parseRanges: the configured CIDRs. A bad entry is an error (fail closed), not skipped.
func parseRanges(ranges []string) ([]netip.Prefix, error) {
	if len(ranges) == 0 {
		return nil, errors.New("no VPN ranges configured")
	}
	out := make([]netip.Prefix, 0, len(ranges))
	for _, r := range ranges {
		p, err := netip.ParsePrefix(strings.TrimSpace(r))
		if err != nil {
			return nil, fmt.Errorf("vpn_ranges: %q is not a CIDR", r)
		}
		out = append(out, p.Masked())
	}
	return out, nil
}

func inRanges(a netip.Addr, ps []netip.Prefix) bool {
	a = a.Unmap().WithZone("")
	for _, p := range ps {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// lookupFunc resolves a host name; tests swap it.
type lookupFunc func(ctx context.Context, host string) ([]netip.Addr, error)

func systemLookup(ctx context.Context, host string) ([]netip.Addr, error) {
	return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
}

// CheckGatewayInVPN: every address the gateway's host resolves to (or the IP literal itself)
// must be inside ranges. lookup nil = the system resolver.
func CheckGatewayInVPN(ctx context.Context, gateway string, ranges []string, lookup lookupFunc) error {
	ps, err := parseRanges(ranges)
	if err != nil {
		return err
	}
	u, err := url.Parse(gateway)
	if err != nil || u.Hostname() == "" {
		return fmt.Errorf("gateway %q has no host", gateway)
	}
	host := u.Hostname()
	var addrs []netip.Addr
	if ip, err := netip.ParseAddr(host); err == nil {
		addrs = []netip.Addr{ip}
	} else {
		if lookup == nil {
			lookup = systemLookup
		}
		lctx, cancel := context.WithTimeout(ctx, 15*time.Second)
		defer cancel()
		addrs, err = lookup(lctx, host)
		if err != nil {
			return fmt.Errorf("gateway host %s does not resolve: %v", host, err)
		}
		if len(addrs) == 0 {
			return fmt.Errorf("gateway host %s does not resolve", host)
		}
	}
	for _, a := range addrs {
		if !inRanges(a, ps) {
			return fmt.Errorf("gateway host %s is %s, outside the VPN ranges %s", host, a, strings.Join(ranges, " "))
		}
	}
	return nil
}

// updateClient: the HTTP client for build downloads. Its dialer refuses any address outside the
// VPN ranges (whatever DNS answers by then), and it follows no redirects.
// No overall timeout: a 7 MB exe over a relayed VPN path can take minutes; the caller's ctx
// bounds the whole download, the transport bounds the wait for headers.
func updateClient(ps []netip.Prefix) *http.Client {
	d := &net.Dialer{Timeout: 30 * time.Second, Control: func(_, address string, _ syscall.RawConn) error {
		ap, err := netip.ParseAddrPort(address)
		if err != nil {
			return fmt.Errorf("update download: odd address %q", address)
		}
		if !inRanges(ap.Addr(), ps) {
			return fmt.Errorf("update download: %s is outside the VPN ranges", ap.Addr())
		}
		return nil
	}}
	return &http.Client{
		Transport: &http.Transport{Proxy: nil, DialContext: d.DialContext, DisableKeepAlives: true, ResponseHeaderTimeout: 60 * time.Second},
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}
