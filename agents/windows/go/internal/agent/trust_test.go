package agent

// the update trust rules (trust.go, Download).

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/printedwicked/pw-sentinel/agents/windows/go/internal/updsig"
)

func testKey(t *testing.T) (ed25519.PrivateKey, string) {
	t.Helper()
	priv, _, err := updsig.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	return priv, updsig.EncodePublicKey(priv.Public().(ed25519.PublicKey))
}

func sum(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

func TestCheckBuild(t *testing.T) {
	build := []byte("pretend this is pwsentinel.exe")
	priv, pub := testKey(t)
	good := updsig.Sign(priv, build)
	otherPriv, _ := testKey(t)
	forged := updsig.Sign(otherPriv, build)

	cases := []struct {
		name   string
		pol    UpdatePolicy
		want   string
		sig    []byte
		ok     bool
		trust  string
		errHas string
	}{
		{"valid signature accepted", UpdatePolicy{PublicKey: pub}, sum(build), good, true, TrustSigned, ""},
		{"valid signature, no sha256 in reply", UpdatePolicy{PublicKey: pub}, "", good, true, TrustSigned, ""},
		{"signature by another key refused", UpdatePolicy{PublicKey: pub, AllowUnsigned: true}, sum(build), forged, false, "", "does not verify"},
		{"garbage signature refused", UpdatePolicy{PublicKey: pub, AllowUnsigned: true}, sum(build), []byte("bm90IGEgc2lnbmF0dXJl\n"), false, "", "signature"},
		{"signed but sha256 wrong", UpdatePolicy{PublicKey: pub}, strings.Repeat("0", 64), good, false, "", "sha256 mismatch"},
		{"missing sig, flag on, sha ok", UpdatePolicy{PublicKey: pub, AllowUnsigned: true}, sum(build), nil, true, TrustUnsigned, ""},
		{"missing sig, flag off", UpdatePolicy{PublicKey: pub, AllowUnsigned: false}, sum(build), nil, false, "", "allow_unsigned_updates is off"},
		{"no key yet, flag on, sha ok (a fleet without a signing key)", UpdatePolicy{AllowUnsigned: true}, sum(build), nil, true, TrustUnsigned, ""},
		{"no key yet, sig present, flag on", UpdatePolicy{AllowUnsigned: true}, sum(build), good, true, TrustUnsigned, ""},
		{"no key yet, flag off", UpdatePolicy{}, sum(build), good, false, "", "allow_unsigned_updates is off"},
		{"flag on but no sha256 in reply", UpdatePolicy{AllowUnsigned: true}, "", nil, false, "", "no sha256"},
		{"flag on, sha256 wrong", UpdatePolicy{AllowUnsigned: true}, sum([]byte("other")), nil, false, "", "sha256 mismatch"},
		{"unusable compiled-in key fails closed", UpdatePolicy{PublicKey: "not-a-key", AllowUnsigned: true}, sum(build), nil, false, "", "unusable"},
	}
	for _, c := range cases {
		got, err := c.pol.CheckBuild(build, c.want, c.sig)
		if c.ok != (err == nil) {
			t.Errorf("%s: ok=%v, err=%v", c.name, c.ok, err)
			continue
		}
		if c.ok && got != c.trust {
			t.Errorf("%s: trust %q, want %q", c.name, got, c.trust)
		}
		if !c.ok && !strings.Contains(err.Error(), c.errHas) {
			t.Errorf("%s: error %q, want it to mention %q", c.name, err, c.errHas)
		}
	}
}

func TestCheckGatewayInVPN(t *testing.T) {
	ctx := context.Background()
	vpnAddr := netip.MustParsePrefix("100.64.0.0/10").Addr().Next().String() // a host inside the CGNAT range
	ranges := DefaultVPNRanges
	fake := func(answers map[string][]string) lookupFunc {
		return func(_ context.Context, host string) ([]netip.Addr, error) {
			a, ok := answers[host]
			if !ok {
				return nil, errors.New("no such host")
			}
			var out []netip.Addr
			for _, s := range a {
				out = append(out, netip.MustParseAddr(s))
			}
			return out, nil
		}
	}
	dns := fake(map[string][]string{
		"gw.vpn.test": {vpnAddr, "fd7a:115c:a1e0::5"},
		"evil.vpn":    {vpnAddr, "203.0.113.7"}, // one answer outside: refused
		"public.host": {"203.0.113.7"},
		"empty.host":  {},
	})
	cgnat := netip.MustParsePrefix("100.64.0.0/10")
	b := cgnat.Addr().As4()
	b[1] |= 0x3f
	b[2], b[3] = 0xff, 0xff
	last := netip.AddrFrom4(b)
	cases := []struct {
		gw string
		ok bool
	}{
		{"http://" + vpnAddr + ":8787", true}, // a host inside the default VPN range
		{"http://" + last.String() + ":8787", true},         // last address of 100.64.0.0/10
		{"http://" + last.Next().String() + ":8787", false}, // just past it
		{"http://192.168.1.10:8787", false},
		{"http://[fd7a:115c:a1e0::5]:8787", true},
		{"http://[fd7a:115c:a1e1::5]:8787", false}, // just past the /48
		{"http://[2001:db8::1]:8787", false},
		{"http://[::ffff:" + vpnAddr + "]:8787", true}, // v4-mapped counts as the v4 address
		{"http://gw.vpn.test:8787", true},
		{"http://evil.vpn:8787", false},
		{"http://public.host:8787", false},
		{"http://empty.host:8787", false},
		{"http://unknown.host:8787", false},
		{"not a url", false},
	}
	for _, c := range cases {
		err := CheckGatewayInVPN(ctx, c.gw, ranges, dns)
		if c.ok != (err == nil) {
			t.Errorf("%s: ok=%v, err=%v", c.gw, c.ok, err)
		}
	}
	if err := CheckGatewayInVPN(ctx, "http://" + vpnAddr + ":8787", []string{"100.64.0.0/10", "nonsense"}, dns); err == nil {
		t.Errorf("a bad vpn_ranges entry must fail closed")
	}
	if err := CheckGatewayInVPN(ctx, "http://" + vpnAddr + ":8787", nil, dns); err == nil {
		t.Errorf("no ranges must fail closed")
	}
}

// gatewayStub serves one build (with the old X-Agent-Sha256 header, like an older gateway) and,
// when sig != nil, its .sig.
func gatewayStub(t *testing.T, build, sig []byte) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/agent/win/amd64/pwsentinel.exe":
			w.Header().Set("X-Agent-Sha256", sum(build))
			_, _ = w.Write(build)
		case "/agent/win/amd64/pwsentinel.exe.sig":
			if sig == nil {
				http.NotFound(w, r)
				return
			}
			_, _ = w.Write(sig)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestDownload(t *testing.T) {
	ctx := context.Background()
	build := []byte("MZ pretend build")
	priv, pub := testKey(t)
	local := []string{"127.0.0.0/8", "::1/128"} // the test server is on loopback
	dest := filepath.Join(t.TempDir(), "pwsentinel.exe")

	t.Run("signed build accepted and written", func(t *testing.T) {
		srv := gatewayStub(t, build, updsig.Sign(priv, build))
		how, err := Download(ctx, AgentURL(srv.URL, "amd64", "pwsentinel.exe"), dest, sum(build), UpdatePolicy{PublicKey: pub, VPNRanges: local})
		if err != nil || how != TrustSigned {
			t.Fatalf("how=%q err=%v", how, err)
		}
		if b, _ := os.ReadFile(dest + ".new"); string(b) != string(build) {
			t.Fatalf(".new not written")
		}
		_ = os.Remove(dest + ".new")
	})
	t.Run("tampered build refused, nothing written", func(t *testing.T) {
		srv := gatewayStub(t, []byte("MZ evil"), updsig.Sign(priv, build))
		_, err := Download(ctx, AgentURL(srv.URL, "amd64", "pwsentinel.exe"), dest, "", UpdatePolicy{PublicKey: pub, AllowUnsigned: true, VPNRanges: local})
		if err == nil {
			t.Fatal("a build that does not match its signature was accepted")
		}
		if _, serr := os.Stat(dest + ".new"); serr == nil {
			t.Fatal("refused build left on disk")
		}
	})
	t.Run("no .sig: flag on takes it on the reply's sha256", func(t *testing.T) {
		srv := gatewayStub(t, build, nil)
		how, err := Download(ctx, AgentURL(srv.URL, "amd64", "pwsentinel.exe"), dest, sum(build), UpdatePolicy{PublicKey: pub, AllowUnsigned: true, VPNRanges: local})
		if err != nil || how != TrustUnsigned {
			t.Fatalf("how=%q err=%v", how, err)
		}
		_ = os.Remove(dest + ".new")
	})
	t.Run("no .sig: flag off refuses", func(t *testing.T) {
		srv := gatewayStub(t, build, nil)
		if _, err := Download(ctx, AgentURL(srv.URL, "amd64", "pwsentinel.exe"), dest, sum(build), UpdatePolicy{PublicKey: pub, VPNRanges: local}); err == nil {
			t.Fatal("unsigned build accepted with allow_unsigned_updates off")
		}
	})
	t.Run("no header fallback: X-Agent-Sha256 alone is not enough", func(t *testing.T) {
		srv := gatewayStub(t, build, nil) // the header is there and matches; the reply has no sha256
		_, err := Download(ctx, AgentURL(srv.URL, "amd64", "pwsentinel.exe"), dest, "", UpdatePolicy{AllowUnsigned: true, VPNRanges: local})
		if err == nil || !strings.Contains(err.Error(), "no sha256") {
			t.Fatalf("want a refusal for the missing reply sha256, got %v", err)
		}
	})
	t.Run("server outside the VPN ranges: the dialer refuses", func(t *testing.T) {
		srv := gatewayStub(t, build, updsig.Sign(priv, build))
		_, err := Download(ctx, AgentURL(srv.URL, "amd64", "pwsentinel.exe"), dest, sum(build), UpdatePolicy{PublicKey: pub, VPNRanges: DefaultVPNRanges})
		if err == nil || !strings.Contains(err.Error(), "outside the VPN ranges") {
			t.Fatalf("want the dialer to refuse loopback under the VPN ranges, got %v", err)
		}
	})
}

func TestUpdatePolicyFromConfig(t *testing.T) {
	a := &Agent{}
	p := a.updatePolicy()
	if p.AllowUnsigned != DefaultAllowUnsignedUpdates || len(p.VPNRanges) != len(DefaultVPNRanges) || p.PublicKey != UpdatePublicKey {
		t.Fatalf("defaults: %+v", p)
	}
	off := false
	a.cfg = Config{AllowUnsignedUpdates: &off, VPNRanges: []string{"10.0.0.0/8"}}
	p = a.updatePolicy()
	if p.AllowUnsigned || p.VPNRanges[0] != "10.0.0.0/8" {
		t.Fatalf("config not applied: %+v", p)
	}
}
