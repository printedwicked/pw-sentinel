package agent

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/printedwicked/pw-sentinel/agents/windows/go/internal/updsig"
)

func stamped(ver, arch string) []byte {
	// a pretend exe: code that mentions the bare prefix, then the real stamp, then more bytes
	return []byte("MZ junk " + StampPrefix + "not a stamp" + StampPrefix + ver + "\x00" + arch + "\x00 tail")
}

func TestReadStamp(t *testing.T) {
	v, a, err := ReadStamp(stamped("2.3.0", "amd64"))
	if err != nil || v != "2.3.0" || a != "amd64" {
		t.Fatalf("got %q %q %v", v, a, err)
	}
	if _, _, err := ReadStamp([]byte("MZ nothing here")); !errors.Is(err, ErrNoStamp) {
		t.Fatalf("no stamp: %v", err)
	}
	if _, _, err := ReadStamp([]byte(StampPrefix + "garbage")); !errors.Is(err, ErrNoStamp) {
		t.Fatalf("prefix only: %v", err)
	}
	two := append(stamped("2.3.0", "amd64"), stamped("2.3.1", "amd64")...)
	if _, _, err := ReadStamp(two); err == nil || !strings.Contains(err.Error(), "two") {
		t.Fatalf("two stamps: %v", err)
	}
	// the same stamp twice (the linker may not dedupe) is fine
	same := append(stamped("2.3.0", "arm64"), stamped("2.3.0", "arm64")...)
	if v, a, err := ReadStamp(same); err != nil || v != "2.3.0" || a != "arm64" {
		t.Fatalf("same twice: %q %q %v", v, a, err)
	}
}

func TestCheckStamp(t *testing.T) {
	cases := []struct {
		name            string
		b               []byte
		wantVer, arch   string
		running, errHas string
	}{
		{"newer build accepted", stamped("2.3.0", "amd64"), "2.3.0", "amd64", "2.2.7", ""},
		{"replayed older signed build", stamped("2.2.6", "amd64"), "2.2.6", "amd64", "2.2.7", "downgrade"},
		{"same version", stamped("2.2.7", "amd64"), "2.2.7", "amd64", "2.2.7", "downgrade"},
		{"gateway says newer, bytes say older", stamped("2.2.6", "amd64"), "2.3.0", "amd64", "2.2.7", "gateway said"},
		{"wrong CPU", stamped("2.3.0", "arm64"), "2.3.0", "amd64", "2.2.7", "this machine is amd64"},
		{"no stamp (pre-2.2.7 build)", []byte("MZ old build"), "2.3.0", "amd64", "2.2.7", "no PW Sentinel"},
	}
	for _, c := range cases {
		err := CheckStamp(c.b, c.wantVer, c.arch, c.running)
		switch {
		case c.errHas == "" && err != nil:
			t.Errorf("%s: unexpected %v", c.name, err)
		case c.errHas != "" && (err == nil || !strings.Contains(err.Error(), c.errHas)):
			t.Errorf("%s: err=%v want %q", c.name, err, c.errHas)
		}
	}
}

// The test binary is built from this package, so it must carry our own stamp.
func TestOwnBinaryIsStamped(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Skip(err)
	}
	b, err := os.ReadFile(exe)
	if err != nil {
		t.Skip(err)
	}
	if len(Stamp()) == 0 {
		t.Fatal("empty stamp")
	}
	v, a, err := ReadStamp(b)
	if err != nil || v != Version || a != runtime.GOARCH {
		t.Fatalf("own stamp: %q %q %v (want %s %s)", v, a, err, Version, runtime.GOARCH)
	}
}

// Download with WantVer set: a signed build that is older than us, or for another CPU, is
// refused and nothing is written; a stamped newer build goes through.
func TestDownloadStampGate(t *testing.T) {
	ctx := context.Background()
	priv, pub := testKey(t)
	local := []string{"127.0.0.0/8", "::1/128"}
	dest := filepath.Join(t.TempDir(), "pwsentinel.exe")
	try := func(build []byte, wantVer, arch string) error {
		srv := gatewayStub(t, build, updsig.Sign(priv, build))
		pol := UpdatePolicy{PublicKey: pub, VPNRanges: local, WantVer: wantVer, WantArch: arch}
		_, err := Download(ctx, AgentURL(srv.URL, "amd64", "pwsentinel.exe"), dest, sum(build), pol)
		return err
	}
	if err := try(stamped("99.0.0", "amd64"), "99.0.0", "amd64"); err != nil {
		t.Fatalf("newer stamped build: %v", err)
	}
	if _, err := os.Stat(dest + ".new"); err != nil {
		t.Fatalf(".new not written: %v", err)
	}
	_ = os.Remove(dest + ".new")
	for _, c := range []struct {
		b              []byte
		ver, arch, why string
	}{
		{stamped("1.0.0", "amd64"), "1.0.0", "amd64", "older signed build replayed"},
		{stamped("99.0.0", "arm64"), "99.0.0", "amd64", "other CPU"},
		{[]byte("MZ unstamped"), "99.0.0", "amd64", "no stamp"},
		{stamped("98.0.0", "amd64"), "99.0.0", "amd64", "version differs from the reply"},
	} {
		if err := try(c.b, c.ver, c.arch); err == nil {
			t.Errorf("%s: accepted", c.why)
		}
		if _, err := os.Stat(dest + ".new"); err == nil {
			t.Errorf("%s: .new left on disk", c.why)
		}
	}
}
