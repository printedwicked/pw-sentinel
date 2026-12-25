package agent

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/printedwicked/pw-sentinel/agents/windows/go/internal/updsig"
)

// A build cut short on the wire (Content-Length promises more than arrives) is an error,
// not a short file that then fails the hash by luck.
func TestDownloadPartial(t *testing.T) {
	build := []byte("MZ pretend build, long enough to matter")
	priv, pub := testKey(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/agent/win/amd64/pwsentinel.exe":
			w.Header().Set("Content-Length", fmt.Sprint(len(build)))
			_, _ = w.Write(build[:len(build)/2])
			if f, ok := w.(http.Flusher); ok {
				f.Flush()
			}
			panic(http.ErrAbortHandler) // drop the connection mid-body
		case "/agent/win/amd64/pwsentinel.exe.sig":
			_, _ = w.Write(updsig.Sign(priv, build))
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	dest := filepath.Join(t.TempDir(), "pwsentinel.exe")
	local := []string{"127.0.0.0/8", "::1/128"}
	_, err := Download(context.Background(), AgentURL(srv.URL, "amd64", "pwsentinel.exe"), dest, sum(build), UpdatePolicy{PublicKey: pub, VPNRanges: local})
	if err == nil {
		t.Fatal("partial download accepted")
	}
	if _, serr := os.Stat(dest + ".new"); serr == nil {
		t.Fatal(".new left on disk after a partial download")
	}
}

// Over the size cap: refused before any hashing or signature work.
func TestDownloadTooLarge(t *testing.T) {
	priv, pub := testKey(t)
	big := make([]byte, maxBuild+1)
	srv := gatewayStub(t, big, updsig.Sign(priv, big))
	dest := filepath.Join(t.TempDir(), "pwsentinel.exe")
	local := []string{"127.0.0.0/8", "::1/128"}
	_, err := Download(context.Background(), AgentURL(srv.URL, "amd64", "pwsentinel.exe"), dest, sum(big), UpdatePolicy{PublicKey: pub, VPNRanges: local})
	if err == nil || !strings.Contains(err.Error(), "larger than") {
		t.Fatalf("oversize build: %v", err)
	}
}

func TestSwap(t *testing.T) {
	dir := t.TempDir()
	exe := filepath.Join(dir, "pwsentinel.exe")
	write := func(name, body string) {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	read := func(name string) string {
		b, _ := os.ReadFile(filepath.Join(dir, name))
		return string(b)
	}

	t.Run("new build takes the path, old kept as .old", func(t *testing.T) {
		write("pwsentinel.exe", "old")
		write("pwsentinel.exe.new", "new")
		if err := Swap(exe); err != nil {
			t.Fatal(err)
		}
		if read("pwsentinel.exe") != "new" || read("pwsentinel.exe.old") != "old" {
			t.Fatalf("exe=%q old=%q", read("pwsentinel.exe"), read("pwsentinel.exe.old"))
		}
		if _, err := os.Stat(exe + ".new"); err == nil {
			t.Fatal(".new still present")
		}
	})

	t.Run("no .new: the running build stays in place", func(t *testing.T) {
		write("pwsentinel.exe", "running")
		_ = os.Remove(exe + ".new")
		_ = os.Remove(exe + ".old")
		if err := Swap(exe); err == nil {
			t.Fatal("swap without a .new succeeded")
		}
		if read("pwsentinel.exe") != "running" {
			t.Fatalf("exe=%q after failed swap", read("pwsentinel.exe"))
		}
		if _, err := os.Stat(exe + ".old"); err == nil {
			t.Fatal(".old left behind after rollback")
		}
	})

	t.Run("a .new whose rename fails rolls the old one back", func(t *testing.T) {
		write("pwsentinel.exe", "running")
		// a directory in the way of the rename: os.Rename(file -> existing dir) fails on every OS
		_ = os.Remove(exe + ".new")
		if err := os.Mkdir(exe+".new", 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(exe+".new", "x"), []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
		err := Swap(exe)
		if err == nil {
			t.Skip("this platform renamed a non-empty directory over a file")
		}
		if read("pwsentinel.exe") != "running" {
			t.Fatalf("exe=%q after failed swap, want the old build back", read("pwsentinel.exe"))
		}
	})
}
