package agent

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"os"
	"strconv"
	"strings"

	"github.com/printedwicked/pw-sentinel/agents/windows/go/internal/updsig"
)

// VersionLess reports whether a < b for dotted versions ("2.0.1" < "2.1.0").
func VersionLess(a, b string) bool {
	pa, pb := strings.Split(a, "."), strings.Split(b, ".")
	for i := 0; i < len(pa) || i < len(pb); i++ {
		var x, y int
		if i < len(pa) {
			x, _ = strconv.Atoi(strings.TrimSpace(pa[i]))
		}
		if i < len(pb) {
			y, _ = strconv.Atoi(strings.TrimSpace(pb[i]))
		}
		if x != y {
			return x < y
		}
	}
	return false
}

// AgentURL: where the gateway serves this platform's build.
func AgentURL(gateway, arch, file string) string {
	return fmt.Sprintf("%s/agent/win/%s/%s", strings.TrimRight(gateway, "/"), arch, file)
}

// maxBuild: the largest build the agent will take (the exe is ~7 MB).
const maxBuild = 64 << 20

// Download fetches url and, when pol accepts it (CheckBuild: sha256 from the hub reply, the
// <url>.sig beside it, the unsigned-updates flag), writes it to path+".new". Returns how the build was
// trusted. Nothing unverified is left on disk.
//
// was "sha256 from the reply, or else from the
// X-Agent-Sha256 header of the same response"; the header fallback is gone, the signature check
// is new, and every connection must land inside the VPN ranges.
func Download(ctx context.Context, url, path, want string, pol UpdatePolicy) (string, error) {
	ps, err := parseRanges(pol.VPNRanges)
	if err != nil {
		return "", err
	}
	dl := updateClient(ps)
	data, status, err := fetch(ctx, dl, url, maxBuild)
	if err != nil {
		return "", err
	}
	if status != http.StatusOK {
		return "", fmt.Errorf("%s: HTTP %d", url, status)
	}
	sig, status, err := fetch(ctx, dl, url+updsig.SigSuffix, 4<<10)
	switch {
	case err != nil:
		return "", fmt.Errorf("signature: %w", err) // try again next cycle rather than guess
	case status == http.StatusNotFound:
		sig = nil // no .sig on the gateway (unsigned build, or an older gateway)
	case status != http.StatusOK:
		return "", fmt.Errorf("%s%s: HTTP %d", url, updsig.SigSuffix, status)
	}
	how, err := pol.CheckBuild(data, want, sig)
	if err != nil {
		return "", err
	}
	// 2.2.7: the signed bytes must also say they are the promised version, for this CPU, and
	// newer than us; the version in the gateway reply alone is not signed (see stamp.go).
	if pol.WantVer != "" {
		if err := CheckStamp(data, pol.WantVer, pol.WantArch, Version); err != nil {
			return "", err
		}
	}
	tmp := path + ".new"
	if err := os.WriteFile(tmp, data, 0o755); err != nil {
		_ = os.Remove(tmp)
		return "", err
	}
	return how, nil
}

// fetch GETs url into memory (at most limit bytes; more is an error, not a silent cut).
func fetch(ctx context.Context, c *http.Client, url string, limit int64) ([]byte, int, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, 0, err
	}
	req.Header.Set("User-Agent", "pwsentinel/"+Version)
	resp, err := c.Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4<<10))
		return nil, resp.StatusCode, nil
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return nil, 0, err
	}
	if int64(len(b)) > limit {
		return nil, 0, fmt.Errorf("%s: larger than %d bytes", url, limit)
	}
	return b, resp.StatusCode, nil
}

// Swap replaces a (possibly running) exe: Windows allows renaming a running image, so
// the old one moves aside as .old and the new one takes its path. The .old is removed
// on the next service start.
func Swap(path string) error {
	_ = os.Remove(path + ".old")
	if err := os.Rename(path, path+".old"); err != nil && !os.IsNotExist(err) {
		return err
	}
	if err := os.Rename(path+".new", path); err != nil {
		_ = os.Rename(path+".old", path)
		return err
	}
	return nil
}
