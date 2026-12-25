package agent

import (
	"bytes"
	"errors"
	"fmt"
	"regexp"
	"runtime"
)

// bytes came from the signing key, but the version the gateway advertises in its reply is
// not signed. Someone who could alter that reply (or replay an older one) could point the
// agent at a genuine, signed, *older* build and have it installed as if it were newer. Every
// binary therefore carries its own version and arch in its bytes, and the agent reads them
// out of a downloaded build before swapping: the build must say it is the version the
// gateway promised, be for this CPU, and be newer than what is running.
//
// The stamp is a package variable, not a constant, and both binaries read it at start-up,
// so the linker keeps it in every build.

// StampPrefix opens the stamp; the version and arch follow, each closed by a NUL.
const StampPrefix = "\x00PWSENTINEL-BUILD\x00"

var buildStamp = StampPrefix + Version + "\x00" + runtime.GOARCH + "\x00"

// Stamp: this binary's own stamp (non-empty by construction; callers check len to keep it).
func Stamp() string { return buildStamp }

var stampRe = regexp.MustCompile(`^(\d+(?:\.\d+){1,3})\x00([a-z0-9]{3,8})\x00`)

var ErrNoStamp = errors.New("build carries no PW Sentinel version stamp")

// ReadStamp finds the stamp in a build and returns its version and arch. The prefix alone
// also appears in the binary (the code that looks for it), so every occurrence is tried and
// only one that is followed by "<ver>\x00<arch>\x00" counts; two different ones is an error.
func ReadStamp(b []byte) (ver, arch string, err error) {
	pre := []byte(StampPrefix)
	for off := 0; ; {
		i := bytes.Index(b[off:], pre)
		if i < 0 {
			break
		}
		at := off + i + len(pre)
		off = at
		end := at + 64
		if end > len(b) {
			end = len(b)
		}
		m := stampRe.FindSubmatch(b[at:end])
		if m == nil {
			continue
		}
		v, a := string(m[1]), string(m[2])
		if ver != "" && (v != ver || a != arch) {
			return "", "", fmt.Errorf("build carries two version stamps (%s/%s and %s/%s)", ver, arch, v, a)
		}
		ver, arch = v, a
	}
	if ver == "" {
		return "", "", ErrNoStamp
	}
	return ver, arch, nil
}

// CheckStamp: the downloaded build must be stamped as wantVer for wantArch, and newer than
// running. Fails closed on a missing stamp: every build since 2.2.7 has one, and the agent
// only ever moves forward.
func CheckStamp(b []byte, wantVer, wantArch, running string) error {
	ver, arch, err := ReadStamp(b)
	if err != nil {
		return err
	}
	if arch != wantArch {
		return fmt.Errorf("build is for %s, this machine is %s", arch, wantArch)
	}
	if ver != wantVer {
		return fmt.Errorf("build says it is %s, the gateway said %s", ver, wantVer)
	}
	if !VersionLess(running, ver) {
		return fmt.Errorf("build %s is not newer than the running %s (refusing a downgrade)", ver, running)
	}
	return nil
}
