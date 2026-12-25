package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

// A directory junction planted under the data dir must never be recursed over by the
// installer's icacls: prepareOwnedDir either refuses (our dir) or moves the dir aside
// (someone else's dir) — in both cases the dir that remains holds no junction.
func TestPrepareOwnedDirJunction(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "PWSentinel")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(root, "target")
	if err := os.MkdirAll(target, 0o755); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command("cmd", "/c", "mklink", "/J", filepath.Join(dir, "x"), target).CombinedOutput(); err != nil {
		t.Skipf("mklink /J unavailable: %v %s", err, out)
	}
	fi, err := os.Lstat(filepath.Join(dir, "x"))
	if err != nil || !isReparsePoint(fi) {
		t.Fatalf("junction not seen as reparse point: %v %v", fi, err)
	}
	err = prepareOwnedDir(dir)
	if ownedByAdmins(filepath.Join(root)) {
		if err == nil {
			t.Fatal("admin-owned dir with a junction inside: want refusal")
		}
	} else if err != nil {
		t.Fatalf("foreign dir: want moved aside, got %v", err)
	} else if _, err := os.Lstat(filepath.Join(dir, "x")); err == nil {
		t.Fatal("junction still present after moving the dir aside")
	}
	// a fresh dir passes
	if err := prepareOwnedDir(filepath.Join(root, "fresh")); err != nil {
		t.Fatal(err)
	}
}
