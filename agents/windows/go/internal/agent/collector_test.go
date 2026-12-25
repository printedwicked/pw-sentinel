package agent

import (
	"os"
	"path/filepath"
	"testing"
)

// ProgramData is read from the environment, so a temp dir stands in for it here.
func TestEnsureCollector(t *testing.T) {
	root := t.TempDir()
	t.Setenv("ProgramData", root)
	if err := os.MkdirAll(filepath.Join(root, "PWSentinel"), 0o755); err != nil {
		t.Fatal(err)
	}
	a := &Agent{Log: &Logger{}}
	p := collectorPath()
	if filepath.Dir(p) != filepath.Join(root, "PWSentinel") {
		t.Fatalf("collector path %s not under the temp ProgramData", p)
	}

	// missing: written
	if err := a.ensureCollector(); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(p); string(b) != string(collectScript) {
		t.Fatal("written script differs from the embedded one")
	}
	// tampered: replaced
	if err := os.WriteFile(p, []byte("Start-Process calc.exe"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := a.ensureCollector(); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(p); string(b) != string(collectScript) {
		t.Fatal("tampered script was not replaced")
	}
	// cannot be replaced (a directory sits at the path): refused, not run
	if err := os.Remove(p); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(p, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := a.ensureCollector(); err == nil {
		t.Fatal("unreplaceable collector accepted")
	}
}
