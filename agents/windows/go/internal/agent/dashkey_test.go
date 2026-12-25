package agent

import "testing"

func TestDashRecordRoundTrip(t *testing.T) {
	k, o := decodeDashRecord(encodeDashRecord("abc123", "S-1-5-21-1-2-3-1001"))
	if k != "abc123" || o != "S-1-5-21-1-2-3-1001" {
		t.Fatalf("got %q %q", k, o)
	}
	// a 2.2.x file: the bare key, no owner
	k, o = decodeDashRecord([]byte("legacykey\n"))
	if k != "legacykey" || o != "" {
		t.Fatalf("legacy: got %q %q", k, o)
	}
	k, o = decodeDashRecord(encodeDashRecord("x", ""))
	if k != "x" || o != "" {
		t.Fatalf("no owner: got %q %q", k, o)
	}
	// garbage that looks like JSON is kept as a key rather than dropped
	if k, _ = decodeDashRecord([]byte("{not json")); k != "{not json" {
		t.Fatalf("bad json: got %q", k)
	}
}

func TestDashKeyAllowed(t *testing.T) {
	me, other := "S-1-5-21-1-2-3-1001", "S-1-5-21-1-2-3-1002"
	cases := []struct {
		owner, caller string
		admin, want   bool
	}{
		{me, me, false, true},        // the owner
		{me, other, false, false},    // another account on the same machine
		{me, "", false, false},       // identity unknown: fail closed
		{me, other, true, true},      // an administrator
		{me, "S-1-5-18", true, true}, // SYSTEM
		{"", other, false, true},     // unowned (legacy or pushed with nobody logged on)
		{"", "", false, true},
	}
	for _, c := range cases {
		if got := DashKeyAllowed(c.owner, c.caller, c.admin); got != c.want {
			t.Errorf("DashKeyAllowed(%q,%q,%v)=%v want %v", c.owner, c.caller, c.admin, got, c.want)
		}
	}
}
