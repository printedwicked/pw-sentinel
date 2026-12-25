package agent

import (
	"encoding/json"
	"testing"
)

func TestVersionLess(t *testing.T) {
	cases := []struct {
		a, b string
		want bool
	}{{"1.0.2", "2.0.0", true}, {"2.0.0", "2.0.0", false}, {"2.0.10", "2.0.9", false}, {"2.0", "2.0.1", true}, {"2.1", "2.0.9", false}}
	for _, c := range cases {
		if got := VersionLess(c.a, c.b); got != c.want {
			t.Errorf("VersionLess(%q,%q)=%v want %v", c.a, c.b, got, c.want)
		}
	}
}

func TestFindings(t *testing.T) {
	var p map[string]any
	_ = json.Unmarshal([]byte(`{"av":"Windows Defender","defender_rt":true,"firewall":false,"bitlocker":false,"secure_boot":true,
		"uac":true,"smb1":false,"guest":false,"autologon":true,"pw_dns":true,"doh_policy":true,"reboot_pending":false,
		"updates_pending":3,"av_sig_age_d":2,"last_update_d":10,"tamper":true,"listening":["3389/svchost"]}`), &p)
	f := Findings(p)
	keys := map[string]string{}
	for _, x := range f {
		keys[x.Key] = x.Level
	}
	if keys["firewall"] != "bad" || keys["bitlocker"] != "warn" || keys["autologon"] != "warn" || keys["updates_pending"] != "warn" {
		t.Fatalf("unexpected findings: %+v", f)
	}
	if _, ok := keys["defender_rt"]; ok {
		t.Fatalf("defender on should not be a finding")
	}
	if f[0].Level != "bad" {
		t.Fatalf("bad findings should sort first: %+v", f)
	}
	if len(Findings(map[string]any{"firewall": true, "uac": true})) != 0 {
		t.Fatalf("clean posture should have no findings")
	}
}

func TestPolicyItems(t *testing.T) {
	items := PolicyItems(map[string]any{"pw_dns": false, "firewall": true}, map[string]any{"firewall": "applied"})
	if len(items) != len(PolicyLabels) {
		t.Fatalf("want %d items, got %d", len(PolicyLabels), len(items))
	}
	for _, it := range items {
		switch it.Key {
		case "pw_dns":
			if it.Want || it.Result != "off" {
				t.Errorf("pw_dns: %+v", it)
			}
		case "firewall":
			if !it.Want || it.Result != "applied" {
				t.Errorf("firewall: %+v", it)
			}
		case "doh_off":
			if !it.Want || it.Result != "pending" {
				t.Errorf("doh_off default: %+v", it)
			}
		}
	}
}

func TestStateCompatWith1x(t *testing.T) {
	// a state.json written by the 1.x PowerShell agent
	raw := `{"last_report":1762400000,"last_inventory":1762300000,"doh_set":true,"update_note":"ok: 1.0.2",
		"policy":{"report_s":900,"pw_dns":true,"doh_off":true,"firewall":true,"defender_rt":true,"auto_update":true},
		"posture":{"firewall":true,"bitlocker":false},"updates":{"at":1762390000,"pending":2}}`
	var s State
	if err := json.Unmarshal([]byte(raw), &s); err != nil {
		t.Fatal(err)
	}
	if s.LastReport != 1762400000 || !s.DohSet || s.Updates == nil || *s.Updates.Pending != 2 || s.Posture["bitlocker"] != false {
		t.Fatalf("1.x state not carried over: %+v", s)
	}
}
