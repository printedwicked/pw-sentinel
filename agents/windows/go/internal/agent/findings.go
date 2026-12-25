package agent

import (
	"fmt"
	"sort"

	"github.com/printedwicked/pw-sentinel/agents/windows/go/internal/ipc"
)

// PolicyLabels: the items Sentinel's Devices page can switch, in display order.
var PolicyLabels = []struct{ Key, Label string }{
	{"pw_dns", "PW Guard DNS"},
	{"doh_off", "Browser secure DNS off"},
	{"firewall", "Windows Firewall"},
	{"defender_rt", "Defender real-time"},
	{"auto_update", "Agent self-update"},
}

func asBool(v any) (bool, bool) {
	switch t := v.(type) {
	case bool:
		return t, true
	case float64:
		return t != 0, true
	case string:
		return t != "" && t != "false" && t != "0", true
	}
	return false, false
}

func asNum(v any) (float64, bool) {
	switch t := v.(type) {
	case float64:
		return t, true
	case int:
		return float64(t), true
	case int64:
		return float64(t), true
	}
	return 0, false
}

// Findings turns a posture map into the short list the tray shows. The rules mirror what
// the Devices page colours red/amber; nothing here changes the machine.
func Findings(p map[string]any) []ipc.Finding {
	var out []ipc.Finding
	add := func(key, label, level string) { out = append(out, ipc.Finding{Key: key, Label: label, Level: level}) }
	if v, ok := asBool(p["av"]); ok && !v {
		add("av", "No active antivirus", "bad")
	}
	if v, ok := asBool(p["defender_rt"]); ok && !v {
		if av, _ := p["av"].(string); av == "" {
			add("defender_rt", "Defender real-time protection is off", "bad")
		}
	}
	if v, ok := asBool(p["firewall"]); ok && !v {
		add("firewall", "Windows Firewall is off on a profile", "bad")
	}
	if v, ok := asBool(p["bitlocker"]); ok && !v {
		add("bitlocker", "System drive is not encrypted", "warn")
	}
	if v, ok := asBool(p["secure_boot"]); ok && !v {
		add("secure_boot", "Secure Boot is off", "warn")
	}
	if v, ok := asBool(p["uac"]); ok && !v {
		add("uac", "UAC is disabled", "bad")
	}
	if v, ok := asBool(p["smb1"]); ok && v {
		add("smb1", "SMBv1 is enabled", "bad")
	}
	if v, ok := asBool(p["guest"]); ok && v {
		add("guest", "Guest account is enabled", "warn")
	}
	if v, ok := asBool(p["autologon"]); ok && v {
		add("autologon", "Automatic sign-in is on", "warn")
	}
	if v, ok := asBool(p["pw_dns"]); ok && !v {
		add("pw_dns", "Not using PW Guard DNS", "warn")
	}
	if v, ok := asBool(p["doh_policy"]); ok && !v {
		add("doh_policy", "Browser secure DNS not locked off", "warn")
	}
	if v, ok := asBool(p["reboot_pending"]); ok && v {
		add("reboot_pending", "Restart pending", "warn")
	}
	if n, ok := asNum(p["updates_pending"]); ok && n > 0 {
		add("updates_pending", fmt.Sprintf("%d Windows update(s) pending", int(n)), "warn")
	}
	if n, ok := asNum(p["av_sig_age_d"]); ok && n > 7 {
		add("av_sig_age_d", fmt.Sprintf("Antivirus signatures %d days old", int(n)), "warn")
	}
	if n, ok := asNum(p["last_update_d"]); ok && n > 45 {
		add("last_update_d", fmt.Sprintf("No Windows update installed for %d days", int(n)), "warn")
	}
	if v, ok := asBool(p["tamper"]); ok && !v {
		if d, ok2 := asBool(p["defender_rt"]); ok2 && d {
			add("tamper", "Defender tamper protection is off", "warn")
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Level == "bad" && out[j].Level != "bad" })
	return out
}

// PolicyItems pairs the policy in force with what the last run did about each item.
func PolicyItems(policy map[string]any, state map[string]any) []ipc.PolicyItem {
	var out []ipc.PolicyItem
	for _, pl := range PolicyLabels {
		want := true
		if v, ok := asBool(policy[pl.Key]); ok {
			want = v
		}
		res, _ := state[pl.Key].(string)
		if res == "" {
			if want {
				res = "pending"
			} else {
				res = "off"
			}
		}
		out = append(out, ipc.PolicyItem{Key: pl.Key, Label: pl.Label, Want: want, Result: res})
	}
	return out
}
