package agent

import (
	"fmt"
	"strings"
	"time"

	"github.com/printedwicked/pw-sentinel/agents/windows/go/internal/ipc"
)

// Ago: "3 min ago", "never".
func Ago(ts int64) string {
	if ts == 0 {
		return "never"
	}
	d := time.Since(time.Unix(ts, 0))
	switch {
	case d < time.Minute:
		return "just now"
	case d < time.Hour:
		return fmt.Sprintf("%d min ago", int(d.Minutes()))
	case d < 48*time.Hour:
		return fmt.Sprintf("%d h ago", int(d.Hours()))
	default:
		return fmt.Sprintf("%d days ago", int(d.Hours()/24))
	}
}

// ProtectLabel: the one line the phone app shows ("Protected · VPN"), for PCs. The headline of the
// tray menu, the tooltip, the window and `pwsentinel status`. Protection means the VPN is up and
// PW Guard DNS is applied under an enforcing policy; monitor mode is named as such.
func ProtectLabel(s *ipc.Status) string {
	if s.State == "starting" {
		return "Starting…"
	}
	if !s.VPNUp || s.State == "vpn_down" {
		return "Unprotected · VPN down"
	}
	dns := ""
	for _, p := range s.Policy {
		if p.Key == "pw_dns" {
			if !p.Want {
				dns = "off"
			} else {
				dns = p.Result
			}
		}
	}
	switch {
	case s.Mode == "monitor":
		return "Monitoring · VPN " + s.VPNIP + " · not enforcing yet"
	case dns == "off":
		return "Unprotected · PW Guard DNS off in policy"
	case strings.HasPrefix(dns, "failed"):
		return "Unprotected · PW Guard DNS " + dns
	}
	return "Protected · VPN " + s.VPNIP
}

// StateLabel: the reporting line (second item in the tray menu).
func StateLabel(s *ipc.Status) string {
	switch s.State {
	case "ok":
		if s.DeviceID > 0 {
			return fmt.Sprintf("Reporting as #%d %s · %s", s.DeviceID, s.DeviceName, Ago(s.LastReport))
		}
		return "Reporting · " + Ago(s.LastReport)
	case "reporting":
		return "Checking in…"
	case "vpn_down":
		return "VPN is down · last report " + Ago(s.LastReport)
	case "refused":
		return "Refused by Sentinel (device paused?) · " + Ago(s.LastReport)
	case "error":
		return "Can't reach Sentinel · last report " + Ago(s.LastReport)
	case "starting":
		return "Starting…"
	}
	return s.State
}

// VPNLabel: one line for the VPN, as the phone app's Guard tab words it.
func VPNLabel(s *ipc.Status) string {
	t := s.Tailscale
	if t == nil {
		if s.VPNUp {
			return "VPN up · " + s.VPNIP
		}
		return "VPN down"
	}
	if !t.Installed {
		return "VPN: Tailscale not installed"
	}
	if !t.Running {
		st := t.State
		if st == "" {
			st = "down"
		}
		return "VPN down (" + st + ")"
	}
	l := "VPN up · " + t.IP
	if t.HubOnline != nil {
		if *t.HubOnline {
			if t.HubRelay != "" {
				l += " · hub via relay " + t.HubRelay
			} else {
				l += " · hub direct"
			}
		} else {
			l += " · hub unreachable"
		}
	}
	if t.ExitNode != "" {
		l += " · exit " + t.ExitNode
	}
	return l
}

// GuardLabel: PW Guard as the hub reported it on the last check-in.
func GuardLabel(s *ipc.Status) string {
	g := s.VPNGuard
	if g == nil || !g.Linked {
		if s.Tailscale != nil && s.Tailscale.CorpDNS != nil && *s.Tailscale.CorpDNS {
			return "PW Guard DNS on · not linked to a card yet"
		}
		return "PW Guard: not linked"
	}
	st := "off"
	if g.On {
		st = "on"
	}
	return fmt.Sprintf("PW Guard %s · %d lookups · %d refused · %d feed hits (24 h)", st, g.Lookups24h, g.Blocked24h, g.FeedHits)
}

// Pretty renders a status for "pwsentinel status".
func Pretty(s *ipc.Status) string {
	var b strings.Builder
	fmt.Fprintf(&b, "PW Sentinel agent %s (%s) on %s\n", s.Version, s.Arch, s.Hostname)
	fmt.Fprintf(&b, "  %s\n", ProtectLabel(s))
	fmt.Fprintf(&b, "  %s\n", StateLabel(s))
	if s.Detail != "" {
		fmt.Fprintf(&b, "  %s\n", s.Detail)
	}
	mode := "enforce"
	if s.Mode == "monitor" {
		mode = "monitor (observe only)"
	}
	fmt.Fprintf(&b, "  %s\n  %s\n", VPNLabel(s), GuardLabel(s))
	fmt.Fprintf(&b, "  mode %s · every %d min · gateway %s\n", mode, s.ReportS/60, s.Gateway)
	if len(s.Findings) == 0 {
		b.WriteString("  posture: no findings\n")
	} else {
		fmt.Fprintf(&b, "  posture: %d finding(s)\n", len(s.Findings))
		for _, f := range s.Findings {
			mark := "!"
			if f.Level == "bad" {
				mark = "X"
			}
			fmt.Fprintf(&b, "    %s %s\n", mark, f.Label)
		}
	}
	b.WriteString("  policy:\n")
	for _, p := range s.Policy {
		fmt.Fprintf(&b, "    %-24s %s\n", p.Label, p.Result)
	}
	if s.UpdateNote != "" && s.UpdateNote != "ok" {
		fmt.Fprintf(&b, "  update: %s\n", s.UpdateNote)
	}
	return strings.TrimRight(b.String(), "\n")
}
