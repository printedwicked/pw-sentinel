// Package ipc: what the service tells the tray and the CLI, and what they may ask of it.
//
// Transport: the named pipe \\.\pipe\PWSentinel, one JSON request line in, one JSON
// reply line out. The pipe's ACL lets any authenticated user connect, because the window
// runs de-elevated as whoever is logged on. What each command may do from there:
//   - status, log: read-only, anyone.
//   - report: brings a check-in forward, anyone.
//   - vpn up|down: anyone logged on (the window's buttons). In enforce mode the service
//     brings the VPN back on its next cycle, so "down" is a pause, not an escape.
//   - dashkey get|set|clear: only the account that saved the key, or an administrator /
//     SYSTEM; the service reads the caller's identity from its process token (CallerOf).
//
// The same Status is also written to ProgramData\PWSentinel\public\status.json so the
// tray can show something even while the service is restarting.
package ipc

// Finding: one thing the tray shows as "needs attention" (derived from posture).
type Finding struct {
	Key   string `json:"key"`
	Label string `json:"label"`
	Level string `json:"level"` // warn | bad
}

// PolicyItem: one enforced item and what the last run did about it.
type PolicyItem struct {
	Key    string `json:"key"`
	Label  string `json:"label"`
	Want   bool   `json:"want"`
	Result string `json:"result"` // ok | applied | failed: ... | off | monitor: ...
}

// Tailscale: the VPN as the machine sees it (from tailscale status / prefs).
type Tailscale struct {
	Installed   bool   `json:"installed"`
	Running     bool   `json:"running"`
	State       string `json:"state"`
	IP          string `json:"ip"`
	Node        string `json:"node"`
	Tailnet     string `json:"tailnet"`
	Control     string `json:"control"`
	CorpDNS     *bool  `json:"corp_dns"`
	Version     string `json:"version"`
	ExitNode    string `json:"exit_node"`
	HubOnline   *bool  `json:"hub_online"`
	HubRelay    string `json:"hub_relay"`
	PeersOnline int    `json:"peers_online"`
	Peers       int    `json:"peers"`
}

// VPNGuard: PW Guard's view of this device, from the hub's report reply (same numbers the
// phone app shows on its Guard tab).
type VPNGuard struct {
	Linked     bool   `json:"linked"`
	On         bool   `json:"on"`
	Node       string `json:"node"`
	Host       string `json:"host"`
	At         int64  `json:"at"`
	Lookups24h int    `json:"lookups_24h"`
	Blocked24h int    `json:"blocked_24h"`
	FeedHits   int    `json:"feed_hits_24h"`
	FeedCount  int    `json:"feed_count"`
}

type Status struct {
	Version    string       `json:"version"`
	Arch       string       `json:"arch"`
	Hostname   string       `json:"hostname"`
	State      string       `json:"state"` // starting | ok | vpn_down | refused | error | reporting
	Detail     string       `json:"detail"`
	DeviceID   int          `json:"device_id"`
	DeviceName string       `json:"device_name"`
	Mode       string       `json:"mode"` // enforce | monitor
	LastReport int64        `json:"last_report"`
	LastTry    int64        `json:"last_try"`
	NextReport int64        `json:"next_report"`
	ReportS    int          `json:"report_s"`
	VPNUp      bool         `json:"vpn_up"`
	VPNIP      string       `json:"vpn_ip"`
	Tailscale  *Tailscale   `json:"tailscale,omitempty"`
	VPNGuard   *VPNGuard    `json:"vpn_guard,omitempty"`
	Gateway    string       `json:"gateway"`
	Findings   []Finding    `json:"findings"`
	Policy     []PolicyItem `json:"policy"`
	UpdateNote string       `json:"update_note"`
	Busy       bool         `json:"busy"`
	Updated    int64        `json:"updated"`
}

type Request struct {
	Cmd string `json:"cmd"` // status | report | log | vpn | dashkey
	N   int    `json:"n,omitempty"`
	Arg string `json:"arg,omitempty"` // vpn: up | down; dashkey: get | set | clear
	Val string `json:"val,omitempty"` // dashkey set: the key
}

type Reply struct {
	OK     bool     `json:"ok"`
	Err    string   `json:"err,omitempty"`
	Status *Status  `json:"status,omitempty"`
	Lines  []string `json:"lines,omitempty"`
}

// PipeSecurity: SYSTEM and Administrators full control; authenticated users read/write
// (they need both to send a request and read the answer).
const PipeSecurity = "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;AU)"
