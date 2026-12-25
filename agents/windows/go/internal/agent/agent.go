// Package agent: the PW Sentinel endpoint agent — the part that used to be the 1.x
// PowerShell scheduled task, now a long-running Windows service.
//
// Every cycle (when the policy's check-in interval is due, or on "report now"):
//  1. run the embedded collector (collect.ps1) as SYSTEM: it applies the cached policy
//     (or, in monitor mode, only says what it would change) and returns posture, network,
//     Tailscale state and, once a day, the installed-app inventory;
//  2. diff posture against the last run → events; keep undelivered events across cycles;
//  3. report over the VPN only, gzip JSON to the agent gateway on the server, which
//     identifies this node from its WireGuard address (no key lives on this machine);
//  4. take the policy from the reply, and a newer agent build if the policy allows
//     self-update: from a gateway inside the VPN ranges, Ed25519-signed (or, where allowed,
//     sha256-checked against the reply; trust.go).
//
// Off the VPN it reports nothing and keeps enforcing the last policy it had.
package agent

import (
	"bytes"
	"compress/gzip"
	"context"
	_ "embed"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/printedwicked/pw-sentinel/agents/windows/go/internal/ipc"
	"github.com/printedwicked/pw-sentinel/agents/windows/go/internal/paths"
)

// Version of this build. The gateway compares it with the build it serves.
const Version = "2.2.7"

//go:embed collect.ps1
var collectScript []byte

// State persists between cycles and restarts (ProgramData\PWSentinel\state.json).
// Field names match the 1.x agent's file so an upgraded machine keeps its policy and
// its posture baseline (no spurious "x -> y" events on the first exe run).
type State struct {
	LastReport    int64            `json:"last_report"`
	LastInventory int64            `json:"last_inventory"`
	Policy        map[string]any   `json:"policy,omitempty"`
	Posture       map[string]any   `json:"posture,omitempty"`
	DohSet        bool             `json:"doh_set"`
	UpdateNote    string           `json:"update_note,omitempty"`
	Updates       *updatesCache    `json:"updates,omitempty"`
	Pending       []map[string]any `json:"pending_events,omitempty"`
	DeviceID      int              `json:"device_id,omitempty"`
	DeviceName    string           `json:"device_name,omitempty"`
	VPNGuard      *ipc.VPNGuard    `json:"vpn_guard,omitempty"`
	Tailscale     *ipc.Tailscale   `json:"tailscale,omitempty"`
	LastTry       int64            `json:"last_try,omitempty"`
	LastError     string           `json:"last_error,omitempty"`
}

type updatesCache struct {
	At      int64 `json:"at"`
	Pending *int  `json:"pending,omitempty"`
}

// Config: C:\ProgramData\PWSentinel\config.json (SYSTEM + Administrators), all optional.
type Config struct {
	Gateway string `json:"gateway,omitempty"`
	// allow_unsigned_updates (absent = DefaultAllowUnsignedUpdates, off): when on, accepts
	// unsigned builds verified only by the sha256 from the hub reply. Leave it off once you
	// sign your builds. vpn_ranges (absent = DefaultVPNRanges): the gateway
	// must resolve inside these CIDRs before an update is fetched.
	AllowUnsignedUpdates *bool    `json:"allow_unsigned_updates,omitempty"`
	VPNRanges            []string `json:"vpn_ranges,omitempty"`
}

// collectorOut is what collect.ps1 prints.
type collectorOut struct {
	OK          bool             `json:"ok"`
	TS          tailscaleState   `json:"ts"`
	Device      map[string]any   `json:"device"`
	Posture     map[string]any   `json:"posture"`
	Net         map[string]any   `json:"net"`
	PolicyState map[string]any   `json:"policy_state"`
	DohSet      bool             `json:"doh_set"`
	Notes       []string         `json:"notes"`
	Apps        []map[string]any `json:"apps,omitempty"`
}

type tailscaleState = ipc.Tailscale

type gatewayReply struct {
	OK       int            `json:"ok"`
	Err      string         `json:"err"`
	ID       int            `json:"id"`
	Created  bool           `json:"created"`
	Name     string         `json:"name"`
	Accepted int            `json:"accepted"`
	Apps     int            `json:"apps"`
	Policy   map[string]any `json:"policy"`
	Agent    *agentInfo     `json:"agent"`
	VPNGuard *ipc.VPNGuard  `json:"vpn_guard"`
	DashKey  string         `json:"dash_key,omitempty"` // 2.2.4: a dashboard/crew key pushed from the Devices page, once
}

// agentInfo: the build the gateway serves for this platform/arch.
type agentInfo struct {
	Ver        string `json:"ver"`
	Sha256     string `json:"sha256"`
	TraySha256 string `json:"tray_sha256"`
	Kind       string `json:"kind"`
}

// Agent is the service's working state. One per process.
type Agent struct {
	Log       *Logger
	mu        sync.Mutex
	state     State
	cfg       Config
	status    ipc.Status
	force     chan struct{}
	client    *http.Client
	cycling   bool
	lastBytes int
	fails     int   // consecutive failed check-ins (backoff; not persisted)
	lastForce int64 // monotonic ns of the last forced check-in (spacing)
	// Exit asks the service to stop (after a self-update swapped the binary).
	Exit chan int
}

func New(echo bool) *Agent {
	a := &Agent{
		Log:   &Logger{echo: echo},
		force: make(chan struct{}, 1),
		Exit:  make(chan int, 1),
		client: &http.Client{Timeout: 90 * time.Second, Transport: &http.Transport{
			Proxy: nil, DisableKeepAlives: true, ResponseHeaderTimeout: 60 * time.Second,
		}},
	}
	_ = os.MkdirAll(paths.DataDir(), 0o755)
	_ = os.MkdirAll(paths.PublicDir(), 0o755)
	a.loadState()
	a.loadConfig()
	host, _ := os.Hostname()
	a.status = ipc.Status{Version: Version, Arch: paths.Arch(), Hostname: strings.ToUpper(host), State: "starting",
		Gateway: a.gateway(), DeviceID: a.state.DeviceID, DeviceName: a.state.DeviceName,
		LastReport: a.state.LastReport, UpdateNote: a.state.UpdateNote}
	a.refreshStatus("starting", "")
	return a
}

// ---------------------------------------------------------------- state / config

func (a *Agent) loadState() {
	b, err := os.ReadFile(paths.StateFile())
	if err != nil {
		return
	}
	_ = json.Unmarshal(b, &a.state)
}

func (a *Agent) saveState() {
	b, err := json.Marshal(a.state)
	if err != nil {
		return
	}
	tmp := paths.StateFile() + ".tmp"
	if err := os.WriteFile(tmp, b, 0o644); err != nil {
		a.Log.Printf("state save failed: %v", err)
		return
	}
	_ = os.Rename(tmp, paths.StateFile())
}

func (a *Agent) loadConfig() {
	b, err := os.ReadFile(paths.ConfigFile())
	if err == nil {
		_ = json.Unmarshal(b, &a.cfg)
	}
}

func (a *Agent) gateway() string {
	if a.cfg.Gateway != "" {
		return strings.TrimRight(a.cfg.Gateway, "/")
	}
	return paths.DefaultGateway
}

// updatePolicy: the rules a self-update runs under (trust.go), from the compiled-in key and config.json.
func (a *Agent) updatePolicy() UpdatePolicy {
	p := UpdatePolicy{PublicKey: UpdatePublicKey, AllowUnsigned: DefaultAllowUnsignedUpdates, VPNRanges: DefaultVPNRanges}
	if a.cfg.AllowUnsignedUpdates != nil {
		p.AllowUnsigned = *a.cfg.AllowUnsignedUpdates
	}
	if len(a.cfg.VPNRanges) > 0 {
		p.VPNRanges = a.cfg.VPNRanges
	}
	return p
}

func (a *Agent) policy() map[string]any {
	if a.state.Policy != nil {
		return a.state.Policy
	}
	return map[string]any{"report_s": float64(900), "pw_dns": true, "doh_off": true, "firewall": true, "defender_rt": true, "auto_update": true}
}

func (a *Agent) reportEvery() int {
	if v, ok := asNum(a.policy()["report_s"]); ok && v >= 300 {
		return int(v)
	}
	return 900
}

func (a *Agent) mode() string {
	if v, ok := asBool(a.policy()["monitor"]); ok && v {
		return "monitor"
	}
	return "enforce"
}

// ---------------------------------------------------------------- status (tray / CLI)

// Status returns a copy of the current status.
func (a *Agent) Status() ipc.Status {
	a.mu.Lock()
	defer a.mu.Unlock()
	s := a.status
	s.Findings = append([]ipc.Finding(nil), s.Findings...)
	s.Policy = append([]ipc.PolicyItem(nil), s.Policy...)
	return s
}

func (a *Agent) refreshStatus(state, detail string) {
	a.mu.Lock()
	s := &a.status
	s.State, s.Detail = state, detail
	s.DeviceID, s.DeviceName = a.state.DeviceID, a.state.DeviceName
	s.Mode = a.mode()
	s.LastReport, s.LastTry = a.state.LastReport, a.state.LastTry
	s.ReportS = a.reportEvery()
	s.NextReport = a.state.LastReport + int64(s.ReportS)
	s.Gateway = a.gateway()
	s.Findings = Findings(a.state.Posture)
	pst := map[string]any{}
	if a.state.Posture != nil {
		if v, ok := a.state.Posture["_policy_state"].(map[string]any); ok {
			pst = v
		}
	}
	s.Policy = PolicyItems(a.policy(), pst)
	s.UpdateNote = a.state.UpdateNote
	s.Tailscale, s.VPNGuard = a.state.Tailscale, a.state.VPNGuard
	if s.Tailscale != nil {
		s.VPNUp, s.VPNIP = s.Tailscale.Running, s.Tailscale.IP
	}
	s.Busy = a.cycling
	s.Updated = time.Now().Unix()
	cp := *s
	a.mu.Unlock()
	if b, err := json.Marshal(cp); err == nil {
		tmp := paths.StatusFile() + ".tmp"
		if os.WriteFile(tmp, b, 0o644) == nil {
			_ = os.Rename(tmp, paths.StatusFile())
		}
	}
}

// Force brings the next check-in forward. 2.2.7: any logged-on user can ask over the pipe, so
// forced check-ins are at least 20 s apart (the collector is a PowerShell run); a second
// click inside that window is dropped and reported as false.
func (a *Agent) Force() bool {
	a.mu.Lock()
	n := time.Since(monoBase).Nanoseconds()
	if a.lastForce != 0 && n-a.lastForce < int64(20*time.Second) {
		a.mu.Unlock()
		return false
	}
	a.lastForce = n
	a.mu.Unlock()
	a.kick()
	return true
}

// kick queues a check-in without the spacing (internal callers: VPN just came up).
func (a *Agent) kick() {
	select {
	case a.force <- struct{}{}:
	default:
	}
}

var monoBase = time.Now() // monotonic reference; wall-clock steps do not move it

// ---------------------------------------------------------------- main loop

// Run cycles until ctx is done. A cycle happens when the interval is due or Force was called.
func (a *Agent) Run(ctx context.Context) {
	a.Log.Printf("pwsentinel %s (%s) service started; gateway %s", Version, paths.Arch(), a.gateway())
	a.cleanupOld()
	if err := a.writeCollector(); err != nil {
		a.Log.Printf("cannot write collector: %v", err)
	}
	t := time.NewTicker(30 * time.Second)
	defer t.Stop()
	first := true
	rnd := rand.New(rand.NewSource(time.Now().UnixNano() ^ int64(os.Getpid())))
	retryAt := int64(0) // when the next retry after a failure is due (unix s)
	for {
		now := time.Now().Unix()
		var due bool
		switch {
		case first:
			due = true
		case now < a.state.LastTry || now < a.state.LastReport:
			// 2.2.7: the clock was stepped backwards (NTP, a VM restore): waiting for it to
			// catch up could silence the agent for hours. Pull the stamps back to now and
			// report once; a failing check-in then lands in the backoff case below instead
			a.Log.Printf("clock moved backwards; checking in now")
			if a.state.LastTry > now {
				a.state.LastTry = now
			}
			if a.state.LastReport > now {
				a.state.LastReport = now
			}
			a.saveState()
			due = true
		case a.state.LastTry > a.state.LastReport:
			// the last try failed (VPN down, gateway away). 2.2.7: back off 5 → 10 → 20 → 30 min
			// with a per-agent jitter, so a fleet coming back from an outage does not all run
			// the collector and hit the gateway in the same second, and a laptop off the VPN
			// does not spin PowerShell up every five minutes.
			if retryAt == 0 {
				retryAt = a.state.LastTry + int64(RetryDelay(a.fails, rnd.Float64()).Seconds())
			}
			due = now >= retryAt
		default:
			due = now-a.state.LastReport >= int64(a.reportEvery()-60)
		}
		if due {
			first = false
			retryAt = 0
			a.Cycle(ctx, false)
		}
		select {
		case <-ctx.Done():
			a.Log.Printf("service stopping")
			return
		case <-a.force:
			retryAt = 0
			a.Cycle(ctx, true)
		case <-t.C:
		}
	}
}

// RetryDelay is how long to wait after the fails-th consecutive failed check-in (fails >= 1),
// before jitter. u in [0,1) spreads it by ±20% so agents do not retry in lockstep.
func RetryDelay(fails int, u float64) time.Duration {
	if fails < 1 {
		fails = 1
	}
	d := 5 * time.Minute
	for i := 1; i < fails && d < 30*time.Minute; i++ {
		d *= 2
	}
	if d > 30*time.Minute {
		d = 30 * time.Minute
	}
	if u < 0 || u >= 1 {
		u = 0.5
	}
	return d + time.Duration(float64(d)*0.4*(u-0.5))
}

func (a *Agent) writeCollector() error {
	return os.WriteFile(collectorPath(), collectScript, 0o644)
}

func collectorPath() string { return filepath.Join(paths.DataDir(), "collect.ps1") }

// ensureCollector makes sure the script PowerShell is about to run as SYSTEM is byte-for-byte
// anyone who ever got write access to ProgramData\PWSentinel (a folder pre-created before
// install, a loosened ACL) could have had their own script run as SYSTEM every cycle. A file
// that differs is rewritten; if it still differs afterwards the cycle is refused.
func (a *Agent) ensureCollector() error {
	p := collectorPath()
	if b, err := os.ReadFile(p); err == nil && bytes.Equal(b, collectScript) {
		return nil
	}
	if err := a.writeCollector(); err != nil {
		return fmt.Errorf("collector script: %w", err)
	}
	b, err := os.ReadFile(p)
	if err != nil {
		return fmt.Errorf("collector script: %w", err)
	}
	if !bytes.Equal(b, collectScript) {
		return errors.New("collector script on disk is not ours and could not be replaced")
	}
	return nil
}

func (a *Agent) cleanupOld() {
	for _, f := range []string{paths.Exe() + ".old", paths.TrayExe() + ".old"} {
		_ = os.Remove(f)
	}
}

// ---------------------------------------------------------------- one cycle

// Cycle collects, reports and updates. dryRun prints the report instead of sending it.
func (a *Agent) Cycle(ctx context.Context, forced bool) {
	a.mu.Lock()
	if a.cycling {
		a.mu.Unlock()
		return
	}
	a.cycling = true
	a.mu.Unlock()
	defer func() {
		a.mu.Lock()
		a.cycling = false
		a.mu.Unlock()
	}()
	if forced {
		a.Log.Printf("check-in requested")
	}
	a.refreshStatus("reporting", "collecting")
	now := time.Now().Unix()
	a.state.LastTry = now

	pol := a.policy()
	mode := a.mode()
	withApps := now-a.state.LastInventory > 86400
	pendingUpd := a.state.Updates == nil || now-a.state.Updates.At > 43200

	// monitor mode: the hub sends every item off and asks that nothing stays applied.
	// Evaluate the items anyway (as "would apply") so the card shows what enforce would do.
	colPol := pol
	if mode == "monitor" {
		if a.state.DohSet {
			if err := a.runCollector(ctx, []string{"-Revert"}, nil); err == nil {
				a.state.DohSet = false
				a.Log.Printf("monitor mode: browser DNS policies removed")
			}
		}
		colPol = map[string]any{}
		for k, v := range pol {
			colPol[k] = v
		}
		for _, k := range []string{"pw_dns", "doh_off", "firewall", "defender_rt"} {
			colPol[k] = true
		}
	}
	pj, _ := json.Marshal(colPol)
	args := []string{"-Policy64", base64.StdEncoding.EncodeToString(pj), "-Mode", mode}
	if withApps {
		args = append(args, "-WithApps")
	}
	if pendingUpd {
		args = append(args, "-PendingUpdates")
	}
	if a.state.DohSet {
		args = append(args, "-DohSet")
	}
	var out collectorOut
	if err := a.runCollector(ctx, args, &out); err != nil {
		a.fails++
		a.Log.Printf("collector failed: %v", err)
		a.state.LastError = "collector: " + err.Error()
		a.saveState()
		a.refreshStatus("error", "collector failed: "+err.Error())
		return
	}
	for _, n := range out.Notes {
		a.Log.Printf("collector: %s", n)
	}
	a.state.DohSet = out.DohSet

	// policy results worth an event
	var events []map[string]any
	for _, k := range []string{"pw_dns", "doh_off", "firewall", "defender_rt"} {
		v, _ := out.PolicyState[k].(string)
		if strings.HasPrefix(v, "applied") || strings.HasPrefix(v, "failed") {
			a.Log.Printf("policy %s: %s", k, v)
			events = append(events, map[string]any{"k": "guard", "a": "policy", "w": k + ": " + v, "t": now})
		}
	}
	if mode == "enforce" {
		out.PolicyState["report_s"] = a.reportEvery()
		if v, ok := asBool(pol["auto_update"]); !ok || v {
			n := a.state.UpdateNote
			if n == "" {
				n = "ok"
			}
			out.PolicyState["auto_update"] = n
		} else {
			out.PolicyState["auto_update"] = "off"
		}
	} else {
		out.PolicyState["mode"] = "monitor"
	}

	// pending-updates cache (the online search is slow; at most every 12 h)
	if pendingUpd {
		c := &updatesCache{At: now}
		if n, ok := asNum(out.Posture["updates_pending"]); ok {
			v := int(n)
			c.Pending = &v
		}
		a.state.Updates = c
	} else if a.state.Updates != nil && a.state.Updates.Pending != nil {
		out.Posture["updates_pending"] = *a.state.Updates.Pending
	}

	// posture diff → events
	if prev := a.state.Posture; prev != nil {
		for k, nv := range out.Posture {
			if k == "listening" || k == "av_sig_age_d" || k == "last_update_d" || strings.HasPrefix(k, "_") {
				continue
			}
			ov, had := prev[k]
			if had && ov != nil && fmt.Sprint(ov) != fmt.Sprint(nv) {
				events = append(events, map[string]any{"k": "posture", "w": fmt.Sprintf("%s: %v -> %v", k, fmtV(ov), fmtV(nv)), "t": now})
			}
		}
	}
	posture := map[string]any{}
	for k, v := range out.Posture {
		posture[k] = v
	}
	posture["_policy_state"] = out.PolicyState // for the tray; stripped from the report
	a.state.Posture = posture
	a.state.Pending = append(a.state.Pending, events...)
	if len(a.state.Pending) > 500 {
		a.state.Pending = a.state.Pending[len(a.state.Pending)-500:]
	}
	ts := out.TS
	a.state.Tailscale = &ts
	a.mu.Lock()
	a.status.VPNUp, a.status.VPNIP = out.TS.Running, out.TS.IP
	a.mu.Unlock()

	if !out.TS.Running {
		a.fails++
		a.Log.Printf("VPN down - not reporting (policy still %sd)", mode)
		a.state.LastError = "VPN down"
		a.saveState()
		a.refreshStatus("vpn_down", "VPN is down; will retry")
		return
	}

	report := map[string]any{
		"v": 1, "agent_ver": Version,
		"agent":        map[string]any{"kind": "exe", "arch": paths.Arch(), "ver": Version},
		"device":       out.Device,
		"posture":      out.Posture,
		"net":          out.Net,
		"policy_state": out.PolicyState,
		"events":       a.state.Pending,
	}
	if len(a.state.Pending) == 0 {
		report["events"] = []any{}
	}
	if withApps {
		report["apps"] = out.Apps
	}
	a.refreshStatus("reporting", "sending")
	res, err := a.send(ctx, report)
	if err != nil {
		a.fails++
		a.Log.Printf("report failed: %v", err)
		a.state.LastError = err.Error()
		a.saveState()
		st := "error"
		if strings.Contains(err.Error(), "refused") {
			st = "refused"
		}
		a.refreshStatus(st, err.Error())
		return
	}
	a.state.LastReport = now
	a.state.LastError = ""
	a.fails = 0
	a.state.Pending = nil
	if withApps {
		a.state.LastInventory = now
	}
	if res.Policy != nil {
		a.state.Policy = res.Policy
	}
	a.state.DeviceID, a.state.DeviceName = res.ID, res.Name
	if res.VPNGuard != nil {
		a.state.VPNGuard = res.VPNGuard
	}
	if res.DashKey != "" {
		// 2.2.4: the admin pushed this machine's dashboard (or crew) key from the Devices page —
		// nobody is at the keyboard to type it. Stored service-side like a typed one, owned by
		// whoever is logged on at the console (2.2.7; unowned when nobody is).
		if err := SaveDashKeyFor(res.DashKey, ConsoleUserSID()); err != nil {
			a.Log.Printf("pushed dashboard key: could not store: %v", err)
			a.state.Pending = append(a.state.Pending, map[string]any{"k": "guard", "a": "audit", "w": "pushed dashboard key: store failed: " + err.Error(), "t": now})
		} else {
			a.Log.Printf("dashboard key received from Sentinel and stored (%d chars)", len(res.DashKey))
			a.state.Pending = append(a.state.Pending, map[string]any{"k": "guard", "a": "audit", "w": "dashboard key received from Sentinel", "t": now})
		}
	}
	extra := ""
	if res.Created {
		extra = ", new card"
	}
	if withApps {
		extra += fmt.Sprintf(", %d apps", res.Apps)
	}
	a.Log.Printf("reported as device #%d (%s)%s: %d events, %d bytes", res.ID, res.Name, extra, res.Accepted, a.lastBytes)
	a.saveState()
	a.refreshStatus("ok", "")

	// self-update: the build the reply names, checked by maybeUpdate (trust.go)
	if res.Agent != nil && res.Agent.Ver != "" {
		if v, ok := asBool(a.policy()["auto_update"]); !ok || v {
			a.maybeUpdate(ctx, res.Agent)
			a.saveState()
			a.refreshStatus("ok", "")
		}
	}
}

func fmtV(v any) string {
	switch t := v.(type) {
	case float64:
		if t == float64(int64(t)) {
			return strconv.FormatInt(int64(t), 10)
		}
	case bool:
		if t {
			return "True"
		}
		return "False"
	}
	return fmt.Sprint(v)
}

// ---------------------------------------------------------------- collector

func powershell() string {
	root := os.Getenv("SystemRoot")
	if root == "" {
		root = `C:\Windows`
	}
	return filepath.Join(root, "System32", "WindowsPowerShell", "v1.0", "powershell.exe")
}

// runCollector runs collect.ps1 with args and parses its JSON (into out, when given).
func (a *Agent) runCollector(ctx context.Context, args []string, out any) error {
	script := collectorPath()
	if err := a.ensureCollector(); err != nil {
		return err
	}
	cctx, cancel := context.WithTimeout(ctx, 9*time.Minute)
	defer cancel()
	full := append([]string{"-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", script}, args...)
	cmd := exec.CommandContext(cctx, powershell(), full...)
	cmd.SysProcAttr = hiddenProc()
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(stderr.String())
		if len(msg) > 300 {
			msg = msg[:300]
		}
		return fmt.Errorf("%v %s", err, msg)
	}
	if out == nil {
		return nil
	}
	// the JSON is the last line that starts with '{' (cmdlets may print noise before it)
	var line string
	for _, l := range strings.Split(stdout.String(), "\n") {
		l = strings.TrimSpace(l)
		if strings.HasPrefix(l, "{") {
			line = l
		}
	}
	if line == "" {
		return errors.New("no JSON from collector")
	}
	return json.Unmarshal([]byte(line), out)
}

// Collect runs the collector once without reporting (pwsentinel dryrun).
func (a *Agent) Collect(ctx context.Context, withApps bool) (map[string]any, error) {
	pj, _ := json.Marshal(a.policy())
	args := []string{"-Policy64", base64.StdEncoding.EncodeToString(pj), "-Mode", "none"}
	if withApps {
		args = append(args, "-WithApps")
	}
	var out map[string]any
	err := a.runCollector(ctx, args, &out)
	return out, err
}

// VPN runs tailscale up|down as SYSTEM and refreshes the Tailscale status; a check-in follows.
func (a *Agent) VPN(ctx context.Context, what string) (string, error) {
	if what != "up" && what != "down" {
		return "", errors.New("vpn: up or down")
	}
	var out struct {
		OK  bool          `json:"ok"`
		Out string        `json:"out"`
		TS  ipc.Tailscale `json:"ts"`
	}
	if err := a.runCollector(ctx, []string{"-Vpn", what}, &out); err != nil {
		return "", err
	}
	ts := out.TS
	a.state.Tailscale = &ts
	a.saveState()
	a.Log.Printf("VPN %s requested: %s (%s)", what, map[bool]string{true: "ok", false: "not confirmed"}[out.OK], strings.ReplaceAll(out.Out, "\n", " "))
	a.refreshStatus(a.status.State, a.status.Detail)
	if !out.OK {
		msg := out.Out
		if msg == "" {
			msg = "tailscale " + what + " did not take"
		}
		return msg, errors.New(msg)
	}
	a.kick() // the VPN state changed; check in regardless of forced-check-in spacing
	return out.Out, nil
}

// Revert undoes the browser DNS policies this agent set (uninstall).
func (a *Agent) Revert(ctx context.Context) error {
	if err := a.runCollector(ctx, []string{"-Revert"}, nil); err != nil {
		return err
	}
	a.state.DohSet = false
	a.saveState()
	a.Log.Printf("reverted: browser DNS policies removed")
	return nil
}

// ---------------------------------------------------------------- gateway

func (a *Agent) send(ctx context.Context, report map[string]any) (*gatewayReply, error) {
	body, err := json.Marshal(report)
	if err != nil {
		return nil, err
	}
	a.lastBytes = len(body)
	var gz bytes.Buffer
	w := gzip.NewWriter(&gz)
	_, _ = w.Write(body)
	_ = w.Close()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, a.gateway()+"/report", &gz)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Content-Encoding", "gzip")
	req.Header.Set("User-Agent", "pwsentinel/"+Version+" ("+paths.Arch()+")")
	resp, err := a.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	rb, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	var res gatewayReply
	if json.Unmarshal(rb, &res) != nil {
		return nil, fmt.Errorf("gateway answered %s", resp.Status)
	}
	if res.OK != 1 {
		if res.Err == "" {
			res.Err = resp.Status
		}
		return nil, fmt.Errorf("report refused: %s", res.Err)
	}
	return &res, nil
}
