// pwsentinel-tray.exe — the notification-area icon for the PW Sentinel agent.
//
// Runs in the signed-in user's session (HKLM Run key, no elevation). It asks the service
// over the named pipe what it is doing and shows: reporting state, the device card it is,
// posture findings, the policy in force and what the last run did about each item, and
// "Check in now". It never changes the machine itself.
package main

import (
	_ "embed"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/getlantern/systray"
	"github.com/printedwicked/pw-sentinel/agents/windows/go/internal/agent"
	"github.com/printedwicked/pw-sentinel/agents/windows/go/internal/ipc"
	"github.com/printedwicked/pw-sentinel/agents/windows/go/internal/paths"
	"golang.org/x/sys/windows"
)

//go:embed assets/ok.ico
var icoOK []byte

//go:embed assets/warn.ico
var icoWarn []byte

//go:embed assets/bad.ico
var icoBad []byte

//go:embed assets/off.ico
var icoOff []byte

//go:embed assets/busy.ico
var icoBusy []byte

const maxFindings = 12

var (
	mWindow, mTitle, mState, mSent, mVPN, mGuard, mMode, mVpnBtn, mFindings, mPolicy, mReport, mOpen, mLog, mVersion, mQuit *systray.MenuItem
	mFinding                                                                                                                [maxFindings]*systray.MenuItem
	mPolicyItem                                                                                                             []*systray.MenuItem
	lastIcon                                                                                                                string
	mu                                                                                                                      sync.Mutex
)

func main() {
	if len(agent.Stamp()) == 0 { // keeps the build stamp in the binary (agent/stamp.go)
		os.Exit(2)
	}
	if len(os.Args) > 1 && os.Args[1] == "window" {
		runWindow()
		return
	}
	if len(os.Args) > 1 && os.Args[1] == "key" { // pwsentinel-tray key [check|set VALUE|clear]
		keyCmd(os.Args[2:])
		return
	}
	// one tray per session
	h, err := windows.CreateMutex(nil, false, windows.StringToUTF16Ptr("Local\\PWSentinelTray"))
	if err == windows.ERROR_ALREADY_EXISTS {
		return
	}
	systray.Run(onReady, func() {})
	// 2.2.3: hand over to the swapped-in tray only after this instance has let go of the
	// icon and the single-instance mutex. Starting it before quitting (2.1-2.2.2) made the
	// new tray exit at once as a "duplicate", and the icon was gone until the next sign-in.
	if relaunch {
		if h != 0 {
			_ = windows.CloseHandle(h)
		}
		if exe, err := os.Executable(); err == nil {
			_ = exec.Command(exe).Start()
		}
	}
}

// relaunch is set when a newer tray binary has been swapped in under our path.
var relaunch bool

func onReady() {
	systray.SetIcon(icoOff)
	systray.SetTooltip("PW Sentinel")
	mWindow = systray.AddMenuItem("Open PW Sentinel", "This device's status, posture, policy and log — and the fleet")
	systray.AddSeparator()
	mTitle = systray.AddMenuItem("PW Sentinel", "")
	mTitle.Disable()
	mState = systray.AddMenuItem("Starting…", "")
	mState.Disable()
	mSent = systray.AddMenuItem("Sentinel: —", "")
	mSent.Disable()
	mVPN = systray.AddMenuItem("VPN: —", "")
	mVPN.Disable()
	mGuard = systray.AddMenuItem("PW Guard: —", "")
	mGuard.Disable()
	mMode = systray.AddMenuItem("", "")
	mMode.Disable()
	mVpnBtn = systray.AddMenuItem("Reconnect VPN", "tailscale up")
	mVpnBtn.Hide()
	systray.AddSeparator()
	mFindings = systray.AddMenuItem("Posture", "What Sentinel flags on this machine")
	for i := range mFinding {
		mFinding[i] = mFindings.AddSubMenuItem("", "")
		mFinding[i].Disable()
		mFinding[i].Hide()
	}
	mPolicy = systray.AddMenuItem("Policy", "What the agent keeps true, from Sentinel's Devices page")
	for _, p := range agent.PolicyLabels {
		it := mPolicy.AddSubMenuItem(p.Label, "")
		it.Disable()
		mPolicyItem = append(mPolicyItem, it)
	}
	systray.AddSeparator()
	mReport = systray.AddMenuItem("Check in now", "Report to Sentinel right away")
	mOpen = systray.AddMenuItem("Open Sentinel devices page", paths.SentinelURL)
	mLog = systray.AddMenuItem("Show agent log", "")
	systray.AddSeparator()
	mVersion = systray.AddMenuItem(fmt.Sprintf("Agent %s (%s)", agent.Version, paths.Arch()), "")
	mVersion.Disable()
	mQuit = systray.AddMenuItem("Hide tray icon", "The service keeps running; the icon returns at next sign-in")

	go func() {
		for {
			select {
			case <-mWindow.ClickedCh:
				openWindow()
			case <-mVpnBtn.ClickedCh:
				what := "up"
				if strings.HasPrefix(mVpnBtn.String(), "Disconnect") {
					what = "down"
				}
				mVpnBtn.Disable()
				setIcon("busy")
				_, _ = ipc.Call(ipc.Request{Cmd: "vpn", Arg: what}, 60*time.Second)
				mVpnBtn.Enable()
				refresh()
			case <-mReport.ClickedCh:
				_, _ = ipc.Call(ipc.Request{Cmd: "report"}, 3*time.Second)
				setIcon("busy")
				time.Sleep(2 * time.Second)
				refresh()
			case <-mOpen.ClickedCh:
				openURL(paths.SentinelURL)
			case <-mLog.ClickedCh:
				showLog()
			case <-mQuit.ClickedCh:
				systray.Quit()
				return
			}
		}
	}()
	go func() {
		for {
			refresh()
			time.Sleep(20 * time.Second)
		}
	}()
	go ensureStartMenu()
	go func() { // Windows 11 parks new icons in the overflow; ask for a taskbar spot once it exists
		for i := 0; i < 6; i++ {
			time.Sleep(5 * time.Second)
			promoteTrayIcon()
		}
	}()
}

func setIcon(kind string) {
	mu.Lock()
	defer mu.Unlock()
	if kind == lastIcon {
		return
	}
	lastIcon = kind
	switch kind {
	case "ok":
		systray.SetIcon(icoOK)
	case "warn":
		systray.SetIcon(icoWarn)
	case "bad":
		systray.SetIcon(icoBad)
	case "busy":
		systray.SetIcon(icoBusy)
	default:
		systray.SetIcon(icoOff)
	}
}

func refresh() {
	st, err := fetchStatus()
	if err != nil {
		setIcon("off")
		mState.SetTitle("Agent service is not running")
		mSent.SetTitle("Sentinel: —")
		mVPN.SetTitle("VPN: —")
		mGuard.SetTitle("PW Guard: —")
		mMode.SetTitle("Start it: services.msc → PW Sentinel Agent")
		mVpnBtn.Hide()
		systray.SetTooltip("PW Sentinel — service not running")
		mFindings.SetTitle("Posture")
		return
	}
	// a newer tray binary was swapped in by the service's self-update: run it instead
	// (main starts it once systray has shut down and the mutex is released)
	if st.Version != "" && st.Version != agent.Version && agent.VersionLess(agent.Version, st.Version) {
		relaunch = true
		systray.Quit()
		return
	}
	mTitle.SetTitle("PW Sentinel · " + st.Hostname)
	protect := agent.ProtectLabel(st) // 2.1.2: the phone app's one-liner — Protected · VPN …
	mState.SetTitle(protect)
	mSent.SetTitle("Sentinel: " + agent.StateLabel(st))
	mVPN.SetTitle(agent.VPNLabel(st))
	mGuard.SetTitle(agent.GuardLabel(st))
	mode := "Mode: enforce"
	if st.Mode == "monitor" {
		mode = "Mode: monitor (observe only)"
	}
	mMode.SetTitle(fmt.Sprintf("%s · every %d min", mode, st.ReportS/60))
	if st.Tailscale != nil && st.Tailscale.Installed {
		if st.Tailscale.Running {
			mVpnBtn.SetTitle("Disconnect VPN")
			mVpnBtn.SetTooltip("tailscale down — Sentinel stops reporting until it is back")
		} else {
			mVpnBtn.SetTitle("Reconnect VPN")
			mVpnBtn.SetTooltip("tailscale up")
		}
		mVpnBtn.Show()
	} else {
		mVpnBtn.Hide()
	}

	bad := 0
	for i := range mFinding {
		if i < len(st.Findings) {
			f := st.Findings[i]
			mark := "⚠"
			if f.Level == "bad" {
				mark = "✖"
				bad++
			}
			mFinding[i].SetTitle(mark + " " + f.Label)
			mFinding[i].Show()
		} else {
			mFinding[i].Hide()
		}
	}
	if len(st.Findings) == 0 {
		mFindings.SetTitle("Posture: all clear")
	} else {
		mFindings.SetTitle(fmt.Sprintf("Posture: %d finding(s)", len(st.Findings)))
	}
	for i, p := range st.Policy {
		if i >= len(mPolicyItem) {
			break
		}
		res := p.Result
		if !p.Want {
			res = "off"
		}
		mPolicyItem[i].SetTitle(fmt.Sprintf("%s — %s", p.Label, res))
	}
	if st.UpdateNote != "" && st.UpdateNote != "ok" && !strings.HasPrefix(st.UpdateNote, "ok:") {
		mVersion.SetTitle(fmt.Sprintf("Agent %s (%s) · update %s", st.Version, st.Arch, st.UpdateNote))
	} else {
		mVersion.SetTitle(fmt.Sprintf("Agent %s (%s)", st.Version, st.Arch))
	}

	icon := "ok"
	switch {
	case st.Busy:
		icon = "busy"
	case st.State == "vpn_down" || st.State == "error" || st.State == "refused" || st.State == "starting":
		icon = "off"
	case strings.HasPrefix(protect, "Unprotected"):
		icon = "off"
	case bad > 0:
		icon = "bad"
	case len(st.Findings) > 0:
		icon = "warn"
	}
	setIcon(icon)
	tip := "PW Sentinel — " + protect + "\n" + agent.VPNLabel(st)
	if len(st.Findings) > 0 {
		tip += fmt.Sprintf("\n%d posture finding(s)", len(st.Findings))
	}
	if len(tip) > 120 {
		tip = tip[:120]
	}
	systray.SetTooltip(tip)
}

// fetchStatus asks the service; if it is restarting, falls back to the status file it wrote.
func fetchStatus() (*ipc.Status, error) {
	r, err := ipc.Call(ipc.Request{Cmd: "status"}, 3*time.Second)
	if err == nil && r.Status != nil {
		return r.Status, nil
	}
	b, rerr := os.ReadFile(paths.StatusFile())
	if rerr != nil {
		if err == nil {
			err = rerr
		}
		return nil, err
	}
	var st ipc.Status
	if json.Unmarshal(b, &st) != nil || time.Since(time.Unix(st.Updated, 0)) > 20*time.Minute {
		return nil, fmt.Errorf("stale status")
	}
	return &st, nil
}

func openURL(u string) {
	c := exec.Command("rundll32", "url.dll,FileProtocolHandler", u)
	c.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	_ = c.Start()
}

func showLog() {
	r, err := ipc.Call(ipc.Request{Cmd: "log", N: 200}, 5*time.Second)
	if err != nil || !r.OK {
		return
	}
	p := filepath.Join(os.TempDir(), "pwsentinel-agent.log")
	_ = os.WriteFile(p, []byte(strings.Join(r.Lines, "\r\n")+"\r\n"), 0o644)
	_ = exec.Command("notepad.exe", p).Start()
}

// keyCmd: the dashboard key from a prompt (what the window's "Sentinel key…" does).
func keyCmd(args []string) {
	attachConsole()
	switch {
	case len(args) == 0 || args[0] == "check":
		k, err := loadDashKey()
		switch {
		case err != nil:
			fmt.Printf("dashboard key: service did not answer: %v\n", err)
		case k == "":
			fmt.Printf("dashboard key: none saved (%s)\n", dashKeyFile())
		default:
			fmt.Printf("dashboard key: saved, %d chars, %s\n", len(k), dashKeyFile())
		}
	case args[0] == "set" && len(args) == 2:
		if err := saveDashKey(args[1]); err != nil {
			fmt.Printf("dashboard key: save failed: %v\n", err)
			os.Exit(1)
		}
		fmt.Printf("dashboard key: saved to %s\n", dashKeyFile())
	case args[0] == "clear":
		_ = saveDashKey("")
		fmt.Println("dashboard key: cleared")
	default:
		fmt.Println("usage: pwsentinel-tray key [check|set VALUE|clear]")
	}
}
