// pwsentinel.exe — the PW Sentinel agent for Windows PCs, laptops and tablets on the VPN.
//
//	pwsentinel install [-gateway URL] [-quiet]   install or upgrade (asks for elevation), first report
//	                   [-allow-unsigned-updates on|off] [-vpn-ranges "CIDR ..."]   update trust (config.json)
//	pwsentinel uninstall                          remove service, tray, files; undo browser DNS policies
//	pwsentinel status                             what the service is doing (also the tray's view)
//	pwsentinel report                             check in now
//	pwsentinel log [-n 30]                        tail the agent log
//	pwsentinel dryrun [-apps]                     run the collector and print the report; change nothing
//	pwsentinel run                                run the agent in this console (debugging)
//	pwsentinel version
//
// The service itself is started by the Service Control Manager with "service".
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/printedwicked/pw-sentinel/agents/windows/go/internal/agent"
	"github.com/printedwicked/pw-sentinel/agents/windows/go/internal/ipc"
	"github.com/printedwicked/pw-sentinel/agents/windows/go/internal/paths"
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/eventlog"
	"golang.org/x/sys/windows/svc/mgr"

	"github.com/Microsoft/go-winio"
)

func main() {
	if len(agent.Stamp()) == 0 { // keeps the build stamp in the binary (stamp.go)
		os.Exit(2)
	}
	if len(os.Args) < 2 {
		inService, _ := svc.IsWindowsService()
		if inService {
			runService()
			return
		}
		usage()
		return
	}
	cmd := strings.ToLower(os.Args[1])
	args := os.Args[2:]
	var err error
	switch cmd {
	case "service":
		runService()
	case "run":
		err = runConsole()
	case "install":
		err = install(args)
	case "uninstall", "remove":
		err = uninstall()
	case "status":
		err = status(args)
	case "report", "now":
		err = reportNow()
	case "log":
		err = showLog(args)
	case "vpn":
		err = vpnCmd(args)
	case "dryrun", "dry-run":
		err = dryRun(args)
	case "version", "-v", "--version":
		fmt.Printf("pwsentinel %s (%s)\n", agent.Version, paths.Arch())
	default:
		usage()
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Printf(`PW Sentinel agent %s (%s)

  pwsentinel install [-gateway URL] [-quiet]   install or upgrade, then report once
             [-allow-unsigned-updates on|off] [-vpn-ranges "CIDR ..."]   self-update trust
  pwsentinel uninstall                         remove everything, undo browser DNS policies
  pwsentinel status                             what the service is doing
  pwsentinel report                             check in now
  pwsentinel log [-n 30]                        tail the agent log
  pwsentinel vpn up|down                        reconnect / disconnect the VPN (Tailscale)
  pwsentinel dryrun [-apps]                     print the report; change nothing, send nothing
  pwsentinel version
`, agent.Version, paths.Arch())
}

func say(f string, a ...any) { fmt.Printf("[PW Sentinel] "+f+"\n", a...) }

func onOff(b bool) string {
	if b {
		return "on"
	}
	return "off"
}

// ---------------------------------------------------------------- service

type handler struct{ a *agent.Agent }

func (h *handler) Execute(_ []string, r <-chan svc.ChangeRequest, s chan<- svc.Status) (bool, uint32) {
	const accepted = svc.AcceptStop | svc.AcceptShutdown
	s <- svc.Status{State: svc.StartPending}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { h.a.Run(ctx); close(done) }()
	s <- svc.Status{State: svc.Running, Accepts: accepted}
	for {
		select {
		case code := <-h.a.Exit:
			cancel()
			<-done
			s <- svc.Status{State: svc.StopPending}
			if code == 0 {
				return false, 0 // clean stop; the update's helper starts us again on the new binary
			}
			return true, uint32(code) // non-zero: the SCM's recovery action restarts us
		case c := <-r:
			switch c.Cmd {
			case svc.Interrogate:
				s <- c.CurrentStatus
			case svc.Stop, svc.Shutdown:
				s <- svc.Status{State: svc.StopPending}
				cancel()
				select {
				case <-done:
				case <-time.After(20 * time.Second):
				}
				return false, 0
			}
		}
	}
}

func runService() {
	a := agent.New(false)
	if el, err := eventlog.Open(paths.EventSource); err == nil {
		_ = el.Info(1, fmt.Sprintf("PW Sentinel agent %s starting", agent.Version))
		_ = el.Close()
	}
	go servePipe(a)
	_ = svc.Run(paths.ServiceName, &handler{a: a})
}

func runConsole() error {
	a := agent.New(true)
	go servePipe(a)
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt)
	defer cancel()
	say("running in the console; Ctrl+C stops")
	go func() {
		<-a.Exit
		say("binary replaced by self-update; exiting")
		cancel()
	}()
	a.Run(ctx)
	return nil
}

// ---------------------------------------------------------------- install / uninstall

func elevated() bool {
	return windows.GetCurrentProcessToken().IsElevated()
}

// relaunchElevated re-runs this exe with the same arguments through UAC and waits for it.
func relaunchElevated() error {
	exe, _ := os.Executable()
	verb, _ := windows.UTF16PtrFromString("runas")
	file, _ := windows.UTF16PtrFromString(exe)
	params, _ := windows.UTF16PtrFromString(quoteArgs(os.Args[1:]))
	cwd, _ := os.Getwd()
	dir, _ := windows.UTF16PtrFromString(cwd)
	info := shellExecuteInfo{
		Mask: 0x00000040 /* SEE_MASK_NOCLOSEPROCESS */, Verb: verb, File: file, Parameters: params, Directory: dir, Show: 1,
	}
	info.Size = uint32(unsafeSizeof(info))
	if err := shellExecuteEx(&info); err != nil {
		return err
	}
	if info.Process != 0 {
		_, _ = windows.WaitForSingleObject(windows.Handle(info.Process), windows.INFINITE)
		var code uint32
		_ = windows.GetExitCodeProcess(windows.Handle(info.Process), &code)
		_ = windows.CloseHandle(windows.Handle(info.Process))
		if code != 0 {
			os.Exit(int(code))
		}
	}
	return nil
}

func quoteArgs(a []string) string {
	out := make([]string, len(a))
	for i, s := range a {
		if strings.ContainsAny(s, " \t\"") {
			s = `"` + strings.ReplaceAll(s, `"`, `\"`) + `"`
		}
		out[i] = s
	}
	return strings.Join(out, " ")
}

func install(args []string) error {
	fs := flag.NewFlagSet("install", flag.ContinueOnError)
	gateway := fs.String("gateway", "", "agent gateway URL (default "+paths.DefaultGateway+")")
	quiet := fs.Bool("quiet", false, "no first-report wait, no tray start")
	// the self-update trust settings, kept in config.json
	allowUnsigned := fs.String("allow-unsigned-updates", "", "on|off: take unsigned builds on the hub's sha256 (default "+onOff(agent.DefaultAllowUnsignedUpdates)+")")
	vpnRanges := fs.String("vpn-ranges", "", "CIDRs the gateway must resolve inside, space-separated (default "+strings.Join(agent.DefaultVPNRanges, " ")+")")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *allowUnsigned != "" && *allowUnsigned != "on" && *allowUnsigned != "off" {
		return fmt.Errorf("-allow-unsigned-updates: on or off")
	}
	if !elevated() {
		say("asking for administrator rights...")
		return relaunchElevated()
	}
	src, _ := os.Executable()
	src, _ = filepath.Abs(src)
	dest, data, pub := paths.InstallDir(), paths.DataDir(), paths.PublicDir()
	if err := os.MkdirAll(dest, 0o755); err != nil {
		return err
	}
	if err := os.MkdirAll(pub, 0o755); err != nil {
		return err
	}
	// ProgramData: SYSTEM + Administrators only; public\: Users may read (the tray's status.json).
	// folder (a standard user who created ProgramData\PWSentinel before install owns it with
	// Full Control through CREATOR OWNER, and an owner can always rewrite the DACL). So first
	// hand ownership to Administrators and reset the tree to inherited-only, then restrict.
	// can plant one (mklink /J needs no privilege) in a folder they own, pointing the elevated
	// installer's ownership-and-reset at, say, System32\config. So the tree is never recursed
	// blindly: a folder not owned by SYSTEM or Administrators is moved aside and recreated
	// here (nothing of ours is in a folder we did not create), and a folder that is ours is
	// walked first and the install refused if any reparse point sits inside it.
	for _, d := range []string{data, pub} {
		if err := prepareOwnedDir(d); err != nil {
			return err
		}
		run("icacls", d, "/setowner", "*S-1-5-32-544", "/T", "/C")
		run("icacls", d, "/reset", "/T", "/C")
	}
	run("icacls", data, "/inheritance:r", "/grant:r", "*S-1-5-18:(OI)(CI)F", "*S-1-5-32-544:(OI)(CI)F")
	run("icacls", pub, "/inheritance:r", "/grant:r", "*S-1-5-18:(OI)(CI)F", "*S-1-5-32-544:(OI)(CI)F", "*S-1-5-32-545:(OI)(CI)RX")
	if (*gateway != "" && *gateway != paths.DefaultGateway) || *allowUnsigned != "" || *vpnRanges != "" {
		// keep what config.json already says
		// and change only what was given.
		var c agent.Config
		if old, err := os.ReadFile(paths.ConfigFile()); err == nil {
			_ = json.Unmarshal(old, &c)
		}
		if *gateway != "" && *gateway != paths.DefaultGateway {
			c.Gateway = *gateway
		}
		if *allowUnsigned != "" {
			on := *allowUnsigned == "on"
			c.AllowUnsignedUpdates = &on
		}
		if *vpnRanges != "" {
			c.VPNRanges = strings.FieldsFunc(*vpnRanges, func(r rune) bool { return r == ' ' || r == ',' })
			for _, r := range c.VPNRanges {
				if _, err := netip.ParsePrefix(r); err != nil {
					return fmt.Errorf("-vpn-ranges: %q is not a CIDR", r)
				}
			}
		}
		b, _ := json.Marshal(c)
		_ = os.WriteFile(paths.ConfigFile(), b, 0o644)
	}

	// stop what is running (upgrade), then copy the binaries in
	stopService()
	run("taskkill", "/IM", paths.TrayExeName, "/F")
	time.Sleep(500 * time.Millisecond)
	if !sameFile(src, paths.Exe()) {
		if err := copyFile(src, paths.Exe()); err != nil {
			return fmt.Errorf("copy agent: %w", err)
		}
	}
	tray := filepath.Join(filepath.Dir(src), paths.TrayExeName)
	if _, err := os.Stat(tray); err == nil && !sameFile(tray, paths.TrayExe()) {
		if err := copyFile(tray, paths.TrayExe()); err != nil {
			return fmt.Errorf("copy tray: %w", err)
		}
	}
	if _, err := os.Stat(paths.TrayExe()); err != nil {
		say("note: %s not found next to the installer; tray icon skipped (the service runs without it)", paths.TrayExeName)
	}

	// the 1.x scheduled-task agent, if present: its state.json carries over (same keys)
	run("schtasks", "/Delete", "/TN", paths.LegacyTaskPath+paths.LegacyTaskName, "/F")
	_ = os.Remove(filepath.Join(dest, paths.LegacyScript))

	// service
	m, err := mgr.Connect()
	if err != nil {
		return fmt.Errorf("service manager: %w", err)
	}
	defer m.Disconnect()
	// ServiceType must be set explicitly: CreateService defaults it, UpdateConfig does not
	// (0 is not SERVICE_NO_CHANGE, so an upgrade failed with "The parameter is incorrect").
	cfg := mgr.Config{
		ServiceType: windows.SERVICE_WIN32_OWN_PROCESS, BinaryPathName: `"` + paths.Exe() + `" service`,
		DisplayName: paths.ServiceDisplay, Description: paths.ServiceDesc,
		StartType: mgr.StartAutomatic, DelayedAutoStart: true, ErrorControl: mgr.ErrorNormal,
	}
	s, err := m.OpenService(paths.ServiceName)
	if err == nil {
		if err := s.UpdateConfig(cfg); err != nil {
			s.Close()
			return err
		}
	} else {
		s, err = m.CreateService(paths.ServiceName, paths.Exe(), cfg, "service")
		if err != nil {
			return fmt.Errorf("create service: %w", err)
		}
	}
	_ = s.SetRecoveryActions([]mgr.RecoveryAction{
		{Type: mgr.ServiceRestart, Delay: 5 * time.Second},
		{Type: mgr.ServiceRestart, Delay: 30 * time.Second},
		{Type: mgr.ServiceRestart, Delay: 60 * time.Second},
	}, 3600)
	_ = s.SetRecoveryActionsOnNonCrashFailures(true)
	_ = eventlog.InstallAsEventCreate(paths.EventSource, eventlog.Info|eventlog.Warning|eventlog.Error)
	if err := s.Start(); err != nil && !strings.Contains(err.Error(), "already running") {
		s.Close()
		return fmt.Errorf("start service: %w", err)
	}
	// SCM's Start() returns before the service is up: wait for Running (install is interactive)
	for i := 0; i < 20; i++ {
		if st, err := s.Query(); err == nil && st.State == svc.Running {
			break
		}
		time.Sleep(500 * time.Millisecond)
	}
	s.Close()
	say("agent %s (%s) installed as service %s", agent.Version, paths.Arch(), paths.ServiceName)

	// tray at every sign-in, and a Start-menu entry for the window
	if _, err := os.Stat(paths.TrayExe()); err == nil {
		setRunKey(true)
		startMenuShortcut(true)
		if !*quiet {
			// start it now, de-elevated, in the signed-in user's session
			run("explorer.exe", paths.TrayExe())
		}
	}
	if *quiet {
		return nil
	}
	say("first report...")
	deadline := time.Now().Add(90 * time.Second)
	for time.Now().Before(deadline) {
		time.Sleep(2 * time.Second)
		r, err := ipc.Call(ipc.Request{Cmd: "status"}, 3*time.Second)
		if err == nil && r.Status != nil && !r.Status.Busy && r.Status.State != "starting" {
			break
		}
	}
	for _, l := range agent.Tail(6) {
		say("%s", l)
	}
	return nil
}

func uninstall() error {
	if !elevated() {
		say("asking for administrator rights...")
		return relaunchElevated()
	}
	stopService()
	run("taskkill", "/IM", paths.TrayExeName, "/F")
	setRunKey(false)
	startMenuShortcut(false)
	a := agent.New(false)
	if err := a.Revert(context.Background()); err != nil {
		say("revert of browser DNS policies failed: %v", err)
	}
	if m, err := mgr.Connect(); err == nil {
		if s, err := m.OpenService(paths.ServiceName); err == nil {
			_ = s.Delete()
			s.Close()
		}
		m.Disconnect()
	}
	_ = eventlog.Remove(paths.EventSource)
	run("schtasks", "/Delete", "/TN", paths.LegacyTaskPath+paths.LegacyTaskName, "/F")
	time.Sleep(time.Second)
	_ = os.RemoveAll(paths.DataDir())
	// our own exe may be in InstallDir; remove the rest and leave a note for the file in use
	entries, _ := os.ReadDir(paths.InstallDir())
	self, _ := os.Executable()
	for _, e := range entries {
		p := filepath.Join(paths.InstallDir(), e.Name())
		if sameFile(p, self) {
			continue
		}
		_ = os.Remove(p)
	}
	if err := os.Remove(paths.InstallDir()); err != nil {
		run("cmd", "/c", "ping -n 3 127.0.0.1 >nul & rmdir /s /q \""+paths.InstallDir()+"\"")
	}
	say("removed. (The device card stays on the Sentinel Devices page until you forget it there.)")
	return nil
}

func stopService() {
	m, err := mgr.Connect()
	if err != nil {
		return
	}
	defer m.Disconnect()
	s, err := m.OpenService(paths.ServiceName)
	if err != nil {
		return
	}
	defer s.Close()
	st, err := s.Control(svc.Stop)
	if err != nil {
		return
	}
	for i := 0; i < 40 && st.State != svc.Stopped; i++ {
		time.Sleep(500 * time.Millisecond)
		st, err = s.Query()
		if err != nil {
			return
		}
	}
}

func setRunKey(on bool) {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, `SOFTWARE\Microsoft\Windows\CurrentVersion\Run`, registry.SET_VALUE)
	if err != nil {
		return
	}
	defer k.Close()
	if on {
		_ = k.SetStringValue(paths.TrayRunKey, `"`+paths.TrayExe()+`"`)
	} else {
		_ = k.DeleteValue(paths.TrayRunKey)
	}
}

// startMenuShortcut: "PW Sentinel" for all users → the window (pwsentinel-tray.exe window).
func startMenuShortcut(on bool) {
	lnk := filepath.Join(paths.ProgramData(), `Microsoft\Windows\Start Menu\Programs`, "PW Sentinel.lnk")
	if !on {
		_ = os.Remove(lnk)
		return
	}
	ps := fmt.Sprintf(`$s=(New-Object -ComObject WScript.Shell).CreateShortcut('%s'); $s.TargetPath='%s'; $s.Arguments='window'; $s.WorkingDirectory='%s'; $s.IconLocation='%s,0'; $s.Description='PW Sentinel - this device and the fleet'; $s.Save()`,
		lnk, paths.TrayExe(), paths.InstallDir(), paths.TrayExe())
	run(powershellExe(), "-NoProfile", "-NonInteractive", "-Command", ps)
}

func powershellExe() string {
	root := os.Getenv("SystemRoot")
	if root == "" {
		root = `C:\Windows`
	}
	return filepath.Join(root, "System32", "WindowsPowerShell", "v1.0", "powershell.exe")
}

// prepareOwnedDir makes sure dir exists, is owned by SYSTEM or Administrators and holds no
// reparse point (junction, symlink) anywhere beneath it, so a recursive icacls over it can
// only ever touch our own files. A directory someone else owns is renamed aside.
func prepareOwnedDir(dir string) error {
	st, err := os.Lstat(dir)
	if errors.Is(err, os.ErrNotExist) {
		return os.MkdirAll(dir, 0o755)
	}
	if err != nil {
		return err
	}
	if !st.IsDir() || isReparsePoint(st) || !ownedByAdmins(dir) {
		aside := fmt.Sprintf("%s.quarantine-%d", dir, time.Now().Unix())
		if err := os.Rename(dir, aside); err != nil {
			return fmt.Errorf("%s is not ours and could not be moved aside: %w", dir, err)
		}
		say("moved aside " + aside + " (not created by the installer)")
		return os.MkdirAll(dir, 0o755)
	}
	return filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if p == dir {
			return nil
		}
		fi, err := os.Lstat(p)
		if err != nil {
			return err
		}
		if isReparsePoint(fi) {
			return fmt.Errorf("%s is a junction or link; remove it and run install again", p)
		}
		return nil
	})
}

func isReparsePoint(fi os.FileInfo) bool {
	if fi.Mode()&os.ModeSymlink != 0 || fi.Mode()&os.ModeIrregular != 0 {
		return true
	}
	if d, ok := fi.Sys().(*syscall.Win32FileAttributeData); ok {
		return d.FileAttributes&syscall.FILE_ATTRIBUTE_REPARSE_POINT != 0
	}
	return false
}

func ownedByAdmins(p string) bool {
	sd, err := windows.GetNamedSecurityInfo(p, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION)
	if err != nil {
		return false
	}
	sid, _, err := sd.Owner()
	if err != nil || sid == nil {
		return false
	}
	return sid.IsWellKnown(windows.WinLocalSystemSid) || sid.IsWellKnown(windows.WinBuiltinAdministratorsSid)
}

func run(name string, args ...string) {
	c := exec.Command(name, args...)
	c.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	_ = c.Run()
}

func copyFile(src, dst string) error {
	b, err := os.ReadFile(src)
	if err != nil {
		return err
	}
	tmp := dst + ".new"
	if err := os.WriteFile(tmp, b, 0o755); err != nil {
		return err
	}
	_ = os.Remove(dst + ".old")
	_ = os.Rename(dst, dst+".old")
	if err := os.Rename(tmp, dst); err != nil {
		return err
	}
	_ = os.Remove(dst + ".old")
	return nil
}

func sameFile(a, b string) bool {
	fa, err1 := os.Stat(a)
	fb, err2 := os.Stat(b)
	return err1 == nil && err2 == nil && os.SameFile(fa, fb)
}

// ---------------------------------------------------------------- status / report / log

func status(args []string) error {
	fs := flag.NewFlagSet("status", flag.ContinueOnError)
	asJSON := fs.Bool("json", false, "print JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}
	var st *ipc.Status
	r, err := ipc.Call(ipc.Request{Cmd: "status"}, 3*time.Second)
	if err == nil && r.Status != nil {
		st = r.Status
	} else if b, rerr := os.ReadFile(paths.StatusFile()); rerr == nil {
		st = &ipc.Status{}
		_ = json.Unmarshal(b, st)
		st.Detail = "(service not answering; last written status)"
	} else {
		return fmt.Errorf("service not running (%v)", err)
	}
	if *asJSON {
		b, _ := json.MarshalIndent(st, "", "  ")
		fmt.Println(string(b))
		return nil
	}
	fmt.Println(agent.Pretty(st))
	return nil
}

func reportNow() error {
	before, _ := ipc.Call(ipc.Request{Cmd: "status"}, 3*time.Second)
	r, err := ipc.Call(ipc.Request{Cmd: "report"}, 3*time.Second)
	if err != nil {
		return fmt.Errorf("service not running (%v)", err)
	}
	if !r.OK {
		return fmt.Errorf("%s", r.Err)
	}
	say("check-in requested...")
	var was int64
	if before != nil && before.Status != nil {
		was = before.Status.LastTry
	}
	deadline := time.Now().Add(10 * time.Minute)
	for time.Now().Before(deadline) {
		time.Sleep(2 * time.Second)
		s, err := ipc.Call(ipc.Request{Cmd: "status"}, 3*time.Second)
		if err == nil && s.Status != nil && !s.Status.Busy && s.Status.LastTry > was {
			fmt.Println(agent.Pretty(s.Status))
			return nil
		}
	}
	return fmt.Errorf("timed out waiting for the check-in")
}

func vpnCmd(args []string) error {
	if len(args) != 1 || (args[0] != "up" && args[0] != "down") {
		return fmt.Errorf("usage: pwsentinel vpn up|down")
	}
	r, err := ipc.Call(ipc.Request{Cmd: "vpn", Arg: args[0]}, 60*time.Second)
	if err != nil {
		return fmt.Errorf("service not running (%v)", err)
	}
	if !r.OK {
		return fmt.Errorf("%s", r.Err)
	}
	if r.Status != nil {
		fmt.Println(agent.Pretty(r.Status))
	}
	return nil
}

func showLog(args []string) error {
	fs := flag.NewFlagSet("log", flag.ContinueOnError)
	n := fs.Int("n", 30, "lines")
	if err := fs.Parse(args); err != nil {
		return err
	}
	lines := agent.Tail(*n)
	if len(lines) == 0 {
		if r, err := ipc.Call(ipc.Request{Cmd: "log", N: *n}, 3*time.Second); err == nil {
			lines = r.Lines
		}
	}
	for _, l := range lines {
		fmt.Println(l)
	}
	return nil
}

func dryRun(args []string) error {
	fs := flag.NewFlagSet("dryrun", flag.ContinueOnError)
	apps := fs.Bool("apps", false, "include the app inventory")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if !elevated() {
		say("note: not elevated; some checks (Defender, BitLocker, TPM) will be missing")
	}
	a := agent.New(true)
	out, err := a.Collect(context.Background(), *apps)
	if err != nil {
		return err
	}
	b, _ := json.MarshalIndent(out, "", "  ")
	fmt.Println(string(b))
	return nil
}

// ---------------------------------------------------------------- pipe server

// replaced or cleared only for the account that saved it or an administrator. Identity
// comes from the client process's token (ipc.CallerOf); unknown identity is a stranger.
func dashKeyCmd(a *agent.Agent, c net.Conn, req ipc.Request) ipc.Reply {
	switch req.Arg {
	case "get", "set", "clear":
	default:
		return ipc.Reply{OK: false, Err: "dashkey: get | set | clear"}
	}
	who, err := ipc.CallerOf(c)
	if err != nil {
		a.Log.Printf("dashkey %s: caller unknown: %v", req.Arg, err)
	}
	k, owner, err := agent.LoadDashKeyRecord()
	if err != nil {
		return ipc.Reply{OK: false, Err: err.Error()}
	}
	if !agent.DashKeyAllowed(owner, who.SID, who.Admin) {
		a.Log.Printf("dashkey %s refused: %s is not the account that saved the key", req.Arg, who.SID)
		return ipc.Reply{OK: false, Err: "the saved Sentinel key belongs to another account on this PC; sign in as that account or an administrator"}
	}
	switch req.Arg {
	case "get":
		return ipc.Reply{OK: true, Lines: []string{k}}
	case "set":
		if err := agent.SaveDashKeyFor(strings.TrimSpace(req.Val), who.SID); err != nil {
			return ipc.Reply{OK: false, Err: err.Error()}
		}
		a.Log.Printf("dashboard key saved for the window (owner %s)", who.SID)
		return ipc.Reply{OK: true}
	default: // clear
		_ = agent.SaveDashKeyFor("", "")
		return ipc.Reply{OK: true}
	}
}

func servePipe(a *agent.Agent) {
	l, err := winio.ListenPipe(paths.PipeName, &winio.PipeConfig{SecurityDescriptor: ipc.PipeSecurity})
	if err != nil {
		a.Log.Printf("pipe listen failed: %v", err)
		return
	}
	for {
		c, err := l.Accept()
		if err != nil {
			time.Sleep(time.Second)
			continue
		}
		go func() {
			defer c.Close()
			_ = c.SetDeadline(time.Now().Add(10 * time.Second))
			var req ipc.Request
			if err := json.NewDecoder(c).Decode(&req); err != nil {
				return
			}
			var rep ipc.Reply
			switch req.Cmd {
			case "status":
				s := a.Status()
				rep = ipc.Reply{OK: true, Status: &s}
			case "report":
				if !a.Force() {
					a.Log.Printf("check-in requested again within 20 s; still running the last one")
				}
				s := a.Status()
				rep = ipc.Reply{OK: true, Status: &s}
			case "vpn":
				out, err := a.VPN(context.Background(), req.Arg)
				s := a.Status()
				if err != nil {
					rep = ipc.Reply{OK: false, Err: err.Error(), Status: &s, Lines: []string{out}}
				} else {
					rep = ipc.Reply{OK: true, Status: &s, Lines: []string{out}}
				}
			case "dashkey":
				rep = dashKeyCmd(a, c, req)
			case "log":
				n := req.N
				if n <= 0 || n > 500 {
					n = 30
				}
				rep = ipc.Reply{OK: true, Lines: agent.Tail(n)}
			default:
				rep = ipc.Reply{OK: false, Err: "unknown command"}
			}
			b, _ := json.Marshal(rep)
			_, _ = c.Write(append(b, '\n'))
		}()
	}
}
