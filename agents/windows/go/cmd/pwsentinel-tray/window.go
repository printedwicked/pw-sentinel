package main

// The PW Sentinel window: "pwsentinel-tray.exe window". A WebView2 window (Edge runtime,
// present on Windows 11 incl. ARM64). "This device" is a local page stacking Sentinel,
// VPN and PW Guard the way the phone app's Guard tab does; every other section is the
// matching Sentinel admin page (Dashboard, Views/globe, Sites/fleet, Devices/
// node+network, Intel, Gate, Honey, Geo) loaded in the same window with a
// section strip injected along the bottom. The admin pages open with the dashboard key
// (?key=), which the window keeps DPAPI-encrypted for this Windows account.

import (
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"
	"unsafe"

	webview "github.com/jchv/go-webview2"
	"github.com/printedwicked/pw-sentinel/agents/windows/go/internal/ipc"
	"github.com/printedwicked/pw-sentinel/agents/windows/go/internal/paths"
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

//go:embed page.html
var pageHTML string

const (
	windowTitle = "PW Sentinel"
	adminBase   = "https://sentinel.example.com/admin/security/"
)

// sections, in the order the strip shows them (id → page, label)
var sections = []struct{ ID, Page, Label string }{
	{"index", "index.php", "Dashboard"},
	{"views", "views.php", "Views"},
	{"sites", "sites.php", "Sites"},
	{"devices", "devices.php", "Devices"},
	{"intel", "intel.php", "Intel"},
	{"gate", "gate.php", "Gate"},
	{"honey", "honey.php", "Honey"},
	{"geo", "geo.php", "Geo"},
}

var (
	user32                  = windows.NewLazySystemDLL("user32.dll")
	procFindWindowW         = user32.NewProc("FindWindowW")
	procShowWindow          = user32.NewProc("ShowWindow")
	procSetForegroundWindow = user32.NewProc("SetForegroundWindow")
	procMessageBoxW         = user32.NewProc("MessageBoxW")
)

// strip is injected into every page (Init). On the local page it does nothing; on the
// admin pages it adds the section strip along the bottom.
func stripJS() string {
	var b strings.Builder
	b.WriteString(`(function(){ if (location.protocol !== 'https:') return;
  var s = document.createElement('div'); s.id = 'pwStrip';
  s.style.cssText = 'position:fixed;left:0;right:0;bottom:0;z-index:2147483647;display:flex;gap:4px;align-items:center;padding:5px 10px;background:#141920;border-top:1px solid #2a313b;font:12px "Segoe UI",system-ui;box-shadow:0 -2px 10px rgba(0,0,0,.35)';
  function btn(label, fn, on){ var x=document.createElement('button'); x.textContent=label; x.onclick=fn; x.style.cssText='background:'+(on?'#3b7ddd':'#222a34')+';color:#e6e9ee;border:1px solid '+(on?'#3b7ddd':'#2a313b')+';border-radius:6px;padding:4px 10px;font:inherit;cursor:pointer'; return x; }
  s.appendChild(btn('◀ This device', function(){ window.pwHome(); }, false));
  var here = location.pathname.split('/').pop();
`)
	for _, sec := range sections {
		fmt.Fprintf(&b, "  s.appendChild(btn(%q, function(){ window.pwGo(%q); }, here === %q));\n", sec.Label, sec.ID, sec.Page)
	}
	b.WriteString(`  var sp=document.createElement('span'); sp.style.flex='1'; s.appendChild(sp);
  s.appendChild(btn('↻', function(){ location.reload(); }, false));
  function mount(){ (document.body || document.documentElement).appendChild(s); if (document.body) document.body.style.paddingBottom = '44px'; }
  if (document.body) mount(); else document.addEventListener('DOMContentLoaded', mount);
})();`)
	return b.String()
}

// openWindow brings an existing PW Sentinel window forward, or starts one.
func openWindow() {
	t, _ := windows.UTF16PtrFromString(windowTitle)
	h, _, _ := procFindWindowW.Call(0, uintptr(unsafe.Pointer(t)))
	if h != 0 {
		procShowWindow.Call(h, 9) // SW_RESTORE
		procSetForegroundWindow.Call(h)
		return
	}
	exe, err := os.Executable()
	if err != nil {
		return
	}
	_ = exec.Command(exe, "window").Start()
}

func runWindow() {
	// 2.2.3: one window per session. The tray already focused an existing window before
	// starting one, but the Start-menu entry runs "window" directly and stacked up a new
	// WebView2 window on every click. Hold a mutex for the window's lifetime; a second
	// launch brings the first forward and leaves.
	if _, err := windows.CreateMutex(nil, false, windows.StringToUTF16Ptr("Local\\PWSentinelWindow")); err == windows.ERROR_ALREADY_EXISTS {
		for i := 0; i < 20; i++ { // the first instance may still be creating its window
			t, _ := windows.UTF16PtrFromString(windowTitle)
			if h, _, _ := procFindWindowW.Call(0, uintptr(unsafe.Pointer(t))); h != 0 {
				procShowWindow.Call(h, 9) // SW_RESTORE
				procSetForegroundWindow.Call(h)
				return
			}
			time.Sleep(100 * time.Millisecond)
		}
		return
	}
	data := filepath.Join(os.Getenv("LOCALAPPDATA"), "PWSentinel", "webview")
	_ = os.MkdirAll(data, 0o755)
	w := webview.NewWithOptions(webview.WebViewOptions{
		DataPath:      data,
		AutoFocus:     true,
		WindowOptions: webview.WindowOptions{Title: windowTitle, Width: 1100, Height: 760, Center: true, IconId: 1},
	})
	if w == nil {
		msg, _ := windows.UTF16PtrFromString("The PW Sentinel window needs the Microsoft Edge WebView2 runtime, which is missing on this machine.\n\nOpening the Sentinel Devices page in your browser instead.")
		title, _ := windows.UTF16PtrFromString(windowTitle)
		procMessageBoxW.Call(0, uintptr(unsafe.Pointer(msg)), uintptr(unsafe.Pointer(title)), 0x40)
		openURL(paths.SentinelURL)
		return
	}
	defer w.Destroy()
	_ = w.Bind("pwStatus", func() (string, error) {
		st, err := fetchStatus()
		if err != nil {
			return "", err
		}
		b, _ := json.Marshal(st)
		return string(b), nil
	})
	_ = w.Bind("pwReport", func() error {
		_, err := ipc.Call(ipc.Request{Cmd: "report"}, 3*time.Second)
		return err
	})
	_ = w.Bind("pwVpn", func(what string) (string, error) {
		r, err := ipc.Call(ipc.Request{Cmd: "vpn", Arg: what}, 60*time.Second)
		if err != nil {
			return "", err
		}
		if !r.OK {
			return "", errors.New(r.Err)
		}
		return strings.Join(r.Lines, "\n"), nil
	})
	_ = w.Bind("pwLog", func(n int) (string, error) {
		r, err := ipc.Call(ipc.Request{Cmd: "log", N: n}, 5*time.Second)
		if err != nil {
			return "", err
		}
		return strings.Join(r.Lines, "\n"), nil
	})
	_ = w.Bind("pwHasKey", func() (bool, error) { k, err := loadDashKey(); return k != "", err })
	_ = w.Bind("pwSetKey", func(k string) error { return saveDashKey(strings.TrimSpace(k)) })
	_ = w.Bind("pwGo", func(id string) {
		key, _ := loadDashKey()
		for _, sec := range sections {
			if sec.ID == id {
				u := adminBase + sec.Page + "?key=" + urlEscape(key)
				w.Dispatch(func() { w.Navigate(u) })
				return
			}
		}
	})
	_ = w.Bind("pwHome", func() {
		w.Dispatch(func() { w.SetHtml(pageHTML) })
	})
	w.Init(stripJS())
	w.SetHtml(pageHTML)
	w.Run()
}

func urlEscape(s string) string {
	var b strings.Builder
	for _, c := range []byte(s) {
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.' || c == '~' {
			b.WriteByte(c)
		} else {
			fmt.Fprintf(&b, "%%%02X", c)
		}
	}
	return b.String()
}

// ---- dashboard key: held by the service (ProgramData, DPAPI machine scope) so it survives
// updates and is one per machine. A per-user copy from 2.2.0/2.2.1 is migrated on first read.

func userKeyFile() string { return filepath.Join(os.Getenv("LOCALAPPDATA"), "PWSentinel", "dash.bin") }
func dashKeyFile() string { return paths.DashKeyFile() }

func saveDashKey(k string) error {
	arg := "set"
	if k == "" {
		arg = "clear"
	}
	r, err := ipc.Call(ipc.Request{Cmd: "dashkey", Arg: arg, Val: k}, 5*time.Second)
	if err != nil {
		return err
	}
	if !r.OK {
		return errors.New(r.Err)
	}
	_ = os.Remove(userKeyFile())
	return nil
}

func loadDashKey() (string, error) {
	r, err := ipc.Call(ipc.Request{Cmd: "dashkey", Arg: "get"}, 5*time.Second)
	if err != nil {
		return "", err
	}
	if !r.OK {
		return "", errors.New(r.Err)
	}
	if len(r.Lines) > 0 && r.Lines[0] != "" {
		return r.Lines[0], nil
	}
	// nothing at the service yet: a per-user copy from an earlier build moves over
	if k := loadUserKey(); k != "" {
		if saveDashKey(k) == nil {
			return k, nil
		}
	}
	return "", nil
}

func loadUserKey() string {
	b, err := os.ReadFile(userKeyFile())
	if err != nil || len(b) == 0 {
		return ""
	}
	in := windows.DataBlob{Size: uint32(len(b)), Data: &b[0]}
	var out windows.DataBlob
	if err := windows.CryptUnprotectData(&in, nil, nil, 0, nil, windows.CRYPTPROTECT_UI_FORBIDDEN, &out); err != nil {
		return ""
	}
	defer windows.LocalFree(windows.Handle(unsafe.Pointer(out.Data)))
	return string(unsafe.Slice(out.Data, out.Size))
}

// ensureStartMenu writes the current user's Start-menu entry when "install" did not (a
// machine that reached 2.1 by self-update): %APPDATA%\Microsoft\Windows\Start Menu\Programs.
func ensureStartMenu() {
	all := filepath.Join(os.Getenv("ProgramData"), `Microsoft\Windows\Start Menu\Programs`, "PW Sentinel.lnk")
	if _, err := os.Stat(all); err == nil {
		return
	}
	lnk := filepath.Join(os.Getenv("APPDATA"), `Microsoft\Windows\Start Menu\Programs`, "PW Sentinel.lnk")
	if _, err := os.Stat(lnk); err == nil {
		return
	}
	exe, err := os.Executable()
	if err != nil {
		return
	}
	ps := fmt.Sprintf(`$s=(New-Object -ComObject WScript.Shell).CreateShortcut('%s'); $s.TargetPath='%s'; $s.Arguments='window'; $s.WorkingDirectory='%s'; $s.IconLocation='%s,0'; $s.Description='PW Sentinel - this device and the fleet'; $s.Save()`,
		lnk, exe, filepath.Dir(exe), exe)
	c := exec.Command(filepath.Join(os.Getenv("SystemRoot"), `System32\WindowsPowerShell\v1.0\powershell.exe`), "-NoProfile", "-NonInteractive", "-Command", ps)
	c.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	_ = c.Run()
}

// promoteTrayIcon asks Windows 11 to show our icon on the taskbar instead of the overflow:
// HKCU\Control Panel\NotifyIconSettings\<id>\IsPromoted for the entry whose ExecutablePath
// is this exe (stored as a known-folder form: {GUID}\PW Sentinel\pwsentinel-tray.exe).
func promoteTrayIcon() {
	exe, err := os.Executable()
	if err != nil {
		return
	}
	root, err := registry.OpenKey(registry.CURRENT_USER, `Control Panel\NotifyIconSettings`, registry.READ)
	if err != nil {
		return
	}
	defer root.Close()
	names, err := root.ReadSubKeyNames(-1)
	if err != nil {
		return
	}
	for _, n := range names {
		k, err := registry.OpenKey(root, n, registry.READ|registry.SET_VALUE)
		if err != nil {
			continue
		}
		p, _, _ := k.GetStringValue("ExecutablePath")
		if strings.EqualFold(p, exe) || strings.HasSuffix(strings.ToLower(p), strings.ToLower(`\pw sentinel\`+filepath.Base(exe))) {
			if v, _, err := k.GetIntegerValue("IsPromoted"); err != nil || v != 1 {
				_ = k.SetDWordValue("IsPromoted", 1)
			}
		}
		k.Close()
	}
}
