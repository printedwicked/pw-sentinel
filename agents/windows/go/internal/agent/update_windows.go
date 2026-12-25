package agent

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"time"

	"github.com/printedwicked/pw-sentinel/agents/windows/go/internal/paths"
	"golang.org/x/sys/windows"
)

// maybeUpdate takes a newer build from the gateway when the reply advertises one.
func (a *Agent) maybeUpdate(ctx context.Context, info *agentInfo) {
	if info.Kind != "exe" {
		return // an old gateway still describing the 1.x script: nothing for us
	}
	if !VersionLess(Version, info.Ver) {
		if strings.HasPrefix(a.state.UpdateNote, "applied") && info.Ver == Version {
			a.state.UpdateNote = "ok: " + Version
		}
		return
	}
	a.Log.Printf("agent %s available (have %s) - updating", info.Ver, Version)
	cctx, cancel := context.WithTimeout(ctx, 15*time.Minute)
	defer cancel()
	gw := a.gateway()
	// no update from a gateway outside the VPN
	// ranges, and each build must pass UpdatePolicy.CheckBuild (signature, or the unsigned-updates rule).
	pol := a.updatePolicy()
	pol.WantVer, pol.WantArch = info.Ver, paths.Arch()
	if err := CheckGatewayInVPN(cctx, gw, pol.VPNRanges, nil); err != nil {
		a.state.UpdateNote = "failed: " + err.Error()
		a.Log.Printf("agent update skipped: %v", err)
		return
	}
	how, err := Download(cctx, AgentURL(gw, paths.Arch(), paths.ExeName), paths.Exe(), info.Sha256, pol)
	if err != nil {
		a.state.UpdateNote = "failed: " + err.Error()
		a.Log.Printf("agent update failed: %v", err)
		_ = os.Remove(paths.Exe() + ".new")
		return
	}
	a.Log.Printf("agent %s build accepted: %s", info.Ver, how)
	trayOK := true
	if how, err := Download(cctx, AgentURL(gw, paths.Arch(), paths.TrayExeName), paths.TrayExe(), info.TraySha256, pol); err != nil {
		trayOK = false
		a.Log.Printf("tray update skipped: %v", err)
		_ = os.Remove(paths.TrayExe() + ".new")
	} else {
		a.Log.Printf("tray %s build accepted: %s", info.Ver, how)
	}
	if err := Swap(paths.Exe()); err != nil {
		a.state.UpdateNote = "failed: " + err.Error()
		a.Log.Printf("agent update failed: %v", err)
		_ = os.Remove(paths.Exe() + ".new")
		_ = os.Remove(paths.TrayExe() + ".new")
		return
	}
	if trayOK {
		if err := Swap(paths.TrayExe()); err != nil {
			a.Log.Printf("tray swap failed: %v", err)
		}
	}
	a.state.UpdateNote = fmt.Sprintf("applied: %s -> %s", Version, info.Ver)
	a.Log.Printf("updated agent %s -> %s; restarting service", Version, info.Ver)
	a.saveState()
	// Restart ourselves: a detached helper starts the service again a few seconds after this
	// process has stopped cleanly. (2.2.1: relying on SCM recovery meant each update counted
	// as a crash, and after a few in one day the SCM waited 5 minutes before restarting.)
	root := os.Getenv("SystemRoot")
	if root == "" {
		root = `C:\Windows`
	}
	cmd := exec.Command(root+`\System32\cmd.exe`, "/c", "ping -n 6 127.0.0.1 >nul & sc start "+paths.ServiceName)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: windows.DETACHED_PROCESS | windows.CREATE_NEW_PROCESS_GROUP}
	if err := cmd.Start(); err != nil {
		a.Log.Printf("restart helper failed (%v); leaving it to the SCM", err)
		select {
		case a.Exit <- 3:
		default:
		}
		return
	}
	select {
	case a.Exit <- 0:
	default:
	}
}
