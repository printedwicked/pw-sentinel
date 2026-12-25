// Package paths: where PW Sentinel lives on a Windows machine.
package paths

import (
	"os"
	"path/filepath"
	"runtime"
)

const (
	ServiceName    = "PWSentinel"
	ServiceDisplay = "PW Sentinel Agent"
	ServiceDesc    = "Reports this machine to PW Sentinel over the VPN and keeps its policy applied."
	PipeName       = `\\.\pipe\PWSentinel`
	EventSource    = "PW Sentinel"
	TrayRunKey     = "PW Sentinel Tray"
	ExeName        = "pwsentinel.exe"
	TrayExeName    = "pwsentinel-tray.exe"
	DefaultGateway = "http://sentinel-gw:8787"
	SentinelURL    = "https://sentinel.example.com/admin/security/devices.php"
	MutexName      = `Global\PWSentinelAgent`
	// the 1.x PowerShell agent this replaces
	LegacyTaskPath = `\PW Sentinel\`
	LegacyTaskName = "PW Sentinel Agent"
	LegacyScript   = "PWSentinelAgent.ps1"
)

// Arch as the gateway names it: amd64 | arm64 (| 386).
func Arch() string { return runtime.GOARCH }

func ProgramFiles() string {
	if v := os.Getenv("ProgramW6432"); v != "" {
		return v
	}
	if v := os.Getenv("ProgramFiles"); v != "" {
		return v
	}
	return `C:\Program Files`
}

func ProgramData() string {
	if v := os.Getenv("ProgramData"); v != "" {
		return v
	}
	return `C:\ProgramData`
}

// InstallDir: C:\Program Files\PW Sentinel
func InstallDir() string { return filepath.Join(ProgramFiles(), "PW Sentinel") }

// DataDir: C:\ProgramData\PWSentinel (SYSTEM + Administrators only)
func DataDir() string { return filepath.Join(ProgramData(), "PWSentinel") }

// PublicDir: C:\ProgramData\PWSentinel\public (readable by Users: status.json for the tray)
func PublicDir() string { return filepath.Join(DataDir(), "public") }

func StateFile() string   { return filepath.Join(DataDir(), "state.json") }
func ConfigFile() string  { return filepath.Join(DataDir(), "config.json") }
func LogFile() string     { return filepath.Join(DataDir(), "agent.log") }
func StatusFile() string  { return filepath.Join(PublicDir(), "status.json") }
func DashKeyFile() string { return filepath.Join(DataDir(), "dash.bin") } // DPAPI (machine), SYSTEM+Admins dir
func Exe() string         { return filepath.Join(InstallDir(), ExeName) }
func TrayExe() string     { return filepath.Join(InstallDir(), TrayExeName) }
func TailscaleExe() string {
	return filepath.Join(ProgramFiles(), "Tailscale", "tailscale.exe")
}
