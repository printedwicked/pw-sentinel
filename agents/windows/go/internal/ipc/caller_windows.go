package ipc

import (
	"errors"
	"net"

	"golang.org/x/sys/windows"
)

// Caller: who is on the other end of a pipe connection. The service runs as SYSTEM and the
// pipe ACL lets any authenticated user connect, so commands that touch an account's own
// any local account could read or replace the key the window opens the admin pages with.
type Caller struct {
	SID   string // the client process's user, S-1-5-...
	Admin bool   // LocalSystem, or an (elevated) member of BUILTIN\Administrators
}

// CallerOf looks up the client process behind a server-side pipe connection and reads the
// user of its primary token. No impersonation: the caller's identity only, nothing is done
// under it. Fails closed: an error means "unknown", and callers treat unknown as a stranger.
func CallerOf(c net.Conn) (Caller, error) {
	fd, ok := c.(interface{ Fd() uintptr })
	if !ok {
		return Caller{}, errors.New("pipe: connection has no handle")
	}
	var pid uint32
	if err := windows.GetNamedPipeClientProcessId(windows.Handle(fd.Fd()), &pid); err != nil {
		return Caller{}, err
	}
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return Caller{}, err
	}
	defer windows.CloseHandle(h)
	var tok windows.Token
	if err := windows.OpenProcessToken(h, windows.TOKEN_QUERY, &tok); err != nil {
		return Caller{}, err
	}
	defer tok.Close()
	u, err := tok.GetTokenUser()
	if err != nil {
		return Caller{}, err
	}
	out := Caller{SID: u.User.Sid.String()}
	if u.User.Sid.IsWellKnown(windows.WinLocalSystemSid) {
		out.Admin = true
	} else if adm, err := windows.CreateWellKnownSid(windows.WinBuiltinAdministratorsSid); err == nil {
		// IsMember is false for a UAC-filtered admin token (the group is deny-only there),
		// so a plain de-elevated window counts as its user, not as an administrator.
		m, err := tok.IsMember(adm)
		out.Admin = err == nil && m
	}
	return out, nil
}
