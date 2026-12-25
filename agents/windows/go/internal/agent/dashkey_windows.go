package agent

import (
	"os"
	"unsafe"

	"github.com/printedwicked/pw-sentinel/agents/windows/go/internal/paths"
	"golang.org/x/sys/windows"
)

// The Sentinel dashboard key (?key= on the admin pages) the window opens them with. Kept
// once per machine by the service: ProgramData\PWSentinel\dash.bin (SYSTEM + Administrators),
// DPAPI machine scope, so it survives agent updates. Since 2.2.7 the record also names the
// account that saved it (see dashkey.go); the pipe hands the key back only to that account
// or an administrator, so on a shared machine one login cannot read another's key.

// SaveDashKey stores k with no owner (compat shim; the service passes the caller's SID).
func SaveDashKey(k string) error { return SaveDashKeyFor(k, "") }

// SaveDashKeyFor stores k as owner's. k == "" removes the file.
func SaveDashKeyFor(k, owner string) error {
	if k == "" {
		err := os.Remove(paths.DashKeyFile())
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	b := encodeDashRecord(k, owner)
	in := windows.DataBlob{Size: uint32(len(b)), Data: &b[0]}
	var out windows.DataBlob
	desc, _ := windows.UTF16PtrFromString("PW Sentinel dashboard key")
	if err := windows.CryptProtectData(&in, desc, nil, 0, nil, windows.CRYPTPROTECT_UI_FORBIDDEN|windows.CRYPTPROTECT_LOCAL_MACHINE, &out); err != nil {
		return err
	}
	defer windows.LocalFree(windows.Handle(unsafe.Pointer(out.Data)))
	enc := append([]byte(nil), unsafe.Slice(out.Data, out.Size)...)
	tmp := paths.DashKeyFile() + ".tmp"
	if err := os.WriteFile(tmp, enc, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, paths.DashKeyFile())
}

// LoadDashKey: the key alone.
func LoadDashKey() (string, error) {
	k, _, err := LoadDashKeyRecord()
	return k, err
}

// LoadDashKeyRecord: the key and the SID that owns it ("" when unowned or absent).
func LoadDashKeyRecord() (key, owner string, err error) {
	b, err := os.ReadFile(paths.DashKeyFile())
	if err != nil {
		if os.IsNotExist(err) {
			return "", "", nil
		}
		return "", "", err
	}
	if len(b) == 0 {
		return "", "", nil
	}
	in := windows.DataBlob{Size: uint32(len(b)), Data: &b[0]}
	var out windows.DataBlob
	if err := windows.CryptUnprotectData(&in, nil, nil, 0, nil, windows.CRYPTPROTECT_UI_FORBIDDEN, &out); err != nil {
		return "", "", err
	}
	defer windows.LocalFree(windows.Handle(unsafe.Pointer(out.Data)))
	key, owner = decodeDashRecord(unsafe.Slice(out.Data, out.Size))
	return key, owner, nil
}

// ConsoleUserSID: the account logged on at the console right now, "" when nobody is (or
// the lookup fails). Used as the owner of a key Sentinel pushes while the service runs as
// SYSTEM, so the person at the keyboard gets it and other logins do not.
func ConsoleUserSID() string {
	sess := windows.WTSGetActiveConsoleSessionId()
	if sess == 0xFFFFFFFF {
		return ""
	}
	var tok windows.Token
	if err := windows.WTSQueryUserToken(sess, &tok); err != nil {
		return ""
	}
	defer tok.Close()
	u, err := tok.GetTokenUser()
	if err != nil {
		return ""
	}
	return u.User.Sid.String()
}
