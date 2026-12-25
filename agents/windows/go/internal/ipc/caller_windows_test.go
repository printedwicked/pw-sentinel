package ipc

import (
	"fmt"
	"os"
	"testing"
	"time"

	"github.com/Microsoft/go-winio"
	"golang.org/x/sys/windows"
)

// A private pipe (not the service's), dialled by this very process: CallerOf must name
// this process's user, and the admin flag must match our own token.
func TestCallerOf(t *testing.T) {
	name := fmt.Sprintf("\\\\.\\pipe\\PWSentinelTest-%d", os.Getpid())
	l, err := winio.ListenPipe(name, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	got := make(chan Caller, 1)
	errc := make(chan error, 1)
	go func() {
		c, err := l.Accept()
		if err != nil {
			errc <- err
			return
		}
		defer c.Close()
		who, err := CallerOf(c)
		if err != nil {
			errc <- err
			return
		}
		got <- who
	}()
	to := 5 * time.Second
	c, err := winio.DialPipe(name, &to)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()

	var me windows.Token
	if err := windows.OpenProcessToken(windows.CurrentProcess(), windows.TOKEN_QUERY, &me); err != nil {
		t.Fatal(err)
	}
	defer me.Close()
	u, _ := me.GetTokenUser()
	adm, _ := windows.CreateWellKnownSid(windows.WinBuiltinAdministratorsSid)
	isAdm, _ := me.IsMember(adm)

	select {
	case err := <-errc:
		t.Fatal(err)
	case who := <-got:
		if who.SID != u.User.Sid.String() {
			t.Fatalf("SID %s, want %s", who.SID, u.User.Sid)
		}
		if who.Admin != isAdm {
			t.Fatalf("Admin=%v, token says %v", who.Admin, isAdm)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timeout")
	}
}
