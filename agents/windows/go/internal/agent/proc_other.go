//go:build !windows

package agent

import "syscall"

func hiddenProc() *syscall.SysProcAttr { return nil }
