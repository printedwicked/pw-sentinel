package agent

import "syscall"

func hiddenProc() *syscall.SysProcAttr { return &syscall.SysProcAttr{HideWindow: true} }
