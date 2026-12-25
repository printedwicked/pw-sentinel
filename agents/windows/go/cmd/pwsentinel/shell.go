package main

import (
	"unsafe"

	"golang.org/x/sys/windows"
)

// ShellExecuteExW, for "runas" with a process handle to wait on (x/sys only wraps ShellExecuteW).
var (
	shell32            = windows.NewLazySystemDLL("shell32.dll")
	procShellExecuteEx = shell32.NewProc("ShellExecuteExW")
)

type shellExecuteInfo struct {
	Size       uint32
	Mask       uint32
	Hwnd       uintptr
	Verb       *uint16
	File       *uint16
	Parameters *uint16
	Directory  *uint16
	Show       int32
	InstApp    uintptr
	IDList     uintptr
	Class      *uint16
	KeyClass   uintptr
	HotKey     uint32
	Icon       uintptr
	Process    uintptr
}

func unsafeSizeof(i shellExecuteInfo) uintptr { return unsafe.Sizeof(i) }

func shellExecuteEx(info *shellExecuteInfo) error {
	r, _, e := procShellExecuteEx.Call(uintptr(unsafe.Pointer(info)))
	if r == 0 {
		return e
	}
	return nil
}
