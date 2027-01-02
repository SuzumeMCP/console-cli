//go:build windows

package main

import (
	"os"
	"syscall"
	"unsafe"
)

var (
	kernel32DLL               = syscall.NewLazyDLL("kernel32.dll")
	procGetConsoleMode        = kernel32DLL.NewProc("GetConsoleMode")
	procSetConsoleMode        = kernel32DLL.NewProc("SetConsoleMode")
	enableEchoInput    uint32 = 0x0004
)

// readLineNoEcho reads one line from f with console echo disabled and
// restores the previous console mode afterwards.
func readLineNoEcho(f *os.File) (string, error) {
	h := syscall.Handle(f.Fd())
	var mode uint32
	r1, _, e1 := procGetConsoleMode.Call(uintptr(h), uintptr(unsafe.Pointer(&mode)))
	if r1 == 0 {
		return "", e1
	}
	newMode := mode &^ enableEchoInput
	r2, _, e2 := procSetConsoleMode.Call(uintptr(h), uintptr(newMode))
	if r2 == 0 {
		return "", e2
	}
	defer procSetConsoleMode.Call(uintptr(h), uintptr(mode))
	return readLineLimited(f, 64)
}
