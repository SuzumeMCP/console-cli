//go:build !linux && !darwin && !windows

package main

import (
	"errors"
	"os"
)

func readLineNoEcho(f *os.File) (string, error) {
	return "", errors.New("reading a TOTP code without echo is not supported on this platform")
}
