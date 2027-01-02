package main

import (
	"fmt"
	"io"
	"os"
	"strings"
)

// readTOTPCode reads the TOTP code for `key register` from the interactive
// terminal without echoing it. It is a variable so tests can inject a reader
// without a real TTY. The code is never logged and is removed from error
// messages.
var readTOTPCode = defaultReadTOTPCode

func defaultReadTOTPCode(e *commandEnv) (string, error) {
	if e.stdin == nil {
		return "", usagef("TOTP code requires an interactive terminal (stdin is not a TTY)")
	}
	f, ok := e.stdin.(*os.File)
	if !ok || !isTerminal(e.stdin) {
		return "", usagef("TOTP code requires an interactive terminal (stdin is not a TTY)")
	}
	if _, err := io.WriteString(e.stderr, "TOTP code: "); err != nil {
		return "", fmt.Errorf("write TOTP prompt: %w", err)
	}
	line, readErr := readLineNoEcho(f)
	if _, err := io.WriteString(e.stderr, "\n"); err != nil {
		return "", fmt.Errorf("write TOTP prompt: %w", err)
	}
	if readErr != nil && strings.TrimSpace(line) == "" {
		return "", fmt.Errorf("read TOTP code: %w", readErr)
	}
	code := strings.TrimSpace(strings.TrimRight(line, "\r\n"))
	if err := validateTOTPCode(code); err != nil {
		return "", err
	}
	return code, nil
}

// validateTOTPCode checks a 6-digit TOTP code without echoing its value.
func validateTOTPCode(code string) error {
	if len(code) != 6 {
		return usagef("invalid TOTP code: must be exactly 6 digits")
	}
	for i := 0; i < len(code); i++ {
		if code[i] < '0' || code[i] > '9' {
			return usagef("invalid TOTP code: must be exactly 6 digits")
		}
	}
	return nil
}
