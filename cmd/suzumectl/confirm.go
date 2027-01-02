package main

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"os"
	"strings"
)

// isTerminal reports whether r is an interactive terminal. It is a variable
// so tests can exercise the interactive prompt without a real TTY.
var isTerminal = func(r io.Reader) bool {
	f, ok := r.(*os.File)
	if !ok {
		return false
	}
	fi, err := f.Stat()
	if err != nil {
		return false
	}
	return fi.Mode()&os.ModeCharDevice != 0
}

// canceledError maps to exit code 5 (canceled) without exposing
// context.Canceled's generic message to the user.
type canceledError struct {
	msg string
}

func (e *canceledError) Error() string { return e.msg }

// Is makes errors.Is(err, context.Canceled) true so exitCodeOfError returns
// exitcode.Canceled.
func (e *canceledError) Is(target error) bool { return target == context.Canceled }

// confirm gates a management action. --yes skips the prompt. Without --yes a
// non-interactive stdin fails closed with a usage error (exit 2); an
// interactive prompt accepts "yes" or "y" and treats anything else (or EOF)
// as canceled (exit 5).
func (e *commandEnv) confirm(prompt string) error {
	if e.opts.yes {
		return nil
	}
	if e.stdin == nil || !isTerminal(e.stdin) {
		return usagef("confirmation required: stdin is not an interactive terminal; re-run with --yes to confirm")
	}
	if _, err := fmt.Fprintf(e.stderr, "%s\nType 'yes' to confirm: ", prompt); err != nil {
		return fmt.Errorf("write confirmation prompt: %w", err)
	}
	line, err := readLineLimited(e.stdin, 64)
	if err != nil && line == "" {
		_, _ = fmt.Fprintln(e.stderr)
		if err == io.EOF {
			return &canceledError{msg: "canceled: no confirmation was entered"}
		}
		return fmt.Errorf("read confirmation: %w", err)
	}
	answer := strings.ToLower(strings.TrimSpace(line))
	if answer != "yes" && answer != "y" {
		return &canceledError{msg: "canceled: confirmation was declined"}
	}
	return nil
}

// readLineLimited reads one line from r while reading at most max+1 bytes, so
// an unterminated or oversized answer can never make the CLI allocate
// unbounded input.
func readLineLimited(r io.Reader, max int) (string, error) {
	if max <= 0 {
		max = 1
	}
	br := bufio.NewReaderSize(io.LimitReader(r, int64(max)+1), max+2)
	line, err := br.ReadString('\n')
	line = strings.TrimRight(line, "\r\n")
	if len(line) > max {
		line = line[:max]
	}
	return line, err
}
