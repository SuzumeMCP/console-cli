//go:build !windows

package devicekey

import (
	"fmt"
	"os"
	"syscall"
)

// checkDirPerm requires a key directory to grant no group or other
// permissions (want 0700).
func checkDirPerm(path string) error {
	fi, err := os.Lstat(path)
	if err != nil {
		return fmt.Errorf("inspect key directory: %w", err)
	}
	if perm := fi.Mode().Perm(); perm&0o077 != 0 {
		return fmt.Errorf("%w: directory permissions %04o are too open (want 0700)", ErrBadPermissions, perm)
	}
	return nil
}

// checkFilePerm requires a key file to grant no group or other permissions
// (want 0600).
func checkFilePerm(fi os.FileInfo, path string) error {
	if perm := fi.Mode().Perm(); perm&0o077 != 0 {
		return fmt.Errorf("%w: file permissions %04o are too open (want 0600)", ErrBadPermissions, perm)
	}
	return nil
}

// openNoFollow opens path without following a symbolic link and returns the
// opened file and its FileInfo.
func openNoFollow(path string) (*os.File, os.FileInfo, error) {
	fd, err := syscall.Open(path, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		if err == syscall.ELOOP {
			return nil, nil, ErrSymlink
		}
		return nil, nil, err
	}
	f := os.NewFile(uintptr(fd), path)
	fi, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, nil, err
	}
	return f, fi, nil
}
