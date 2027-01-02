//go:build windows

package devicekey

import (
	"fmt"
	"os"
)

// On Windows POSIX mode bits are not enforced by the filesystem. The key
// store lives under the user's per-user configuration directory whose default
// ACL grants access only to that user (and SYSTEM), so explicit mode checks
// are skipped here. Symbolic links are still refused via os.Lstat checks and
// private key bytes are never written to output.

func checkDirPerm(path string) error {
	return nil
}

func checkFilePerm(fi os.FileInfo, path string) error {
	return nil
}

// openNoFollow on Windows opens the file after an os.Lstat check rejects a
// symbolic link.
func openNoFollow(path string) (*os.File, os.FileInfo, error) {
	fi, err := os.Lstat(path)
	if err != nil {
		return nil, nil, err
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return nil, nil, ErrSymlink
	}
	if !fi.Mode().IsRegular() {
		return nil, nil, fmt.Errorf("protected path is not a regular file")
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, nil, err
	}
	return f, fi, nil
}
