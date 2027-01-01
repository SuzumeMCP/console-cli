//go:build windows

package ipc

import (
	"fmt"
	"net/http"
)

// platformSupported fails closed on Windows: suzumectl's local console
// transport is the Unix domain socket /run/suzumemcp/console.sock, which this
// platform does not provide. There is no TCP fallback.
func platformSupported() error {
	return fmt.Errorf("%w: local administration needs the Unix domain socket %s, which Windows does not provide", ErrUnsupportedPlatform, DefaultSocketPath)
}

// newHTTPClient is unreachable on Windows because platformSupported fails
// first. It still returns an explicit fail-closed error so no non-Unix
// transport can ever be constructed.
func newHTTPClient(c *Client) (*http.Client, error) {
	return nil, fmt.Errorf("%w: refusing to open a non-Unix transport", ErrUnsupportedPlatform)
}
