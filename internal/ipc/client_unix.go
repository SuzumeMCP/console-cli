//go:build !windows

package ipc

import (
	"context"
	"net"
	"net/http"
	"time"
)

// platformSupported reports nil on platforms that provide local Unix domain
// sockets.
func platformSupported() error { return nil }

// newHTTPClient builds an HTTP/1.1-only client that can reach only the Unix
// domain socket at c.socketPath. It never uses a proxy, TCP or HTTP/2.
func newHTTPClient(c *Client) (*http.Client, error) {
	path := c.socketPath
	timeout := c.timeout
	tr := &http.Transport{
		// A nil Proxy disables HTTP_PROXY/HTTPS_PROXY for the socket.
		Proxy: nil,
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return dialUnix(ctx, path, timeout)
		},
		// HTTP/1.1 only: the console socket server is net/http over UDS.
		ForceAttemptHTTP2:     false,
		DisableCompression:    true,
		MaxIdleConns:          1,
		MaxIdleConnsPerHost:   1,
		IdleConnTimeout:       30 * time.Second,
		ResponseHeaderTimeout: timeout,
	}
	return &http.Client{Transport: tr, Timeout: timeout}, nil
}

// dialUnix connects to the Unix domain socket at path with net.DialTimeout.
// When ctx carries an earlier deadline, the shorter deadline is used.
func dialUnix(ctx context.Context, path string, timeout time.Duration) (net.Conn, error) {
	wait := timeout
	if deadline, ok := ctx.Deadline(); ok {
		remaining := time.Until(deadline)
		if remaining <= 0 {
			return nil, ctx.Err()
		}
		if remaining < wait {
			wait = remaining
		}
	}
	if wait <= 0 {
		wait = DefaultTimeout
	}
	return net.DialTimeout("unix", path, wait)
}
