// Package exitcode defines the exit code contract shared by every suzumectl
// subcommand.
//
// Exit codes:
//
//	0  success
//	1  general failure
//	2  invalid arguments or usage
//	3  authentication or permission denied
//	4  connection failed or console socket not found
//	5  canceled
package exitcode

// Exit codes returned by suzumectl.
const (
	// OK is returned when the requested operation succeeded.
	OK = 0
	// Failure is a general, unclassified failure.
	Failure = 1
	// Usage is returned for invalid arguments, unknown commands or flags.
	Usage = 2
	// Auth is returned when the server rejects authentication or permission
	// (HTTP 401/403, EPERM peer check).
	Auth = 3
	// Unavailable is returned when the console socket cannot be reached
	// (connection failure, missing socket, timeout).
	Unavailable = 4
	// Canceled is returned when the operation was canceled by the user or the
	// request context.
	Canceled = 5
)

// Name returns a short stable name for code, used in help output and tests.
func Name(code int) string {
	switch code {
	case OK:
		return "success"
	case Failure:
		return "general failure"
	case Usage:
		return "invalid arguments or usage"
	case Auth:
		return "authentication or permission denied"
	case Unavailable:
		return "connection failed or socket not found"
	case Canceled:
		return "canceled"
	default:
		return "unknown"
	}
}
