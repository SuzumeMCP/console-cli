package exitcode

import "testing"

func TestExitCodeValues(t *testing.T) {
	want := map[string]int{
		"OK":          OK,
		"Failure":     Failure,
		"Usage":       Usage,
		"Auth":        Auth,
		"Unavailable": Unavailable,
		"Canceled":    Canceled,
	}
	expected := map[string]int{
		"OK":          0,
		"Failure":     1,
		"Usage":       2,
		"Auth":        3,
		"Unavailable": 4,
		"Canceled":    5,
	}
	for name, got := range want {
		if got != expected[name] {
			t.Errorf("exitcode.%s = %d, want %d", name, got, expected[name])
		}
	}
}

func TestName(t *testing.T) {
	cases := map[int]string{
		OK:          "success",
		Failure:     "general failure",
		Usage:       "invalid arguments or usage",
		Auth:        "authentication or permission denied",
		Unavailable: "connection failed or socket not found",
		Canceled:    "canceled",
		99:          "unknown",
	}
	for code, want := range cases {
		if got := Name(code); got != want {
			t.Errorf("Name(%d) = %q, want %q", code, got, want)
		}
	}
}
