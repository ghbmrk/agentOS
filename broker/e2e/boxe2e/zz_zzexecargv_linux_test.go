package main

import (
	"strings"
	"testing"
)

// REQ: HW-10

// A unit's show output with no argv is an error naming the missing argv,
// not an empty command line (#6886).
func TestExecArgvWithoutArgvIsAnError(t *testing.T) {
	for _, show := range []string{"", "{ path=/bin/x ; ignore_errors=no }"} {
		argv, err := execArgv(show)
		if err == nil || !strings.Contains(err.Error(), "no argv") || argv != nil {
			t.Fatalf("execArgv(%q) = %q, %v", show, argv, err)
		}
	}
}
