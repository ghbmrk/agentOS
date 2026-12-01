package main

// REQ: STO-2, CLK-1

// UNLOCK-test-seams-struct (#6911): config's test-only hooks live in one
// struct, testHooks, that parse never sets, so no flag or parse default can
// make a test hook run in production.

import (
	"bytes"
	"errors"
	"flag"
	"reflect"
	"regexp"
	"testing"
)

// holdsCode says whether a value of t can carry code a caller supplies: a
// func, an interface (which can hold one), a channel or an unsafe pointer,
// at any depth. A zero-length array holds nothing (secret.Secret's
// `_ [0]func()` only makes it non-comparable).
func holdsCode(t reflect.Type, seen map[reflect.Type]bool) bool {
	if seen[t] {
		return false
	}
	seen[t] = true
	switch t.Kind() {
	case reflect.Func, reflect.Interface, reflect.Chan, reflect.UnsafePointer:
		return true
	case reflect.Pointer, reflect.Slice:
		return holdsCode(t.Elem(), seen)
	case reflect.Array:
		return t.Len() > 0 && holdsCode(t.Elem(), seen)
	case reflect.Map:
		return holdsCode(t.Key(), seen) || holdsCode(t.Elem(), seen)
	case reflect.Struct:
		for i := range t.NumField() {
			if holdsCode(t.Field(i).Type, seen) {
				return true
			}
		}
	}
	return false
}

// By class: a hook (any field that can carry code) on config sits in its
// test field, of type testHooks, and nowhere else.
func TestConfigHooksOnlyInTestHooks(t *testing.T) {
	ct := reflect.TypeFor[config]()
	f, ok := ct.FieldByName("test")
	if !ok || f.Type != reflect.TypeFor[testHooks]() || len(f.Index) != 1 {
		t.Fatalf("config has no test field of type testHooks: %v", f)
	}
	for i := range ct.NumField() {
		g := ct.Field(i)
		if g.Name != "test" && holdsCode(g.Type, map[reflect.Type]bool{}) {
			t.Errorf("config.%s (%v) can carry code outside testHooks: a test-only hook goes in config.test (#6911)", g.Name, g.Type)
		}
	}
	// The check itself: it sees both of today's hooks, and a hook nested
	// in a struct, and passes the Secret's zero-length marker.
	for _, h := range []reflect.Type{reflect.TypeFor[testHooks](), reflect.TypeFor[struct{ x []struct{ f func() } }]()} {
		if !holdsCode(h, map[reflect.Type]bool{}) {
			t.Errorf("holdsCode misses the hook in %v", h)
		}
	}
	if holdsCode(reflect.TypeFor[struct{ _ [0]func() }](), map[reflect.Type]bool{}) {
		t.Error("holdsCode reads a zero-length array as a hook")
	}
}

// seamFlagValues gives each of parse's flags a value parse accepts. A new
// flag fails TestParseLeavesTestHooksZero until it is named here, so every
// flag parse takes is in the sets that test tries.
var seamFlagValues = map[string]string{
	"store":            "/s",
	"tpm":              "/dev/tpmrm0",
	"exec":             "/usr/lib/agentos/agentos-kernel",
	"uid":              "980",
	"gid":              "981",
	"clerk-anchors":    "/a",
	"log":              "/l",
	"checker-seed":     "/c",
	"recovery-request": "/r",
}

// parseFlags lists the flags parse defines, from its own usage text.
func parseFlags(t *testing.T) []string {
	t.Helper()
	var usage bytes.Buffer
	if _, err := parse([]string{"-h"}, &usage); !errors.Is(err, flag.ErrHelp) {
		t.Fatalf("parse -h: %v", err)
	}
	var names []string
	for _, m := range regexp.MustCompile(`(?m)^  -([A-Za-z0-9-]+)`).FindAllStringSubmatch(usage.String(), -1) {
		names = append(names, m[1])
	}
	if len(names) == 0 {
		t.Fatalf("parse's usage names no flag:\n%s", usage.String())
	}
	return names
}

// parse leaves config.test zero for every subset of its flags, accepted or
// refused, with and without kernel arguments: no flag and no parse default
// sets a hook. A mutant that sets one in parse fails here.
func TestParseLeavesTestHooksZero(t *testing.T) {
	names := parseFlags(t)
	for _, n := range names {
		if _, ok := seamFlagValues[n]; !ok {
			t.Fatalf("parse's flag -%s has no value in seamFlagValues", n)
		}
	}
	if len(names) != len(seamFlagValues) {
		t.Fatalf("seamFlagValues names %d flags, parse defines %d (%v)", len(seamFlagValues), len(names), names)
	}
	accepted, seen := 0, map[string]bool{}
	for set := range 1 << len(names) {
		var args []string
		for i, n := range names {
			if set&(1<<i) != 0 {
				args = append(args, "-"+n+"="+seamFlagValues[n])
			}
		}
		for _, tail := range [][]string{nil, {"--", "-uid", "0"}} {
			c, err := parse(append(append([]string{}, args...), tail...), new(bytes.Buffer))
			if !reflect.ValueOf(c.test).IsZero() {
				t.Fatalf("parse %q (err %v) set a test hook", args, err)
			}
			if err == nil {
				accepted++
				for _, a := range args {
					seen[a] = true
				}
			}
		}
	}
	// The sets tried include accepted ones holding every flag, so the
	// zero check ran on each flag's parsed path.
	if accepted == 0 || len(seen) != len(names) {
		t.Fatalf("parse accepted %d sets, covering %d of %d flags", accepted, len(seen), len(names))
	}
}
