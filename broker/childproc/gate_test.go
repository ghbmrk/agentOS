package childproc

// REQ: CRED-1, ARC-1, LOOP-7

import (
	"bufio"
	"bytes"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"
)

// exempt is the gate's one exemption list: the packages, besides
// childproc, that may reach os/exec or name a launcher selector, each
// with its reason (brief D3). A package listed here is cut from the graph
// like childproc, so its importers do not reach os/exec through it. An
// entry no longer needed fails the gate.
//
// Test files and the test-only graph are out of the gate's scope: go list
// -deps without -test lists neither, and agentosd links neither. The one
// shipped build of test code, the fuzz binaries image/build.sh makes with
// go test -c, runs only as a childproc child, so whatever it starts
// inherits only the checked pairs (#651 Security 4a point 3).
var exempt = map[string]string{
	"golang.org/x/sys/unix": "defines unix.Exec, a wrapper of syscall.Exec; every use of it is gated",
	// The enforcer shares no code with agentOS, childproc included (ENF
	// decision 1, broker/daemon/arc2_test.go), so its firewall loader runs
	// nft itself: one fixed absolute binary, an empty environment, the
	// ruleset on stdin (ENF decision 4). Only the enforcer may import it
	// (within), and arc2_test.go lets no other enforcer package link it.
	"enforcer/nft/load": "the enforcer's firewall loader runs nft -f; enforcer code cannot import childproc (ENF-e)",
	// The radio launcher (ENF-k) starts each radio stack as its own user
	// in empty namespaces, then re-executes itself to install the stack's
	// seccomp filter and exec the stack (syscall.Exec) with an empty
	// environment. Same reason and same limits as the loader.
	"enforcer/radio/confine": "the enforcer's radio launcher starts and execs the confined radio stacks; enforcer code cannot import childproc (ENF-k)",
	// The resolver runner (ENF-l-b, #4464) starts each dnsmasq instance:
	// one fixed absolute binary, an empty environment, its own process
	// group so a stop kills its TCP children. Same reason and limits.
	"enforcer/dns/run": "the enforcer's resolver runner starts its dnsmasq instances; enforcer code cannot import childproc (ENF-f-9)",
	// The owner page's root step (KEY-9-reach-inbound-wiring, #5678) runs
	// nft itself: one fixed absolute binary, an empty environment, the
	// script on stdin, as the enforcer's loader does. It is a root of the
	// trusted core, which links only the standard library (and childproc
	// would add a known line); a main package, so nothing imports it.
	"cmd/agentos-port1": "the page's root step runs nft -f; a trusted-core root links no childproc (#5678)",
	// The source lints' shared loader (REV-CHK-lintload, #4273) runs go
	// list. Only _test.go files import it, which its own
	// TestOnlyTestsImportTheLoader holds, so no shipped binary links it.
	"internal/lintload": "the source lints' loader runs go list; only _test.go files import it (TestOnlyTestsImportTheLoader)",
}

// within names the exempt packages, by the same key, that are cut only
// from the paths of importers under the directories it lists (separated
// by spaces), or, for an entry written "=dir", from that one package and
// not its subpackages; any other importer reaches os/exec through them
// and fails the gate (#3754 Security 1). The enforcer's daemon (ENF-l,
// #3670) is enforcer code outside broker/enforcer, held to the enforcer's
// imports by arc2_test.go (enforcerMain), which checks that one package
// only, so the cut is that one package's too (#4755 item 9).
var within = map[string]string{
	"enforcer/nft/load":      "enforcer =cmd/agentos-enforcer",
	"enforcer/dns/run":       "=cmd/agentos-enforcer",
	"enforcer/radio/confine": "enforcer",
}

// inPlace names the packages, by the same key as exempt, that may name
// syscall.Exec exactly once in their built files and no other launcher.
// Unlike an exempt package, one is not cut from the graph, so importing
// os/exec, directly or through another package, still fails the gate: it
// may replace itself with another program, never start a child (#2896
// Security 1).
var inPlace = map[string]string{
	// STO-2b-1 (#2884): after dropping to the kernel's ids, the unlock
	// step replaces itself with the kernel main, with an empty environment
	// and only the key pipe on handoff.KeyFD, so no root process lives on with the
	// store key.
	"cmd/agentos-unlock": "execs the kernel main in place after its privilege drop (STO-2b-1)",
	// #6827: the mount helper mounts a machine's root in the machine's own
	// namespaces, then replaces itself with the configured runsc, with
	// runsc's fixed PATH alone, so nothing of it lives on beside runsc.
	"cmd/agentos-machine-root": "execs runsc in place after mounting the machine's root (#6827)",
}

// launchers are the selectors, by import path, that start a process
// without os/exec.
var launchers = map[string]map[string]bool{
	"os":                    {"StartProcess": true},
	"syscall":               {"ForkExec": true, "StartProcess": true, "Exec": true},
	"golang.org/x/sys/unix": {"Exec": true, "ForkExec": true, "StartProcess": true},
}

const module = "github.com/ghbmrk/agentos/broker"

func TestOnlyChildprocStartsAProcess(t *testing.T) {
	start := time.Now()
	bad := gate(t, "..", module, exempt, within, inPlace)
	if len(bad) > 0 {
		t.Fatalf("a package outside childproc can start a process (P3-4b-3r-env-r8; start children through childproc):\n%s", strings.Join(bad, "\n"))
	}
	t.Logf("gate ran in %v", time.Since(start))
}

type node struct {
	path, dir string
	std       bool
	imports   []string
	// files are built under some cgo setting; ignored are the rest of
	// the package's non-test files (another GOOS or GOARCH, a tag).
	files, ignored []string
	// extra is listed only because an ignored file imports it.
	extra bool
}

// gate lists the non-test dependency graph of mod's packages and returns
// each violation of brief D3: a non-standard package that reaches
// os/exec once childproc and the exempt packages are cut from the graph,
// or a non-test file that names a launcher selector; and each exemption
// that is no longer needed. An exempt package within names is cut only
// from its importers under that directory. A file no linux/amd64 build includes is held
// to both rules too, by its own imports, and reported "(not built)".
func gate(t *testing.T, dir, mod string, exempt, within, inPlace map[string]string) []string {
	t.Helper()
	// The graph is the union over both cgo settings: the shipped
	// binaries build with CGO_ENABLED=0 (image/build.sh) and CI's race
	// tests with 1, and a file tagged for one is invisible to go list
	// under the other (#651 Security 4a point 1).
	byPath := map[string]*node{}
	var order []string
	list := func(extra bool, pkgs ...string) {
		for _, cgo := range []string{"0", "1"} {
			args := []string{"list", "-deps", "-f", "{{.ImportPath}}\t{{.Dir}}\t{{.Standard}}\t{{join .Imports \" \"}}\t{{join .GoFiles \" \"}} {{join .CgoFiles \" \"}}\t{{join .IgnoredGoFiles \" \"}}"}
			if pkgs[0] != "./..." {
				// A package no linux/amd64 build includes lists with
				// an error; what it imports there is not followed.
				args = append(args, "-e")
			}
			cmd := exec.Command("go", append(args, pkgs...)...)
			cmd.Dir = dir
			cmd.Env = append(os.Environ(), "CGO_ENABLED="+cgo, "GOOS=linux", "GOFLAGS=")
			var stderr bytes.Buffer
			cmd.Stderr = &stderr
			out, err := cmd.Output()
			if err != nil {
				t.Fatalf("go list (CGO_ENABLED=%s): %v\n%s", cgo, err, stderr.String())
			}
			sc := bufio.NewScanner(bytes.NewReader(out))
			sc.Buffer(nil, 1<<20)
			for sc.Scan() {
				f := strings.Split(sc.Text(), "\t")
				if len(f) != 6 {
					t.Fatalf("go list line: %q", sc.Text())
				}
				n := byPath[f[0]]
				if n == nil {
					std, _ := strconv.ParseBool(f[2])
					n = &node{path: f[0], dir: f[1], std: std, extra: extra}
					byPath[f[0]] = n
					order = append(order, f[0])
				}
				add := func(to *[]string, s string) {
					for _, x := range strings.Fields(s) {
						if !slices.Contains(*to, x) {
							*to = append(*to, x)
						}
					}
				}
				add(&n.imports, f[3])
				add(&n.files, f[4])
				add(&n.ignored, f[5])
			}
		}
	}
	list(false, "./...")
	// go list ./... omits a package whose every non-test file a tag or
	// another GOARCH excludes, so the module's directories that hold a
	// non-test .go file and are not in the graph are listed by path
	// (#659 L3 1, Security 4a 1).
	if dirs := unlisted(t, dir, byPath); len(dirs) > 0 {
		list(false, dirs...)
	}
	prune := func(n *node) {
		n.ignored = slices.DeleteFunc(n.ignored, func(f string) bool {
			return strings.HasSuffix(f, "_test.go") || slices.Contains(n.files, f)
		})
		if n.std {
			n.ignored = nil
		}
	}
	// Ignored files' imports, by file; what they import that the graph
	// lacks is listed too, so a route through it is seen. A package so
	// listed may have ignored files of its own, so this repeats until no
	// import is missing (#659 delta L3 1, Security 4a 1).
	ignoredImports := map[string][]string{}
	for done := 0; done < len(order); {
		var missing []string
		for _, p := range order[done:] {
			n := byPath[p]
			prune(n)
			for _, f := range n.ignored {
				path := filepath.Join(n.dir, f)
				ims := fileImports(t, path)
				ignoredImports[path] = ims
				for _, im := range ims {
					if byPath[im] == nil && im != "C" && !slices.Contains(missing, im) {
						missing = append(missing, im)
					}
				}
			}
		}
		done = len(order)
		if len(missing) > 0 {
			list(true, missing...)
		}
	}
	var nodes []node
	for _, p := range order {
		nodes = append(nodes, *byPath[p])
	}
	key := func(p string) string {
		if r, ok := strings.CutPrefix(p, mod+"/"); ok {
			return r
		}
		return p
	}
	cut := func(p string) bool { return p == mod+"/childproc" || exempt[key(p)] != "" }
	// cutFrom: whether the edge from importer to p is cut.
	cutFrom := func(importer, p string) bool {
		ds, ok := within[key(p)]
		if !ok || !cut(p) {
			return cut(p)
		}
		k := key(importer)
		for _, d := range strings.Fields(ds) {
			if exact, ok := strings.CutPrefix(d, "="); ok {
				if k == exact {
					return true
				}
				continue
			}
			if k == d || strings.HasPrefix(k, d+"/") {
				return true
			}
		}
		return false
	}
	imports := map[string][]string{}
	for _, n := range nodes {
		imports[n.path] = n.imports
	}
	// via[p] is the path from p to os/exec, or nil if p does not reach it.
	via := map[string][]string{}
	var visit func(string) []string
	visit = func(p string) []string {
		if r, ok := via[p]; ok {
			return r
		}
		via[p] = nil
		if p == "os/exec" {
			via[p] = []string{p}
			return via[p]
		}
		for _, im := range imports[p] {
			if cutFrom(p, im) {
				continue
			}
			if r := visit(im); r != nil {
				via[p] = append([]string{p}, r...)
				break
			}
		}
		return via[p]
	}
	var bad []string
	used, placed := map[string]bool{}, map[string]bool{}
	for _, n := range nodes {
		if n.std || n.path == mod+"/childproc" {
			continue
		}
		var found []string
		// An extra package's route to os/exec is reported at the
		// ignored file that imports it; its own files are held to the
		// source rule below (#659 Security 4a 1).
		switch {
		case n.extra:
		case cut(n.path):
			// An exempt package is cut from others' paths, not its own.
			for _, im := range n.imports {
				if r := visit(im); r != nil || im == "os/exec" {
					used[key(n.path)] = true
				}
			}
		default:
			if r := visit(n.path); r != nil {
				found = append(found, n.path+": reaches os/exec ("+strings.Join(r, " -> ")+")")
			}
		}
		for _, f := range n.files {
			found = append(found, launcherUse(t, filepath.Join(n.dir, f), n.path+"/"+f)...)
		}
		for _, f := range n.ignored {
			path, name := filepath.Join(n.dir, f), n.path+"/"+f+" (not built)"
			found = append(found, launcherUse(t, path, name)...)
			for _, im := range ignoredImports[path] {
				switch {
				case im == "os/exec":
					found = append(found, name+": imports os/exec")
				// No file a build leaves out is within a scoped
				// exemption: a tag could add a route to it from
				// anywhere (#3754 delta Security 1).
				case !cutFrom("", im) && visit(im) != nil:
					found = append(found, name+": imports "+im+", which reaches os/exec")
				}
			}
		}
		if exempt[key(n.path)] != "" {
			if len(found) > 0 {
				used[key(n.path)] = true
			}
			continue
		}
		if inPlace[key(n.path)] != "" {
			// One syscall.Exec in a built file is the allowance; a
			// second, or one in a file no build includes, is not.
			var execs []string
			found = slices.DeleteFunc(found, func(f string) bool {
				if strings.HasSuffix(f, ": names syscall.Exec") && !strings.Contains(f, " (not built)") {
					execs = append(execs, f)
					return true
				}
				return false
			})
			placed[key(n.path)] = len(execs) > 0
			if len(execs) > 1 {
				found = append(found, execs...)
				found = append(found, n.path+": names syscall.Exec "+strconv.Itoa(len(execs))+" times; inPlace allows one")
			}
		}
		bad = append(bad, found...)
	}
	for k := range exempt {
		if !used[k] {
			bad = append(bad, "exempt names "+k+", which no longer reaches os/exec or names a launcher: drop it")
		}
	}
	for k := range inPlace {
		if !placed[k] {
			bad = append(bad, "inPlace names "+k+", which no longer names syscall.Exec: drop it")
		}
	}
	sort.Strings(bad)
	return bad
}

// unlisted returns, as ./-relative patterns, the directories of the module
// rooted at dir that hold a non-test .go file and that no node in byPath
// has. It skips what go list ./... skips: testdata, vendor, names starting
// with . or _, and nested modules.
func unlisted(t *testing.T, dir string, byPath map[string]*node) []string {
	t.Helper()
	root, err := filepath.Abs(dir)
	if err != nil {
		t.Fatal(err)
	}
	listed := map[string]bool{}
	for _, n := range byPath {
		listed[n.dir] = true
	}
	var out []string
	err = filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			name := d.Name()
			if p != root {
				if name == "testdata" || name == "vendor" || strings.HasPrefix(name, ".") || strings.HasPrefix(name, "_") {
					return filepath.SkipDir
				}
				if _, err := os.Stat(filepath.Join(p, "go.mod")); err == nil {
					return filepath.SkipDir
				}
			}
			return nil
		}
		name, pd := d.Name(), filepath.Dir(p)
		if !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") || strings.HasPrefix(name, ".") || strings.HasPrefix(name, "_") || listed[pd] {
			return nil
		}
		rel, err := filepath.Rel(root, pd)
		if err != nil {
			return err
		}
		listed[pd] = true
		out = append(out, "./"+filepath.ToSlash(rel))
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// fileImports are the import paths of the file at path.
func fileImports(t *testing.T, path string) []string {
	t.Helper()
	f, err := parser.ParseFile(token.NewFileSet(), path, nil, parser.ImportsOnly)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, im := range f.Imports {
		p, _ := strconv.Unquote(im.Path.Value)
		out = append(out, p)
	}
	return out
}

// launcherUse reports each launcher selector a file names, called or as a
// value, resolved by import path; a dot import of a launcher package is
// reported outright.
func launcherUse(t *testing.T, path, name string) []string {
	t.Helper()
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, path, nil, parser.SkipObjectResolution)
	if err != nil {
		t.Fatal(err)
	}
	local := map[string]string{}
	var bad []string
	for _, im := range f.Imports {
		p, _ := strconv.Unquote(im.Path.Value)
		if launchers[p] == nil {
			continue
		}
		n := p[strings.LastIndex(p, "/")+1:]
		if im.Name != nil {
			n = im.Name.Name
		}
		if n == "." {
			bad = append(bad, name+": dot-imports "+p)
			continue
		}
		local[n] = p
	}
	ast.Inspect(f, func(x ast.Node) bool {
		s, ok := x.(*ast.SelectorExpr)
		if !ok {
			return true
		}
		if id, ok := s.X.(*ast.Ident); ok && launchers[local[id.Name]][s.Sel.Name] {
			bad = append(bad, name+":"+strconv.Itoa(fset.Position(s.Pos()).Line)+": names "+local[id.Name]+"."+s.Sel.Name)
		}
		return true
	})
	return bad
}

// fixture writes a module example.com/m with files and returns its root.
func fixture(t *testing.T, files map[string]string) string {
	t.Helper()
	root := t.TempDir()
	if files["go.mod"] == "" {
		files["go.mod"] = "module example.com/m\n\ngo 1.25\n"
	}
	for name, src := range files {
		p := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(src), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

// childprocFixture stands in for the real package in a fixture module.
const childprocFixture = `package childproc
import "os/exec"
func Run(name string) error { c := exec.Command(name); c.Env = []string{}; return c.Run() }
`

func TestGateCatchesAChildStartedOutsideChildproc(t *testing.T) {
	root := fixture(t, map[string]string{
		"childproc/c.go": childprocFixture,
		// #621 delta Security 6: a helper hands out a *exec.Cmd and a file
		// without os/exec runs it; the child saw AGENTOS_OWNER.
		"a/a.go": "package a\nimport \"os/exec\"\nfunc New() *exec.Cmd { return exec.Command(\"env\") }\n",
		"b/b.go": "package b\nimport \"example.com/m/a\"\nfunc fresh[T any](c T) T { return c }\nfunc B() { fresh(a.New()).Run() }\n",
		// Stdlib packages that start children without the importer naming
		// os/exec, pinned against the current toolchain.
		"cgi/c.go":      "package cgi\nimport _ \"net/http/cgi\"\n",
		"fcgi/c.go":     "package fcgi\nimport _ \"net/http/fcgi\"\n",
		"build/c.go":    "package build\nimport _ \"go/build\"\n",
		"importer/c.go": "package importer\nimport _ \"go/importer\"\n",
		// Launcher selectors: as a value, through a renamed import, and a
		// dot import.
		"value/v.go":   "package value\nimport \"os\"\nvar start = os.StartProcess\n",
		"renamed/r.go": "package renamed\nimport sc \"syscall\"\nfunc R() { sc.ForkExec(\"/x\", nil, &sc.ProcAttr{Env: []string{}}) }\n",
		"dot/d.go":     "package dot\nimport . \"syscall\"\nfunc D() { Exec(\"/x\", nil, []string{}) }\n",
		// Through childproc only: passes.
		"good/g.go": "package good\nimport \"example.com/m/childproc\"\nfunc G() error { return childproc.Run(\"x\") }\n",
		// A file only one cgo setting builds: the shipped binaries are
		// CGO_ENABLED=0, CI's race tests 1 (#651 Security 4a point 1).
		"nocgo/n.go":   "//go:build !cgo\n\npackage nocgo\nimport \"os/exec\"\nfunc N() { exec.Command(\"env\").Run() }\n",
		"withcgo/w.go": "//go:build cgo\n\npackage withcgo\nimport \"os\"\nvar start = os.StartProcess\n",
		// Files go list ignores under linux/amd64 (another GOARCH, a
		// tag) and a cgo file are scanned too (#651 L3 2, Security
		// round 2): a file built for neither cgo setting is labelled
		// "not built", so a cgo file reported without the label shows
		// that CgoFiles is read.
		"arm/a.go":       "package arm\n",
		"arm/a_arm64.go": "package arm\nimport \"os/exec\"\nfunc A() { exec.Command(\"env\").Run() }\n",
		"arm/b_arm64.go": "package arm\nimport _ \"net/http/cgi\"\n",
		"tag/t.go":       "package tag\n",
		"tag/u.go":       "//go:build sometag\n\npackage tag\nimport \"syscall\"\nfunc U() { syscall.Exec(\"/x\", nil, []string{}) }\n",
		"tag/v.go":       "//go:build sometag\n\npackage tag\nimport \"example.com/m/a\"\nvar _ = a.New\n",
		"cgofile/c.go":   "package cgofile\n",
		"cgofile/d.go":   "package cgofile\n\n// int f(void) { return 0; }\nimport \"C\"\nimport \"os\"\nvar start = os.StartProcess\n",
		// A package whose every non-test file a tag or another GOARCH
		// excludes is missing from go list ./... (#659 L3 1, Security 4a
		// 1); a nested module's directory is not the gate's.
		"alltag/x.go":       "//go:build sometag\n\npackage alltag\nimport \"os/exec\"\nfunc X() { exec.Command(\"env\").Run() }\n",
		"allarm/y_arm64.go": "package allarm\nimport \"syscall\"\nfunc Y() { syscall.Exec(\"/x\", nil, []string{}) }\n",
		// A package listed only because an ignored file imports it is
		// held to the source rule too (#659 Security 4a 1).
		"go.mod":     "module example.com/m\n\ngo 1.25\n\nrequire example.com/dep v0.0.0\n\nreplace example.com/dep => ./dep\n",
		"dep/go.mod": "module example.com/dep\n\ngo 1.25\n",
		"dep/x/x.go": "package x\nimport \"os\"\nvar Start = os.StartProcess\n",
		"tag/w.go":   "//go:build sometag\n\npackage tag\nimport _ \"example.com/dep/x\"\n",
		// That package's own ignored files are read, and what they
		// import that the graph lacks is listed in turn, until nothing
		// is missing (#659 delta L3 1, Security 4a 1).
		"tag/w2.go":      "//go:build sometag\n\npackage tag\nimport (\n_ \"example.com/dep/y\"\n_ \"example.com/dep/w\"\n)\n",
		"dep/y/y.go":     "package y\n",
		"dep/y/y_tag.go": "//go:build sometag\n\npackage y\nimport \"os/exec\"\nfunc init() { exec.Command(\"env\").Run() }\n",
		"dep/w/w.go":     "package w\n",
		"dep/w/w_tag.go": "//go:build sometag\n\npackage w\nimport _ \"example.com/dep/z\"\n",
		"dep/z/z.go":     "package z\nimport \"os/exec\"\nfunc init() { exec.Command(\"env\").Run() }\n",
		// Exempt and still needed: passes.
		"old/o.go":  "package old\nimport \"os/exec\"\nfunc O() { exec.Command(\"x\").Run() }\n",
		"user/u.go": "package user\nimport \"example.com/m/old\"\nfunc U() { old.O() }\n",
	})
	got := gate(t, root, "example.com/m", map[string]string{"old": "moves later", "stale": "gone"}, nil, nil)
	want := []string{
		"example.com/m/a: reaches os/exec",
		"example.com/m/b: reaches os/exec (example.com/m/b -> example.com/m/a -> os/exec)",
		"example.com/m/build: reaches os/exec",
		"example.com/m/cgi: reaches os/exec",
		"example.com/m/dot/d.go: dot-imports syscall",
		"example.com/m/fcgi: reaches os/exec",
		"example.com/m/importer: reaches os/exec",
		"example.com/m/nocgo: reaches os/exec",
		"example.com/m/withcgo/w.go:5: names os.StartProcess",
		"example.com/m/renamed/r.go:3: names syscall.ForkExec",
		"example.com/m/value/v.go:3: names os.StartProcess",
		"exempt names stale, which no longer reaches os/exec or names a launcher: drop it",
		"example.com/m/arm/a_arm64.go (not built): imports os/exec",
		"example.com/m/arm/b_arm64.go (not built): imports net/http/cgi, which reaches os/exec",
		"example.com/m/tag/u.go (not built):5: names syscall.Exec",
		"example.com/m/tag/v.go (not built): imports example.com/m/a, which reaches os/exec",
		"example.com/m/cgofile/d.go:6: names os.StartProcess",
		"example.com/m/alltag/x.go (not built): imports os/exec",
		"example.com/m/allarm/y_arm64.go (not built):3: names syscall.Exec",
		"example.com/dep/x/x.go:3: names os.StartProcess",
		"example.com/dep/y/y_tag.go (not built): imports os/exec",
		"example.com/dep/w/w_tag.go (not built): imports example.com/dep/z, which reaches os/exec",
	}
	for _, w := range want {
		if !slices.ContainsFunc(got, func(g string) bool { return strings.HasPrefix(g, w) }) {
			t.Errorf("not reported: %s", w)
		}
	}
	for _, g := range got {
		for _, ok := range []string{"/good", "/old", "/user", "/childproc"} {
			if strings.HasPrefix(g, "example.com/m"+ok) {
				t.Errorf("reported, but passes: %s", g)
			}
		}
	}
	if t.Failed() {
		t.Logf("got:\n%s", strings.Join(got, "\n"))
	}
}

// #2896 Security 1: a package allowed one in-place exec may name
// syscall.Exec once and nothing else. A child started there, through
// os/exec, ForkExec or a second Exec, fails the gate, and so does an
// allowance no longer used.
func TestInPlaceAllowsOneExecAndNoChild(t *testing.T) {
	const exec1 = "package %s\nimport \"syscall\"\nfunc E() error { return syscall.Exec(\"/k\", nil, []string{}) }\n"
	root := fixture(t, map[string]string{
		"go.mod":         "module example.com/m\n\ngo 1.25\n",
		"childproc/c.go": childprocFixture,
		"once/o.go":      fmt.Sprintf(exec1, "once"),
		"child/o.go":     fmt.Sprintf(exec1, "child"),
		"child/zz.go":    "package child\nimport \"os/exec\"\nfunc Z() { exec.Command(\"/bin/sh\").Run() }\n",
		"fork/o.go":      fmt.Sprintf(exec1, "fork"),
		"fork/zz.go":     "package fork\nimport \"syscall\"\nfunc Z() { syscall.ForkExec(\"/bin/sh\", nil, &syscall.ProcAttr{Env: []string{}}) }\n",
		"twice/o.go":     fmt.Sprintf(exec1, "twice"),
		"twice/zz.go":    "package twice\nimport \"syscall\"\nfunc Z() { syscall.Exec(\"/bin/sh\", nil, []string{}) }\n",
		"via/o.go":       fmt.Sprintf(exec1, "via"),
		"via/zz.go":      "package via\nimport \"example.com/m/runner\"\nvar _ = runner.R\n",
		"runner/r.go":    "package runner\nimport \"os/exec\"\nfunc R() { exec.Command(\"/bin/sh\").Run() }\n",
	})
	allow := map[string]string{"once": "r", "child": "r", "fork": "r", "twice": "r", "via": "r", "stale": "r"}
	got := gate(t, root, "example.com/m", nil, nil, allow)
	want := []string{
		"example.com/m/child: reaches os/exec",
		"example.com/m/fork/zz.go:3: names syscall.ForkExec",
		"example.com/m/twice: names syscall.Exec 2 times; inPlace allows one",
		"example.com/m/via: reaches os/exec (example.com/m/via -> example.com/m/runner -> os/exec)",
		"inPlace names stale, which no longer names syscall.Exec: drop it",
	}
	for _, w := range want {
		if !slices.ContainsFunc(got, func(g string) bool { return strings.HasPrefix(g, w) }) {
			t.Errorf("not reported: %s", w)
		}
	}
	for _, g := range got {
		if strings.HasPrefix(g, "example.com/m/once") {
			t.Errorf("reported, but passes: %s", g)
		}
	}
	if t.Failed() {
		t.Logf("got:\n%s", strings.Join(got, "\n"))
	}
}

// #3754 Security 1: an exemption scoped to one directory is cut from its
// importers there only. An importer outside it, directly, through a
// package outside it, or from a file no build includes, reaches os/exec;
// so does a tagged file under the directory, which a tagged file anywhere
// could import (#3754 delta Security 1).
func TestWithinCutsOnlyForItsDirectory(t *testing.T) {
	root := fixture(t, map[string]string{
		"go.mod":         "module example.com/m\n\ngo 1.25\n",
		"childproc/c.go": childprocFixture,
		"enf/load/l.go":  "package load\nimport \"os/exec\"\nfunc Load() error { return exec.Command(\"/nft\").Run() }\n",
		"enf/main/m.go":  "package main\nimport \"example.com/m/enf/load\"\nfunc main() { load.Load() }\n",
		"cmd/enf/m.go":   "package main\nimport \"example.com/m/enf/load\"\nfunc main() { load.Load() }\n",
		"cmd/enfx/m.go":  "package main\nimport \"example.com/m/enf/load\"\nfunc main() { load.Load() }\n",
		"kernel/k.go":    "package kernel\nimport \"example.com/m/enf/load\"\nvar _ = load.Load\n",
		"enfx/x.go":      "package enfx\nimport \"example.com/m/enf/load\"\nvar _ = load.Load\n",
		"enf/via/v.go":   "package via\nimport \"example.com/m/kernel\"\n",
		"tag/t.go":       "package tag\n",
		"tag/u.go":       "//go:build sometag\n\npackage tag\nimport _ \"example.com/m/enf/load\"\n",
		"enf/wrap/w.go":  "//go:build sometag\n\npackage wrap\nimport \"example.com/m/enf/load\"\nvar L = load.Load\n",
		"kernel/zz.go":   "//go:build sometag\n\npackage kernel\nimport _ \"example.com/m/enf/wrap\"\n",
	})
	got := gate(t, root, "example.com/m", map[string]string{"enf/load": "r"}, map[string]string{"enf/load": "enf cmd/enf"}, nil)
	want := []string{
		"example.com/m/kernel: reaches os/exec (example.com/m/kernel -> example.com/m/enf/load -> os/exec)",
		"example.com/m/enfx: reaches os/exec",
		"example.com/m/cmd/enfx: reaches os/exec",
		"example.com/m/enf/via: reaches os/exec (example.com/m/enf/via -> example.com/m/kernel -> example.com/m/enf/load -> os/exec)",
		"example.com/m/tag/u.go (not built): imports example.com/m/enf/load, which reaches os/exec",
		"example.com/m/enf/wrap/w.go (not built): imports example.com/m/enf/load, which reaches os/exec",
	}
	for _, w := range want {
		if !slices.ContainsFunc(got, func(g string) bool { return strings.HasPrefix(g, w) }) {
			t.Errorf("not reported: %s", w)
		}
	}
	for _, g := range got {
		for _, ok := range []string{"/enf/load", "/enf/main", "/cmd/enf"} {
			if strings.HasPrefix(g, "example.com/m"+ok+":") || strings.HasPrefix(g, "example.com/m"+ok+"/") {
				t.Errorf("reported, but passes: %s", g)
			}
		}
	}
	if t.Failed() {
		t.Logf("got:\n%s", strings.Join(got, "\n"))
	}
}

// #4755 item 9: an exemption written "=dir" is cut for that one package
// only. A subpackage of the daemon that reaches the firewall loader,
// directly or by a package outside, reaches os/exec, so a future
// cmd/agentos-enforcer/x cannot run nft past arc2's one-package rule.
func TestWithinExactCutsOnlyThatPackage(t *testing.T) {
	root := fixture(t, map[string]string{
		"go.mod":         "module example.com/m\n\ngo 1.25\n",
		"childproc/c.go": childprocFixture,
		"enf/load/l.go":  "package load\nimport \"os/exec\"\nfunc Load() error { return exec.Command(\"/nft\").Run() }\n",
		"cmd/enf/m.go":   "package main\nimport \"example.com/m/enf/load\"\nfunc main() { load.Load() }\n",
		"cmd/enf/x/x.go": "package x\nimport \"example.com/m/enf/load\"\nvar L = load.Load\n",
		"cmd/enf/y/y.go": "package y\nimport _ \"example.com/m/cmd/enf/x\"\n",
		"cmd/enfz/m.go":  "package main\nimport \"example.com/m/enf/load\"\nfunc main() { load.Load() }\n",
	})
	got := gate(t, root, "example.com/m", map[string]string{"enf/load": "r"}, map[string]string{"enf/load": "enf =cmd/enf"}, nil)
	for _, w := range []string{
		"example.com/m/cmd/enf/x: reaches os/exec (example.com/m/cmd/enf/x -> example.com/m/enf/load -> os/exec)",
		"example.com/m/cmd/enf/y: reaches os/exec",
		"example.com/m/cmd/enfz: reaches os/exec",
	} {
		if !slices.ContainsFunc(got, func(g string) bool { return strings.HasPrefix(g, w) }) {
			t.Errorf("not reported: %s", w)
		}
	}
	for _, g := range got {
		if strings.HasPrefix(g, "example.com/m/cmd/enf:") || strings.HasPrefix(g, "example.com/m/enf/") {
			t.Errorf("reported, but passes: %s", g)
		}
	}
	if !strings.HasPrefix(strings.Fields(within["enforcer/nft/load"])[1], "=") {
		t.Error("the daemon's cut for the firewall loader covers its subpackages; arc2 checks only cmd/agentos-enforcer itself")
	}
	if t.Failed() {
		t.Logf("got:\n%s", strings.Join(got, "\n"))
	}
}
