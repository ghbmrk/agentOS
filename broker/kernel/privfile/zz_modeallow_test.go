package privfile

// The mode lint (PRIVFILE-mode-allow, #6912). WriteAtomicMode writes a file
// at a mode its caller picks, so a new caller could write a key or a token
// at 0644 and every uid could read it from its create step (STO-2). So every
// WriteAtomicMode call in a non-test file under broker/, privfile's own
// included, passes the constant 0600 as its mode, or an allow line in
// mode_allow.txt names its file, its caller and that mode with a reason, and
// review checks the reason. A mode that is not a constant fails outright, as
// do a WriteAtomicMode value (not a direct call) and a file the race run
// does not compile that could hold a call. A line that matches no call
// fails, so the list only shrinks as callers go or return to 0600.
//
// The calls are crashLint's (crashtest_lint_test.go): the same walk, type
// checker and race-run build find them, so the mode lint sees every call the
// crash lint sees, its pending directories included. Bound: WriteAtomic is
// always 0600 and is not checked; a write that skips privfile (os.WriteFile
// and the like) is the path lint's, not this one's; the lint reads the mode
// a call passes, not whether the bytes written are a secret, which is what
// review of each allow line's reason holds.

// REQ: STO-2

import (
	"fmt"
	"go/ast"
	"go/constant"
	"go/token"
	"go/types"
	"os"
	"sort"
	"strconv"
	"strings"
	"testing"
)

const modeAllowFile = "mode_allow.txt"

// modeCall is one WriteAtomicMode call at a mode other than 0600 (file,
// caller and mode set, at pos), or a use the lint refuses outright (problem).
type modeCall struct {
	pos, file, caller, mode string
	problem                 string
}

// modeOf reads call's mode argument.
func modeOf(fset *token.FileSet, info *types.Info, call *ast.CallExpr, rel string, stack []ast.Node) modeCall {
	p := fset.PositionFor(call.Pos(), false)
	file := rel + "/" + p.Filename[strings.LastIndex(p.Filename, "/")+1:]
	m := modeCall{pos: fmt.Sprintf("%s:%d", file, p.Line), file: file, caller: callerKey(stack)}
	var v constant.Value
	if len(call.Args) == 5 { // dir, name, b, mode, stop
		v = info.Types[call.Args[3]].Value
	}
	n, exact := uint64(0), false
	if v != nil && v.Kind() == constant.Int {
		n, exact = constant.Uint64Val(v)
	}
	switch {
	case !exact:
		m.problem = fmt.Sprintf("%s: %s calls privfile.WriteAtomicMode with a mode that is not a constant; pass a constant so the mode lint can read it", m.pos, m.caller)
	case n == 0o600:
		return modeCall{}
	default:
		m.mode = fmt.Sprintf("%04o", n)
	}
	return m
}

// callerKey names the top-level function a node sits in: Type.Method for a
// method, as pathops_allow.txt names one.
func callerKey(stack []ast.Node) string {
	for i := len(stack) - 1; i >= 0; i-- {
		fd, ok := stack[i].(*ast.FuncDecl)
		if !ok {
			continue
		}
		if fd.Recv == nil || len(fd.Recv.List) == 0 {
			return fd.Name.Name
		}
		t := fd.Recv.List[0].Type
		if s, ok := t.(*ast.StarExpr); ok {
			t = s.X
		}
		switch x := t.(type) {
		case *ast.IndexExpr:
			t = x.X
		case *ast.IndexListExpr:
			t = x.X
		}
		if id, ok := t.(*ast.Ident); ok {
			return id.Name + "." + fd.Name.Name
		}
		return fd.Name.Name
	}
	return "package-scope"
}

// modeLint returns one line per problem: a call no allow line names, a use
// refused outright, or an allow line that is malformed, repeated, or names
// no call.
func modeLint(calls []modeCall, allowText string) []string {
	var problems []string
	type key struct{ file, caller, mode string }
	lines := map[key]int{}
	used := map[key]bool{}
	for i, line := range strings.Split(allowText, "\n") {
		f := strings.Fields(line)
		if len(f) == 0 || strings.HasPrefix(f[0], "#") {
			continue
		}
		var n uint64
		err := strconv.ErrSyntax
		if len(f) >= 5 && len(f[3]) == 4 && f[3][0] == '0' {
			n, err = strconv.ParseUint(f[3], 8, 32)
		}
		switch {
		case f[0] != "allow" || err != nil:
			problems = append(problems, fmt.Sprintf("%s line %d: want \"allow <file> <func> <mode as 0NNN> <reason>\", got %q", modeAllowFile, i+1, line))
			continue
		case n == 0o600:
			problems = append(problems, fmt.Sprintf("%s line %d: 0600 needs no allow line", modeAllowFile, i+1))
			continue
		}
		k := key{f[1], f[2], f[3]}
		if lines[k] != 0 {
			problems = append(problems, fmt.Sprintf("%s line %d: a second line for %s %s %s (first at line %d)", modeAllowFile, i+1, f[1], f[2], f[3], lines[k]))
			continue
		}
		lines[k] = i + 1
	}
	for _, c := range calls {
		k := key{c.file, c.caller, c.mode}
		switch {
		case c.problem != "":
			problems = append(problems, c.problem)
		case c.mode == "":
		case lines[k] != 0:
			used[k] = true
		default:
			problems = append(problems, fmt.Sprintf("%s: %s calls privfile.WriteAtomicMode at mode %s, which no line in %s allows; a file not 0600 needs an allow line naming %s %s %s and why the file holds nothing private", c.pos, c.caller, c.mode, modeAllowFile, c.file, c.caller, c.mode))
		}
	}
	for k, n := range lines {
		if !used[k] {
			problems = append(problems, fmt.Sprintf("%s line %d: stale: no WriteAtomicMode call in %s %s passes mode %s", modeAllowFile, n, k.file, k.caller, k.mode))
		}
	}
	sort.Strings(problems)
	return problems
}

func TestEveryWriteAtomicModeCallerIsAllowed(t *testing.T) {
	const head = "package side\n\nimport \"example.test/broker/kernel/privfile\"\n\n"
	const stub = "package privfile\n\nimport \"os\"\n\nfunc WriteAtomic(dir, name string, b []byte, stop func(int) bool) error {\n\treturn WriteAtomicMode(dir, name, b, 0o600, stop)\n}\n\nfunc WriteAtomicMode(dir, name string, b []byte, mode os.FileMode, stop func(int) bool) error { return nil }\n"
	save := func(mode string) string {
		return head + "func Save(dir string, stop func(int) bool) error { return privfile.WriteAtomicMode(dir, \"f\", nil, " + mode + ", stop) }\n"
	}
	const allow = "# a comment\n\nallow broker/side/side.go Save 0644 public anchors, nothing private\n"
	lint := func(t *testing.T, files map[string]string, allowText string) []string {
		t.Helper()
		files = clone(files)
		if _, ok := files["broker/kernel/privfile/privfile.go"]; !ok {
			files["broker/kernel/privfile/privfile.go"] = stub
		}
		_, calls, err := scanCallers(fakeRepo(t, files), "")
		if err != nil {
			t.Fatal(err)
		}
		return modeLint(calls, allowText)
	}
	none := func(t *testing.T, problems []string) {
		t.Helper()
		if len(problems) != 0 {
			t.Fatalf("got %q, want none", problems)
		}
	}
	one := func(t *testing.T, problems []string, want ...string) {
		t.Helper()
		if len(problems) != 1 {
			t.Fatalf("got %q, want one problem naming %q", problems, want)
		}
		for _, w := range want {
			if !strings.Contains(problems[0], w) {
				t.Fatalf("got %q, want one problem naming %q", problems, want)
			}
		}
	}
	t.Run("an unlisted 0644 caller fails", func(t *testing.T) {
		one(t, lint(t, map[string]string{"broker/side/side.go": save("0o644")}, ""), "broker/side/side.go:5: Save", "mode 0644")
		problems := lint(t, map[string]string{"broker/side/side.go": save("0o644")}, "allow broker/side/side.go Other 0644 another caller\n")
		if len(problems) != 2 || !strings.Contains(problems[0], "broker/side/side.go:5: Save calls") || !strings.Contains(problems[1], "line 1: stale") {
			t.Fatalf("another caller's line: got %q, want Save's call and the stale line", problems)
		}
	})
	t.Run("a listed caller passes; the same caller at another mode fails", func(t *testing.T) {
		none(t, lint(t, map[string]string{"broker/side/side.go": save("0o644")}, allow))
		problems := lint(t, map[string]string{"broker/side/side.go": save("0o640")}, allow)
		if len(problems) != 2 || !strings.Contains(strings.Join(problems, "\n"), "mode 0640") || !strings.Contains(strings.Join(problems, "\n"), "stale") {
			t.Fatalf("got %q, want the 0640 call and the stale 0644 line", problems)
		}
	})
	t.Run("0600 passes, spelled any constant way", func(t *testing.T) {
		for _, mode := range []string{"0o600", "0600", "384", "os.FileMode(0o600)", "perm", "0o400 | 0o200"} {
			src := save(mode)
			if mode == "os.FileMode(0o600)" {
				src = strings.Replace(src, "import \"example.test/broker/kernel/privfile\"", "import (\n\t\"os\"\n\n\t\"example.test/broker/kernel/privfile\"\n)", 1)
			}
			if mode == "perm" {
				src += "\nconst perm = 0o600\n"
			}
			none(t, lint(t, map[string]string{"broker/side/side.go": src}, ""))
		}
	})
	t.Run("a constant 0644 in disguise fails", func(t *testing.T) {
		src := save("perm") + "\nconst perm = 0o600 | 0o044\n"
		one(t, lint(t, map[string]string{"broker/side/side.go": src}, ""), "mode 0644")
	})
	t.Run("a non-constant mode fails, even when listed", func(t *testing.T) {
		const osHead = "package side\n\nimport (\n\t\"os\"\n\n\t\"example.test/broker/kernel/privfile\"\n)\n\n"
		for name, src := range map[string]string{
			"a parameter":   osHead + "func Save(dir string, mode os.FileMode) error { return privfile.WriteAtomicMode(dir, \"f\", nil, mode, nil) }\n",
			"a package var": osHead + "var mode uint32 = 0o644\n\nfunc Save(dir string) error { return privfile.WriteAtomicMode(dir, \"f\", nil, os.FileMode(mode), nil) }\n",
			"a spread call": osHead + "func args() (string, string, []byte, os.FileMode, func(int) bool) { return \"d\", \"f\", nil, 0o644, nil }\n\nfunc Save() error { return privfile.WriteAtomicMode(args()) }\n",
			"a method call": osHead + "type T struct{}\n\nfunc (T) m() os.FileMode { return 0o644 }\n\nfunc Save(dir string) error { return privfile.WriteAtomicMode(dir, \"f\", nil, T{}.m(), nil) }\n",
		} {
			t.Run(name, func(t *testing.T) {
				one(t, lint(t, map[string]string{"broker/side/side.go": src}, ""), "Save calls privfile.WriteAtomicMode with a mode that is not a constant")
				problems := lint(t, map[string]string{"broker/side/side.go": src}, "allow broker/side/side.go Save 0644 listed\n")
				if len(problems) != 2 || !strings.Contains(strings.Join(problems, "\n"), "not a constant") {
					t.Fatalf("listed: got %q, want the call refused and the line stale", problems)
				}
			})
		}
	})
	t.Run("a stale line fails: caller gone, or back at 0600", func(t *testing.T) {
		one(t, lint(t, map[string]string{"broker/side/side.go": "package side\n"}, allow), "stale")
		one(t, lint(t, map[string]string{"broker/side/side.go": save("0o600")}, allow), "line 3: stale")
	})
	t.Run("a WriteAtomicMode value fails", func(t *testing.T) {
		for _, src := range []string{
			head + "var w = privfile.WriteAtomicMode\n",
			head + "func Save(dir string) error { w := privfile.WriteAtomicMode; return w(dir, \"f\", nil, 0o600, nil) }\n",
			"package side\n\nimport . \"example.test/broker/kernel/privfile\"\n\nfunc Save() any { return WriteAtomicMode }\n",
		} {
			one(t, lint(t, map[string]string{"broker/side/side.go": src}, ""), "not called")
		}
	})
	t.Run("an aliased or dot import and a method are seen", func(t *testing.T) {
		alias := "package side\n\nimport pf \"example.test/broker/kernel/privfile\"\n\nfunc Save(dir string) error { return pf.WriteAtomicMode(dir, \"f\", nil, 0o644, nil) }\n"
		one(t, lint(t, map[string]string{"broker/side/side.go": alias}, ""), "Save calls")
		dot := "package side\n\nimport . \"example.test/broker/kernel/privfile\"\n\nfunc Save(dir string) error { return WriteAtomicMode(dir, \"f\", nil, 0o644, nil) }\n"
		one(t, lint(t, map[string]string{"broker/side/side.go": dot}, ""), "Save calls")
		method := head + "type S[T any] struct{}\n\nfunc (s *S[T]) Save(dir string) error {\n\tw := func() error { return privfile.WriteAtomicMode(dir, \"f\", nil, 0o644, nil) }\n\treturn w()\n}\n"
		one(t, lint(t, map[string]string{"broker/side/side.go": method}, ""), "broker/side/side.go:8: S.Save calls")
		none(t, lint(t, map[string]string{"broker/side/side.go": method}, "allow broker/side/side.go S.Save 0644 listed\n"))
	})
	t.Run("privfile's own calls are held; its tests and other test files are not", func(t *testing.T) {
		own := stub + "\nfunc WritePublic(dir, name string, b []byte) error { return WriteAtomicMode(dir, name, b, 0o644, nil) }\n"
		one(t, lint(t, map[string]string{"broker/kernel/privfile/privfile.go": own}, ""), "broker/kernel/privfile/privfile.go:11: WritePublic")
		none(t, lint(t, map[string]string{
			"broker/kernel/privfile/privfile_test.go": "package privfile\n\nfunc f() { WriteAtomicMode(\"d\", \"f\", nil, 0o644, nil) }\n",
			"broker/side/side.go":                     head + "func Save() error { return privfile.WriteAtomic(\"d\", \"f\", nil, nil) }\n",
			"broker/side/side_test.go":                head + "func f() { privfile.WriteAtomicMode(\"d\", \"f\", nil, 0o644, nil) }\n",
		}, ""))
	})
	t.Run("a file the race run does not compile fails", func(t *testing.T) {
		files := map[string]string{"broker/side/side.go": "package side\n", "broker/side/side_arm64.go": save("0o600")}
		one(t, lint(t, files, ""), "broker/side/side_arm64.go: imports privfile, but the race run does not compile it")
		one(t, lint(t, map[string]string{"broker/kernel/privfile/privfile_arm64.go": "package privfile\n"}, ""), "broker/kernel/privfile/privfile_arm64.go")
	})
	t.Run("a pending crash line hides no mode", func(t *testing.T) {
		files := clone(map[string]string{"broker/side/side.go": save("0o644"), "broker/kernel/privfile/privfile.go": stub})
		crash, calls, err := scanCallers(fakeRepo(t, files), "pending broker/side #1 its seam\n")
		if err != nil {
			t.Fatal(err)
		}
		none(t, crash)
		one(t, modeLint(calls, ""), "mode 0644")
	})
	t.Run("a malformed or repeated allow line fails", func(t *testing.T) {
		for _, text := range []string{
			"allow broker/side/side.go Save 0644",
			"allow broker/side/side.go Save 644 no leading zero",
			"allow broker/side/side.go Save 0o644 Go spelling",
			"allow broker/side/side.go Save 0648 not octal",
			"permit broker/side/side.go Save 0644 wrong verb",
			"allow broker/side/side.go Save 0600 needs none",
			"allow broker/side/side.go Save 0644 first\nallow broker/side/side.go Save 0644 second",
		} {
			t.Run(text, func(t *testing.T) {
				problems := lint(t, map[string]string{"broker/side/side.go": save("0o644")}, text)
				if len(problems) == 0 {
					t.Fatalf("%q was accepted", text)
				}
			})
		}
	})
	t.Run("main", func(t *testing.T) {
		_, calls, err := scanMain(t)
		if err != nil {
			t.Fatal(err)
		}
		text, err := os.ReadFile(modeAllowFile)
		if err != nil {
			t.Fatal(err)
		}
		if problems := modeLint(calls, string(text)); len(problems) != 0 {
			t.Fatalf("%d WriteAtomicMode problem(s) (allow lines are in broker/kernel/privfile/%s):\n%s", len(problems), modeAllowFile, strings.Join(problems, "\n"))
		}
	})
}
