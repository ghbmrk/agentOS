package vm

// REQ: RES-2

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"go/types"
	"sort"
	"strings"
	"testing"
)

// byIDAfterHandle is the by-ID check's allowlist: each function of
// package vm that holds a machine handle (any expression of type *machine)
// and still names an exported Manager method, or once it holds the handle
// (or anywhere in a func literal) selects the table (an index, a range,
// an alias) or calls a by-ID resolver (get, take, labelOf, preempt and
// any other function the test derives, of any receiver or none), or that
// uses a resolver as a value anywhere, how many times, and why the use
// cannot reach a same-ID successor. An exported method looks its
// machine up by ID again, so a path that checked a handle and then calls
// one may act on a successor Destroy let take the ID (L3 B2 on #1575:
// DeleteFiles resumed by ID). Such a path calls the handle's own helper
// instead (resumeOf, rebuildOf, takeOf, rollbackTo; V38 rule 2). An entry
// no longer needed fails the check too.
func byIDAfterHandle() map[string]struct {
	n   int
	why string
} {
	return map[string]struct {
		n   int
		why string
	}{
		// Snapshot-store reads: they resolve a snapshot, not a machine, and
		// the caller then tests the snapshot against its handle.
		"Manager.ResumeFromCheckpoint": {1, "Snapshot(snapID) reads a snapshot record; ownSnap(mc, s) then refuses one not of mc's life"},
		"Manager.Rollback":             {1, "Snapshot(snapID) reads a snapshot record; inLineage then refuses one not of mc's life"},
		"Manager.Merge":                {2, "Snapshot(baseID) reads the fork point's record; it must name dst and be of its life (ownSnap); get(dst) is the first lookup of the second machine, of another ID, after src's checks"},
		"Manager.forgetMachine":        {1, "Snapshots(mc.ID) lists records by ID; ownSnap keeps only mc's own life"},
		"Manager.ForgetSince":          {2, "Unread() lists unreadable snapshot IDs, and lineageSnaps(lineage, since) takes a lineage, not a machine ID, reading the table only for a legacy snapshot's lineage; neither resolves a machine to act on"},
		"Manager.Prune":                {1, "Unread() lists unreadable snapshot IDs; no machine is resolved"},

		// The table's own upkeep: each writes or compares the entry for the
		// handle it holds, never acts on what the ID names.
		"Manager.reserve":   {1, "m.machines[id] = mc stores the new handle, under m.mu, after refusing an ID already in the table"},
		"Manager.unreserve": {2, "m.machines[mc.ID] == mc compares the entry with the handle, and delete(m.machines, mc.ID) runs only when it is that handle's"},
		"Manager.load":      {2, "m.machines[mc.ID] = mc fills the table at open, before any other path runs; stampLegacy then reads the table at open too, to stamp legacy snapshots, and acts on no machine"},
		"Manager.Fork":      {1, "reserve(f, ...) makes each new fork under its own new ID and refuses one already in the table (ErrExists)"},

		// Read-only listings under m.mu: they return IDs, act on no machine.
		"Manager.ForkSiblings": {1, "range m.machines under m.mu lists the IDs of mc's sibling workers (same lineage and fork base); it returns them and acts on none"},
	}
}

// TestHandlePathsActOnlyThroughTheHandle type-checks package vm's non-test
// files and fails on any function that holds a machine handle and names an
// exported Manager method (called, as a method value or as a method
// expression), or, once it holds the handle or in a func literal, selects
// Manager.machines or calls a by-ID resolver, or that uses a resolver as a
// value, beyond what byIDAfterHandle allows it (#1710 item 1; Security
// blockers on #6609).
func TestHandlePathsActOnlyThroughTheHandle(t *testing.T) {
	fset, pkg, files, info := typeCheckVM(t)
	if bad := byIDFindings(t, fset, pkg, files, info); len(bad) > 0 {
		t.Fatalf("a path holding a machine handle acts by ID (V38 rule 2; the ID may name a same-ID successor): call the handle's own helper, or add the function to byIDAfterHandle with why the call cannot reach a successor:\n%s", strings.Join(bad, "\n"))
	}
}

// byIDFindings is the by-ID check over files, type-checked as package vm:
// one line per function that breaks it.
func byIDFindings(t testing.TB, fset *token.FileSet, pkg *types.Package, files []*ast.File, info *types.Info) []string {
	mt, ok := pkg.Scope().Lookup("machine").(*types.TypeName)
	if !ok {
		t.Fatal("no type machine in package vm")
	}
	mgr, ok := pkg.Scope().Lookup("Manager").(*types.TypeName)
	if !ok {
		t.Fatal("no type Manager in package vm")
	}
	handle := types.NewPointer(mt.Type())
	isManager := func(fn *types.Func) bool {
		r := fn.Signature().Recv()
		if r == nil {
			return false
		}
		rt := r.Type()
		if p, ok := rt.(*types.Pointer); ok {
			rt = p.Elem()
		}
		n, ok := rt.(*types.Named)
		return ok && n.Obj() == mgr
	}

	// Every function body of the package: each declared function or
	// method, of any type, and each package-level func literal (a var's
	// value), which no declaration names.
	type unit struct {
		name string
		obj  types.Object
		sig  *types.Signature
		node ast.Node // the FuncDecl or FuncLit, parameters included
		body *ast.BlockStmt
	}
	var units []unit
	for _, f := range files {
		for _, d := range f.Decls {
			switch d := d.(type) {
			case *ast.FuncDecl:
				if fn, ok := info.Defs[d.Name].(*types.Func); ok && d.Body != nil {
					units = append(units, unit{funcName(d), fn, fn.Signature(), d, d.Body})
				}
			case *ast.GenDecl:
				for _, sp := range d.Specs {
					vs, ok := sp.(*ast.ValueSpec)
					if !ok {
						continue
					}
					for i, v := range vs.Values {
						lit, ok := ast.Unparen(v).(*ast.FuncLit)
						if !ok || i >= len(vs.Names) {
							continue
						}
						if sig, ok := info.Types[lit].Type.(*types.Signature); ok {
							units = append(units, unit{vs.Names[i].Name, info.Defs[vs.Names[i]], sig, lit, lit.Body})
						}
					}
				}
			}
		}
	}

	// The by-ID resolvers: every function of the package, whatever its
	// receiver (a Manager method, another type's, or none), that takes no
	// handle and reaches a machine through the table (any selection of
	// Manager.machines: an index, a range, an alias) or through another
	// resolver: get, take, labelOf, preempt and the rest. Derived, so a new
	// one, or a wrapper of one, is covered (Security blockers on #6609). A
	// use is matched by the object its name resolves to (info.Uses), so a
	// plain call, a method call, a method value and a method expression
	// all count.
	mgrSt := mgr.Type().Underlying().(*types.Struct)
	var machinesField types.Object
	for i := range mgrSt.NumFields() {
		if f := mgrSt.Field(i); f.Name() == "machines" {
			machinesField = f
		}
	}
	if machinesField == nil {
		t.Fatal("Manager has no field machines")
	}
	selectsTable := func(n ast.Node) bool {
		s, ok := n.(*ast.SelectorExpr)
		return ok && info.Selections[s] != nil && info.Selections[s].Obj() == machinesField
	}
	takesHandle := func(sig *types.Signature) bool {
		if r := sig.Recv(); r != nil && types.Identical(r.Type(), handle) {
			return true
		}
		for i := range sig.Params().Len() {
			if types.Identical(sig.Params().At(i).Type(), handle) {
				return true
			}
		}
		return false
	}
	// An interface method the package names (its own interface's or
	// another package's) is a resolver when a resolver method of the same
	// name implements it, so a call through the interface counts too.
	var ifaceMethods []*types.Func
	seen := map[*types.Func]bool{}
	for _, o := range info.Uses {
		fn, ok := o.(*types.Func)
		if !ok || seen[fn] || fn.Signature().Recv() == nil || !types.IsInterface(fn.Signature().Recv().Type()) {
			continue
		}
		seen[fn] = true
		ifaceMethods = append(ifaceMethods, fn)
	}
	resolvers := map[types.Object]bool{}
	for grew := true; grew; {
		grew = false
		for _, im := range ifaceMethods {
			if resolvers[im] {
				continue
			}
			iface := im.Signature().Recv().Type().Underlying().(*types.Interface)
			for g := range resolvers {
				fn, ok := g.(*types.Func)
				if !ok || fn.Name() != im.Name() || fn.Signature().Recv() == nil {
					continue
				}
				if rt := fn.Signature().Recv().Type(); types.Implements(rt, iface) || types.Implements(types.NewPointer(rt), iface) {
					resolvers[im], grew = true, true
					break
				}
			}
		}
		for _, u := range units {
			if resolvers[u.obj] || takesHandle(u.sig) {
				continue
			}
			ast.Inspect(u.body, func(n ast.Node) bool {
				if resolvers[u.obj] {
					return false
				}
				if id, ok := n.(*ast.Ident); selectsTable(n) || ok && resolvers[info.Uses[id]] {
					resolvers[u.obj], grew = true, true
				}
				return true
			})
		}
	}
	for _, want := range []string{"get", "take", "labelOf", "preempt"} {
		if !resolvers[mgrMethod(mgr, want)] {
			t.Errorf("%s is not derived as a by-ID resolver: the derivation is not looking", want)
		}
	}

	found := map[string][]string{}
	handles := 0
	for _, u := range units {
		// gotAt is where the function first holds a handle: a handle
		// parameter or receiver at the body's start, a defined handle at
		// the end of the statement that defines it (a range's at its range
		// expression), any other handle-typed expression at its end.
		gotAt := token.NoPos
		at := func(p token.Pos) {
			if !gotAt.IsValid() || p < gotAt {
				gotAt = p
			}
		}
		var stack []ast.Node
		ast.Inspect(u.node, func(n ast.Node) bool {
			if n == nil {
				stack = stack[:len(stack)-1]
				return true
			}
			stack = append(stack, n)
			e, ok := n.(ast.Expr)
			if !ok {
				return true
			}
			if id, ok := e.(*ast.Ident); ok {
				if o := info.Defs[id]; o != nil && types.Identical(o.Type(), handle) {
					p := id.End()
				up:
					for i := len(stack) - 2; i >= 0; i-- {
						switch st := stack[i].(type) {
						case *ast.Field:
							if st.Pos() < u.body.Pos() {
								p = u.body.Pos()
							}
							break up
						case *ast.RangeStmt:
							p = st.X.End()
							break up
						case *ast.AssignStmt, *ast.DeclStmt:
							p = st.End()
							break up
						case ast.Stmt:
							break up
						}
					}
					at(p)
					return true
				}
			}
			if tv, ok := info.Types[e]; ok && !tv.IsType() && tv.Type != nil && types.Identical(tv.Type, handle) {
				at(e.End())
			}
			return true
		})
		if !gotAt.IsValid() {
			continue
		}
		handles++
		// In a handle-holding function: an exported Manager method
		// anywhere (it looks its machine up by ID again); and, once the
		// function holds the handle, or anywhere in a func literal (which
		// may run after it, as again := func() { m.get(id) } does), a
		// resolver call or any selection of the table.
		stack = stack[:0]
		ast.Inspect(u.body, func(n ast.Node) bool {
			if n == nil {
				stack = stack[:len(stack)-1]
				return true
			}
			stack = append(stack, n)
			inLit := false
			for _, a := range stack[:len(stack)-1] {
				if _, ok := a.(*ast.FuncLit); ok {
					inLit = true
				}
			}
			late := inLit || n.Pos() >= gotAt
			if selectsTable(n) {
				if late {
					found[u.name] = append(found[u.name], fmt.Sprintf("the table at %s", fset.Position(n.Pos())))
				}
				return true
			}
			id, ok := n.(*ast.Ident)
			if !ok {
				return true
			}
			fn, _ := info.Uses[id].(*types.Func)
			switch {
			case fn != nil && isManager(fn) && fn.Exported():
				found[u.name] = append(found[u.name], fmt.Sprintf("%s at %s", id.Name, fset.Position(id.Pos())))
			case resolvers[info.Uses[id]] && calledDirectly(stack) && late:
				found[u.name] = append(found[u.name], fmt.Sprintf("%s at %s", id.Name, fset.Position(id.Pos())))
			}
			return true
		})
	}
	// Anywhere in the package, a resolver used other than as a direct
	// call's callee (a method value, a method expression, a func value
	// stored or passed on) is refused: where it is called is out of sight,
	// so g := m.get; mc, _ := g(id); g(mc.ID) would pass (Security release
	// item 2 on #6609).
	for _, f := range files {
		for _, d := range f.Decls {
			name := "package-level declaration"
			if fd, ok := d.(*ast.FuncDecl); ok {
				name = funcName(fd)
			}
			var stack []ast.Node
			ast.Inspect(d, func(n ast.Node) bool {
				if n == nil {
					stack = stack[:len(stack)-1]
					return true
				}
				stack = append(stack, n)
				if id, ok := n.(*ast.Ident); ok && resolvers[info.Uses[id]] && !calledDirectly(stack) {
					found[name] = append(found[name], fmt.Sprintf("%s as a value at %s", id.Name, fset.Position(id.Pos())))
				}
				return true
			})
		}
	}
	if handles == 0 {
		t.Fatal("the check found no function holding a handle: it is not looking")
	}

	allow := byIDAfterHandle()
	var bad []string
	for name, at := range found {
		if len(at) > allow[name].n {
			bad = append(bad, fmt.Sprintf("%s re-resolves a machine by ID while it may hold a handle, or passes a resolver on as a value, %d time(s) (allowed %d): %s", name, len(at), allow[name].n, strings.Join(at, ", ")))
		}
	}
	for name, a := range allow {
		if a.why == "" {
			bad = append(bad, fmt.Sprintf("%s: an allowlist entry needs its reason", name))
		}
		if len(found[name]) < a.n {
			bad = append(bad, fmt.Sprintf("%s: allowlisted for %d by-ID call(s), makes %d: lower the entry", name, a.n, len(found[name])))
		}
	}
	sort.Strings(bad)
	return bad
}

// calledDirectly reports whether the name at the top of stack (an
// identifier, alone or as a selector's Sel) is the callee of the call
// around it.
func calledDirectly(stack []ast.Node) bool {
	id := stack[len(stack)-1]
	var e ast.Node = id
	i := len(stack) - 2
	if i >= 0 {
		if s, ok := stack[i].(*ast.SelectorExpr); ok && s.Sel == id {
			e, i = s, i-1
		}
	}
	if i < 0 {
		return false
	}
	call, ok := stack[i].(*ast.CallExpr)
	return ok && call.Fun == e
}

// mgrMethod is Manager's method name, or nil.
func mgrMethod(mgr *types.TypeName, name string) types.Object {
	n := mgr.Type().(*types.Named)
	for i := range n.NumMethods() {
		if m := n.Method(i); m.Name() == name {
			return m
		}
	}
	return nil
}

// TestLockChecksCatchPlantedEvasions plants each known way around the two
// checks, one at a time, in a file type-checked with package vm's own, and
// requires the check to name the planted function (#1710; Security on
// #6609).
func TestLockChecksCatchPlantedEvasions(t *testing.T) {
	l, p := loadVM(t)
	planted := []struct {
		name, src string
		check     func(testing.TB, *token.FileSet, *types.Package, []*ast.File, *types.Info) []string
	}{
		// The lock check.
		{"plantAlias", "func plantAlias(mc *machine) { mu := &mc.mu; mu.Lock(); mu.Unlock() }", lockFindings},
		{"plantMethodValue", "func plantMethodValue(mc *machine) { lk := mc.mu.Lock; lk(); mc.mu.Unlock() }", lockFindings},
		{"plantMethodExpr", "func plantMethodExpr(mc *machine) { (*sync.Mutex).Lock(&mc.mu); mc.mu.Unlock() }", lockFindings},
		{"plantLocker", "func plantLocker(mc *machine) { var l sync.Locker = &mc.mu; l.Lock(); l.Unlock() }", lockFindings},
		{"plantEndingExecValue", "func plantEndingExecValue(mc *machine) { f := mc.lockEndingExec; _ = f }", lockFindings},
		{"plantPlainLock", "func plantPlainLock(mc *machine) { mc.mu.Lock(); mc.mu.Unlock() }", lockFindings},
		{"package-level", "var plantVar = func(mc *machine) { mc.mu.Lock(); mc.mu.Unlock() }", lockFindings},
		{"imports unsafe", "func plantUnsafe(mc *machine) { (*sync.Mutex)(unsafe.Pointer(mc)).Lock() }", lockFindings},
		// The by-ID check: a handle, then the ID again.
		{"plantGet", "func plantGet(m *Manager, mc *machine) { _, _ = m.get(mc.ID) }", byIDFindings},
		{"plantTake", "func plantTake(m *Manager, mc *machine) { _, _ = m.take(context.Background(), mc.ID, FS) }", byIDFindings},
		{"plantLabelOf", "func plantLabelOf(m *Manager, mc *machine) { _ = m.labelOf(mc.ID) }", byIDFindings},
		{"plantPreempt", "func plantPreempt(m *Manager, mc *machine) { _ = m.preempt(mc.ID, nil) }", byIDFindings},
		{"plantTable", "func plantTable(m *Manager, mc *machine) { _ = m.machines[mc.ID] }", byIDFindings},
		{"plantResolverValue", "func plantResolverValue(m *Manager, mc *machine) { g := m.get; _, _ = g(mc.ID) }", byIDFindings},
		{"plantExported", "func plantExported(m *Manager, mc *machine) { _ = m.Resume(context.Background(), mc.ID) }", byIDFindings},
		{"plantAfterLookup", "func plantAfterLookup(m *Manager, id string) { if mc, err := m.get(id); err == nil { _, _ = m.get(mc.ID) } }", byIDFindings},
		{"plantInRange", "func plantInRange(m *Manager, hs []*machine) { for _, mc := range hs { _ = m.labelOf(mc.ID) } }", byIDFindings},
		// A resolver that is not a Manager method (Security 7109348060 1a).
		{"plantWrapperCall", "func plantLookup(m *Manager, id string) (*machine, error) { return m.get(id) }\nfunc plantWrapperCall(m *Manager, mc *machine) { _, _ = plantLookup(m, mc.ID) }", byIDFindings},
		{"plantWrapperChain", "func plantLookup(m *Manager, id string) (*machine, error) { return m.get(id) }\nfunc plantLookup2(m *Manager, id string) bool { _, err := plantLookup(m, id); return err == nil }\nfunc plantWrapperChain(m *Manager, mc *machine) { _ = plantLookup2(m, mc.ID) }", byIDFindings},
		{"plantOtherType", "type plantReg struct{ m *Manager }\nfunc (r plantReg) find(id string) *machine { return r.m.machines[id] }\nfunc plantOtherType(r plantReg, mc *machine) { _ = r.find(mc.ID) }", byIDFindings},
		{"plantVarResolver", "var plantFind = func(m *Manager, id string) *machine { return m.machines[id] }\nfunc plantVarResolver(m *Manager, mc *machine) { _ = plantFind(m, mc.ID) }", byIDFindings},
		{"plantViaInterface", "type plantFinder interface{ find(string) *machine }\ntype plantReg struct{ m *Manager }\nfunc (r plantReg) find(id string) *machine { return r.m.machines[id] }\nfunc plantViaInterface(m *Manager, mc *machine) { var f plantFinder = plantReg{m}; _ = f.find(mc.ID) }", byIDFindings},
		{"plantViaAnonInterface", "type plantReg struct{ m *Manager }\nfunc (r plantReg) Find(id string) *machine { return r.m.machines[id] }\nfunc plantViaAnonInterface(m *Manager, mc *machine) { var f interface{ Find(string) *machine } = plantReg{m}; _ = f.Find(mc.ID) }", byIDFindings},
		{"plantNoIDResolver", "func (m *Manager) plantFirst() *machine { for _, x := range m.machines { return x }; return nil }\nfunc plantNoIDResolver(m *Manager, mc *machine) { _ = m.plantFirst() }", byIDFindings},
		// The table other than by an index (Security 7109348060 1b).
		{"plantTableRange", "func plantTableRange(m *Manager, mc *machine) { for id, x := range m.machines { if id == mc.ID { x.State = Stopped } } }", byIDFindings},
		{"plantTableAlias", "func plantTableAlias(m *Manager, mc *machine) { mm := m.machines; _ = mm[mc.ID] }", byIDFindings},
		{"plantTableDelete", "func plantTableDelete(m *Manager, mc *machine) { delete(m.machines, mc.ID) }", byIDFindings},
		// Bound before the handle, called after it (Security 7109348060 2).
		{"plantValueBefore", "func plantValueBefore(m *Manager, id string) { g := m.get; mc, _ := g(id); _, _ = g(mc.ID) }", byIDFindings},
		{"plantLitBefore", "func plantLitBefore(m *Manager, id string) { again := func() { _, _ = m.get(id) }; mc, _ := m.get(id); _ = mc; again() }", byIDFindings},
		{"plantTableLitBefore", "func plantTableLitBefore(m *Manager, id string) { look := func() *machine { return m.machines[id] }; mc, _ := m.get(id); _ = mc; _ = look() }", byIDFindings},
		{"plantWrapperValue", "func plantLookup(m *Manager, id string) (*machine, error) { return m.get(id) }\nfunc plantWrapperValue(m *Manager, mc *machine) { f := plantLookup; _, _ = f(m, mc.ID) }", byIDFindings},
		// A resolver stored where no handle is in sight, called later.
		{"plantStored", "func plantStored(m *Manager) func(string) (*machine, error) { return m.get }", byIDFindings},
		{"package-level declaration", "var plantFindExpr = (*Manager).get", byIDFindings},
	}
	src := "package vm\n\nimport (\n\t\"context\"\n\t\"sync\"\n\t\"unsafe\"\n)\n\nvar _ = context.Background\nvar _ sync.Locker\nvar _ unsafe.Pointer\n\n"
	for _, c := range planted {
		t.Run(c.name, func(t *testing.T) {
			f, err := parser.ParseFile(l.Fset, "planted.go", src+c.src+"\n", 0)
			if err != nil {
				t.Fatal(err)
			}
			files := append(append([]*ast.File(nil), p.Files...), f)
			pkg, info, err := l.Check(p.Types.Path(), files)
			if err != nil {
				t.Fatal(err)
			}
			bad := c.check(t, l.Fset, pkg, files, info)
			for _, b := range bad {
				if strings.Contains(b, c.name) {
					return
				}
			}
			t.Errorf("the planted %s passed the check:\n%s\n(findings: %q)", c.name, c.src, bad)
		})
	}
	// A clean plant passes both, so the cases above fail for their shape:
	// a handle's own helper, and a wrapper resolver called before any
	// handle is held.
	f, err := parser.ParseFile(l.Fset, "planted.go", src+"func plantClean(m *Manager, mc *machine) { _ = m.resumeOf(context.Background(), mc) }\nfunc plantCleanLookup(m *Manager, id string) (*machine, error) { return m.get(id) }\nfunc plantCleanWrapped(m *Manager, id string) error { mc, err := plantCleanLookup(m, id); if err != nil { return err }; return m.resumeOf(context.Background(), mc) }\n", 0)
	if err != nil {
		t.Fatal(err)
	}
	files := append(append([]*ast.File(nil), p.Files...), f)
	pkg, info, err := l.Check(p.Types.Path(), files)
	if err != nil {
		t.Fatal(err)
	}
	for _, check := range []func(testing.TB, *token.FileSet, *types.Package, []*ast.File, *types.Info) []string{lockFindings, byIDFindings} {
		for _, b := range check(t, l.Fset, pkg, files, info) {
			if !strings.Contains(b, "imports unsafe") {
				t.Errorf("a clean plant failed: %s", b)
			}
		}
	}
}
