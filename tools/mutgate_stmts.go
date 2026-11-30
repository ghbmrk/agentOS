// Command mutgate_stmts lists the statements tools/mutgate.py's deletion pass deletes, one at a
// time (MUTGATE-stmt-delete, #4573): gremlins v0.6.0 has no mutator that deletes a statement.
//
//	go run mutgate_stmts.go FILE.go...
//	go run mutgate_stmts.go -decls FILE.go...
//	go run mutgate_stmts.go -cases FILE.go...
//
// It prints one JSON array of sites, one for every statement in a statement list (a block, a
// case or select clause body, and the clauses of a switch or select): file is the base name, line
// and col where the statement starts in the file's own lines, start/end its byte offsets,
// cover_line/cover_col where coverage is judged, keep_at/keep_default where the keep-alive of a
// deleted clause goes, and lines, the lines whose edit makes it a site (see site). Declarations (`var`, `const`, `type`, `:=`) and empty
// statements are left out: deleting one never compiles or changes nothing. A file holding a
// `//line` directive is refused.
// With -decls it prints instead one JSON array of each file's top-level declarations: file, name
// (`Recv.Name` for a method, a func's name, the first name a var or const declares, else ""), names
// (every name it declares, #6282), and the first and last lines of its own text, which tools/mutgate.py's waiver record digests (#5776),
// its kind, the identifiers it uses and, for an import declaration, what it imports (#6847).
// With -cases it prints one JSON array of each switch and select (MUT-case-clause-cover, #5822):
// file, where it starts, whether it is a select, whether a clause of it falls through, and its clauses in source order, each with where its `case` (or
// `default`) starts, where its colon is, and where its body's region ends (the next clause's start,
// or the closing brace), since Go's cover blocks hold no clause expression.
// It reads the files as data with go/parser and runs nothing in them.
package main

import (
	"encoding/json"
	"fmt"
	"go/ast"
	"go/importer"
	"go/parser"
	"go/token"
	"go/types"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

type site struct {
	File  string `json:"file"`
	Line  int    `json:"line"`
	Col   int    `json:"col"`
	Start int    `json:"start"`
	End   int    `json:"end"`
	// Where coverage is judged: the statement's start, or for a case or select clause (whose
	// cover block starts after its colon, or is empty) the start of its switch or select.
	CoverLine int `json:"cover_line"`
	CoverCol  int `json:"cover_col"`
	// Where a deleted clause's keep-alive statements (`_ = NAME`) go, since a switch or select
	// body takes only clauses: right after the colon of another clause of a switch (where its init
	// and type-switch variables are in scope), or before a select (labels included), whose clause
	// variables are each clause's own. -1 for any other site, whose keep-alive takes its place.
	KeepAt int `json:"keep_at"`
	// A switch clause with no sibling is replaced by `default:` and its keep-alive.
	KeepDefault bool `json:"keep_default"`
	// Each line a token of the statement's own syntax stands on (#4603): an added one makes it a
	// site, so an edit to an argument line or a continued condition deletes the whole statement.
	// A nested block's statements (an if's or for's body, a func literal's, a switch's clauses)
	// are sites of their own, so only its opening line counts, and a clause's body does not count.
	Lines []int `json:"lines"`
}

// lines lists the lines of s's own syntax, sorted (see site.Lines).
func lines(s ast.Stmt, pos func(token.Pos) token.Position) []int {
	set := map[int]bool{}
	mark := func(from, to token.Pos) {
		for l := pos(from).Line; l <= pos(to).Line; l++ {
			set[l] = true
		}
	}
	var walk func(ast.Node) bool
	walk = func(n ast.Node) bool {
		switch n := n.(type) {
		case nil:
			return false
		case *ast.BlockStmt:
			mark(n.Lbrace, n.Lbrace)
			return false
		case *ast.CaseClause:
			mark(n.Case, n.Colon)
			return false
		case *ast.CommClause:
			mark(n.Case, n.Colon)
			return false
		case *ast.BasicLit: // a raw string's every line
			mark(n.Pos(), n.End()-1)
		case *ast.IfStmt, *ast.ForStmt, *ast.RangeStmt, *ast.SwitchStmt, *ast.TypeSwitchStmt,
			*ast.SelectStmt, *ast.LabeledStmt, *ast.FuncLit:
			mark(n.Pos(), n.Pos()) // its end is a nested block's closing brace
		default:
			mark(n.Pos(), n.Pos())
			if n.End().IsValid() {
				mark(n.End()-1, n.End()-1)
			}
		}
		return true
	}
	ast.Inspect(s, walk)
	out := []int{}
	for l := range set {
		out = append(out, l)
	}
	sort.Ints(out)
	return out
}

func deletable(s ast.Stmt) bool {
	switch s := s.(type) {
	case *ast.DeclStmt, *ast.EmptyStmt:
		return false
	case *ast.AssignStmt:
		return s.Tok != token.DEFINE
	}
	return true
}

type clause struct {
	Line      int  `json:"line"`
	Col       int  `json:"col"`
	ColonLine int  `json:"colon_line"`
	ColonCol  int  `json:"colon_col"`
	EndLine   int  `json:"end_line"`
	EndCol    int  `json:"end_col"`
	Default   bool `json:"default"`
}

type cases struct {
	File   string `json:"file"`
	Line   int    `json:"line"`
	Col    int    `json:"col"`
	Select bool   `json:"select"`
	// Whether a `fallthrough` stands anywhere in its clauses, entering a next body without a match.
	Fallthrough bool     `json:"fallthrough"`
	Clauses     []clause `json:"clauses"`
}

type decl struct {
	File  string   `json:"file"`
	Name  string   `json:"name"`
	Names []string `json:"names"`
	Start int      `json:"start"`
	End   int      `json:"end"`
	// Kind is func, var, const, type or import; Refs every identifier its text uses (a superset of
	// the package-level names it calls or reads, #6847); Imports, for an import declaration, each
	// [name, path] it imports (name "" when the import names none).
	Kind    string      `json:"kind"`
	Refs    []string    `json:"refs"`
	Imports [][2]string `json:"imports,omitempty"`
}

// declKind is d's keyword: func, var, const, type or import.
func declKind(d ast.Decl) string {
	if g, ok := d.(*ast.GenDecl); ok {
		return g.Tok.String()
	}
	return "func"
}

// declRefs is, for each top-level declaration of files (each [file, decl] pair), the package-level
// funcs, vars, consts and types of its own package its text uses, as go/types resolves them (#6847):
// `name` for a func, var or const; `T.*` for a type T, its declaration and every method declared on
// it, as a value of T may run any of them by dynamic dispatch (L3 and Security on #6946); `Recv.Name`
// for a method of a named type; and `*.Name` for a use it cannot pin to one method (an interface
// method, or a selector whose operand's type is unresolved, such as a value of a type from a
// non-standard import, which stdImports leaves unread): any method of that name. An identifier left
// unresolved is listed as itself. Files of one directory are checked together, grouped by package
// name; type errors are ignored, as only resolved uses narrow a ref.
func declRefs(fset *token.FileSet, files []*ast.File) map[ast.Decl][]string {
	out := map[ast.Decl][]string{}
	groups := map[string][]*ast.File{}
	for _, f := range files {
		groups[f.Name.Name] = append(groups[f.Name.Name], f)
	}
	for name, fs := range groups {
		info := &types.Info{Uses: map[*ast.Ident]types.Object{}, Defs: map[*ast.Ident]types.Object{}}
		conf := types.Config{Importer: stdImports{importer.ForCompiler(fset, "source", nil).(types.ImporterFrom)}, Error: func(error) {}}
		pkg, _ := conf.Check(name, fset, fs, info)
		for _, f := range fs {
			for _, d := range f.Decls {
				seen, sels := map[string]bool{}, map[*ast.Ident]bool{}
				ast.Inspect(d, func(n ast.Node) bool {
					switch n := n.(type) {
					case *ast.SelectorExpr:
						if _, ok := info.Uses[n.Sel]; !ok {
							sels[n.Sel] = true // another package's member, or an unresolved one: not itself
							if id, isID := n.X.(*ast.Ident); !isID || !isPkgName(info.Uses[id]) {
								seen["*."+n.Sel.Name] = true
							}
						}
					case *ast.Ident:
						if r := useName(pkg, info, n); r != "" && !sels[n] {
							seen[r] = true
						}
					}
					return true
				})
				refs := make([]string, 0, len(seen))
				for r := range seen {
					refs = append(refs, r)
				}
				sort.Strings(refs)
				out[d] = refs
			}
		}
	}
	return out
}

// stdImports reads a standard library import from GOROOT's source (go/types, as `go vet` would) and no
// other: a use of a name from another import stays unresolved, which declRefs widens.
type stdImports struct{ src types.ImporterFrom }

func (s stdImports) Import(path string) (*types.Package, error) {
	if strings.Contains(strings.SplitN(path, "/", 2)[0], ".") {
		return nil, fmt.Errorf("mutgate_stmts reads only standard library imports (%s)", path)
	}
	return s.src.ImportFrom(path, "", 0)
}

func isPkgName(o types.Object) bool {
	_, ok := o.(*types.PkgName)
	return ok
}

// useName is what an identifier's use names among declRefs' refs, or "".
func useName(pkg *types.Package, info *types.Info, id *ast.Ident) string {
	if _, def := info.Defs[id]; def {
		return ""
	}
	o, ok := info.Uses[id]
	if !ok {
		if id.Name == "_" {
			return ""
		}
		return id.Name // unresolved: any declaration of that name
	}
	if pkg == nil || o.Pkg() != pkg {
		return ""
	}
	switch o := o.(type) {
	case *types.TypeName:
		// A value of a local type may reach any of its methods without naming one: passed as an interface
		// (sort.Sort, fmt's Stringer, an error), embedded, or held in a field (#6847, L3 on #6946).
		if o.Parent() == pkg.Scope() {
			return o.Name() + ".*"
		}
	case *types.Var, *types.Const:
		if o.Parent() == pkg.Scope() {
			return o.Name()
		}
	case *types.Func:
		sig, _ := o.Type().(*types.Signature)
		if sig == nil || sig.Recv() == nil {
			return o.Name()
		}
		t := sig.Recv().Type()
		if p, ok := t.(*types.Pointer); ok {
			t = p.Elem()
		}
		if nt, ok := t.(*types.Named); ok && !types.IsInterface(nt) {
			return nt.Origin().Obj().Name() + "." + o.Name()
		}
		return "*." + o.Name()
	}
	return ""
}

// declImports is each [name, path] an import declaration imports.
func declImports(d ast.Decl) [][2]string {
	g, ok := d.(*ast.GenDecl)
	if !ok || g.Tok != token.IMPORT {
		return nil
	}
	out := [][2]string{}
	for _, sp := range g.Specs {
		is := sp.(*ast.ImportSpec)
		name := ""
		if is.Name != nil {
			name = is.Name.Name
		}
		path, _ := strconv.Unquote(is.Path.Value)
		out = append(out, [2]string{name, path})
	}
	return out
}

func declName(d ast.Decl) string {
	switch d := d.(type) {
	case *ast.FuncDecl:
		if d.Recv != nil && len(d.Recv.List) == 1 {
			t := d.Recv.List[0].Type
			if s, ok := t.(*ast.StarExpr); ok {
				t = s.X
			}
			switch r := t.(type) {
			case *ast.IndexExpr:
				t = r.X
			case *ast.IndexListExpr:
				t = r.X
			}
			if id, ok := t.(*ast.Ident); ok {
				return id.Name + "." + d.Name.Name
			}
		}
		return d.Name.Name
	case *ast.GenDecl:
		for _, sp := range d.Specs {
			switch sp := sp.(type) {
			case *ast.ValueSpec:
				return sp.Names[0].Name
			case *ast.TypeSpec:
				return sp.Name.Name
			}
		}
	}
	return ""
}

// declNames is every name a top-level declaration declares: declName for a func or method, and each
// name of every spec of a var, const or type declaration, so a record's deps can name any of them.
func declNames(d ast.Decl) []string {
	out := []string{}
	g, ok := d.(*ast.GenDecl)
	if !ok {
		return append(out, declName(d))
	}
	for _, sp := range g.Specs {
		switch sp := sp.(type) {
		case *ast.ValueSpec:
			for _, n := range sp.Names {
				out = append(out, n.Name)
			}
		case *ast.TypeSpec:
			out = append(out, sp.Name.Name)
		}
	}
	return out
}

func main() {
	sites := []site{}
	decls := []decl{}
	switches := []cases{}
	var parsed []*ast.File
	var owners []ast.Decl
	fset := token.NewFileSet()
	args := os.Args[1:]
	listDecls := len(args) > 0 && args[0] == "-decls"
	listCases := len(args) > 0 && args[0] == "-cases"
	if listDecls || listCases {
		args = args[1:]
	}
	for _, path := range args {
		f, err := parser.ParseFile(fset, path, nil, parser.SkipObjectResolution|parser.ParseComments)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		// PositionFor(..., false): the file's own lines, which the diff numbers; a `//line`
		// directive would otherwise renumber a site out of the added-line match.
		pos := func(p token.Pos) token.Position { return fset.PositionFor(p, false) }
		// A `//line` directive also renames or renumbers the file in the cover profile, so its
		// sites could not be judged: the file is refused rather than read as NOT COVERED.
		for _, g := range f.Comments {
			for _, c := range g.List {
				if strings.HasPrefix(c.Text, "//line ") || strings.HasPrefix(c.Text, "/*line ") {
					fmt.Fprintf(os.Stderr, "%s:%d: a //line directive; mutgate cannot judge its coverage\n", path, pos(c.Pos()).Line)
					os.Exit(1)
				}
			}
		}
		if listDecls {
			for _, d := range f.Decls {
				decls = append(decls, decl{filepath.Base(path), declName(d), declNames(d), pos(d.Pos()).Line, pos(d.End()).Line,
					declKind(d), nil, declImports(d)})
				owners = append(owners, d)
			}
			parsed = append(parsed, f)
			continue
		}
		if listCases {
			// A clause's position, colon and the end of its body's region: the next clause's start or the
			// closing brace, so an empty body's cover block (just past its colon) falls inside it.
			clauses := func(body *ast.BlockStmt) []clause {
				out := []clause{}
				for i, s := range body.List {
					end := body.Rbrace
					if i+1 < len(body.List) {
						end = body.List[i+1].Pos()
					}
					var colon token.Pos
					isDefault := false
					switch c := s.(type) {
					case *ast.CaseClause:
						colon, isDefault = c.Colon, c.List == nil
					case *ast.CommClause:
						colon, isDefault = c.Colon, c.Comm == nil
					}
					p, c, e := pos(s.Pos()), pos(colon), pos(end)
					out = append(out, clause{p.Line, p.Column, c.Line, c.Column, e.Line, e.Column, isDefault})
				}
				return out
			}
			ast.Inspect(f, func(n ast.Node) bool {
				var body *ast.BlockStmt
				switch n := n.(type) {
				case *ast.SwitchStmt:
					body = n.Body
				case *ast.TypeSwitchStmt:
					body = n.Body
				case *ast.SelectStmt:
					body = n.Body
				}
				if body != nil {
					_, sel := n.(*ast.SelectStmt)
					falls := false
					// Any `fallthrough` token in its clauses, labeled or reached by goto, or a nested
					// switch's: marking more switches only counts more clauses evaluated (Security on #5902).
					ast.Inspect(body, func(m ast.Node) bool {
						if b, ok := m.(*ast.BranchStmt); ok && b.Tok == token.FALLTHROUGH {
							falls = true
						}
						return !falls
					})
					p := pos(n.Pos())
					switches = append(switches, cases{filepath.Base(path), p.Line, p.Column, sel, falls, clauses(body)})
				}
				return true
			})
			continue
		}
		add := func(s ast.Stmt, cover token.Pos, keepAt int, keepDefault bool) {
			if deletable(s) {
				p, e, c := pos(s.Pos()), pos(s.End()), pos(s.Pos())
				if cover.IsValid() {
					c = pos(cover)
				}
				sites = append(sites, site{filepath.Base(path), p.Line, p.Column, p.Offset, e.Offset, c.Line, c.Column, keepAt, keepDefault, lines(s, pos)})
			}
		}
		addList := func(list []ast.Stmt) {
			for _, s := range list {
				add(s, token.NoPos, -1, false)
			}
		}
		// A switch's clauses: the keep-alive goes after another clause's colon, or replaces the
		// clause with `default:` when it has no sibling.
		switchClauses := func(sw ast.Stmt, body *ast.BlockStmt) {
			for i, s := range body.List {
				keepAt := -1
				for j, o := range body.List {
					if j != i {
						keepAt = pos(o.(*ast.CaseClause).Colon).Offset + 1
						break
					}
				}
				add(s, sw.Pos(), keepAt, keepAt < 0)
			}
		}
		labeled := map[ast.Stmt]token.Pos{}
		ast.Inspect(f, func(n ast.Node) bool {
			switch n := n.(type) {
			case *ast.LabeledStmt:
				labeled[n.Stmt] = n.Pos()
			case *ast.SwitchStmt:
				switchClauses(n, n.Body)
			case *ast.TypeSwitchStmt:
				switchClauses(n, n.Body)
			case *ast.SelectStmt:
				before := n.Pos()
				if l, ok := labeled[n]; ok {
					before = l
				}
				for _, s := range n.Body.List {
					add(s, n.Pos(), pos(before).Offset, false)
				}
			case *ast.BlockStmt:
				if len(n.List) > 0 {
					switch n.List[0].(type) {
					case *ast.CaseClause, *ast.CommClause: // a switch or select body: added above
						return true
					}
				}
				addList(n.List)
			case *ast.CaseClause:
				addList(n.Body)
			case *ast.CommClause:
				addList(n.Body)
			}
			return true
		})
	}
	var out any = sites
	if listDecls {
		refs := declRefs(fset, parsed)
		for i := range decls {
			decls[i].Refs = refs[owners[i]]
		}
		out = decls
	} else if listCases {
		out = switches
	}
	if err := json.NewEncoder(os.Stdout).Encode(out); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
