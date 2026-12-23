package main

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"
)

// No command takes a passphrase, a recovery key or any secret value as an argument: only the terminal prompt,
// standard input, or a FILE named by an option. This test reads the declaration of every value-taking option
// (spec{strs, multis} and the appends to them) in the sources of the command, and the usage text.
var secretOptName = regexp.MustCompile(`(^|-)(pass|passphrase|password|recovery|recovery-key|key|token|value|credential|secret-value)$`)

// Options that take a file path or the NAME of a secret, never a secret itself.
var allowedOpt = map[string]bool{
	"passphrase-file": true, "new-passphrase-file": true, "browser-verify-key": true,
}

func declaredOptions(t *testing.T) map[string]bool {
	t.Helper()
	ents, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]bool{}
	fset := token.NewFileSet()
	addStrings := func(args []ast.Expr) {
		for _, a := range args {
			if bl, ok := a.(*ast.BasicLit); ok && bl.Kind == token.STRING {
				s, _ := strconv.Unquote(bl.Value)
				out[s] = true
			}
		}
	}
	isField := func(e ast.Expr) bool {
		se, ok := e.(*ast.SelectorExpr)
		return ok && (se.Sel.Name == "strs" || se.Sel.Name == "multis")
	}
	for _, e := range ents {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".go") || strings.HasSuffix(e.Name(), "_test.go") {
			continue
		}
		f, err := parser.ParseFile(fset, e.Name(), nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		ast.Inspect(f, func(n ast.Node) bool {
			switch x := n.(type) {
			case *ast.CompositeLit:
				if id, ok := x.Type.(*ast.Ident); ok && id.Name == "spec" {
					for _, el := range x.Elts {
						kv, ok := el.(*ast.KeyValueExpr)
						if !ok {
							continue
						}
						if k, ok := kv.Key.(*ast.Ident); ok && (k.Name == "strs" || k.Name == "multis") {
							if cl, ok := kv.Value.(*ast.CompositeLit); ok {
								addStrings(cl.Elts)
							}
						}
					}
				}
			case *ast.CallExpr:
				if id, ok := x.Fun.(*ast.Ident); ok && id.Name == "append" && len(x.Args) > 1 && isField(x.Args[0]) {
					addStrings(x.Args[1:])
				}
			}
			return true
		})
	}
	return out
}

func TestNoCommandTakesASecretAsArgument(t *testing.T) {
	opts := declaredOptions(t)
	var names []string
	for o := range opts {
		names = append(names, o)
	}
	sort.Strings(names)
	// the scan must really see the options (guards against a refactoring that would blind it)
	for _, must := range []string{"passphrase-file", "new-passphrase-file", "out", "to", "listen", "backup-dir", "state"} {
		if !opts[must] {
			t.Fatalf("option --%s not found by the scan (found: %v)", must, names)
		}
	}
	for _, o := range names {
		if secretOptName.MatchString(o) && !allowedOpt[o] {
			t.Errorf("option --%s takes a value and looks like a secret: use the prompt, standard input or a file option", o)
		}
	}
	// usage text: no "--passphrase X", "--recovery-key X", "--key X"... (the -file options are fine)
	src, err := os.ReadFile("main.go")
	if err != nil {
		t.Fatal(err)
	}
	if m := regexp.MustCompile(`--(pass|passphrase|password|recovery-key|key|token|credential)( [A-Z]|=)`).Find(src); m != nil {
		t.Errorf("usage documents an option carrying a secret: %q", m)
	}
}
