package main

import (
	"go/ast"
	goparser "go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCLIProductionNoSecretsInEnvLogsOrMutableState(t *testing.T) {
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	fset := token.NewFileSet()
	var sawMain bool
	for _, entry := range entries {
		name := entry.Name()
		if entry.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		if name == "main.go" || name == "cli.go" {
			sawMain = true
		}
		file, err := goparser.ParseFile(fset, filepath.Join(".", name), nil, goparser.ParseComments)
		if err != nil {
			t.Fatalf("parse %s: %v", name, err)
		}
		for _, imp := range file.Imports {
			path := strings.Trim(imp.Path.Value, `"`)
			forbidden := path == "log" || strings.HasPrefix(path, "log/") ||
				path == "math/rand" || strings.HasPrefix(path, "math/rand/") ||
				path == "net" || strings.HasPrefix(path, "net/")
			if forbidden {
				t.Errorf("%s imports forbidden package %q", name, path)
			}
		}
		for _, decl := range file.Decls {
			gd, ok := decl.(*ast.GenDecl)
			if !ok || gd.Tok != token.VAR {
				continue
			}
			for _, spec := range gd.Specs {
				vs, ok := spec.(*ast.ValueSpec)
				if !ok {
					continue
				}
				for _, ident := range vs.Names {
					if !strings.HasPrefix(ident.Name, "Err") {
						t.Errorf("%s declares package-level non-sentinel var %q", name, ident.Name)
					}
				}
			}
		}
		ast.Inspect(file, func(n ast.Node) bool {
			sel, ok := n.(*ast.SelectorExpr)
			if !ok {
				return true
			}
			ident, ok := sel.X.(*ast.Ident)
			if !ok || ident.Name != "os" {
				return true
			}
			switch sel.Sel.Name {
			case "Getenv", "LookupEnv", "Environ", "Setenv", "Unsetenv":
				t.Errorf("%s reads/writes environment via os.%s", name, sel.Sel.Name)
			}
			return true
		})
	}
	if !sawMain {
		t.Fatal("did not find main.go/cli.go production files")
	}
}
