package vault

import (
	"go/ast"
	goparser "go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCoreProductionImportAndStatePolicy(t *testing.T) {
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	fset := token.NewFileSet()
	for _, entry := range entries {
		name := entry.Name()
		if entry.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		file, err := goparser.ParseFile(fset, filepath.Join(".", name), nil, goparser.ParseComments)
		if err != nil {
			t.Fatalf("parse %s: %v", name, err)
		}
		for _, imp := range file.Imports {
			path := strings.Trim(imp.Path.Value, `"`)
			forbidden := path == "os" || path == "os/exec" || path == "net" || strings.HasPrefix(path, "net/") ||
				path == "log" || strings.HasPrefix(path, "log/") || path == "golang.org/x/term" ||
				path == "math/rand" || strings.HasPrefix(path, "math/rand/")
			if forbidden {
				t.Errorf("%s imports forbidden package %q", name, path)
			}
		}
		// Production code must not declare package-level mutable state other
		// than the exported sentinel error values. There is no package-level
		// RNG hook or cache.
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
	}
}
