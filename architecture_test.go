package decoyhttp_test

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"
)

const modulePath = "github.com/m7medVision/decoyhttp"

// forbiddenIO lists standard library roots that give an emulator or a persona
// access to the filesystem, the network, the process table, or a database.
// docs/DESIGN.md safety invariants 2 and 3 depend on emulators having none of
// these, so the rule is checked here instead of trusted to review.
var forbiddenIO = []string{"os", "net", "syscall", "plugin", "database"}

// allowedNet lists the net packages that carry no I/O of their own.
var allowedNet = map[string]bool{"net/http": true, "net/url": true}

type importRef struct {
	path string
	pos  token.Position
}

type parsedPackage struct {
	dir     string
	imports []importRef
	inits   []token.Position
}

// TestGoModDeclaresCanonicalModulePath keeps go.mod and the import paths in
// sync, so a half-finished module rename fails here rather than at release.
func TestGoModDeclaresCanonicalModulePath(t *testing.T) {
	data, err := os.ReadFile("go.mod")
	if err != nil {
		t.Fatalf("read go.mod: %v", err)
	}
	want := "module " + modulePath
	if got := strings.TrimSpace(strings.SplitN(string(data), "\n", 2)[0]); got != want {
		t.Fatalf("go.mod first line = %q, want %q", got, want)
	}
}

// TestCoreImportsStandardLibraryOnly enforces the dependency rule in
// docs/DESIGN.md: the root package is the published language and imports no
// emulator, persona, catalog, router, or configuration parser.
func TestCoreImportsStandardLibraryOnly(t *testing.T) {
	for _, pkg := range parseModule(t) {
		if pkg.dir != "." {
			continue
		}
		for _, imp := range pkg.imports {
			if !isStdlib(imp.path) {
				t.Errorf("%s: core package imports %q; it may import the standard library only", imp.pos, imp.path)
			}
		}
	}
}

// TestEmulatorsAndPersonasStayIsolated enforces that an emulator or persona
// reaches the outside world only through the core package, and that it has no
// I/O capability of its own.
func TestEmulatorsAndPersonasStayIsolated(t *testing.T) {
	for _, pkg := range parseModule(t) {
		if !strings.HasPrefix(pkg.dir, "emulators"+string(filepath.Separator)) &&
			!strings.HasPrefix(pkg.dir, "personas"+string(filepath.Separator)) {
			continue
		}
		for _, imp := range pkg.imports {
			switch {
			case imp.path == modulePath:
				// The core contract is the one allowed dependency.
			case !isStdlib(imp.path):
				t.Errorf("%s: %s imports %q; it may import the standard library and %q only", imp.pos, pkg.dir, imp.path, modulePath)
			case isForbiddenIO(imp.path):
				t.Errorf("%s: %s imports %q; emulators and personas perform no I/O", imp.pos, pkg.dir, imp.path)
			}
		}
	}
}

// TestNoInitFunctions enforces the "no global registration or init() side
// effects" rule from docs/DESIGN.md.
func TestNoInitFunctions(t *testing.T) {
	for _, pkg := range parseModule(t) {
		for _, pos := range pkg.inits {
			t.Errorf("%s: init function in %s; register nothing at package load", pos, pkg.dir)
		}
	}
}

func isStdlib(path string) bool {
	first, _, _ := strings.Cut(path, "/")
	return !strings.Contains(first, ".")
}

func isForbiddenIO(path string) bool {
	for _, root := range forbiddenIO {
		if path != root && !strings.HasPrefix(path, root+"/") {
			continue
		}
		if allowedNet[path] {
			return false
		}
		return true
	}
	return false
}

// parseModule parses every non-test Go file in the module. Tests are excluded
// on purpose: they may reach the network and the filesystem to prove behavior.
func parseModule(t *testing.T) []*parsedPackage {
	t.Helper()

	fset := token.NewFileSet()
	byDir := map[string]*parsedPackage{}

	err := filepath.WalkDir(".", func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.IsDir() {
			name := entry.Name()
			if path != "." && (strings.HasPrefix(name, ".") || name == "testdata" || name == "vendor") {
				return fs.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}

		file, err := parser.ParseFile(fset, path, nil, parser.SkipObjectResolution)
		if err != nil {
			return err
		}
		dir := filepath.Dir(path)
		pkg, ok := byDir[dir]
		if !ok {
			pkg = &parsedPackage{dir: dir}
			byDir[dir] = pkg
		}
		for _, spec := range file.Imports {
			value, err := strconv.Unquote(spec.Path.Value)
			if err != nil {
				return err
			}
			pkg.imports = append(pkg.imports, importRef{path: value, pos: fset.Position(spec.Pos())})
		}
		for _, decl := range file.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if ok && fn.Recv == nil && fn.Name.Name == "init" {
				pkg.inits = append(pkg.inits, fset.Position(fn.Pos()))
			}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("parse module: %v", err)
	}

	pkgs := make([]*parsedPackage, 0, len(byDir))
	for _, pkg := range byDir {
		pkgs = append(pkgs, pkg)
	}
	sort.Slice(pkgs, func(i, j int) bool { return pkgs[i].dir < pkgs[j].dir })
	return pkgs
}
