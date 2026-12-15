package gen

import (
	"go/ast"
	"go/build"
	"go/importer"
	"go/parser"
	"go/token"
	"go/types"
	"strings"
	"testing"
)

func TestRenderURIlessResource(t *testing.T) {
	src, err := Render(buildModel(t, "ActionInfo.ActionInfo"))
	if err != nil {
		t.Fatalf("Render: %v", err)
	}
	for _, want := range []string{
		"GetActionInfo(ctx context.Context, p server.Params) (*ActionInfo, error)",
		"func RegisterActionInfo(mux *http.ServeMux, p ActionInfoProvider, uris ...string) {",
		"for _, uri := range uris {\n\t\tserver.Handle(mux, http.MethodGet, uri, h)\n\t}",
	} {
		if !strings.Contains(string(src), want) {
			t.Errorf("generated source lacks %q", want)
		}
	}
}

// TestRenderTypeChecks type-checks the source generated for single targets,
// each of which needs a different part of the shared helpers.
func TestRenderTypeChecks(t *testing.T) {
	if testing.Short() {
		t.Skip("type-checks the runtime packages from source")
	}
	// The source importer reads build.Default, which keeps cgo on whenever a
	// C compiler is found. Under GOARCH=386 that makes it run cgo for net
	// and fail without 32-bit libc headers; the pure Go files are enough.
	cgo := build.Default.CgoEnabled
	build.Default.CgoEnabled = false
	t.Cleanup(func() { build.Default.CgoEnabled = cgo })
	fset := token.NewFileSet()
	imp := importer.ForCompiler(fset, "source", nil)
	for _, target := range []string{
		"Session.Session",                     // create body only
		"Chassis.Chassis",                     // PATCH and actions
		"ChassisCollection.ChassisCollection", // collection only
		"ActionInfo.ActionInfo",               // no URIs
	} {
		t.Run(target, func(t *testing.T) {
			src, err := Render(buildModel(t, target))
			if err != nil {
				t.Fatalf("Render: %v", err)
			}
			f, err := parser.ParseFile(fset, target+".go", src, 0)
			if err != nil {
				t.Fatal(err)
			}
			conf := types.Config{Importer: imp}
			if _, err := conf.Check("gen", fset, []*ast.File{f}, nil); err != nil {
				t.Error(err)
			}
		})
	}
}
