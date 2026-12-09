package instrumentor

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/AikidoSec/firewall-go/cmd/zen-go/internal/rules"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestNewInstrumentor_LoadsRulesFromBothModules(t *testing.T) {
	const rootRules = `rules:
  - {id: root.wrap, type: wrap, match: 'example.com/dep.Run', template: '{{.}}'}
  - {id: root.prepend, type: prepend, package: example, function: Run, template: 'println("root")'}
  - {id: root.field, type: add-field, package: example, struct: Config, fields: [{name: Enabled, type: bool}]}
`
	const submoduleRules = `meta:
  min-zen-go-version: 1.2.0
rules:
  - {id: submodule.prepend, type: prepend, package: example, function: Run, template: 'println("submodule")'}
  - {id: submodule.decl, type: inject-decl, package: example, anchor: Run, template: 'var enabled bool'}
  - {id: submodule.file, type: add-file, package: example, file: helper.go}
`
	const submodule = "github.com/AikidoSec/firewall-go/instrumentation/sources/example"
	const goMod = `module github.com/AikidoSec/firewall-go

go 1.26.0

require ` + submodule + ` v1.0.0
replace ` + submodule + ` => ./source
`
	t.Chdir(t.TempDir())
	t.Setenv("GOFLAGS", "")
	t.Setenv("GOWORK", "off")
	t.Setenv("GOPROXY", "off")
	t.Setenv("GOTOOLCHAIN", "local")
	require.NoError(t, os.WriteFile("go.mod", []byte(goMod), 0o600))
	require.NoError(t, os.Mkdir("instrumentation", 0o755))
	require.NoError(t, os.Mkdir("source", 0o755))
	require.NoError(t, os.WriteFile(filepath.Join("source", "go.mod"), []byte("module "+submodule+"\n"), 0o600))
	require.NoError(t, os.WriteFile(filepath.Join("instrumentation", "zen.instrument.yml"), []byte(rootRules), 0o600))
	submoduleRuleFile := filepath.Join("source", "zen.instrument.yml")
	require.NoError(t, os.WriteFile(submoduleRuleFile, []byte(submoduleRules), 0o600))

	t.Run("merges rules and preserves rule file order", func(t *testing.T) {
		inst, err := NewInstrumentor("1.2.0")
		require.NoError(t, err)
		assert.Len(t, inst.WrapRules, 1)
		assert.Len(t, inst.InjectDeclRules, 1)
		assert.Len(t, inst.StructFieldRules, 1)
		assert.Len(t, inst.AddFileRules, 1)
		require.Len(t, inst.PrependRules, 2)
		assert.Equal(t, "root.prepend", inst.PrependRules[0].ID)
		assert.Equal(t, "submodule.prepend", inst.PrependRules[1].ID)
		assert.Equal(t, [][]byte{[]byte(rootRules), []byte(submoduleRules)}, inst.SourceFiles)
	})

	t.Run("enforces the submodule minimum version", func(t *testing.T) {
		_, err := NewInstrumentor("1.1.0")
		require.ErrorContains(t, err, "requires zen-go >= v1.2.0")
	})

	t.Run("reports invalid rule files", func(t *testing.T) {
		require.NoError(t, os.WriteFile(submoduleRuleFile, []byte("rules: ["), 0o600))
		_, err := NewInstrumentor("1.2.0")
		require.ErrorContains(t, err, "parsing YAML")
		assert.Contains(t, err.Error(), submoduleRuleFile)
	})
}

// testChiRules returns rules for testing chi instrumentation (with /v5 version in path)
func testChiRules() []rules.WrapRule {
	return []rules.WrapRule{
		{
			ID:        "chi.NewMux",
			MatchCall: "github.com/go-chi/chi/v5.NewMux",
			Imports: map[string]string{
				"zenchi": "github.com/AikidoSec/firewall-go/instrumentation/sources/go-chi/chi.v5",
			},
			WrapTmpl: `func() *chi.Mux { r := {{.}}; r.Use(zenchi.GetMiddleware()); return r }()`,
		},
		{
			ID:        "chi.NewRouter",
			MatchCall: "github.com/go-chi/chi/v5.NewRouter",
			Imports: map[string]string{
				"zenchi": "github.com/AikidoSec/firewall-go/instrumentation/sources/go-chi/chi.v5",
			},
			WrapTmpl: `func() *chi.Mux { r := {{.}}; r.Use(zenchi.GetMiddleware()); return r }()`,
		},
	}
}

// testGinRules returns rules for testing gin instrumentation
func testGinRules() []rules.WrapRule {
	return []rules.WrapRule{
		{
			ID:        "gin.Default",
			MatchCall: "github.com/gin-gonic/gin.Default",
			Imports: map[string]string{
				"zengin": "github.com/AikidoSec/firewall-go/instrumentation/sources/gin-gonic/gin",
			},
			WrapTmpl: `func() *gin.Engine { e := {{.}}; e.Use(zengin.GetMiddleware()); return e }()`,
		},
		{
			ID:        "gin.New",
			MatchCall: "github.com/gin-gonic/gin.New",
			Imports: map[string]string{
				"zengin": "github.com/AikidoSec/firewall-go/instrumentation/sources/gin-gonic/gin",
			},
			WrapTmpl: `func() *gin.Engine { e := {{.}}; e.Use(zengin.GetMiddleware()); return e }()`,
		},
	}
}

func TestInstrumentFile_ChiNewRouter(t *testing.T) {
	src := `package main

import "github.com/go-chi/chi/v5"

func main() {
	r := chi.NewRouter()
	r.Get("/", nil)
}
`
	tmpDir := t.TempDir()
	tmpFile := filepath.Join(tmpDir, "main.go")
	require.NoError(t, os.WriteFile(tmpFile, []byte(src), 0o600))

	inst, err := NewInstrumentorWithRules(&rules.InstrumentationRules{WrapRules: testChiRules()}, "0.0.0")
	require.NoError(t, err)
	result, err := inst.InstrumentFile(tmpFile, "main")

	require.NoError(t, err)
	assert.True(t, result.Modified)
	assert.Contains(t, result.Imports, "zenchi")
	assert.Equal(t, "github.com/AikidoSec/firewall-go/instrumentation/sources/go-chi/chi.v5", result.Imports["zenchi"])

	resultStr := string(result.Code)
	assert.Contains(t, resultStr, "GetMiddleware()")
	assert.Contains(t, resultStr, "r.Use(zenchi.")
}

func TestInstrumentFile_ChiNewMux(t *testing.T) {
	src := `package main

import "github.com/go-chi/chi/v5"

func main() {
	r := chi.NewMux()
	r.Get("/", nil)
}
`
	tmpDir := t.TempDir()
	tmpFile := filepath.Join(tmpDir, "main.go")
	require.NoError(t, os.WriteFile(tmpFile, []byte(src), 0o600))

	inst, err := NewInstrumentorWithRules(&rules.InstrumentationRules{WrapRules: testChiRules()}, "0.0.0")
	require.NoError(t, err)
	result, err := inst.InstrumentFile(tmpFile, "main")

	require.NoError(t, err)
	assert.True(t, result.Modified)
	assert.Contains(t, result.Imports, "zenchi")

	resultStr := string(result.Code)
	assert.Contains(t, resultStr, "GetMiddleware()")
}

func TestInstrumentFile_ChiExcludedPackage(t *testing.T) {
	src := `package middleware

import "github.com/go-chi/chi/v5"

func WithRouter() *chi.Mux {
	return chi.NewRouter()
}
`
	tmpDir := t.TempDir()
	tmpFile := filepath.Join(tmpDir, "middleware.go")
	require.NoError(t, os.WriteFile(tmpFile, []byte(src), 0o600))

	wrapRules := []rules.WrapRule{
		{
			ID:          "chi.NewRouter",
			MatchCall:   "github.com/go-chi/chi/v5.NewRouter",
			ExcludePkgs: []string{"github.com/go-chi/chi/v5/middleware"},
			Imports:     map[string]string{"zenchi": "github.com/AikidoSec/firewall-go/instrumentation/sources/go-chi/chi.v5"},
			WrapTmpl:    `func() *chi.Mux { r := {{.}}; r.Use(zenchi.GetMiddleware()); return r }()`,
		},
	}
	inst, err := NewInstrumentorWithRules(&rules.InstrumentationRules{WrapRules: wrapRules}, "0.0.0")
	require.NoError(t, err)
	result, err := inst.InstrumentFile(tmpFile, "github.com/go-chi/chi/v5/middleware")

	require.NoError(t, err)
	assert.False(t, result.Modified, "should not modify excluded package")
}

func TestInstrumentFile_GinDefault(t *testing.T) {
	src := `package main

import "github.com/gin-gonic/gin"

func main() {
	r := gin.Default()
	r.Run()
}
`
	tmpDir := t.TempDir()
	tmpFile := filepath.Join(tmpDir, "main.go")
	require.NoError(t, os.WriteFile(tmpFile, []byte(src), 0o600))

	inst, err := NewInstrumentorWithRules(&rules.InstrumentationRules{WrapRules: testGinRules()}, "0.0.0")
	require.NoError(t, err)
	result, err := inst.InstrumentFile(tmpFile, "main")

	require.NoError(t, err)
	assert.True(t, result.Modified)
	assert.Contains(t, result.Imports, "zengin")
	assert.Equal(t, "github.com/AikidoSec/firewall-go/instrumentation/sources/gin-gonic/gin", result.Imports["zengin"])

	resultStr := string(result.Code)
	assert.Contains(t, resultStr, "GetMiddleware()")
	assert.Contains(t, resultStr, "e.Use(zengin.")
}

func TestInstrumentFile_GinNew(t *testing.T) {
	src := `package main

import "github.com/gin-gonic/gin"

func main() {
	r := gin.New()
	r.Run()
}
`
	tmpDir := t.TempDir()
	tmpFile := filepath.Join(tmpDir, "main.go")
	require.NoError(t, os.WriteFile(tmpFile, []byte(src), 0o600))

	inst, err := NewInstrumentorWithRules(&rules.InstrumentationRules{WrapRules: testGinRules()}, "0.0.0")
	require.NoError(t, err)
	result, err := inst.InstrumentFile(tmpFile, "main")

	require.NoError(t, err)
	assert.True(t, result.Modified)
	assert.Contains(t, result.Imports, "zengin")

	resultStr := string(result.Code)
	assert.Contains(t, resultStr, "GetMiddleware()")
}

func TestInstrumentFile_NoGin(t *testing.T) {
	src := `package main

import "fmt"

func main() {
	fmt.Println("hello")
}
`
	tmpDir := t.TempDir()
	tmpFile := filepath.Join(tmpDir, "main.go")
	require.NoError(t, os.WriteFile(tmpFile, []byte(src), 0o600))

	inst, err := NewInstrumentorWithRules(&rules.InstrumentationRules{WrapRules: testGinRules()}, "0.0.0")
	require.NoError(t, err)
	result, err := inst.InstrumentFile(tmpFile, "main")

	require.NoError(t, err)
	assert.False(t, result.Modified)
	assert.Empty(t, result.Imports)
}

func TestInstrumentFile_GinWithAlias(t *testing.T) {
	src := `package main

import g "github.com/gin-gonic/gin"

func main() {
	r := g.Default()
	r.Run()
}
`
	tmpDir := t.TempDir()
	tmpFile := filepath.Join(tmpDir, "main.go")
	require.NoError(t, os.WriteFile(tmpFile, []byte(src), 0o600))

	inst, err := NewInstrumentorWithRules(&rules.InstrumentationRules{WrapRules: testGinRules()}, "0.0.0")
	require.NoError(t, err)
	result, err := inst.InstrumentFile(tmpFile, "main")

	require.NoError(t, err)
	assert.True(t, result.Modified)
	assert.Contains(t, result.Imports, "zengin")

	resultStr := string(result.Code)
	assert.Contains(t, resultStr, "GetMiddleware()")
}

func TestInstrumentFile_MultipleGinCalls(t *testing.T) {
	src := `package main

import "github.com/gin-gonic/gin"

func main() {
	r1 := gin.Default()
	r2 := gin.New()
	r1.Run()
	r2.Run()
}
`
	tmpDir := t.TempDir()
	tmpFile := filepath.Join(tmpDir, "main.go")
	require.NoError(t, os.WriteFile(tmpFile, []byte(src), 0o600))

	inst, err := NewInstrumentorWithRules(&rules.InstrumentationRules{WrapRules: testGinRules()}, "0.0.0")
	require.NoError(t, err)
	result, err := inst.InstrumentFile(tmpFile, "main")

	require.NoError(t, err)
	assert.True(t, result.Modified)

	resultStr := string(result.Code)
	// Should have two middleware insertions
	assert.Equal(t, 2, strings.Count(resultStr, "GetMiddleware()"))
}

func TestInstrumentFile_GinInIfStatement(t *testing.T) {
	src := `package main

import "github.com/gin-gonic/gin"

func main() {
	if true {
		r := gin.Default()
		r.Run()
	}
}
`
	tmpDir := t.TempDir()
	tmpFile := filepath.Join(tmpDir, "main.go")
	require.NoError(t, os.WriteFile(tmpFile, []byte(src), 0o600))

	inst, err := NewInstrumentorWithRules(&rules.InstrumentationRules{WrapRules: testGinRules()}, "0.0.0")
	require.NoError(t, err)
	result, err := inst.InstrumentFile(tmpFile, "main")

	require.NoError(t, err)
	assert.True(t, result.Modified)
	assert.Contains(t, string(result.Code), "GetMiddleware()")
}

func TestInstrumentFile_GinInFunction(t *testing.T) {
	src := `package main

import "github.com/gin-gonic/gin"

func createRouter() *gin.Engine {
	return gin.Default()
}

func main() {
	r := createRouter()
	r.Run()
}
`
	tmpDir := t.TempDir()
	tmpFile := filepath.Join(tmpDir, "main.go")
	require.NoError(t, os.WriteFile(tmpFile, []byte(src), 0o600))

	inst, err := NewInstrumentorWithRules(&rules.InstrumentationRules{WrapRules: testGinRules()}, "0.0.0")
	require.NoError(t, err)
	result, err := inst.InstrumentFile(tmpFile, "main")

	require.NoError(t, err)
	assert.True(t, result.Modified)
	assert.Contains(t, string(result.Code), "GetMiddleware()")
}

func TestInstrumentFile_InvalidFile(t *testing.T) {
	tmpDir := t.TempDir()
	tmpFile := filepath.Join(tmpDir, "nonexistent.go")

	inst, err := NewInstrumentorWithRules(&rules.InstrumentationRules{WrapRules: testGinRules()}, "0.0.0")
	require.NoError(t, err)
	result, err := inst.InstrumentFile(tmpFile, "main")

	assert.Error(t, err)
	assert.False(t, result.Modified)
	assert.Nil(t, result.Imports)
}

func TestInstrumentFile_InvalidSyntax(t *testing.T) {
	src := `package main

func main() {
	this is not valid go
}
`
	tmpDir := t.TempDir()
	tmpFile := filepath.Join(tmpDir, "main.go")
	require.NoError(t, os.WriteFile(tmpFile, []byte(src), 0o600))

	inst, err := NewInstrumentorWithRules(&rules.InstrumentationRules{WrapRules: testGinRules()}, "0.0.0")
	require.NoError(t, err)
	result, err := inst.InstrumentFile(tmpFile, "main")

	assert.Error(t, err)
	assert.False(t, result.Modified)
	assert.Nil(t, result.Imports)
}

func TestInstrumentFile_InvalidTemplateSyntax(t *testing.T) {
	src := `package main

import "github.com/gin-gonic/gin"

func main() {
	r := gin.Default()
	r.Run()
}
`
	tmpDir := t.TempDir()
	tmpFile := filepath.Join(tmpDir, "main.go")
	require.NoError(t, os.WriteFile(tmpFile, []byte(src), 0o600))

	inst, err := NewInstrumentor("999.0.0")
	require.NoError(t, err)

	inst.WrapRules = []rules.WrapRule{
		{
			ID:        "gin.Default",
			MatchCall: "github.com/gin-gonic/gin.Default",
			Imports: map[string]string{
				"zengin": "github.com/AikidoSec/firewall-go/instrumentation/sources/gin-gonic/gin",
			},
			WrapTmpl: `{.}}`,
		},
	}
	result, err := inst.InstrumentFile(tmpFile, "main")

	assert.Error(t, err)
	assert.False(t, result.Modified)
	assert.Nil(t, result.Imports)
}

func TestInstrumentFile_PrependRule(t *testing.T) {
	src := `package sql

import "context"

type DB struct{}

func (db *DB) QueryContext(ctx context.Context, query string, args ...any) (*Rows, error) {
	return nil, nil
}

type Rows struct{}
`
	tmpDir := t.TempDir()
	tmpFile := filepath.Join(tmpDir, "db.go")
	require.NoError(t, os.WriteFile(tmpFile, []byte(src), 0o600))

	prependRules := []rules.PrependRule{
		{
			ID:           "sql.DB.QueryContext",
			ReceiverType: "*database/sql.DB",
			FuncNames:    []string{"QueryContext"},
			Imports: map[string]string{
				"sink": "github.com/example/sink",
			},
			PrependTmpl: `if err := sink.Check({{ .Function.Argument 0 }}, {{ .Function.Argument 1 }}); err != nil {
	return nil, err
}`,
		},
	}

	inst, err := NewInstrumentorWithRules(&rules.InstrumentationRules{PrependRules: prependRules}, "0.0.0")
	require.NoError(t, err)
	result, err := inst.InstrumentFile(tmpFile, "database/sql")

	require.NoError(t, err)
	assert.True(t, result.Modified)
	assert.Contains(t, result.Imports, "sink")

	resultStr := string(result.Code)
	// Go printer may add newlines, so check for the key parts
	assert.Contains(t, resultStr, "sink.Check(ctx, query")
	assert.Contains(t, resultStr, "return nil, err")
	assert.Contains(t, resultStr, "import")
}

func TestInstrumentFile_PrependRule_NoMatch(t *testing.T) {
	src := `package main

func DoSomething() {
	// Not a method with receiver
}
`
	tmpDir := t.TempDir()
	tmpFile := filepath.Join(tmpDir, "main.go")
	require.NoError(t, os.WriteFile(tmpFile, []byte(src), 0o600))

	prependRules := []rules.PrependRule{
		{
			ID:           "sql.DB.QueryContext",
			ReceiverType: "*database/sql.DB",
			FuncNames:    []string{"QueryContext"},
			Imports:      map[string]string{},
			PrependTmpl:  `// prepended`,
		},
	}

	inst, err := NewInstrumentorWithRules(&rules.InstrumentationRules{PrependRules: prependRules}, "0.0.0")
	require.NoError(t, err)
	result, err := inst.InstrumentFile(tmpFile, "main")

	require.NoError(t, err)
	assert.False(t, result.Modified)
}

func TestInstrumentFile_PrependRule_MultipleFunctions(t *testing.T) {
	// Test that a single rule can match multiple function names (one-of)
	src := `package exec

import "context"

type Cmd struct {
	ctx context.Context
}

func (c *Cmd) Run() error {
	return nil
}

func (c *Cmd) Start() error {
	return nil
}

func (c *Cmd) Wait() error {
	return nil
}
`
	tmpDir := t.TempDir()
	tmpFile := filepath.Join(tmpDir, "cmd.go")
	require.NoError(t, os.WriteFile(tmpFile, []byte(src), 0o600))

	// Single rule that matches both Run and Start, but not Wait
	prependRules := []rules.PrependRule{
		{
			ID:           "exec.Cmd.RunOrStart",
			ReceiverType: "*os/exec.Cmd",
			FuncNames:    []string{"Run", "Start"}, // one-of
			Imports:      map[string]string{},
			PrependTmpl:  `_ = "instrumented"`, // Use actual statement, not just comment
		},
	}

	inst, err := NewInstrumentorWithRules(&rules.InstrumentationRules{PrependRules: prependRules}, "0.0.0")
	require.NoError(t, err)
	result, err := inst.InstrumentFile(tmpFile, "os/exec")

	require.NoError(t, err)
	assert.True(t, result.Modified)

	resultStr := string(result.Code)
	// Should have instrumented both Run and Start
	assert.Equal(t, 2, strings.Count(resultStr, `"instrumented"`))
}

func TestInstrumentFile_PrependRule_StandaloneFunction(t *testing.T) {
	src := `package os

func OpenFile(name string, flag int, perm uint32) (*File, error) {
	return nil, nil
}

type File struct{}
`
	tmpDir := t.TempDir()
	tmpFile := filepath.Join(tmpDir, "file.go")
	require.NoError(t, os.WriteFile(tmpFile, []byte(src), 0o600))

	prependRules := []rules.PrependRule{
		{
			ID:        "os.OpenFile",
			Package:   "os",
			FuncNames: []string{"OpenFile"},
			Imports: map[string]string{
				"sink": "github.com/example/sink",
			},
			PrependTmpl: `if err := sink.Check({{ .Function.Argument 0 }}); err != nil { return nil, err }`,
		},
	}

	inst, err := NewInstrumentorWithRules(&rules.InstrumentationRules{PrependRules: prependRules}, "0.0.0")
	require.NoError(t, err)
	result, err := inst.InstrumentFile(tmpFile, "os")

	require.NoError(t, err)
	assert.True(t, result.Modified)
	assert.Contains(t, result.Imports, "sink")

	resultStr := string(result.Code)
	assert.Contains(t, resultStr, "sink.Check(name)")
	assert.Contains(t, resultStr, "return nil, err")
}

func TestInstrumentFile_PrependRule_StandaloneFunction_WrongPackage(t *testing.T) {
	src := `package main

func OpenFile(name string) error {
	return nil
}
`
	tmpDir := t.TempDir()
	tmpFile := filepath.Join(tmpDir, "main.go")
	require.NoError(t, os.WriteFile(tmpFile, []byte(src), 0o600))

	prependRules := []rules.PrependRule{
		{
			ID:          "os.OpenFile",
			Package:     "os", // Rule targets "os" package
			FuncNames:   []string{"OpenFile"},
			Imports:     map[string]string{},
			PrependTmpl: `// prepended`,
		},
	}

	inst, err := NewInstrumentorWithRules(&rules.InstrumentationRules{PrependRules: prependRules}, "0.0.0")
	require.NoError(t, err)
	result, err := inst.InstrumentFile(tmpFile, "main") // Compiling "main" package

	require.NoError(t, err)
	assert.False(t, result.Modified)
}

func TestInstrumentFile_PrependRule_MethodNotMatchedByStandaloneFuncRule(t *testing.T) {
	src := `package os

type File struct{}

func (f *File) OpenFile(name string) error {
	return nil
}
`
	tmpDir := t.TempDir()
	tmpFile := filepath.Join(tmpDir, "file.go")
	require.NoError(t, os.WriteFile(tmpFile, []byte(src), 0o600))

	prependRules := []rules.PrependRule{
		{
			ID:          "os.OpenFile",
			Package:     "os", // Standalone function rule
			FuncNames:   []string{"OpenFile"},
			Imports:     map[string]string{},
			PrependTmpl: `// prepended`,
		},
	}

	inst, err := NewInstrumentorWithRules(&rules.InstrumentationRules{PrependRules: prependRules}, "0.0.0")
	require.NoError(t, err)
	result, err := inst.InstrumentFile(tmpFile, "os")

	require.NoError(t, err)
	// Should NOT match because OpenFile is a method, not a standalone function
	assert.False(t, result.Modified)
}

func TestInstrumentFile_InjectDeclRule(t *testing.T) {
	src := `package os

func Getpid() int {
	return 0
}

func OpenFile(name string) error {
	return nil
}
`
	tmpDir := t.TempDir()
	tmpFile := filepath.Join(tmpDir, "proc.go")
	require.NoError(t, os.WriteFile(tmpFile, []byte(src), 0o600))

	injectDeclRules := []rules.InjectDeclRule{
		{
			ID:         "os.linkname",
			Package:    "os",
			AnchorFunc: "Getpid",
			Links:      []string{"github.com/example/sink"},
			DeclTemplate: `//go:linkname __example_check github.com/example/sink.Check
func __example_check(string) error`,
		},
	}

	inst, err := NewInstrumentorWithRules(&rules.InstrumentationRules{InjectDeclRules: injectDeclRules}, "0.0.0")
	require.NoError(t, err)
	result, err := inst.InstrumentFile(tmpFile, "os")

	require.NoError(t, err)
	assert.True(t, result.Modified)

	// Check that link dependency is added
	assert.Contains(t, result.LinkDeps, "github.com/example/sink")

	resultStr := string(result.Code)
	assert.Contains(t, resultStr, "go:linkname")
	assert.Contains(t, resultStr, "__example_check")
	assert.Contains(t, resultStr, `"unsafe"`)
}

func TestInstrumentFile_InjectDeclRule_MissingPackage(t *testing.T) {
	src := `package main
func main() {}
`
	tmpFile := filepath.Join(t.TempDir(), "main.go")
	require.NoError(t, os.WriteFile(tmpFile, []byte(src), 0o600))

	inst, err := NewInstrumentorWithRules(&rules.InstrumentationRules{
		InjectDeclRules: []rules.InjectDeclRule{{
			ID:           "test.inject",
			AnchorFunc:   "main",
			DeclTemplate: `func init() { println("injected") }`,
			Links:        []string{"example.com/sink"},
		}},
	}, "0.0.0")
	require.NoError(t, err)

	result, err := inst.InstrumentFile(tmpFile, "example.com/app")
	require.NoError(t, err)
	assert.False(t, result.Modified)
	assert.Empty(t, result.Code)
	assert.Empty(t, result.LinkDeps)
}

func TestInstrumentFile_InjectDeclRule_NoAnchor(t *testing.T) {
	src := `package os

func SomeOtherFunc() {
}
`
	tmpDir := t.TempDir()
	tmpFile := filepath.Join(tmpDir, "other.go")
	require.NoError(t, os.WriteFile(tmpFile, []byte(src), 0o600))

	injectDeclRules := []rules.InjectDeclRule{
		{
			ID:           "os.linkname",
			Package:      "os",
			AnchorFunc:   "Getpid", // Not in this file
			Links:        []string{},
			DeclTemplate: `func __test() {}`,
		},
	}

	inst, err := NewInstrumentorWithRules(&rules.InstrumentationRules{InjectDeclRules: injectDeclRules}, "0.0.0")
	require.NoError(t, err)
	result, err := inst.InstrumentFile(tmpFile, "os")

	require.NoError(t, err)
	assert.False(t, result.Modified)
}

func TestNewInstrumentorWithRules_MultipleDirectories(t *testing.T) {
	// Simulate the module cache layout: rules from root module's instrumentation/
	// and rules from a separately-versioned submodule are loaded and merged.

	// Dir 1: root module's instrumentation/ (e.g., stdlib sinks)
	rootInstDir := t.TempDir()
	sinkDir := filepath.Join(rootInstDir, "sinks", "os")
	require.NoError(t, os.MkdirAll(sinkDir, 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(sinkDir, "zen.instrument.yml"), []byte(`
meta:
  name: os
  description: OS sink
rules:
  - id: os.OpenFile
    type: prepend
    package: os
    function: OpenFile
    imports:
      sink: "github.com/example/sink"
    template: |
      if err := sink.Check({{ .Function.Argument 0 }}); err != nil { return nil, err }
`), 0o600))

	// Dir 2: separately-versioned submodule (e.g., gin in module cache)
	ginDir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(ginDir, "zen.instrument.yml"), []byte(`
meta:
  name: gin
  description: Gin source
rules:
  - id: gin.Default
    type: wrap
    match: "github.com/gin-gonic/gin.Default"
    imports:
      zengin: "github.com/AikidoSec/firewall-go/instrumentation/sources/gin-gonic/gin"
    template: |
      func() *gin.Engine { e := {{.}}; e.Use(zengin.GetMiddleware()); return e }()
`), 0o600))

	// Load rules from both directories and merge (simulating what NewInstrumentor does)
	allRules := &rules.InstrumentationRules{}
	for _, dir := range []string{rootInstDir, ginDir} {
		rulesData, err := rules.LoadRulesFromDir(dir)
		require.NoError(t, err)
		allRules.WrapRules = append(allRules.WrapRules, rulesData.WrapRules...)
		allRules.PrependRules = append(allRules.PrependRules, rulesData.PrependRules...)
		allRules.InjectDeclRules = append(allRules.InjectDeclRules, rulesData.InjectDeclRules...)
		allRules.StructFieldRules = append(allRules.StructFieldRules, rulesData.StructFieldRules...)
		allRules.AddFileRules = append(allRules.AddFileRules, rulesData.AddFileRules...)
	}

	inst, err := NewInstrumentorWithRules(allRules, "0.0.0")
	require.NoError(t, err)

	// Verify rules from both directories are present
	assert.Len(t, inst.WrapRules, 1)
	assert.Len(t, inst.PrependRules, 1)
	assert.Equal(t, "gin.Default", inst.WrapRules[0].ID)
	assert.Equal(t, "os.OpenFile", inst.PrependRules[0].ID)

	// Verify the gin wrap rule works on source code
	src := `package main

import "github.com/gin-gonic/gin"

func main() {
	r := gin.Default()
	r.Run()
}
`
	tmpFile := filepath.Join(t.TempDir(), "main.go")
	require.NoError(t, os.WriteFile(tmpFile, []byte(src), 0o600))

	result, err := inst.InstrumentFile(tmpFile, "main")
	require.NoError(t, err)
	assert.True(t, result.Modified)
	assert.Contains(t, string(result.Code), "GetMiddleware()")

	// Verify the os prepend rule works on source code
	osSrc := `package os

func OpenFile(name string, flag int, perm uint32) (*File, error) {
	return nil, nil
}

type File struct{}
`
	osFile := filepath.Join(t.TempDir(), "file.go")
	require.NoError(t, os.WriteFile(osFile, []byte(osSrc), 0o600))

	osResult, err := inst.InstrumentFile(osFile, "os")
	require.NoError(t, err)
	assert.True(t, osResult.Modified)
	assert.Contains(t, string(osResult.Code), "sink.Check(name)")
}

func TestNewInstrumentorWithRules_MinVersionNotMet(t *testing.T) {
	r := &rules.InstrumentationRules{
		MinVersions: []rules.MinVersionEntry{
			{File: "test/zen.instrument.yml", Version: "1.0.0"},
		},
	}
	_, err := NewInstrumentorWithRules(r, "0.2.0")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "please upgrade")
}

func TestInstrumentFile_AddFieldRule(t *testing.T) {
	src := `package main

type MyStruct struct {
	Name string
}
`
	tmpDir := t.TempDir()
	tmpFile := filepath.Join(tmpDir, "main.go")
	require.NoError(t, os.WriteFile(tmpFile, []byte(src), 0o600))

	structFieldRules := []rules.StructFieldRule{
		{
			ID:         "main.MyStruct.ctx",
			Package:    "main",
			StructName: "MyStruct",
			NewFields:  []rules.StructFieldDef{{Name: "ID", Type: "int"}},
		},
	}

	inst, err := NewInstrumentorWithRules(&rules.InstrumentationRules{StructFieldRules: structFieldRules}, "0.0.0")
	require.NoError(t, err)
	result, err := inst.InstrumentFile(tmpFile, "main")

	require.NoError(t, err)
	assert.True(t, result.Modified)

	resultStr := string(result.Code)
	assert.Contains(t, resultStr, "Name")
	assert.Contains(t, resultStr, "ID")
	assert.Contains(t, resultStr, "int")
}

func TestInstrumentFile_AddFieldRule_WithImports(t *testing.T) {
	src := `package main

type MyStruct struct{}
`
	tmpDir := t.TempDir()
	tmpFile := filepath.Join(tmpDir, "main.go")
	require.NoError(t, os.WriteFile(tmpFile, []byte(src), 0o600))

	structFieldRules := []rules.StructFieldRule{
		{
			ID:         "main.MyStruct.ctx",
			Package:    "main",
			StructName: "MyStruct",
			NewFields:  []rules.StructFieldDef{{Name: "Ctx", Type: "context.Context"}},
			Imports:    map[string]string{"context": "context"},
		},
	}

	inst, err := NewInstrumentorWithRules(&rules.InstrumentationRules{StructFieldRules: structFieldRules}, "0.0.0")
	require.NoError(t, err)
	result, err := inst.InstrumentFile(tmpFile, "main")

	require.NoError(t, err)
	assert.True(t, result.Modified)
	assert.Equal(t, map[string]string{"context": "context"}, result.Imports)

	resultStr := string(result.Code)
	assert.Contains(t, resultStr, "Ctx")
	assert.Contains(t, resultStr, "context.Context")
	assert.Contains(t, resultStr, `"context"`)
}

func TestInstrumentFile_AddFieldRule_WrongPackage_NoModification(t *testing.T) {
	src := `package other

type MyStruct struct{}
`
	tmpDir := t.TempDir()
	tmpFile := filepath.Join(tmpDir, "other.go")
	require.NoError(t, os.WriteFile(tmpFile, []byte(src), 0o600))

	structFieldRules := []rules.StructFieldRule{
		{
			ID:         "main.MyStruct.f",
			Package:    "main",
			StructName: "MyStruct",
			NewFields:  []rules.StructFieldDef{{Name: "F", Type: "string"}},
		},
	}

	inst, err := NewInstrumentorWithRules(&rules.InstrumentationRules{StructFieldRules: structFieldRules}, "0.0.0")
	require.NoError(t, err)
	result, err := inst.InstrumentFile(tmpFile, "other")

	require.NoError(t, err)
	assert.False(t, result.Modified)
}

func TestInstrumentFile_AddFieldRule_StructNotFound_NoModification(t *testing.T) {
	src := `package main

type OtherStruct struct{}
`
	tmpDir := t.TempDir()
	tmpFile := filepath.Join(tmpDir, "main.go")
	require.NoError(t, os.WriteFile(tmpFile, []byte(src), 0o600))

	structFieldRules := []rules.StructFieldRule{
		{
			ID:         "main.MyStruct.f",
			Package:    "main",
			StructName: "MyStruct",
			NewFields:  []rules.StructFieldDef{{Name: "F", Type: "string"}},
		},
	}

	inst, err := NewInstrumentorWithRules(&rules.InstrumentationRules{StructFieldRules: structFieldRules}, "0.0.0")
	require.NoError(t, err)
	result, err := inst.InstrumentFile(tmpFile, "main")

	require.NoError(t, err)
	assert.False(t, result.Modified)
}

func TestAddFileRulesFor_ReturnsMatchingRules(t *testing.T) {
	inst := &Instrumentor{
		AddFileRules: []rules.AddFileRule{
			{ID: "os.helpers", Package: "os", FilePath: "/sinks/os/helpers.go"},
			{ID: "net.helpers", Package: "net", FilePath: "/sinks/net/helpers.go"},
		},
	}

	result := inst.AddFileRulesFor("os")

	require.Len(t, result, 1)
	assert.Equal(t, "os.helpers", result[0].ID)
}

func TestAddFileRulesFor_WrongPackage(t *testing.T) {
	inst := &Instrumentor{
		AddFileRules: []rules.AddFileRule{
			{ID: "os.helpers", Package: "os", FilePath: "/sinks/os/helpers.go"},
		},
	}

	result := inst.AddFileRulesFor("net")

	assert.Empty(t, result)
}

func TestAddFileRulesFor_EmptyRules(t *testing.T) {
	inst := &Instrumentor{}

	result := inst.AddFileRulesFor("os")

	assert.Empty(t, result)
}

func TestIsMajorVersion(t *testing.T) {
	assert.True(t, isMajorVersion("v2"))
	assert.True(t, isMajorVersion("v5"))
	assert.True(t, isMajorVersion("v10"))

	assert.False(t, isMajorVersion("v"))
	assert.False(t, isMajorVersion("v1-extras"))
	assert.False(t, isMajorVersion("middleware"))
	assert.False(t, isMajorVersion(""))
}
