package archtest

import (
	"bytes"
	"encoding/json"
	"fmt"
	"go/ast"
	"go/importer"
	"go/parser"
	"go/token"
	"go/types"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"slices"
	"strings"
)

// Levels, from the top. A package imports downward, or within its own level
// where mayImport allows it.
const (
	base = iota + 1
	core
	netOrState
	flow
	edge
	command
)

type place struct {
	level int
	group string // "net" and "state" share a level and may not mix
}

// layers is the table of overview.md. A new package is added here.
var layers = map[string]place{
	"cmd/whimsey": {level: command}, "cmd/fakesaas": {level: command}, "cmd/whimsey-attack": {level: command},
	"cmd/whimsey-login": {level: command}, "internal/login": {level: edge},
	"internal/agentlogin": {netOrState, "net"}, "internal/agentkey": {netOrState, "state"},
	"internal/fakegithub": {level: edge}, "internal/fakeslack": {level: edge}, "internal/fakegoogle": {level: edge},
	"internal/fakeapi": {level: edge}, "internal/fakemicrosoft": {level: edge}, "internal/fakeatlassian": {level: edge},
	"internal/fakeaws": {level: edge}, "internal/fakecloudflare": {level: edge},
	"internal/server": {level: edge}, "internal/admin": {level: edge}, "internal/config": {level: edge},
	"internal/signin": {level: edge}, "internal/selftest": {level: edge},
	"internal/broker": {level: flow},
	"internal/egress": {netOrState, "net"}, "internal/mint": {netOrState, "net"}, "internal/shield": {netOrState, "net"},
	"internal/vault": {netOrState, "state"}, "internal/chain": {netOrState, "state"},
	"internal/held": {netOrState, "state"}, "internal/statefs": {netOrState, "state"},
	"internal/lease":     {netOrState, "state"},
	"internal/sys":       {netOrState, "state"},
	"internal/backup":    {netOrState, "state"},
	"internal/connector": {level: core}, "internal/connector/github": {level: core},
	"internal/connector/slack": {level: core}, "internal/connector/gmail": {level: core},
	"internal/connector/gcalendar": {level: core}, "internal/connector/openapi": {level: core},
	"internal/graph": {level: core}, "internal/connector/outlook": {level: core}, "internal/connector/outlookcalendar": {level: core},
	"internal/connector/jira": {level: core}, "internal/connector/confluence": {level: core},
	"internal/connector/awss3": {level: core}, "internal/connector/awslogs": {level: core},
	"internal/connector/cloudflare": {level: core},
	"internal/adf":                  {level: core}, "internal/sigv4": {level: core}, "internal/awsxml": {level: core},
	"internal/decisions": {level: core}, "internal/respond": {level: core}, "internal/scan": {level: core}, "internal/token": {level: core}, "internal/schema": {level: core},
	"internal/model": {level: base}, "internal/strictjson": {level: base},
	"internal/safeout": {level: base}, "internal/clock": {level: base},
	"policy":       {level: base},
	"scripts/dist": {level: command}, "scripts/attest": {level: command},
}

// baseImports lists the only module packages a base package may import.
var baseImports = map[string][]string{
	"internal/model": {"internal/safeout", "internal/strictjson"},
}

// pure is all of the standard library that base and core packages may import:
// nothing that opens a file, a socket or a process.
var pure = []string{
	"bytes", "cmp", "crypto/ed25519", "crypto/hmac", "crypto/rand", "crypto/sha256", "crypto/sha512", "crypto/subtle", "embed",
	"encoding/base64", "encoding/binary", "encoding/hex", "encoding/json", "encoding/json/jsontext", "encoding/json/v2", "encoding/xml",
	"errors", "fmt", "io", "iter", "maps", "math", "math/bits", "mime", "mime/quotedprintable", "net/netip", "net/url",
	"reflect", "regexp", "slices", "sort", "strconv", "strings", "sync", "sync/atomic", "time",
	"unicode", "unicode/utf16", "unicode/utf8",
}

// dependencies are the modules decisions.md allows, each with the one package
// that may import it.
var dependencies = map[string]string{
	"github.com/pelletier/go-toml/v2": "internal/config",
	"github.com/Vasant18/krypt":       "internal/vault",
}

// The one test-only package that may import a dependency: it makes the
// recipient keys that an export is sealed to.
const keyMaker, keyMakerModule = "internal/testkit/recovery", "github.com/Vasant18/krypt"

// helpers are not the broker: the fakes and the attack suite. Only another
// helper imports one, outside tests.
var helpers = []string{"cmd/fakesaas", "cmd/whimsey-attack", "internal/selftest",
	"internal/fakeapi", "internal/fakegithub", "internal/fakeslack", "internal/fakegoogle", "internal/fakemicrosoft", "internal/fakeatlassian", "internal/fakeaws", "internal/fakecloudflare"}

// Signing takes a key as bytes, so a connector names a service and never signs.
const signer = "internal/sigv4"

var signs = []string{"internal/egress", "internal/mint", "internal/fakeaws"}

// The broker itself takes in one helper, for `whimsey selftest`.
const selfTest, selfTester = "internal/selftest", "cmd/whimsey"

var (
	networkImporters = []string{"internal/egress", "internal/shield", "internal/server", "internal/admin", "internal/signin", "internal/agentlogin", "internal/login"}
	dialers          = append([]string{"internal/egress", "internal/shield", "internal/admin", "internal/agentlogin"}, helpers...)
	listeners        = append([]string{"internal/server", "internal/admin", "internal/signin", "internal/login"}, helpers...)
	secretHolders    = []string{"internal/vault", "internal/mint", "internal/egress"}
	// The only packages that may name the agent key of the login helper.
	keyHolders = []string{"internal/agentkey", "internal/agentlogin"}
	// The one package that may use unsafe.
	rawCalls = "internal/sys"
)

// Package names and types whose use means dialling, listening, starting a
// process or reading the time. A method counts through its receiver's type.
var (
	dialSymbols = map[string][]string{
		"net": {"Dial", "DialTimeout", "DialTCP", "DialUDP", "DialUnix", "DialIP", "Dialer", "Resolver", "DefaultResolver",
			"LookupAddr", "LookupCNAME", "LookupHost", "LookupIP", "LookupMX", "LookupNS", "LookupSRV", "LookupTXT"},
		"crypto/tls": {"Dial", "DialWithDialer", "Dialer", "Client"},
		"net/http":   {"Get", "Head", "Post", "PostForm", "Client", "Transport", "DefaultClient", "DefaultTransport"},
		"syscall":    {"Connect", "Socket", "Socketpair"},
	}
	listenSymbols = map[string][]string{
		"net": {"Listen", "ListenPacket", "ListenTCP", "ListenUDP", "ListenUnix", "ListenUnixgram", "ListenIP",
			"ListenMulticastUDP", "ListenConfig", "FileListener"},
		"crypto/tls": {"Listen", "NewListener"},
		"net/http":   {"ListenAndServe", "ListenAndServeTLS", "Serve", "ServeTLS", "Server"},
		"syscall":    {"Bind", "Listen"},
	}
	processSymbols = map[string][]string{"os": {"StartProcess"}, "syscall": {"Exec", "ForkExec", "StartProcess"}}
	timeSymbols    = map[string][]string{"time": {"Now", "Since", "Until"}}
)

var targets = []string{"linux", "darwin"}

type listed struct {
	ImportPath, Dir, Export                           string
	GoFiles, Imports, TestImports, XTestImports, Deps []string
	DepOnly                                           bool
}

func goTool(dir, goos string, args ...string) ([]byte, error) {
	cmd := exec.Command("go", args...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "GOOS="+goos, "CGO_ENABLED=0", "GOWORK=off", "GOFLAGS=-mod=readonly", "GOPROXY=off")
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("go %s: %w: %s", args[0], err, stderr.String())
	}
	return out, nil
}

type checker struct {
	root, module string
	found        map[string]bool
}

func (c *checker) report(format string, args ...any) { c.found[fmt.Sprintf(format, args...)] = true }

func (c *checker) rel(importPath string) (string, bool) {
	if importPath == c.module {
		return ".", true
	}
	return strings.CutPrefix(importPath, c.module+"/")
}

func testOnly(rel string) bool {
	return rel == "internal/archtest" || rel == "internal/testkit" || strings.HasPrefix(rel, "internal/testkit/")
}

// check returns every rule the module at root breaks.
func check(root string) ([]string, error) {
	root, err := filepath.Abs(root)
	if err == nil {
		root, err = filepath.EvalSymlinks(root)
	}
	if err != nil {
		return nil, err
	}
	c := &checker{root: root, found: map[string]bool{}}
	out, err := goTool(root, targets[0], "mod", "edit", "-json")
	if err != nil {
		return nil, err
	}
	var mod struct {
		Module  struct{ Path string }
		Require []struct{ Path string }
	}
	if err := json.Unmarshal(out, &mod); err != nil {
		return nil, err
	}
	c.module = mod.Module.Path
	for _, r := range mod.Require {
		if dependencies[r.Path] == "" {
			c.report("go.mod: %s is not an allowed dependency", r.Path)
		}
	}
	built := map[string]bool{}
	for _, goos := range targets {
		if err := c.target(goos, built); err != nil {
			return nil, err
		}
	}
	if err := c.everyFileIsBuilt(built); err != nil {
		return nil, err
	}
	var all []string
	for v := range c.found {
		all = append(all, v)
	}
	slices.Sort(all)
	return all, nil
}

func (c *checker) target(goos string, built map[string]bool) error {
	out, err := goTool(c.root, goos, "list", "-deps", "-export",
		"-json=ImportPath,Dir,Export,GoFiles,Imports,TestImports,XTestImports,Deps,DepOnly", "./...")
	if err != nil {
		return err
	}
	exports := map[string]string{}
	var own []listed
	for dec := json.NewDecoder(bytes.NewReader(out)); ; {
		var p listed
		if err := dec.Decode(&p); err == io.EOF {
			break
		} else if err != nil {
			return err
		}
		exports[p.ImportPath] = p.Export
		if _, ours := c.rel(p.ImportPath); ours && !p.DepOnly {
			own = append(own, p)
		}
	}
	fset := token.NewFileSet()
	imp := importer.ForCompiler(fset, "gc", func(path string) (io.ReadCloser, error) { return os.Open(exports[path]) })
	for _, p := range own {
		rel, _ := c.rel(p.ImportPath)
		for _, f := range p.GoFiles {
			built[filepath.Join(p.Dir, f)] = true
		}
		c.imports(rel, p)
		if testOnly(rel) {
			continue
		}
		var files []*ast.File
		for _, f := range p.GoFiles {
			file, err := parser.ParseFile(fset, filepath.Join(p.Dir, f), nil, 0)
			if err != nil {
				return err
			}
			files = append(files, file)
		}
		if err := c.symbols(rel, p.ImportPath, fset, imp, files); err != nil {
			return fmt.Errorf("%s (%s): %w", rel, goos, err)
		}
	}
	c.helperIsolation(own)
	return nil
}

// The login helper runs on the client's host and must hold no provider
// credential, so it may not depend, however far down, on a package that does,
// or on one that serves, stores or administers. The broker does not depend on
// the helper either: they share nothing but the wire.
var (
	loginHelper  = []string{"cmd/whimsey-login", "internal/login", "internal/agentlogin", "internal/agentkey"}
	notForHelper = []string{"internal/vault", "internal/mint", "internal/egress", "internal/broker", "internal/chain", "internal/held",
		"internal/lease", "internal/config", "internal/admin", "internal/server", "internal/signin", "internal/shield", "internal/selftest",
		"internal/connector", "internal/fakeapi", "internal/fakegithub", "internal/fakeslack", "internal/fakegoogle",
		"cmd/whimsey", "cmd/fakesaas", "cmd/whimsey-attack"}
	brokerBinary = "cmd/whimsey"
)

func (c *checker) helperIsolation(own []listed) {
	for _, p := range own {
		rel, _ := c.rel(p.ImportPath)
		switch {
		case slices.Contains(loginHelper, rel):
			for _, dep := range p.Deps {
				to, ours := c.rel(dep)
				if ours && slices.ContainsFunc(notForHelper, func(n string) bool { return to == n || strings.HasPrefix(to, n+"/") }) {
					c.report("%s: depends on %s, which the login helper may not reach", rel, to)
				}
				if !ours && brokerModule(dep) != "" {
					c.report("%s: depends on %s, a module that holds a provider credential", rel, dep)
				}
			}
		case rel == brokerBinary:
			for _, dep := range p.Deps {
				if to, ours := c.rel(dep); ours && slices.Contains(loginHelper, to) {
					c.report("%s: depends on the login helper package %s", rel, to)
				}
			}
		}
	}
}

// brokerModule names the modules of the broker's own dependencies: the sealed vault
// and the config format.
func brokerModule(dep string) string {
	for module := range dependencies {
		if dep == module || strings.HasPrefix(dep, module+"/") {
			return module
		}
	}
	return ""
}

func (c *checker) mayImport(from, to string) bool {
	a, b := layers[from], layers[to]
	switch {
	case a.level == 0 || b.level == 0:
		return false
	case to == selfTest && from == selfTester:
		return true
	case slices.Contains(helpers, to) && !slices.Contains(helpers, from):
		return false
	case to == signer && !slices.Contains(signs, from):
		return false
	case a.level == base:
		return slices.Contains(baseImports[from], to)
	case b.level < a.level:
		return true
	case b.level > a.level:
		return false
	case a.level == netOrState:
		return a.group == b.group || b.group == "state" && to == "internal/vault" && (from == "internal/mint" || from == "internal/egress") ||
			from == "internal/agentlogin" && to == "internal/agentkey"
	case a.level == core:
		// One connector does not build on another.
		return path.Dir(to) != "internal/connector"
	}
	return a.level != command
}

func network(imp string) bool {
	if imp == "net/url" || imp == "net/netip" || imp == "net/mail" {
		return false
	}
	return imp == "net" || strings.HasPrefix(imp, "net/") || imp == "crypto/tls" || imp == "log/syslog"
}

// mayImportNetwork allows the three packages the broker needs, in the packages
// that dial or listen. Others, such as net/smtp, would dial out of sight.
func mayImportNetwork(rel, imp string) bool {
	return slices.Contains(helpers, rel) ||
		slices.Contains(networkImporters, rel) && (imp == "net" || imp == "net/http" || imp == "crypto/tls")
}

func (c *checker) imports(rel string, p listed) {
	at, known := layers[rel]
	if !known && !testOnly(rel) {
		c.report("%s: not in the layer table", rel)
		return
	}
	for _, imp := range slices.Concat(p.Imports, p.TestImports, p.XTestImports) {
		if first, _, _ := strings.Cut(imp, "/"); strings.Contains(first, ".") {
			if _, ours := c.rel(imp); !ours && !allowedDependency(rel, imp) {
				c.report("%s: imports %s, which is not allowed here", rel, imp)
			}
		}
	}
	if testOnly(rel) {
		return
	}
	for _, imp := range p.Imports {
		to, ours := c.rel(imp)
		switch first, _, _ := strings.Cut(imp, "/"); {
		case ours && testOnly(to):
			c.report("%s: imports test-only %s outside a test", rel, to)
		case ours:
			if !c.mayImport(rel, to) {
				c.report("%s: may not import %s", rel, to)
			}
		case strings.Contains(first, "."):
		case (at.level == base || at.level == core) && !slices.Contains(pure, imp):
			c.report("%s: a pure package may not import %s", rel, imp)
		}
		if network(imp) && !mayImportNetwork(rel, imp) {
			c.report("%s: may not import the network package %s", rel, imp)
		}
		if (imp == "os/exec" || imp == "plugin" || imp == "unsafe" && rel != rawCalls || imp == "C") && !slices.Contains(helpers, rel) {
			c.report("%s: may not import %s", rel, imp)
		}
	}
	if !slices.Contains(helpers, rel) {
		for _, dep := range p.Deps {
			if dep == "os/exec" || dep == "plugin" {
				c.report("%s: depends on %s", rel, dep)
			}
		}
	}
}

func allowedDependency(rel, imp string) bool {
	for module, only := range dependencies {
		may := rel == only || rel == keyMaker && module == keyMakerModule
		if may && (imp == module || strings.HasPrefix(imp, module+"/")) {
			return true
		}
	}
	return false
}

// named reports whether an object is one of the symbols, or a method of one.
func named(obj types.Object, symbols map[string][]string) bool {
	if obj == nil || obj.Pkg() == nil {
		return false
	}
	name := ""
	if f, ok := obj.(*types.Func); ok && f.Signature().Recv() != nil {
		t := f.Signature().Recv().Type()
		if p, ok := t.(*types.Pointer); ok {
			t = p.Elem()
		}
		if n, ok := types.Unalias(t).(*types.Named); ok {
			name = n.Obj().Name()
		}
	} else if obj.Parent() == obj.Pkg().Scope() {
		name = obj.Name()
	}
	return slices.Contains(symbols[obj.Pkg().Path()], name)
}

// holds reports whether a value of type t is, or gives, a vault.Secret. A
// named struct is not looked into: taking a field out of it is what counts.
func (c *checker) holds(t types.Type) bool {
	return c.holdsIn(t, "internal/vault", "Secret", map[*types.Named]bool{})
}

// holdsKey is the same question for the agent key of the login helper.
func (c *checker) holdsKey(t types.Type) bool {
	return c.holdsIn(t, "internal/agentkey", "Key", map[*types.Named]bool{})
}

func (c *checker) holdsIn(t types.Type, pkg, name string, seen map[*types.Named]bool) bool {
	in := func(t types.Type) bool { return c.holdsIn(t, pkg, name, seen) }
	switch t := types.Unalias(t).(type) {
	case *types.Named:
		o := t.Obj()
		if o.Name() == name && o.Pkg() != nil && o.Pkg().Path() == c.module+"/"+pkg {
			return true
		}
		if seen[t] {
			return false
		}
		seen[t] = true
		for a := range t.TypeArgs().Types() {
			if in(a) {
				return true
			}
		}
		switch u := t.Underlying().(type) {
		case *types.Struct, *types.Interface:
		default:
			return in(u)
		}
	case *types.Pointer:
		return in(t.Elem())
	case *types.Slice:
		return in(t.Elem())
	case *types.Array:
		return in(t.Elem())
	case *types.Chan:
		return in(t.Elem())
	case *types.Map:
		return in(t.Key()) || in(t.Elem())
	case *types.Signature:
		return in(t.Params()) || in(t.Results())
	case *types.Tuple:
		for v := range t.Variables() {
			if in(v.Type()) {
				return true
			}
		}
	case *types.Struct:
		for f := range t.Fields() {
			if in(f.Type()) {
				return true
			}
		}
	}
	return false
}

// symbols type-checks a package, so that an inferred type or a method value
// cannot slip past a rule about names.
func (c *checker) symbols(rel, importPath string, fset *token.FileSet, imp types.Importer, files []*ast.File) error {
	info := &types.Info{
		Types: map[ast.Expr]types.TypeAndValue{},
		Defs:  map[*ast.Ident]types.Object{},
		Uses:  map[*ast.Ident]types.Object{},
	}
	conf := types.Config{Importer: imp}
	if _, err := conf.Check(importPath, fset, files, info); err != nil {
		return err
	}
	at := func(n ast.Node) string {
		p := fset.Position(n.Pos())
		return fmt.Sprintf("%s/%s:%d", rel, filepath.Base(p.Filename), p.Line)
	}
	secret := func(n ast.Node, t types.Type) {
		if t != nil && !slices.Contains(secretHolders, rel) && c.holds(t) {
			c.report("%s: names vault.Secret", at(n))
		}
	}
	key := func(n ast.Node, t types.Type) {
		if t != nil && !slices.Contains(keyHolders, rel) && c.holdsKey(t) {
			c.report("%s: names agentkey.Key", at(n))
		}
	}
	for expr, tv := range info.Types {
		secret(expr, tv.Type)
		key(expr, tv.Type)
	}
	for ident, obj := range info.Defs {
		if obj != nil {
			secret(ident, obj.Type())
			key(ident, obj.Type())
		}
	}
	for ident, obj := range info.Uses {
		if named(obj, dialSymbols) && !slices.Contains(dialers, rel) {
			c.report("%s: may not dial (%s)", at(ident), obj.Name())
		}
		if named(obj, listenSymbols) && !slices.Contains(listeners, rel) {
			c.report("%s: may not listen (%s)", at(ident), obj.Name())
		}
		if named(obj, processSymbols) && !slices.Contains(helpers, rel) {
			c.report("%s: may not start a process (%s)", at(ident), obj.Name())
		}
		if named(obj, timeSymbols) && rel != "internal/clock" {
			c.report("%s: takes the time from the system (%s); use internal/clock", at(ident), obj.Name())
		}
	}
	return nil
}

// everyFileIsBuilt catches a file that build tags hide from the rules.
func (c *checker) everyFileIsBuilt(built map[string]bool) error {
	return filepath.WalkDir(c.root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		name := d.Name()
		if d.IsDir() {
			if p != c.root {
				_, nested := os.Stat(filepath.Join(p, "go.mod"))
				if name == "testdata" || strings.HasPrefix(name, ".") || strings.HasPrefix(name, "_") || nested == nil {
					return filepath.SkipDir
				}
			}
			return nil
		}
		if strings.HasSuffix(name, ".go") && !strings.HasSuffix(name, "_test.go") && !built[p] {
			rel, _ := filepath.Rel(c.root, p)
			c.report("%s: not built for %s, so no rule sees it", filepath.ToSlash(rel), strings.Join(targets, " or "))
		}
		return nil
	})
}
