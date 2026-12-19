package ota_test

import (
	"bytes"
	"encoding/json"
	"go/parser"
	"go/token"
	"io/fs"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

const (
	module = "github.com/gomaja-labs/go-ota"
	gp     = "github.com/gomaja-labs/go-gp-card"
	tls    = "github.com/gomaja-labs/go-tls-psk"
	uicc   = "github.com/gomaja-labs/go-uicc"
	sms    = "github.com/gomaja/go-sms"
)

func goOutput(t *testing.T, args ...string) []byte {
	t.Helper()
	cmd := exec.CommandContext(t.Context(), "go", args...)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	data, err := cmd.Output()
	if err != nil {
		t.Fatalf("go %q: %v\n%s", args, err, stderr.Bytes())
	}
	return data
}

func in(path, root string) bool { return path == root || strings.HasPrefix(path, root+"/") }

func TestDependencies(t *testing.T) {
	allowed := map[string]bool{uicc: true, gp: true, sms: true, tls: true}
	var mod struct {
		Module  struct{ Path string }
		Require []struct {
			Path, Version string
			Indirect      bool
		}
		Replace []struct {
			Old, New struct{ Path, Version string }
		}
	}
	if err := json.Unmarshal(goOutput(t, "mod", "edit", "-json"), &mod); err != nil {
		t.Fatal(err)
	}
	if mod.Module.Path != module || len(mod.Require) != len(allowed) {
		t.Fatalf("unexpected module or requirements: %+v", mod)
	}
	// Only the unpublished card package may be sourced from a sibling
	// checkout. Drop its placeholder and replacement together on release.
	localCard := false
	for _, r := range mod.Replace {
		if localCard || r.Old.Path != gp || r.New.Path != "../go-gp-card" || r.Old.Version != "" || r.New.Version != "" {
			t.Errorf("unexpected replacement %+v", r)
		}
		localCard = true
	}
	for _, m := range mod.Require {
		if m.Version == "" || (m.Version == "v0.0.0") != (m.Path == gp && localCard) {
			t.Errorf("unexpected version or replacement for %s@%s", m.Path, m.Version)
		}
		if !allowed[m.Path] || m.Indirect {
			t.Errorf("unexpected requirement %s", m.Path)
		}
	}

	// go list checks the complete compiled graph, including test binaries,
	// for cycles and transitive dependencies, with no error suppression.
	out := goOutput(t, "list", "-mod=readonly", "-deps", "-test", "-json=ImportPath,Standard,Module", "./...")
	dec := json.NewDecoder(bytes.NewReader(out))
	var uiccDir string
	seen := map[string]bool{}
	for dec.More() {
		var p struct {
			ImportPath string
			Standard   bool
			Module     *struct{ Path, Dir string }
		}
		if err := dec.Decode(&p); err != nil {
			t.Fatal(err)
		}
		if p.Standard {
			continue
		}
		if p.Module == nil || p.Module.Path != module && !allowed[p.Module.Path] {
			t.Errorf("unexpected dependency %s", p.ImportPath)
			continue
		}
		if p.Module.Path == uicc {
			uiccDir = p.Module.Dir
		}
		seen[p.Module.Path] = true
	}
	for m := range allowed {
		if !seen[m] {
			t.Errorf("unused requirement %s", m)
		}
	}
	if uiccDir == "" {
		t.Fatal("missing go-uicc module")
	}
	checkFiles(t, uiccDir, true)
	checkFiles(t, ".", false)
}

// Inspect imports even in platform- or feature-specific files excluded by
// this host's build. Tests may use transport packages as independent peers.
func checkFiles(t *testing.T, root string, upstream bool) {
	t.Helper()
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		name := d.Name()
		if d.IsDir() {
			if path != root && (strings.HasPrefix(name, ".") || name == "vendor" || name == "testdata") {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(name, ".go") {
			return nil
		}
		f, err := parser.ParseFile(token.NewFileSet(), path, nil, parser.ImportsOnly)
		if err != nil {
			return err
		}
		dir := filepath.ToSlash(filepath.Dir(path))
		for _, i := range f.Imports {
			dep, err := strconv.Unquote(i.Path.Value)
			if err != nil {
				return err
			}
			switch {
			case upstream && in(dep, module):
				t.Errorf("go-uicc reverse dependency in %s: %s", path, dep)
			case upstream:
				continue
			case dep == "C":
				t.Errorf("cgo import in %s", path)
			case strings.HasSuffix(name, "_test.go"):
				continue
			case in(dep, sms) && dir != "smspp":
				t.Errorf("go-sms import outside smspp in %s", path)
			case in(dep, tls) && dir != "scp81" && dir != "vcard":
				t.Errorf("go-tls-psk import outside scp81 or vcard in %s", path)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}
