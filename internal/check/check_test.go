package check

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/bhassan89/istio-mtls-verifier/internal/manifest"
)

func run(t *testing.T, paths ...string) []Finding {
	t.Helper()
	inv, err := manifest.Load(paths...)
	if err != nil {
		t.Fatal(err)
	}
	return Run(NewContext(inv, "istio-system"))
}

func fixture(name string) string { return "../../testdata/" + name }

// find returns the findings for one rule whose resource contains res.
func find(fs []Finding, rule, res string) []Finding {
	var out []Finding
	for _, f := range fs {
		if f.RuleID == rule && strings.Contains(f.Resource, res) {
			out = append(out, f)
		}
	}
	return out
}

func want(t *testing.T, fs []Finding, rule, res string, sev Severity) Finding {
	t.Helper()
	got := find(fs, rule, res)
	if len(got) != 1 {
		t.Fatalf("%s on %q: got %d findings, want 1\nall: %+v", rule, res, len(got), fs)
	}
	if got[0].Severity != sev {
		t.Errorf("%s on %q: severity %s, want %s", rule, res, got[0].Severity, sev)
	}
	return got[0]
}

func none(t *testing.T, fs []Finding, rule, res string) {
	t.Helper()
	if got := find(fs, rule, res); len(got) != 0 {
		t.Errorf("%s on %q: unexpected %+v", rule, res, got)
	}
}

func TestCleanMesh(t *testing.T) {
	if fs := run(t, fixture("clean")); len(fs) != 0 {
		t.Errorf("clean mesh has findings: %+v", fs)
	}
}

func TestRulesAreRegistered(t *testing.T) {
	seen := map[string]bool{}
	for _, r := range Rules {
		if seen[r.ID] {
			t.Errorf("duplicate rule %s", r.ID)
		}
		seen[r.ID] = true
		if r.Title == "" || r.Description == "" {
			t.Errorf("%s: missing title or description", r.ID)
		}
	}
}

func writeDoc(t *testing.T, doc string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "doc.yaml")
	if err := os.WriteFile(p, []byte(doc), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}
