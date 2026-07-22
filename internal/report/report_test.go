package report

import (
	"bytes"
	"encoding/json"
	"flag"
	"os"
	"path/filepath"
	"testing"

	"github.com/bhassan89/istio-mtls-verifier/internal/check"
	"github.com/bhassan89/istio-mtls-verifier/internal/manifest"
)

var update = flag.Bool("update", false, "rewrite golden files")

// fixtures is every scenario under testdata/ that should produce findings.
var fixtures = []string{
	"../../testdata/shop",
	"../../testdata/peerauth-weak.yaml",
	"../../testdata/destinationrules.yaml",
	"../../testdata/authz.yaml",
	"../../testdata/gateway.yaml",
}

func findings(t *testing.T) []check.Finding {
	t.Helper()
	inv, err := manifest.Load(fixtures...)
	if err != nil {
		t.Fatal(err)
	}
	fs := check.Run(check.NewContext(inv, "istio-system"))
	// Paths in golden files should not depend on where the test runs from.
	for i := range fs {
		if fs[i].Source != "" {
			rel, err := filepath.Rel("../..", fs[i].Source)
			if err == nil {
				fs[i].Source = filepath.ToSlash(rel)
			}
		}
	}
	return fs
}

func golden(t *testing.T, name string, got []byte) {
	t.Helper()
	path := filepath.Join("testdata", name)
	if *update {
		if err := os.WriteFile(path, got, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Errorf("%s differs, run go test ./internal/report -update\ngot:\n%s", name, got)
	}
}

func TestTableGolden(t *testing.T) {
	var buf bytes.Buffer
	if err := Table(&buf, findings(t)); err != nil {
		t.Fatal(err)
	}
	golden(t, "findings.txt", buf.Bytes())
}

func TestJSONGolden(t *testing.T) {
	var buf bytes.Buffer
	if err := JSON(&buf, findings(t)); err != nil {
		t.Fatal(err)
	}
	golden(t, "findings.json", buf.Bytes())
}

func TestSARIFGolden(t *testing.T) {
	var buf bytes.Buffer
	if err := SARIF(&buf, findings(t), "test"); err != nil {
		t.Fatal(err)
	}
	golden(t, "findings.sarif", buf.Bytes())

	var log struct {
		Version string `json:"version"`
		Runs    []struct {
			Tool struct {
				Driver struct {
					Rules []struct {
						ID string `json:"id"`
					} `json:"rules"`
				} `json:"driver"`
			} `json:"tool"`
			Results []struct {
				RuleID string `json:"ruleId"`
			} `json:"results"`
		} `json:"runs"`
	}
	if err := json.Unmarshal(buf.Bytes(), &log); err != nil {
		t.Fatal(err)
	}
	if log.Version != "2.1.0" || len(log.Runs) != 1 || len(log.Runs[0].Results) == 0 {
		t.Fatalf("unexpected sarif shape: %+v", log)
	}
	rules := map[string]bool{}
	for _, r := range log.Runs[0].Tool.Driver.Rules {
		rules[r.ID] = true
	}
	for _, r := range log.Runs[0].Results {
		if !rules[r.RuleID] {
			t.Errorf("result for undeclared rule %s", r.RuleID)
		}
	}
}

func TestEmpty(t *testing.T) {
	var buf bytes.Buffer
	if err := Table(&buf, nil); err != nil {
		t.Fatal(err)
	}
	if buf.String() != "no findings\n" {
		t.Errorf("table = %q", buf.String())
	}
	buf.Reset()
	if err := JSON(&buf, nil); err != nil {
		t.Fatal(err)
	}
	var r struct {
		Findings []check.Finding `json:"findings"`
	}
	if err := json.Unmarshal(buf.Bytes(), &r); err != nil || r.Findings == nil {
		t.Errorf("json findings should be [], got %s", buf.String())
	}
}

func TestModesGolden(t *testing.T) {
	inv, err := manifest.Load("../../testdata/shop", "../../testdata/authz.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	if err := Modes(&buf, check.NewContext(inv, "istio-system")); err != nil {
		t.Fatal(err)
	}
	golden(t, "modes.txt", buf.Bytes())
}
