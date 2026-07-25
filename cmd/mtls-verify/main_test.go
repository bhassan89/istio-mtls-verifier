package main

import (
	"bytes"
	"strings"
	"testing"
)

func TestScanExitCodes(t *testing.T) {
	for _, tc := range []struct {
		name string
		args []string
		code int
	}{
		{"no args", nil, 2},
		{"unknown command", []string{"nope"}, 2},
		{"bad output", []string{"scan", "-f", "../../testdata/shop", "-o", "xml"}, 2},
		{"bad severity", []string{"scan", "-f", "../../testdata/shop", "--fail-on", "urgent"}, 2},
		{"missing file", []string{"scan", "-f", "../../testdata/nope"}, 1},
		{"findings, no fail-on", []string{"scan", "-f", "../../testdata/shop"}, 0},
		{"fail-on high", []string{"scan", "-f", "../../testdata/shop", "--fail-on", "high"}, 3},
		{"fail-on critical", []string{"scan", "-f", "../../testdata/shop", "--fail-on", "critical"}, 0},
		{"clean mesh", []string{"scan", "-f", "../../testdata/clean", "--fail-on", "low"}, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var out, errb bytes.Buffer
			if got := run(tc.args, &out, &errb); got != tc.code {
				t.Errorf("exit %d, want %d\nstdout: %s\nstderr: %s", got, tc.code, out.String(), errb.String())
			}
		})
	}
}

func TestMinSeverity(t *testing.T) {
	var out, errb bytes.Buffer
	run([]string{"scan", "-f", "../../testdata/shop", "--min-severity", "high"}, &out, &errb)
	if strings.Contains(out.String(), "medium") || !strings.Contains(out.String(), "MTLS004") {
		t.Errorf("unexpected output:\n%s", out.String())
	}
}

func TestModesCommand(t *testing.T) {
	var out, errb bytes.Buffer
	if code := run([]string{"modes", "-f", "../../testdata/shop"}, &out, &errb); code != 0 {
		t.Fatalf("exit %d: %s", code, errb.String())
	}
	if !strings.Contains(out.String(), "Deployment/cart       yes   STRICT      workload   shop/cart-metrics     9090=DISABLE") {
		t.Errorf("modes output:\n%s", out.String())
	}
}
