// Package report renders findings as a table, JSON or SARIF.
package report

import (
	"encoding/json"
	"fmt"
	"io"
	"text/tabwriter"

	"github.com/bhassan89/istio-mtls-verifier/internal/check"
)

func Table(w io.Writer, fs []check.Finding) error {
	if len(fs) == 0 {
		_, err := fmt.Fprintln(w, "no findings")
		return err
	}
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "SEVERITY\tRULE\tNAMESPACE\tRESOURCE\tDETAIL")
	for _, f := range fs {
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\n", f.Severity, f.RuleID, orDash(f.Namespace), f.Resource, f.Detail)
	}
	return tw.Flush()
}

type jsonReport struct {
	Summary  map[string]int  `json:"summary"`
	Findings []check.Finding `json:"findings"`
}

func JSON(w io.Writer, fs []check.Finding) error {
	r := jsonReport{Summary: map[string]int{}, Findings: fs}
	if r.Findings == nil {
		r.Findings = []check.Finding{}
	}
	for _, f := range fs {
		r.Summary[f.Severity.String()]++
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(r)
}

func orDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}
