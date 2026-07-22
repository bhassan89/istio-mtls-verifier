package main

import (
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/bhassan89/istio-mtls-verifier/internal/check"
	"github.com/bhassan89/istio-mtls-verifier/internal/manifest"
	"github.com/bhassan89/istio-mtls-verifier/internal/report"
)

type stringList []string

func (l *stringList) String() string     { return strings.Join(*l, ",") }
func (l *stringList) Set(v string) error { *l = append(*l, v); return nil }

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		usage(stderr)
		return 2
	}
	switch args[0] {
	case "scan":
		return scan(args[1:], stdout, stderr)
	case "modes":
		return modes(args[1:], stdout, stderr)
	case "-h", "--help", "help":
		usage(stdout)
		return 0
	default:
		fmt.Fprintf(stderr, "unknown command %q\n", args[0])
		usage(stderr)
		return 2
	}
}

func usage(w io.Writer) {
	fmt.Fprintln(w, `usage:
  mtls-verify scan  -f <file|dir> [-f ...] [flags]
  mtls-verify modes -f <file|dir> [-f ...] [--root-namespace ns]

scan reports findings. modes prints the effective mTLS mode of every workload
and which policy decided it.`)
}

func scan(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("scan", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var files stringList
	fs.Var(&files, "f", "manifest file or directory, - for stdin (repeatable)")
	root := fs.String("root-namespace", "istio-system", "mesh root namespace (meshConfig.rootNamespace)")
	output := fs.String("o", "table", "output format: table, json, sarif")
	minSev := fs.String("min-severity", "low", "drop findings below this severity")
	failOn := fs.String("fail-on", "", "exit 3 if any finding is at or above this severity")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	min, err := check.ParseSeverity(*minSev)
	if err != nil {
		fmt.Fprintln(stderr, "error:", err)
		return 2
	}
	fail := check.Critical + 1
	if *failOn != "" {
		if fail, err = check.ParseSeverity(*failOn); err != nil {
			fmt.Fprintln(stderr, "error:", err)
			return 2
		}
	}
	if len(files) == 0 {
		fmt.Fprintln(stderr, "scan: need at least one -f")
		return 2
	}
	inv, err := manifest.Load(files...)
	if err != nil {
		fmt.Fprintln(stderr, "error:", err)
		return 1
	}
	findings := check.Run(check.NewContext(inv, *root))
	kept := findings[:0]
	failed := false
	for _, f := range findings {
		if f.Severity < min {
			continue
		}
		if f.Severity >= fail {
			failed = true
		}
		kept = append(kept, f)
	}
	findings = kept
	var werr error
	switch *output {
	case "table":
		werr = report.Table(stdout, findings)
	case "json":
		werr = report.JSON(stdout, findings)
	case "sarif":
		werr = report.SARIF(stdout, findings, "dev")
	default:
		fmt.Fprintf(stderr, "unknown output %q\n", *output)
		return 2
	}
	if werr != nil {
		fmt.Fprintln(stderr, "error:", werr)
		return 1
	}
	if failed {
		return 3
	}
	return 0
}

func modes(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("modes", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var files stringList
	fs.Var(&files, "f", "manifest file or directory, - for stdin (repeatable)")
	root := fs.String("root-namespace", "istio-system", "mesh root namespace (meshConfig.rootNamespace)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if len(files) == 0 {
		fmt.Fprintln(stderr, "modes: need at least one -f")
		return 2
	}
	inv, err := manifest.Load(files...)
	if err != nil {
		fmt.Fprintln(stderr, "error:", err)
		return 1
	}
	if err := report.Modes(stdout, check.NewContext(inv, *root)); err != nil {
		fmt.Fprintln(stderr, "error:", err)
		return 1
	}
	return 0
}
