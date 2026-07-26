package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"runtime/debug"
	"strings"
	"time"

	"github.com/bhassan89/istio-mtls-verifier/internal/check"
	"github.com/bhassan89/istio-mtls-verifier/internal/manifest"
	"github.com/bhassan89/istio-mtls-verifier/internal/model"
	"github.com/bhassan89/istio-mtls-verifier/internal/report"
)

// version is set with -ldflags "-X main.version=..." for release builds.
var version = ""

func getVersion() string {
	if version != "" {
		return version
	}
	if bi, ok := debug.ReadBuildInfo(); ok && bi.Main.Version != "" && bi.Main.Version != "(devel)" {
		return bi.Main.Version
	}
	return "dev"
}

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
	case "version", "--version":
		fmt.Fprintln(stdout, getVersion())
		return 0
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
  mtls-verify scan  [-f <file|dir> ...] [--kubeconfig path] [--context name] [flags]
  mtls-verify modes [-f <file|dir> ...] [--kubeconfig path] [--context name]

Without -f, objects are read from the cluster in the current kubeconfig
context with kubectl.

scan reports findings. modes prints the effective mTLS mode of every workload
and which policy decided it.`)
}

func scan(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("scan", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var src source
	src.register(fs)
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
	ctx, err := src.load(stderr)
	if err != nil {
		fmt.Fprintln(stderr, "error:", err)
		return 1
	}
	findings := check.Run(ctx)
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
		werr = report.SARIF(stdout, findings, getVersion())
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
	var src source
	src.register(fs)
	if err := fs.Parse(args); err != nil {
		return 2
	}
	ctx, err := src.load(stderr)
	if err != nil {
		fmt.Fprintln(stderr, "error:", err)
		return 1
	}
	if err := report.Modes(stdout, ctx); err != nil {
		fmt.Fprintln(stderr, "error:", err)
		return 1
	}
	return 0
}

// source is where objects come from: manifests if any -f is given,
// otherwise the cluster via kubectl.
type source struct {
	files       stringList
	root        string
	kubeconfig  string
	kubeContext string
}

func (s *source) register(fs *flag.FlagSet) {
	fs.Var(&s.files, "f", "manifest file or directory, - for stdin (repeatable)")
	fs.StringVar(&s.root, "root-namespace", "istio-system", "mesh root namespace (meshConfig.rootNamespace)")
	fs.StringVar(&s.kubeconfig, "kubeconfig", "", "kubeconfig path when reading from a cluster")
	fs.StringVar(&s.kubeContext, "context", "", "kubeconfig context")
}

func (s *source) load(stderr io.Writer) (*check.Context, error) {
	var inv *model.Inventory
	var err error
	if len(s.files) > 0 {
		inv, err = manifest.Load(s.files...)
	} else {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
		defer cancel()
		var warnings []string
		inv, warnings, err = manifest.LoadCluster(ctx, s.kubeconfig, s.kubeContext)
		for _, w := range warnings {
			fmt.Fprintln(stderr, "warning:", w)
		}
	}
	if err != nil {
		return nil, err
	}
	return check.NewContext(inv, s.root), nil
}
