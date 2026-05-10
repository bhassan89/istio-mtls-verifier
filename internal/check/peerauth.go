package check

import (
	"fmt"

	"github.com/bhassan89/istio-mtls-verifier/internal/model"
	"github.com/bhassan89/istio-mtls-verifier/internal/mtls"
)

func init() {
	register(checkMeshMode, Rule{
		ID:       "MTLS001",
		Title:    "mesh-wide mTLS is not STRICT",
		Severity: Medium,
		Description: "There is no PeerAuthentication without a selector in the root namespace, or it is not STRICT. " +
			"Every namespace without its own policy then accepts plaintext.",
	})
	register(checkNamespaceModes, Rule{
		ID:       "MTLS002",
		Title:    "namespace mTLS is PERMISSIVE or DISABLE",
		Severity: Medium,
		Description: "A namespace-wide PeerAuthentication lowers mTLS below STRICT for every workload in the namespace " +
			"that has no workload policy of its own.",
	})
}

// modeSeverity is how bad accepting plaintext in a given mode is.
func modeSeverity(m mtls.Mode) Severity {
	switch m {
	case mtls.Strict:
		return Info
	case mtls.Disable:
		return High
	}
	return Medium
}

func paMode(pa *model.PeerAuthentication) mtls.Mode {
	if pa == nil || pa.Spec.Mtls == nil || pa.Spec.Mtls.Mode == "" {
		return mtls.Unset
	}
	return mtls.Mode(pa.Spec.Mtls.Mode)
}

func checkMeshMode(ctx *Context) []Finding {
	pa := ctx.MTLS.Mesh()
	if pa == nil {
		f := newFinding("MTLS001", Medium)
		f.Namespace = ctx.Root
		f.Resource = "Mesh/" + ctx.Root
		f.Detail = "no mesh-wide PeerAuthentication in " + ctx.Root + ", Istio defaults to PERMISSIVE"
		return []Finding{f}
	}
	m := paMode(pa)
	if m == mtls.Strict {
		return nil
	}
	if m == mtls.Unset {
		m = mtls.Permissive
	}
	f := newFinding("MTLS001", modeSeverity(m))
	f.Namespace = ctx.Root
	f.Resource = ref("PeerAuthentication", pa.Metadata)
	f.Policy = f.Resource
	f.Detail = fmt.Sprintf("mesh-wide mode is %s", m)
	f.Source = pa.Source.File
	return []Finding{f}
}

func checkNamespaceModes(ctx *Context) []Finding {
	var out []Finding
	seen := map[string]bool{}
	for _, pa := range ctx.Inv.PeerAuthentications {
		ns := pa.Metadata.Namespace
		if ns == ctx.Root || seen[ns] {
			continue
		}
		p := ctx.MTLS.Namespace(ns)
		if p == nil {
			continue
		}
		seen[ns] = true
		m := paMode(p)
		if m != mtls.Permissive && m != mtls.Disable {
			continue
		}
		f := newFinding("MTLS002", modeSeverity(m))
		f.Namespace = ns
		f.Resource = "Namespace/" + ns
		f.Policy = ref("PeerAuthentication", p.Metadata)
		f.Detail = fmt.Sprintf("namespace-wide mode is %s", m)
		f.Source = p.Source.File
		out = append(out, f)
	}
	return out
}
