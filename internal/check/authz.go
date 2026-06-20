package check

import (
	"fmt"

	"github.com/bhassan89/istio-mtls-verifier/internal/authz"
	"github.com/bhassan89/istio-mtls-verifier/internal/mtls"
)

func init() {
	register(checkCoverage, Rule{
		ID:       "AUTHZ001",
		Title:    "no ALLOW AuthorizationPolicy covers the workload",
		Severity: Medium,
		Description: "With no ALLOW policy applying to a workload, Istio allows every request that no DENY " +
			"policy rejects. Any workload in the mesh (or anything that can reach it in plaintext) can call it.",
	})
}

func checkCoverage(ctx *Context) []Finding {
	var out []Finding
	for _, w := range ctx.Inv.Workloads {
		if ok, _ := ctx.Mesh.InMesh(w); !ok || mtls.IsGateway(w) {
			continue
		}
		allow, deny := 0, 0
		for _, a := range ctx.Authz.For(w) {
			switch authz.Action(a.Policy) {
			case "ALLOW":
				allow++
			case "DENY":
				deny++
			}
		}
		if allow > 0 {
			continue
		}
		f := newFinding("AUTHZ001", Medium)
		f.Namespace = w.Namespace
		f.Resource = workloadRes(w)
		f.Detail = "no AuthorizationPolicy applies, all requests allowed"
		if deny > 0 {
			f.Detail = fmt.Sprintf("only %d DENY policy(s) apply, everything else allowed", deny)
		}
		f.Source = w.Source.File
		out = append(out, f)
	}
	return out
}
