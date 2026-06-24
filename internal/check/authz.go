package check

import (
	"fmt"
	"strings"

	"github.com/bhassan89/istio-mtls-verifier/internal/authz"
	"github.com/bhassan89/istio-mtls-verifier/internal/model"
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
	register(checkAllowRules,
		Rule{
			ID:       "AUTHZ002",
			Title:    "ALLOW policy matches every request",
			Severity: High,
			Description: "An ALLOW rule with no from, to or when (for example rules: [{}]) matches every request. " +
				"The policy looks like access control but allows anything, and it also stops AUTHZ001 " +
				"from flagging the workloads it covers.",
		},
		Rule{
			ID:       "AUTHZ003",
			Title:    "ALLOW rule does not restrict the caller",
			Severity: Low,
			Description: "An ALLOW rule without a from clause, or whose source only lists wildcards or 0.0.0.0/0, " +
				"lets any caller reach the operations it lists. Fine for health checks, worth a look elsewhere.",
		},
	)
	register(checkIdentityOverPlaintext, Rule{
		ID:       "AUTHZ004",
		Title:    "identity-based policy on a workload that accepts plaintext",
		Severity: Medium,
		Description: "principals, namespaces and the source.principal/source.namespace conditions come from the " +
			"client certificate. A plaintext request has none, so on a PERMISSIVE or DISABLE workload these rules " +
			"do not do what they say. A DENY rule keyed on identity is skipped by plaintext callers.",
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

func policyFinding(id string, sev Severity, p *model.AuthorizationPolicy) Finding {
	f := newFinding(id, sev)
	f.Namespace = p.Metadata.Namespace
	f.Resource = "AuthorizationPolicy/" + p.Metadata.Name
	f.Policy = ref("AuthorizationPolicy", p.Metadata)
	f.Source = p.Source.File
	return f
}

func checkAllowRules(ctx *Context) []Finding {
	var out []Finding
	for _, p := range ctx.Authz.Policies() {
		if authz.Action(p) != "ALLOW" {
			continue
		}
		scope := authz.Scoped(p, ctx.Root)
		if i := authz.AllowsAll(p); i >= 0 {
			f := policyFinding("AUTHZ002", High, p)
			f.Detail = fmt.Sprintf("rule %d matches every request, %s scope", i+1, scope)
			out = append(out, f)
			continue
		}
		if ctx.onlyGateways(p) {
			// any-source rules are expected on gateways, GW001 looks at those
			continue
		}
		for i, r := range p.Spec.Rules {
			if !authz.AnySource(r) {
				continue
			}
			f := policyFinding("AUTHZ003", Low, p)
			f.Detail = fmt.Sprintf("rule %d does not restrict the caller, %s scope", i+1, scope)
			out = append(out, f)
			break
		}
	}
	return out
}

// onlyGateways reports whether p applies to at least one workload and all of
// them are gateways.
func (ctx *Context) onlyGateways(p *model.AuthorizationPolicy) bool {
	ws := ctx.Authz.Workloads(p, ctx.Inv.Workloads)
	if len(ws) == 0 {
		return false
	}
	for _, w := range ws {
		if !mtls.IsGateway(w) {
			return false
		}
	}
	return true
}

func checkIdentityOverPlaintext(ctx *Context) []Finding {
	var out []Finding
	for _, w := range ctx.Inv.Workloads {
		if ok, _ := ctx.Mesh.InMesh(w); !ok {
			continue
		}
		weakest := ctx.MTLS.Resolve(w).Weakest()
		if weakest == mtls.Strict {
			continue
		}
		for _, a := range ctx.Authz.For(w) {
			fields := authz.IdentityFields(a.Policy)
			if len(fields) == 0 {
				continue
			}
			action := authz.Action(a.Policy)
			sev := Medium
			if action == "DENY" {
				sev = High
			}
			f := newFinding("AUTHZ004", sev)
			f.Namespace = w.Namespace
			f.Resource = workloadRes(w)
			f.Policy = ref("AuthorizationPolicy", a.Policy.Metadata)
			f.Detail = fmt.Sprintf("%s policy %s/%s uses %s, workload accepts %s",
				action, a.Policy.Metadata.Namespace, a.Policy.Metadata.Name, strings.Join(fields, ","), weakest)
			f.Source = a.Policy.Source.File
			out = append(out, f)
		}
	}
	return out
}
