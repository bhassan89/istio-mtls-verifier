package check

import (
	"fmt"
	"strings"

	"github.com/bhassan89/istio-mtls-verifier/internal/authz"
	"github.com/bhassan89/istio-mtls-verifier/internal/model"
	"github.com/bhassan89/istio-mtls-verifier/internal/mtls"
)

// isIngress reports whether w is an ingress gateway: labelled like one (and
// not an egress gateway), or selected by an Istio Gateway resource. Gateway
// selectors match workloads in any namespace.
func (ctx *Context) isIngress(w model.Workload) bool {
	if w.Labels["istio"] == "egressgateway" {
		return false
	}
	if mtls.IsGateway(w) {
		return true
	}
	for _, g := range ctx.Inv.Gateways {
		if len(g.Spec.Selector) == 0 {
			continue
		}
		if mtls.Matches(&model.WorkloadSelector{MatchLabels: g.Spec.Selector}, w.Labels) {
			return true
		}
	}
	return false
}

// isGateway is isIngress plus egress gateways.
func (ctx *Context) isGateway(w model.Workload) bool {
	return mtls.IsGateway(w) || ctx.isIngress(w)
}

func init() {
	register(checkGatewayAuthz,
		Rule{
			ID:       "GW001",
			Title:    "ingress gateway ALLOW rule admits any source to any host",
			Severity: High,
			Description: "An ALLOW rule on an ingress gateway with no source restriction and no hosts in its " +
				"operation accepts traffic from anywhere for every host the gateway serves, including hosts " +
				"added later. High when the rule also has no path, method or port restriction.",
		},
		Rule{
			ID:       "GW002",
			Title:    "ingress gateway has no ALLOW AuthorizationPolicy",
			Severity: Medium,
			Description: "Without an ALLOW policy the gateway forwards every request it has a route for. " +
				"Internal-only hosts or paths bound to the gateway are reachable from outside.",
		},
	)
}

// anyHost reports whether a rule's operations leave the host open.
func anyHost(r model.Rule) bool {
	if len(r.To) == 0 {
		return true
	}
	for _, t := range r.To {
		o := t.Operation
		if o == nil || (len(o.NotHosts) == 0 && (len(o.Hosts) == 0 || contains(o.Hosts, "*"))) {
			return true
		}
	}
	return false
}

func contains(vs []string, v string) bool {
	for _, x := range vs {
		if x == v {
			return true
		}
	}
	return false
}

func checkGatewayAuthz(ctx *Context) []Finding {
	var out []Finding
	for _, w := range ctx.Inv.Workloads {
		if !ctx.isIngress(w) {
			continue
		}
		allow := 0
		for _, a := range ctx.Authz.For(w) {
			p := a.Policy
			if authz.Action(p) != "ALLOW" {
				continue
			}
			allow++
			for i, r := range p.Spec.Rules {
				if !authz.AnySource(r) || !anyHost(r) || len(r.When) > 0 {
					continue
				}
				sev, what := Medium, "any source, any host"
				if authz.AnyOperation(r) {
					sev, what = High, "any source, any host, any path"
				}
				f := newFinding("GW001", sev)
				f.Namespace = w.Namespace
				f.Resource = workloadRes(w)
				f.Policy = ref("AuthorizationPolicy", p.Metadata)
				f.Detail = fmt.Sprintf("%s/%s rule %d: %s", p.Metadata.Namespace, p.Metadata.Name, i+1, what)
				f.Source = p.Source.File
				out = append(out, f)
				break
			}
		}
		if allow == 0 {
			f := newFinding("GW002", Medium)
			f.Namespace = w.Namespace
			f.Resource = workloadRes(w)
			f.Detail = "no ALLOW policy applies to the gateway"
			f.Source = w.Source.File
			out = append(out, f)
		}
	}
	return out
}

func init() {
	register(checkGatewayServers, Rule{
		ID:       "GW003",
		Title:    "Gateway server accepts plaintext HTTP without redirect",
		Severity: Low,
		Description: "A Gateway server with protocol HTTP and no tls.httpsRedirect serves its hosts in " +
			"cleartext from outside the mesh. Medium when it binds every host (\"*\").",
	})
}

func checkGatewayServers(ctx *Context) []Finding {
	var out []Finding
	for _, g := range ctx.Inv.Gateways {
		for _, s := range g.Spec.Servers {
			proto := strings.ToUpper(s.Port.Protocol)
			if proto != "HTTP" && proto != "HTTP2" {
				continue
			}
			if s.TLS != nil && s.TLS.HTTPSRedirect {
				continue
			}
			sev := Low
			for _, h := range s.Hosts {
				if h == "*" || strings.HasSuffix(h, "/*") {
					sev = Medium
				}
			}
			f := newFinding("GW003", sev)
			f.Namespace = g.Metadata.Namespace
			f.Resource = "Gateway/" + g.Metadata.Name
			f.Policy = ref("Gateway", g.Metadata)
			f.Detail = fmt.Sprintf("port %d (%s) hosts %s, no httpsRedirect", s.Port.Number, proto, strings.Join(s.Hosts, ","))
			f.Source = g.Source.File
			out = append(out, f)
		}
	}
	return out
}
