package check

import (
	"strings"

	"github.com/bhassan89/istio-mtls-verifier/internal/model"
	"github.com/bhassan89/istio-mtls-verifier/internal/mtls"
)

// fqdn expands a host as written in an Istio resource in namespace ns to its
// fully qualified form, the way Istio does for short names.
func fqdn(host, ns, domain string) string {
	if strings.HasPrefix(host, "*") {
		return host
	}
	switch strings.Count(host, ".") {
	case 0:
		return host + "." + ns + ".svc." + domain
	case 1:
		return host + ".svc." + domain
	}
	if strings.HasSuffix(host, ".svc") {
		return host + "." + domain
	}
	return host
}

// hostMatches reports whether pattern (possibly a wildcard) covers name.
func hostMatches(pattern, name string) bool {
	if pattern == "*" {
		return true
	}
	if suffix, ok := strings.CutPrefix(pattern, "*"); ok {
		return strings.HasSuffix(name, suffix)
	}
	return pattern == name
}

// meshServices returns the services that host refers to and that have at
// least one meshed workload behind them. A service with no matching workload
// in the input counts as meshed when its namespace is.
func (ctx *Context) meshServices(host, ns string) []model.Service {
	want := fqdn(host, ns, ctx.Domain)
	var out []model.Service
	for _, s := range ctx.Inv.Services {
		name := s.Metadata.Name + "." + s.Metadata.Namespace + ".svc." + ctx.Domain
		if !hostMatches(want, name) {
			continue
		}
		if ctx.serviceMeshed(s) {
			out = append(out, s)
		}
	}
	return out
}

func (ctx *Context) serviceMeshed(s model.Service) bool {
	matched := false
	for _, w := range ctx.Inv.Workloads {
		if w.Namespace != s.Metadata.Namespace || len(s.Spec.Selector) == 0 {
			continue
		}
		if !mtls.Matches(&model.WorkloadSelector{MatchLabels: s.Spec.Selector}, w.Labels) {
			continue
		}
		matched = true
		if ok, _ := ctx.Mesh.InMesh(w); ok {
			return true
		}
	}
	if matched {
		return false
	}
	ok, _ := ctx.Mesh.InMesh(model.Workload{Namespace: s.Metadata.Namespace})
	return ok
}
