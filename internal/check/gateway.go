package check

import (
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
