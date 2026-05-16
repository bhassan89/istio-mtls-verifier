package mtls

import "github.com/bhassan89/istio-mtls-verifier/internal/model"

// Membership decides whether a workload is part of the mesh, either with an
// injected sidecar or through ambient mode. PeerAuthentication does nothing
// for a workload outside the mesh: it only ever speaks plaintext.
type Membership struct {
	ns map[string]model.Namespace
}

func NewMembership(inv *model.Inventory) *Membership {
	m := &Membership{ns: map[string]model.Namespace{}}
	for _, n := range inv.Namespaces {
		m.ns[n.Metadata.Name] = n
	}
	return m
}

// IsGateway reports whether w looks like an Istio gateway deployment. Gateways
// run Envoy themselves and are always in the mesh.
func IsGateway(w model.Workload) bool {
	switch w.Labels["istio"] {
	case "ingressgateway", "egressgateway":
		return true
	}
	return w.Labels["gateway.istio.io/managed"] != "" || w.Labels["istio.io/gateway-name"] != ""
}

// InMesh returns whether w is meshed and a short reason.
func (m *Membership) InMesh(w model.Workload) (bool, string) {
	if IsGateway(w) {
		return true, "gateway"
	}
	if w.Annotations["sidecar.istio.io/status"] != "" {
		return true, "sidecar injected"
	}
	for _, src := range []map[string]string{w.Labels, w.Annotations} {
		switch src["sidecar.istio.io/inject"] {
		case "false":
			return false, "sidecar.istio.io/inject=false on workload"
		case "true":
			return true, "sidecar.istio.io/inject=true on workload"
		}
	}
	if w.Labels["istio.io/dataplane-mode"] == "none" {
		return false, "istio.io/dataplane-mode=none on workload"
	}
	n, ok := m.ns[w.Namespace]
	if !ok {
		// Dumps of a single namespace often leave out the Namespace object.
		// Assume meshed rather than hide every other finding.
		return true, "namespace not in input, assumed meshed"
	}
	l := n.Metadata.Labels
	switch {
	case l["istio-injection"] == "enabled":
		return true, "istio-injection=enabled on namespace"
	case l["istio-injection"] == "disabled":
		return false, "istio-injection=disabled on namespace"
	case l["istio.io/rev"] != "":
		return true, "istio.io/rev on namespace"
	case l["istio.io/dataplane-mode"] == "ambient":
		return true, "ambient namespace"
	}
	return false, "no injection or ambient label on namespace"
}
