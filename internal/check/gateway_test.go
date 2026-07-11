package check

import (
	"testing"

	"github.com/bhassan89/istio-mtls-verifier/internal/manifest"
)

func TestGateways(t *testing.T) {
	fs := run(t, fixture("gateway.yaml"))

	f := want(t, fs, "GW001", "Deployment/public-gw", High)
	if f.Detail != "istio-ingress/public-allow rule 1: any source, any host, any path" {
		t.Errorf("public detail = %q", f.Detail)
	}
	// the allow-all on a gateway is reported once, as GW001
	none(t, fs, "AUTHZ002", "AuthorizationPolicy/public-allow")
	none(t, fs, "GW001", "Deployment/partner-gw")
	none(t, fs, "GW002", "Deployment/partner-gw")
	none(t, fs, "AUTHZ001", "Deployment/partner-gw")
	want(t, fs, "GW002", "Deployment/internal-gw", Medium)
	none(t, fs, "AUTHZ001", "Deployment/internal-gw")
	// egress gateways are not ingress
	none(t, fs, "GW002", "Deployment/egress")
	none(t, fs, "AUTHZ001", "Deployment/egress")

	want(t, fs, "GW003", "Gateway/public", Medium)
	want(t, fs, "GW003", "Gateway/internal", Low)
	none(t, fs, "GW003", "Gateway/partner")
}

func TestGatewayAPIKindIgnored(t *testing.T) {
	inv, err := manifest.Load(fixture("gateway.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if len(inv.Gateways) != 3 {
		t.Errorf("gateways = %d, want 3 (Gateway API object skipped)", len(inv.Gateways))
	}
}

func TestGatewayAnyHostRestrictedPath(t *testing.T) {
	fs := run(t, writeDoc(t, `apiVersion: apps/v1
kind: Deployment
metadata:
  name: gw
  namespace: edge
spec:
  template:
    metadata:
      labels:
        istio: ingressgateway
    spec:
      containers:
        - name: istio-proxy
---
apiVersion: security.istio.io/v1
kind: AuthorizationPolicy
metadata:
  name: api-only
  namespace: edge
spec:
  selector:
    matchLabels:
      istio: ingressgateway
  rules:
    - to:
        - operation:
            paths: ["/api/*"]
`))
	f := want(t, fs, "GW001", "Deployment/gw", Medium)
	if f.Detail != "edge/api-only rule 1: any source, any host" {
		t.Errorf("detail = %q", f.Detail)
	}
	none(t, fs, "AUTHZ003", "")
}
