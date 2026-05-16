package check

import "testing"

func TestShopPeerAuth(t *testing.T) {
	fs := run(t, fixture("shop"))

	// mesh is STRICT
	none(t, fs, "MTLS001", "")
	// payments namespace is PERMISSIVE
	want(t, fs, "MTLS002", "Namespace/payments", Medium)
	f := want(t, fs, "MTLS003", "Deployment/ledger", Medium)
	if f.Policy != "PeerAuthentication/payments/default" {
		t.Errorf("ledger policy = %q", f.Policy)
	}
	none(t, fs, "MTLS003", "Deployment/frontend")
	none(t, fs, "MTLS003", "Deployment/cart")
	// cart is STRICT with 9090 disabled for metrics
	f = want(t, fs, "MTLS004", "Deployment/cart", High)
	if f.Detail != "workload mode STRICT, ports 9090=DISABLE" {
		t.Errorf("cart detail = %q", f.Detail)
	}
	// legacy has no injection label
	want(t, fs, "MESH001", "Deployment/inventory", Low)
	none(t, fs, "MTLS003", "Deployment/inventory")
	none(t, fs, "MTLS005", "")
}

func TestWeakPeerAuth(t *testing.T) {
	fs := run(t, fixture("peerauth-weak.yaml"))

	f := want(t, fs, "MTLS001", "Mesh/istio-system", Medium)
	if f.Policy != "" {
		t.Errorf("policy = %q, want none", f.Policy)
	}
	want(t, fs, "MTLS002", "Namespace/billing", High)
	none(t, fs, "MTLS002", "Namespace/search")
	want(t, fs, "MTLS003", "Deployment/invoices", High)
	f = want(t, fs, "MTLS003", "Deployment/indexer", Medium)
	if f.Detail != "effective mode PERMISSIVE from workload level" {
		t.Errorf("indexer detail = %q", f.Detail)
	}
	none(t, fs, "MTLS003", "Deployment/query")
	// namespace policy portLevelMtls is ignored by Istio, so no MTLS004
	want(t, fs, "MTLS005", "PeerAuthentication/search/default", Low)
	none(t, fs, "MTLS004", "")
	want(t, fs, "MESH001", "Pod/debug", Low)
}

func TestMeshPolicyModes(t *testing.T) {
	for _, tc := range []struct {
		mode string
		sev  Severity
		hit  bool
	}{
		{"STRICT", 0, false},
		{"PERMISSIVE", Medium, true},
		{"DISABLE", High, true},
	} {
		t.Run(tc.mode, func(t *testing.T) {
			fs := run(t, writeDoc(t, `apiVersion: security.istio.io/v1
kind: PeerAuthentication
metadata:
  name: default
  namespace: istio-system
spec:
  mtls:
    mode: `+tc.mode+"\n"))
			if !tc.hit {
				none(t, fs, "MTLS001", "")
				return
			}
			want(t, fs, "MTLS001", "PeerAuthentication/istio-system/default", tc.sev)
		})
	}
}
