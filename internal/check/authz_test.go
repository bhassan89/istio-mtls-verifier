package check

import "testing"

func TestAuthz(t *testing.T) {
	fs := run(t, fixture("authz.yaml"))

	none(t, fs, "AUTHZ001", "Deployment/api")
	want(t, fs, "AUTHZ001", "Deployment/worker", Medium)
	f := want(t, fs, "AUTHZ001", "Deployment/batch", Medium)
	if f.Detail != "only 1 DENY policy(s) apply, everything else allowed" {
		t.Errorf("batch detail = %q", f.Detail)
	}
	// covered by an allow-all policy: AUTHZ002 instead of AUTHZ001
	none(t, fs, "AUTHZ001", "Deployment/admin")
	f = want(t, fs, "AUTHZ002", "AuthorizationPolicy/admin-allow", High)
	if f.Detail != "rule 1 matches every request, workload scope" {
		t.Errorf("admin detail = %q", f.Detail)
	}
	want(t, fs, "AUTHZ003", "AuthorizationPolicy/status-health", Low)
	none(t, fs, "AUTHZ003", "AuthorizationPolicy/api")
	// ALLOW with no rules denies everything, which is fine
	none(t, fs, "AUTHZ001", "Deployment/vault")
	none(t, fs, "AUTHZ002", "AuthorizationPolicy/vault-locked")

	// reports is PERMISSIVE: identity rules there do not hold
	var deny, allow bool
	for _, f := range find(fs, "AUTHZ004", "Deployment/viewer") {
		switch f.Policy {
		case "AuthorizationPolicy/reports/deny-other-namespaces":
			deny = true
			if f.Severity != High || f.Detail != "DENY policy reports/deny-other-namespaces uses notNamespaces, workload accepts PERMISSIVE" {
				t.Errorf("deny finding = %+v", f)
			}
		case "AuthorizationPolicy/reports/viewer-allow":
			allow = true
			if f.Severity != Medium {
				t.Errorf("allow severity = %s", f.Severity)
			}
		}
	}
	if !deny || !allow {
		t.Errorf("AUTHZ004 on viewer: deny=%v allow=%v\n%+v", deny, allow, fs)
	}
	// accounts is STRICT, so the DENY there is fine
	none(t, fs, "AUTHZ004", "Deployment/batch")
}

func TestMeshWideAllowAll(t *testing.T) {
	fs := run(t, writeDoc(t, `apiVersion: security.istio.io/v1
kind: AuthorizationPolicy
metadata:
  name: allow-everything
  namespace: istio-system
spec:
  action: ALLOW
  rules:
    - from:
        - source:
            ipBlocks: ["0.0.0.0/0"]
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: api
  namespace: team
spec:
  template:
    metadata:
      labels:
        app: api
    spec:
      containers:
        - name: api
`))
	f := want(t, fs, "AUTHZ002", "AuthorizationPolicy/allow-everything", High)
	if f.Detail != "rule 1 matches every request, mesh scope" {
		t.Errorf("detail = %q", f.Detail)
	}
	none(t, fs, "AUTHZ001", "Deployment/api")
}
