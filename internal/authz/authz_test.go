package authz

import (
	"testing"

	"github.com/bhassan89/istio-mtls-verifier/internal/model"
)

func policy(ns, name, action string, sel map[string]string, rules ...model.Rule) *model.AuthorizationPolicy {
	p := &model.AuthorizationPolicy{}
	p.Metadata = model.ObjectMeta{Name: name, Namespace: ns}
	p.Spec.Action = action
	if sel != nil {
		p.Spec.Selector = &model.WorkloadSelector{MatchLabels: sel}
	}
	p.Spec.Rules = rules
	return p
}

func from(s model.AuthzSource) model.Rule {
	return model.Rule{From: []model.RuleFrom{{Source: &s}}}
}

func TestAllowsAll(t *testing.T) {
	for _, tc := range []struct {
		name string
		p    *model.AuthorizationPolicy
		want int
	}{
		{"empty rule", policy("a", "p", "", nil, model.Rule{}), 0},
		{"no rules is deny-all", policy("a", "p", "ALLOW", nil), -1},
		{"deny is not allow", policy("a", "p", "DENY", nil, model.Rule{}), -1},
		{"principals", policy("a", "p", "ALLOW", nil, from(model.AuthzSource{Principals: []string{"x"}})), -1},
		{"any authenticated is not any", policy("a", "p", "ALLOW", nil, from(model.AuthzSource{Principals: []string{"*"}})), -1},
		{"ipBlocks 0/0", policy("a", "p", "ALLOW", nil, from(model.AuthzSource{IPBlocks: []string{"0.0.0.0/0"}})), 0},
		{"second rule", policy("a", "p", "ALLOW", nil,
			from(model.AuthzSource{Namespaces: []string{"x"}}),
			model.Rule{To: []model.RuleTo{{Operation: &model.Operation{Paths: []string{"/*"}}}}}), 1},
		{"path restricted", policy("a", "p", "ALLOW", nil,
			model.Rule{To: []model.RuleTo{{Operation: &model.Operation{Paths: []string{"/healthz"}}}}}), -1},
		{"when clause", policy("a", "p", "ALLOW", nil,
			model.Rule{When: []model.Condition{{Key: "request.headers[x]", Values: []string{"y"}}}}), -1},
		{"negative match", policy("a", "p", "ALLOW", nil,
			model.Rule{To: []model.RuleTo{{Operation: &model.Operation{NotPaths: []string{"/admin"}}}}}), -1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := AllowsAll(tc.p); got != tc.want {
				t.Errorf("AllowsAll = %d, want %d", got, tc.want)
			}
		})
	}
}

func TestIdentityFields(t *testing.T) {
	p := policy("a", "p", "DENY", nil,
		from(model.AuthzSource{NotNamespaces: []string{"a"}, IPBlocks: []string{"10.0.0.0/8"}}),
		model.Rule{When: []model.Condition{{Key: "source.principal", Values: []string{"x"}}, {Key: "request.auth.claims[iss]"}}},
	)
	got := IdentityFields(p)
	if len(got) != 2 || got[0] != "notNamespaces" || got[1] != "source.principal" {
		t.Errorf("IdentityFields = %v", got)
	}
	if f := IdentityFields(policy("a", "p", "ALLOW", nil, from(model.AuthzSource{IPBlocks: []string{"10.0.0.0/8"}}))); len(f) != 0 {
		t.Errorf("ipBlocks is not identity: %v", f)
	}
}

func TestFor(t *testing.T) {
	inv := &model.Inventory{AuthorizationPolicies: []model.AuthorizationPolicy{
		*policy("istio-system", "mesh", "DENY", nil),
		*policy("istio-system", "root-selector", "ALLOW", map[string]string{"app": "api"}),
		*policy("team", "ns", "ALLOW", nil),
		*policy("team", "api", "ALLOW", map[string]string{"app": "api"}),
		*policy("team", "web", "ALLOW", map[string]string{"app": "web"}),
		*policy("other", "ns", "ALLOW", nil),
	}}
	ix := NewIndex(inv, "istio-system")
	w := model.Workload{Namespace: "team", Labels: map[string]string{"app": "api"}}
	got := map[string]Scope{}
	for _, a := range ix.For(w) {
		got[a.Policy.Metadata.Namespace+"/"+a.Policy.Metadata.Name] = a.Scope
	}
	want := map[string]Scope{
		"istio-system/mesh":          ScopeMesh,
		"istio-system/root-selector": ScopeWorkload,
		"team/ns":                    ScopeNamespace,
		"team/api":                   ScopeWorkload,
	}
	if len(got) != len(want) {
		t.Fatalf("For = %v", got)
	}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%s: scope %q, want %q", k, got[k], v)
		}
	}
	if ws := ix.Workloads(&inv.AuthorizationPolicies[4], []model.Workload{w}); len(ws) != 0 {
		t.Errorf("web policy applies to %v", ws)
	}
}
