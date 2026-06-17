// Package authz works out which AuthorizationPolicies apply to a workload and
// what their rules actually allow.
package authz

import (
	"github.com/bhassan89/istio-mtls-verifier/internal/model"
	"github.com/bhassan89/istio-mtls-verifier/internal/mtls"
)

type Scope string

const (
	ScopeMesh      Scope = "mesh"
	ScopeNamespace Scope = "namespace"
	ScopeWorkload  Scope = "workload"
)

// Applied is a policy that applies to a workload, and why.
type Applied struct {
	Policy *model.AuthorizationPolicy
	Scope  Scope
}

// Action returns the policy action, ALLOW when unset.
func Action(p *model.AuthorizationPolicy) string {
	if p.Spec.Action == "" {
		return "ALLOW"
	}
	return p.Spec.Action
}

// Scoped returns where a policy applies, independent of any workload.
func Scoped(p *model.AuthorizationPolicy, root string) Scope {
	switch {
	case p.Spec.Selector != nil && len(p.Spec.Selector.MatchLabels) > 0:
		return ScopeWorkload
	case p.Metadata.Namespace == root:
		return ScopeMesh
	}
	return ScopeNamespace
}

type Index struct {
	root     string
	policies []*model.AuthorizationPolicy
}

func NewIndex(inv *model.Inventory, rootNamespace string) *Index {
	ix := &Index{root: rootNamespace}
	for i := range inv.AuthorizationPolicies {
		ix.policies = append(ix.policies, &inv.AuthorizationPolicies[i])
	}
	return ix
}

func (ix *Index) Policies() []*model.AuthorizationPolicy { return ix.policies }

// For returns every policy that applies to w. A policy in the root namespace
// without a selector applies to the whole mesh; with a selector it applies to
// matching workloads in every namespace. Elsewhere a policy only covers its
// own namespace.
func (ix *Index) For(w model.Workload) []Applied {
	var out []Applied
	for _, p := range ix.policies {
		ns := p.Metadata.Namespace
		if ns != ix.root && ns != w.Namespace {
			continue
		}
		s := Scoped(p, ix.root)
		if s == ScopeWorkload && !mtls.Matches(p.Spec.Selector, w.Labels) {
			continue
		}
		out = append(out, Applied{Policy: p, Scope: s})
	}
	return out
}

// Workloads returns the workloads p applies to.
func (ix *Index) Workloads(p *model.AuthorizationPolicy, ws []model.Workload) []model.Workload {
	var out []model.Workload
	for _, w := range ws {
		for _, a := range ix.For(w) {
			if a.Policy == p {
				out = append(out, w)
				break
			}
		}
	}
	return out
}
