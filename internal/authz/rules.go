package authz

import "github.com/bhassan89/istio-mtls-verifier/internal/model"

func wildcard(vs []string) bool {
	for _, v := range vs {
		switch v {
		case "*", "/*", "0.0.0.0/0", "::/0":
			return true
		}
	}
	return false
}

// openList is true for an empty match list or one containing a wildcard.
func openList(vs []string) bool { return len(vs) == 0 || wildcard(vs) }

// SourceEmpty reports whether a source sets no fields at all.
func SourceEmpty(s *model.AuthzSource) bool {
	return s == nil || (len(s.Principals) == 0 && len(s.NotPrincipals) == 0 &&
		len(s.RequestPrincipals) == 0 && len(s.NotRequestPrincipals) == 0 &&
		len(s.Namespaces) == 0 && len(s.NotNamespaces) == 0 &&
		len(s.IPBlocks) == 0 && len(s.NotIPBlocks) == 0 &&
		len(s.RemoteIPBlocks) == 0 && len(s.NotRemoteIPBlocks) == 0)
}

// SourceAny reports whether a source matches any caller: no fields, or only
// wildcards in the positive lists and nothing in the negative ones.
// principals ["*"] still requires an mTLS identity, so it is not "any".
func SourceAny(s *model.AuthzSource) bool {
	if SourceEmpty(s) {
		return true
	}
	if len(s.NotPrincipals) > 0 || len(s.NotRequestPrincipals) > 0 || len(s.NotNamespaces) > 0 ||
		len(s.NotIPBlocks) > 0 || len(s.NotRemoteIPBlocks) > 0 ||
		len(s.Principals) > 0 || len(s.Namespaces) > 0 || len(s.RequestPrincipals) > 0 {
		return false
	}
	return openList(s.IPBlocks) && openList(s.RemoteIPBlocks)
}

// OperationAny reports whether an operation matches every request.
func OperationAny(o *model.Operation) bool {
	if o == nil {
		return true
	}
	if len(o.NotHosts) > 0 || len(o.NotPorts) > 0 || len(o.NotMethods) > 0 || len(o.NotPaths) > 0 {
		return false
	}
	return openList(o.Hosts) && openList(o.Ports) && openList(o.Methods) && openList(o.Paths)
}

// AnySource reports whether the rule lets any caller through, whatever it
// says about operations.
func AnySource(r model.Rule) bool {
	if len(r.From) == 0 {
		return true
	}
	for _, f := range r.From {
		if SourceAny(f.Source) {
			return true
		}
	}
	return false
}

// AnyOperation reports whether the rule matches every operation.
func AnyOperation(r model.Rule) bool {
	if len(r.To) == 0 {
		return true
	}
	for _, t := range r.To {
		if OperationAny(t.Operation) {
			return true
		}
	}
	return false
}

// MatchesAll reports whether a rule matches every request.
func MatchesAll(r model.Rule) bool {
	return AnySource(r) && AnyOperation(r) && len(r.When) == 0
}

// AllowsAll returns the index of the first rule in an ALLOW policy that
// matches every request, or -1. An ALLOW policy with no rules matches
// nothing and is a deny-all, not an allow-all.
func AllowsAll(p *model.AuthorizationPolicy) int {
	if Action(p) != "ALLOW" {
		return -1
	}
	for i, r := range p.Spec.Rules {
		if MatchesAll(r) {
			return i
		}
	}
	return -1
}

// IdentityFields lists the fields in p that only work over mTLS, because they
// match on the peer certificate: principals, namespaces, their negations and
// the source.principal / source.namespace conditions.
func IdentityFields(p *model.AuthorizationPolicy) []string {
	seen := map[string]bool{}
	var out []string
	add := func(name string, n int) {
		if n > 0 && !seen[name] {
			seen[name] = true
			out = append(out, name)
		}
	}
	for _, r := range p.Spec.Rules {
		for _, f := range r.From {
			if f.Source == nil {
				continue
			}
			add("principals", len(f.Source.Principals))
			add("notPrincipals", len(f.Source.NotPrincipals))
			add("namespaces", len(f.Source.Namespaces))
			add("notNamespaces", len(f.Source.NotNamespaces))
		}
		for _, c := range r.When {
			switch c.Key {
			case "source.principal", "source.namespace":
				add(c.Key, 1)
			}
		}
	}
	return out
}
