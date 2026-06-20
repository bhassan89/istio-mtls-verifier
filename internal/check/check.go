// Package check turns an inventory of mesh objects into findings.
package check

import (
	"sort"

	"github.com/bhassan89/istio-mtls-verifier/internal/authz"
	"github.com/bhassan89/istio-mtls-verifier/internal/model"
	"github.com/bhassan89/istio-mtls-verifier/internal/mtls"
)

// Rule describes one check. Severity is the default; a finding may be
// raised or lowered from it depending on what was found.
type Rule struct {
	ID          string
	Title       string
	Severity    Severity
	Description string
}

type Finding struct {
	RuleID    string   `json:"rule"`
	Title     string   `json:"title"`
	Severity  Severity `json:"severity"`
	Namespace string   `json:"namespace,omitempty"`
	// Resource is Kind/name of the object the finding is about.
	Resource string `json:"resource"`
	// Policy is Kind/namespace/name of the policy that caused it, if any.
	Policy string `json:"policy,omitempty"`
	Detail string `json:"detail"`
	Source string `json:"source,omitempty"`
}

// Context is what every check gets.
type Context struct {
	Inv   *model.Inventory
	Root  string
	MTLS  *mtls.Resolver
	Mesh  *mtls.Membership
	Authz *authz.Index
	// Domain is the cluster DNS suffix used to expand short host names.
	Domain string
}

func NewContext(inv *model.Inventory, rootNamespace string) *Context {
	return &Context{
		Inv:   inv,
		Root:  rootNamespace,
		MTLS:  mtls.NewResolver(inv, rootNamespace),
		Mesh:  mtls.NewMembership(inv),
		Authz: authz.NewIndex(inv, rootNamespace),

		Domain: "cluster.local",
	}
}

type checker func(*Context) []Finding

var (
	Rules    []Rule
	checkers []checker
)

func register(c checker, rules ...Rule) {
	checkers = append(checkers, c)
	Rules = append(Rules, rules...)
	sort.Slice(Rules, func(i, j int) bool { return Rules[i].ID < Rules[j].ID })
}

func ruleByID(id string) Rule {
	for _, r := range Rules {
		if r.ID == id {
			return r
		}
	}
	return Rule{ID: id, Title: id}
}

func newFinding(id string, sev Severity) Finding {
	r := ruleByID(id)
	return Finding{RuleID: id, Title: r.Title, Severity: sev}
}

// Run applies every check and returns findings sorted by severity,
// then rule, namespace and resource.
func Run(ctx *Context) []Finding {
	var out []Finding
	for _, c := range checkers {
		out = append(out, c(ctx)...)
	}
	sort.SliceStable(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if a.Severity != b.Severity {
			return a.Severity > b.Severity
		}
		if a.RuleID != b.RuleID {
			return a.RuleID < b.RuleID
		}
		if a.Namespace != b.Namespace {
			return a.Namespace < b.Namespace
		}
		return a.Resource < b.Resource
	})
	return out
}

func ref(kind string, m model.ObjectMeta) string {
	return kind + "/" + m.Namespace + "/" + m.Name
}
