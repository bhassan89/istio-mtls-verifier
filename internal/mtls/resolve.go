// Package mtls works out the effective PeerAuthentication mode for each workload.
//
// Istio picks the most specific policy: a workload policy (with a selector)
// beats a namespace policy, which beats the mesh policy in the root namespace.
// With no policy at all the mesh default is PERMISSIVE.
package mtls

import (
	"sort"

	"github.com/bhassan89/istio-mtls-verifier/internal/model"
)

type Mode string

const (
	Unset      Mode = "UNSET"
	Disable    Mode = "DISABLE"
	Permissive Mode = "PERMISSIVE"
	Strict     Mode = "STRICT"
)

type Level string

const (
	LevelDefault   Level = "default"
	LevelMesh      Level = "mesh"
	LevelNamespace Level = "namespace"
	LevelWorkload  Level = "workload"
)

type Effective struct {
	Workload model.Workload
	Mode     Mode
	Level    Level
	// Policy is namespace/name of the PeerAuthentication that decided Mode.
	Policy string
	// Ports holds port-level modes from the workload policy, already
	// resolved (UNSET on a port inherits Mode).
	Ports map[uint32]Mode
}

// Weakest returns the least strict mode the workload accepts on any port.
func (e Effective) Weakest() Mode {
	m := e.Mode
	for _, pm := range e.Ports {
		if rank(pm) < rank(m) {
			m = pm
		}
	}
	return m
}

// Weaker reports whether a accepts plaintext where b would not.
func Weaker(a, b Mode) bool { return rank(a) < rank(b) }

func rank(m Mode) int {
	switch m {
	case Strict:
		return 2
	case Permissive:
		return 1
	}
	return 0
}

type Resolver struct {
	root     string
	mesh     *model.PeerAuthentication
	byNS     map[string]*model.PeerAuthentication
	selected map[string][]*model.PeerAuthentication
}

func NewResolver(inv *model.Inventory, rootNamespace string) *Resolver {
	r := &Resolver{
		root:     rootNamespace,
		byNS:     map[string]*model.PeerAuthentication{},
		selected: map[string][]*model.PeerAuthentication{},
	}
	pas := make([]*model.PeerAuthentication, len(inv.PeerAuthentications))
	for i := range inv.PeerAuthentications {
		pas[i] = &inv.PeerAuthentications[i]
	}
	// Istio uses the oldest policy on conflict. Dumps rarely carry
	// creationTimestamp, so fall back to name order to stay deterministic.
	sort.SliceStable(pas, func(i, j int) bool { return pas[i].Metadata.Name < pas[j].Metadata.Name })

	for _, pa := range pas {
		ns := pa.Metadata.Namespace
		if pa.Spec.Selector != nil {
			r.selected[ns] = append(r.selected[ns], pa)
			continue
		}
		if ns == rootNamespace && r.mesh == nil {
			r.mesh = pa
		}
		if _, ok := r.byNS[ns]; !ok {
			r.byNS[ns] = pa
		}
	}
	return r
}

func (r *Resolver) Mesh() *model.PeerAuthentication { return r.mesh }

func (r *Resolver) Namespace(ns string) *model.PeerAuthentication { return r.byNS[ns] }

// WorkloadPolicy returns the selector-based policy that applies to w, if any.
func (r *Resolver) WorkloadPolicy(w model.Workload) *model.PeerAuthentication {
	for _, pa := range r.selected[w.Namespace] {
		if Matches(pa.Spec.Selector, w.Labels) {
			return pa
		}
	}
	return nil
}

func (r *Resolver) Resolve(w model.Workload) Effective {
	e := Effective{Workload: w, Mode: Permissive, Level: LevelDefault}
	apply := func(pa *model.PeerAuthentication, lvl Level) {
		// UNSET (or no mode) inherits from the parent level.
		if pa == nil || pa.Spec.Mtls == nil || pa.Spec.Mtls.Mode == "" || Mode(pa.Spec.Mtls.Mode) == Unset {
			return
		}
		e.Mode = Mode(pa.Spec.Mtls.Mode)
		e.Level = lvl
		e.Policy = pa.Metadata.Namespace + "/" + pa.Metadata.Name
	}
	apply(r.mesh, LevelMesh)
	if w.Namespace != r.root {
		apply(r.byNS[w.Namespace], LevelNamespace)
	}
	wp := r.WorkloadPolicy(w)
	apply(wp, LevelWorkload)
	// portLevelMtls is only honoured on policies with a selector.
	if wp != nil && len(wp.Spec.PortLevelMtls) > 0 {
		e.Ports = map[uint32]Mode{}
		for port, m := range wp.Spec.PortLevelMtls {
			pm := Mode(m.Mode)
			if pm == "" || pm == Unset {
				pm = e.Mode
			}
			e.Ports[port] = pm
		}
	}
	return e
}

func (r *Resolver) ResolveAll(ws []model.Workload) []Effective {
	out := make([]Effective, 0, len(ws))
	for _, w := range ws {
		out = append(out, r.Resolve(w))
	}
	return out
}

// Matches reports whether labels satisfy the selector.
func Matches(sel *model.WorkloadSelector, labels map[string]string) bool {
	if sel == nil {
		return true
	}
	for k, v := range sel.MatchLabels {
		if labels[k] != v {
			return false
		}
	}
	return true
}
