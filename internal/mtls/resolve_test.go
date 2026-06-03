package mtls

import (
	"testing"

	"github.com/bhassan89/istio-mtls-verifier/internal/model"
)

func pa(ns, name, mode string, sel map[string]string, ports map[uint32]string) model.PeerAuthentication {
	var p model.PeerAuthentication
	p.Metadata = model.ObjectMeta{Name: name, Namespace: ns}
	if mode != "" {
		p.Spec.Mtls = &model.MTLS{Mode: mode}
	}
	if sel != nil {
		p.Spec.Selector = &model.WorkloadSelector{MatchLabels: sel}
	}
	if ports != nil {
		p.Spec.PortLevelMtls = map[uint32]model.MTLS{}
		for k, v := range ports {
			p.Spec.PortLevelMtls[k] = model.MTLS{Mode: v}
		}
	}
	return p
}

func wl(ns, app string) model.Workload {
	return model.Workload{Kind: "Deployment", Name: app, Namespace: ns, Labels: map[string]string{"app": app}}
}

func TestResolvePrecedence(t *testing.T) {
	app := map[string]string{"app": "api"}
	for _, tc := range []struct {
		name   string
		pas    []model.PeerAuthentication
		mode   Mode
		level  Level
		policy string
	}{
		{"nothing", nil, Permissive, LevelDefault, ""},
		{"mesh strict", []model.PeerAuthentication{pa("istio-system", "default", "STRICT", nil, nil)},
			Strict, LevelMesh, "istio-system/default"},
		{"namespace beats mesh", []model.PeerAuthentication{
			pa("istio-system", "default", "STRICT", nil, nil),
			pa("team", "default", "PERMISSIVE", nil, nil),
		}, Permissive, LevelNamespace, "team/default"},
		{"workload beats namespace", []model.PeerAuthentication{
			pa("team", "default", "PERMISSIVE", nil, nil),
			pa("team", "api", "STRICT", app, nil),
		}, Strict, LevelWorkload, "team/api"},
		{"unset workload inherits namespace", []model.PeerAuthentication{
			pa("team", "default", "DISABLE", nil, nil),
			pa("team", "api", "UNSET", app, nil),
		}, Disable, LevelNamespace, "team/default"},
		{"unset namespace inherits mesh", []model.PeerAuthentication{
			pa("istio-system", "default", "STRICT", nil, nil),
			pa("team", "default", "UNSET", nil, nil),
		}, Strict, LevelMesh, "istio-system/default"},
		{"selector in other namespace", []model.PeerAuthentication{
			pa("other", "api", "DISABLE", app, nil),
		}, Permissive, LevelDefault, ""},
		{"selector does not match", []model.PeerAuthentication{
			pa("team", "web", "DISABLE", map[string]string{"app": "web"}, nil),
		}, Permissive, LevelDefault, ""},
		{"oldest namespace policy by name", []model.PeerAuthentication{
			pa("team", "zz", "DISABLE", nil, nil),
			pa("team", "aa", "STRICT", nil, nil),
		}, Strict, LevelNamespace, "team/aa"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := NewResolver(&model.Inventory{PeerAuthentications: tc.pas}, "istio-system")
			e := r.Resolve(wl("team", "api"))
			if e.Mode != tc.mode || e.Level != tc.level || e.Policy != tc.policy {
				t.Errorf("got %s/%s/%q, want %s/%s/%q", e.Mode, e.Level, e.Policy, tc.mode, tc.level, tc.policy)
			}
		})
	}
}

func TestResolvePorts(t *testing.T) {
	inv := &model.Inventory{PeerAuthentications: []model.PeerAuthentication{
		pa("istio-system", "default", "STRICT", nil, nil),
		pa("team", "api", "", map[string]string{"app": "api"}, map[uint32]string{9090: "DISABLE", 8080: "UNSET"}),
	}}
	e := NewResolver(inv, "istio-system").Resolve(wl("team", "api"))
	if e.Mode != Strict || e.Level != LevelMesh {
		t.Errorf("mode %s from %s, want STRICT from mesh", e.Mode, e.Level)
	}
	if e.Ports[9090] != Disable || e.Ports[8080] != Strict {
		t.Errorf("ports = %v", e.Ports)
	}
	if e.Weakest() != Disable {
		t.Errorf("weakest = %s", e.Weakest())
	}
}

func TestNamespacePortLevelIgnored(t *testing.T) {
	inv := &model.Inventory{PeerAuthentications: []model.PeerAuthentication{
		pa("team", "default", "STRICT", nil, map[uint32]string{80: "DISABLE"}),
	}}
	e := NewResolver(inv, "istio-system").Resolve(wl("team", "api"))
	if len(e.Ports) != 0 || e.Weakest() != Strict {
		t.Errorf("namespace portLevelMtls should be ignored: %+v", e)
	}
}

func TestMembership(t *testing.T) {
	ns := func(name string, labels map[string]string) model.Namespace {
		return model.Namespace{Metadata: model.ObjectMeta{Name: name, Labels: labels}}
	}
	m := NewMembership(&model.Inventory{Namespaces: []model.Namespace{
		ns("injected", map[string]string{"istio-injection": "enabled"}),
		ns("rev", map[string]string{"istio.io/rev": "canary"}),
		ns("ambient", map[string]string{"istio.io/dataplane-mode": "ambient"}),
		ns("off", map[string]string{"istio-injection": "disabled"}),
		ns("plain", nil),
	}})
	for _, tc := range []struct {
		name string
		w    model.Workload
		in   bool
	}{
		{"injected ns", model.Workload{Namespace: "injected"}, true},
		{"revision ns", model.Workload{Namespace: "rev"}, true},
		{"ambient ns", model.Workload{Namespace: "ambient"}, true},
		{"ambient opt-out", model.Workload{Namespace: "ambient", Labels: map[string]string{"istio.io/dataplane-mode": "none"}}, false},
		{"disabled ns", model.Workload{Namespace: "off"}, false},
		{"plain ns", model.Workload{Namespace: "plain"}, false},
		{"plain ns, opt-in", model.Workload{Namespace: "plain", Labels: map[string]string{"sidecar.istio.io/inject": "true"}}, true},
		{"injected ns, opt-out", model.Workload{Namespace: "injected", Annotations: map[string]string{"sidecar.istio.io/inject": "false"}}, false},
		{"unknown ns", model.Workload{Namespace: "elsewhere"}, true},
		{"gateway in plain ns", model.Workload{Namespace: "plain", Labels: map[string]string{"istio": "ingressgateway"}}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got, why := m.InMesh(tc.w); got != tc.in {
				t.Errorf("InMesh = %v (%s), want %v", got, why, tc.in)
			}
		})
	}
}
