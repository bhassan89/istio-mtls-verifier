package check

import (
	"fmt"
	"sort"
	"strings"

	"github.com/bhassan89/istio-mtls-verifier/internal/model"
	"github.com/bhassan89/istio-mtls-verifier/internal/mtls"
)

func init() {
	register(checkWorkloads,
		Rule{
			ID:       "MTLS003",
			Title:    "workload accepts plaintext",
			Severity: Medium,
			Description: "The effective PeerAuthentication mode for the workload, after mesh, namespace and workload " +
				"policies are applied, is PERMISSIVE or DISABLE.",
		},
		Rule{
			ID:       "MTLS004",
			Title:    "port-level mTLS exception",
			Severity: Medium,
			Description: "portLevelMtls on a workload policy lowers one or more ports below the workload's mode. " +
				"Traffic to those ports can be plaintext.",
		},
		Rule{
			ID:       "MESH001",
			Title:    "workload is not in the mesh",
			Severity: Low,
			Description: "The workload has no sidecar and is not in an ambient namespace, so it neither enforces " +
				"PeerAuthentication nor AuthorizationPolicy.",
		},
	)
	register(checkIgnoredPortLevel, Rule{
		ID:       "MTLS005",
		Title:    "portLevelMtls on a policy without a selector",
		Severity: Low,
		Description: "Istio only honours portLevelMtls on PeerAuthentications with a workload selector. On a " +
			"namespace or mesh policy it is ignored, which usually means an intended exception (or restriction) " +
			"is not in effect.",
	})
}

func workloadRes(w model.Workload) string { return w.Kind + "/" + w.Name }

func checkWorkloads(ctx *Context) []Finding {
	var out []Finding
	for _, w := range ctx.Inv.Workloads {
		if ok, why := ctx.Mesh.InMesh(w); !ok {
			f := newFinding("MESH001", Low)
			f.Namespace = w.Namespace
			f.Resource = workloadRes(w)
			f.Detail = why
			f.Source = w.Source.File
			out = append(out, f)
			continue
		}
		e := ctx.MTLS.Resolve(w)
		if e.Mode == mtls.Permissive || e.Mode == mtls.Disable || e.Mode == mtls.Unset {
			m := e.Mode
			if m == mtls.Unset {
				m = mtls.Permissive
			}
			f := newFinding("MTLS003", modeSeverity(m))
			f.Namespace = w.Namespace
			f.Resource = workloadRes(w)
			f.Detail = fmt.Sprintf("effective mode %s from %s level", m, e.Level)
			if e.Policy != "" {
				f.Policy = "PeerAuthentication/" + e.Policy
			}
			f.Source = w.Source.File
			out = append(out, f)
		}
		var weak []string
		worst := mtls.Strict
		ports := make([]uint32, 0, len(e.Ports))
		for p := range e.Ports {
			ports = append(ports, p)
		}
		sort.Slice(ports, func(i, j int) bool { return ports[i] < ports[j] })
		for _, p := range ports {
			pm := e.Ports[p]
			if mtls.Weaker(pm, e.Mode) {
				weak = append(weak, fmt.Sprintf("%d=%s", p, pm))
				if mtls.Weaker(pm, worst) {
					worst = pm
				}
			}
		}
		if len(weak) > 0 {
			f := newFinding("MTLS004", modeSeverity(worst))
			f.Namespace = w.Namespace
			f.Resource = workloadRes(w)
			f.Policy = "PeerAuthentication/" + e.Policy
			f.Detail = fmt.Sprintf("workload mode %s, ports %s", e.Mode, strings.Join(weak, ","))
			f.Source = w.Source.File
			out = append(out, f)
		}
	}
	return out
}

func checkIgnoredPortLevel(ctx *Context) []Finding {
	var out []Finding
	for _, pa := range ctx.Inv.PeerAuthentications {
		if pa.Spec.Selector != nil || len(pa.Spec.PortLevelMtls) == 0 {
			continue
		}
		f := newFinding("MTLS005", Low)
		f.Namespace = pa.Metadata.Namespace
		f.Resource = ref("PeerAuthentication", pa.Metadata)
		f.Policy = f.Resource
		var ports []string
		for p, m := range pa.Spec.PortLevelMtls {
			ports = append(ports, fmt.Sprintf("%d=%s", p, m.Mode))
		}
		sort.Strings(ports)
		f.Detail = "ignored without a selector: " + strings.Join(ports, ",")
		f.Source = pa.Source.File
		out = append(out, f)
	}
	return out
}
