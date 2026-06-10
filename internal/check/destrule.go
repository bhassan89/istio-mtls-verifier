package check

import (
	"fmt"
	"sort"
	"strings"

	"github.com/bhassan89/istio-mtls-verifier/internal/model"
)

func init() {
	register(checkDestinationRules,
		Rule{
			ID:       "DR001",
			Title:    "DestinationRule disables TLS to a meshed host",
			Severity: High,
			Description: "tls.mode DISABLE makes the client sidecar send plaintext. Against a STRICT server the " +
				"request fails; against PERMISSIVE it succeeds in plaintext and the server sees no peer identity.",
		},
		Rule{
			ID:       "DR002",
			Title:    "DestinationRule overrides ISTIO_MUTUAL to a meshed host",
			Severity: Medium,
			Description: "tls.mode SIMPLE or MUTUAL replaces Istio's automatic mTLS with TLS using certificates " +
				"from the rule. The client's mesh identity is not presented, so principal-based " +
				"AuthorizationPolicies on the server cannot match it.",
		},
	)
}

// tlsSetting is one place in a DestinationRule where tls.mode is set.
type tlsSetting struct {
	where string
	mode  string
}

func drTLSSettings(dr model.DestinationRule) []tlsSetting {
	var out []tlsSetting
	add := func(prefix string, tp *model.TrafficPolicy) {
		if tp == nil {
			return
		}
		if tp.TLS != nil && tp.TLS.Mode != "" {
			out = append(out, tlsSetting{prefix, tp.TLS.Mode})
		}
		for _, pl := range tp.PortLevelSettings {
			if pl.TLS == nil || pl.TLS.Mode == "" {
				continue
			}
			where := prefix + ".port"
			if pl.Port != nil {
				where = fmt.Sprintf("%s.port[%d]", prefix, pl.Port.Number)
			}
			out = append(out, tlsSetting{where, pl.TLS.Mode})
		}
	}
	add("trafficPolicy", dr.Spec.TrafficPolicy)
	for _, ss := range dr.Spec.Subsets {
		add("subset["+ss.Name+"]", ss.TrafficPolicy)
	}
	return out
}

func checkDestinationRules(ctx *Context) []Finding {
	var out []Finding
	for _, dr := range ctx.Inv.DestinationRules {
		var disable, override []string
		for _, s := range drTLSSettings(dr) {
			switch strings.ToUpper(s.mode) {
			case "DISABLE":
				disable = append(disable, s.where)
			case "SIMPLE", "MUTUAL":
				override = append(override, fmt.Sprintf("%s=%s", s.where, strings.ToUpper(s.mode)))
			}
		}
		if len(disable) == 0 && len(override) == 0 {
			continue
		}
		svcs := ctx.meshServices(dr.Spec.Host, dr.Metadata.Namespace)
		if len(svcs) == 0 {
			continue
		}
		names := make([]string, 0, len(svcs))
		for _, s := range svcs {
			names = append(names, s.Metadata.Namespace+"/"+s.Metadata.Name)
		}
		sort.Strings(names)
		targets := strings.Join(names, ",")
		if len(names) > 3 {
			targets = fmt.Sprintf("%s and %d more", strings.Join(names[:3], ","), len(names)-3)
		}
		mk := func(id string, sev Severity, what []string) Finding {
			f := newFinding(id, sev)
			f.Namespace = dr.Metadata.Namespace
			f.Resource = "DestinationRule/" + dr.Metadata.Name
			f.Policy = ref("DestinationRule", dr.Metadata)
			f.Detail = fmt.Sprintf("host %s (%s): %s", dr.Spec.Host, targets, strings.Join(what, ","))
			f.Source = dr.Source.File
			return f
		}
		if len(disable) > 0 {
			out = append(out, mk("DR001", High, disable))
		}
		if len(override) > 0 {
			out = append(out, mk("DR002", Medium, override))
		}
	}
	return out
}
