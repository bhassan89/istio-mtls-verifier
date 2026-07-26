package report

import (
	"fmt"
	"io"
	"sort"
	"strings"
	"text/tabwriter"

	"github.com/bhassan89/istio-mtls-verifier/internal/authz"
	"github.com/bhassan89/istio-mtls-verifier/internal/check"
	"github.com/bhassan89/istio-mtls-verifier/internal/model"
)

// Modes prints one line per workload: whether it is meshed, its effective
// mTLS mode, the level and policy that set it, port exceptions and how many
// ALLOW / DENY policies apply.
func Modes(w io.Writer, ctx *check.Context) error {
	ws := append([]model.Workload(nil), ctx.Inv.Workloads...)
	sort.Slice(ws, func(i, j int) bool { return ws[i].ID() < ws[j].ID() })
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "NAMESPACE\tWORKLOAD\tMESH\tMODE\tLEVEL\tPOLICY\tPORTS\tALLOW/DENY")
	for _, wl := range ws {
		in, why := ctx.Mesh.InMesh(wl)
		if !in {
			fmt.Fprintf(tw, "%s\t%s/%s\tno\t-\t-\t-\t-\t- (%s)\n", wl.Namespace, wl.Kind, wl.Name, why)
			continue
		}
		e := ctx.MTLS.Resolve(wl)
		var ports []string
		for p, m := range e.Ports {
			ports = append(ports, fmt.Sprintf("%d=%s", p, m))
		}
		sort.Strings(ports)
		allow, deny := 0, 0
		for _, a := range ctx.Authz.For(wl) {
			switch authz.Action(a.Policy) {
			case "ALLOW":
				allow++
			case "DENY":
				deny++
			}
		}
		fmt.Fprintf(tw, "%s\t%s/%s\tyes\t%s\t%s\t%s\t%s\t%d/%d\n", wl.Namespace, wl.Kind, wl.Name,
			e.Mode, e.Level, orDash(e.Policy), orDash(strings.Join(ports, ",")), allow, deny)
	}
	return tw.Flush()
}
