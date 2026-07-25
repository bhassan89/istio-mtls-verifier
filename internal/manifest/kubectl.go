package manifest

import (
	"bytes"
	"context"
	"fmt"
	"os/exec"
	"strings"

	"github.com/bhassan89/istio-mtls-verifier/internal/model"
)

// LiveResources is what a live scan reads, one kubectl call each so a
// missing CRD or a forbidden list only loses that type.
var LiveResources = []string{
	"namespaces",
	"services",
	"deployments", "statefulsets", "daemonsets", "cronjobs", "pods",
	"peerauthentications.security.istio.io",
	"authorizationpolicies.security.istio.io",
	"destinationrules.networking.istio.io",
	"gateways.networking.istio.io",
}

// runKubectl is replaced in tests.
var runKubectl = func(ctx context.Context, args []string) ([]byte, error) {
	var stderr bytes.Buffer
	cmd := exec.CommandContext(ctx, "kubectl", args...)
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("%w: %s", err, strings.TrimSpace(stderr.String()))
	}
	return out, nil
}

func kubectlArgs(resource, kubeconfig, kubeContext string) []string {
	args := []string{"get", resource, "--all-namespaces", "-o", "yaml"}
	if resource == "namespaces" {
		args = []string{"get", resource, "-o", "yaml"}
	}
	if kubeconfig != "" {
		args = append(args, "--kubeconfig", kubeconfig)
	}
	if kubeContext != "" {
		args = append(args, "--context", kubeContext)
	}
	return args
}

// LoadCluster reads the live objects with kubectl. It returns warnings for
// resource types it could not list; it only fails if nothing could be read.
func LoadCluster(ctx context.Context, kubeconfig, kubeContext string) (*model.Inventory, []string, error) {
	inv := &model.Inventory{}
	var warnings []string
	ok := 0
	for _, r := range LiveResources {
		out, err := runKubectl(ctx, kubectlArgs(r, kubeconfig, kubeContext))
		if err != nil {
			warnings = append(warnings, fmt.Sprintf("kubectl get %s: %v", r, err))
			continue
		}
		if err := loadBytes(inv, "cluster:"+r, out); err != nil {
			return nil, warnings, err
		}
		ok++
	}
	if ok == 0 {
		return nil, warnings, fmt.Errorf("could not read anything from the cluster")
	}
	return inv, warnings, nil
}
