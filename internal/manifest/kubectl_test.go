package manifest

import (
	"context"
	"errors"
	"strings"
	"testing"
)

func TestLoadCluster(t *testing.T) {
	old := runKubectl
	defer func() { runKubectl = old }()
	var calls []string
	runKubectl = func(_ context.Context, args []string) ([]byte, error) {
		calls = append(calls, strings.Join(args, " "))
		switch args[1] {
		case "peerauthentications.security.istio.io":
			return []byte(`apiVersion: v1
kind: List
items:
  - apiVersion: security.istio.io/v1
    kind: PeerAuthentication
    metadata:
      name: default
      namespace: istio-system
    spec:
      mtls:
        mode: STRICT
`), nil
		case "gateways.networking.istio.io":
			return nil, errors.New(`error: the server doesn't have a resource type "gateways"`)
		}
		return []byte("apiVersion: v1\nkind: List\nitems: []\n"), nil
	}
	inv, warnings, err := LoadCluster(context.Background(), "/tmp/kc", "prod")
	if err != nil {
		t.Fatal(err)
	}
	if len(inv.PeerAuthentications) != 1 || inv.PeerAuthentications[0].Source.File != "cluster:peerauthentications.security.istio.io" {
		t.Errorf("peerauthentications = %+v", inv.PeerAuthentications)
	}
	if len(warnings) != 1 || !strings.Contains(warnings[0], "gateways") {
		t.Errorf("warnings = %v", warnings)
	}
	if calls[0] != "get namespaces -o yaml --kubeconfig /tmp/kc --context prod" {
		t.Errorf("first call = %q", calls[0])
	}
	if calls[1] != "get services --all-namespaces -o yaml --kubeconfig /tmp/kc --context prod" {
		t.Errorf("second call = %q", calls[1])
	}
}

func TestLoadClusterNothing(t *testing.T) {
	old := runKubectl
	defer func() { runKubectl = old }()
	runKubectl = func(context.Context, []string) ([]byte, error) { return nil, errors.New("connection refused") }
	if _, w, err := LoadCluster(context.Background(), "", ""); err == nil || len(w) != len(LiveResources) {
		t.Errorf("err = %v, warnings = %d", err, len(w))
	}
}
