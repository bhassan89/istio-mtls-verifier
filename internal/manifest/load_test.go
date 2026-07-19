package manifest

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLoadShop(t *testing.T) {
	inv, err := Load("../../testdata/shop")
	if err != nil {
		t.Fatal(err)
	}
	if got := len(inv.Namespaces); got != 4 {
		t.Errorf("namespaces = %d, want 4", got)
	}
	if got := len(inv.PeerAuthentications); got != 3 {
		t.Errorf("peerauthentications = %d, want 3", got)
	}
	if got := len(inv.Workloads); got != 4 {
		t.Errorf("workloads = %d, want 4", got)
	}
	if got := len(inv.Services); got != 4 {
		t.Errorf("services = %d, want 4", got)
	}

	var cart bool
	for _, pa := range inv.PeerAuthentications {
		if pa.Metadata.Name != "cart-metrics" {
			continue
		}
		cart = true
		if m := pa.Spec.PortLevelMtls[9090].Mode; m != "DISABLE" {
			t.Errorf("port 9090 mode = %q", m)
		}
		if pa.Source.Doc != 3 {
			t.Errorf("source doc = %d, want 3", pa.Source.Doc)
		}
	}
	if !cart {
		t.Error("cart-metrics not loaded")
	}
}

func TestDefaultNamespace(t *testing.T) {
	dir := t.TempDir()
	f := filepath.Join(dir, "pa.yaml")
	doc := "apiVersion: security.istio.io/v1\nkind: PeerAuthentication\nmetadata:\n  name: x\nspec: {}\n"
	if err := os.WriteFile(f, []byte(doc), 0o644); err != nil {
		t.Fatal(err)
	}
	inv, err := Load(f)
	if err != nil {
		t.Fatal(err)
	}
	if ns := inv.PeerAuthentications[0].Metadata.Namespace; ns != "default" {
		t.Errorf("namespace = %q", ns)
	}
}

func TestSplitDocs(t *testing.T) {
	in := "a: 1\n---\nb: 2\n--- \n\n---\nc: 3\n"
	if got := len(splitDocs([]byte(in))); got != 4 {
		t.Errorf("docs = %d, want 4", got)
	}
}

func TestList(t *testing.T) {
	dir := t.TempDir()
	f := filepath.Join(dir, "dump.yaml")
	doc := `apiVersion: v1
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
  - apiVersion: security.istio.io/v1
    kind: AuthorizationPolicyList
    items:
      - apiVersion: security.istio.io/v1
        kind: AuthorizationPolicy
        metadata:
          name: a
          namespace: x
metadata:
  resourceVersion: ""
`
	if err := os.WriteFile(f, []byte(doc), 0o644); err != nil {
		t.Fatal(err)
	}
	inv, err := Load(f)
	if err != nil {
		t.Fatal(err)
	}
	if len(inv.PeerAuthentications) != 1 || len(inv.AuthorizationPolicies) != 1 {
		t.Errorf("got %d PAs, %d APs", len(inv.PeerAuthentications), len(inv.AuthorizationPolicies))
	}
}

func TestStdin(t *testing.T) {
	old := Stdin
	defer func() { Stdin = old }()
	Stdin = strings.NewReader("apiVersion: security.istio.io/v1\nkind: PeerAuthentication\nmetadata:\n  name: x\n  namespace: team\n")
	inv, err := Load("-")
	if err != nil {
		t.Fatal(err)
	}
	if len(inv.PeerAuthentications) != 1 || inv.PeerAuthentications[0].Source.File != "<stdin>" {
		t.Errorf("got %+v", inv.PeerAuthentications)
	}
}

func TestWorkloadKinds(t *testing.T) {
	inv, err := Load("../../testdata/kinds.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, w := range inv.Workloads {
		got = append(got, w.Kind+"/"+w.Name)
	}
	want := "StatefulSet/db DaemonSet/node-agent CronJob/backup Deployment/api Pod/one-off"
	if strings.Join(got, " ") != want {
		t.Errorf("workloads = %v\nwant %s", got, want)
	}
	for _, w := range inv.Workloads {
		if w.Kind == "CronJob" && w.Labels["app"] != "backup" {
			t.Errorf("cronjob labels = %v", w.Labels)
		}
	}
}

func TestSkipDotDirs(t *testing.T) {
	dir := t.TempDir()
	pa := "apiVersion: security.istio.io/v1\nkind: PeerAuthentication\nmetadata:\n  name: x\n  namespace: team\n"
	for _, sub := range []string{".github/workflows", "deploy"} {
		if err := os.MkdirAll(filepath.Join(dir, sub), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, sub, "pa.yaml"), []byte(pa), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	inv, err := Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(inv.PeerAuthentications) != 1 {
		t.Errorf("loaded %d, want 1 (dot dir skipped)", len(inv.PeerAuthentications))
	}
}
