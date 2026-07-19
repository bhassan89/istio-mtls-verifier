// Package manifest reads YAML or JSON dumps into a model.Inventory.
package manifest

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"sigs.k8s.io/yaml"

	"github.com/bhassan89/istio-mtls-verifier/internal/model"
)

type typeMeta struct {
	APIVersion string `json:"apiVersion"`
	Kind       string `json:"kind"`
}

// Stdin is read for the path "-". Tests replace it.
var Stdin io.Reader = os.Stdin

// Load reads every .yaml, .yml and .json file under the given paths. The
// path "-" reads one stream from Stdin.
func Load(paths ...string) (*model.Inventory, error) {
	inv := &model.Inventory{}
	for _, p := range paths {
		if p == "-" {
			b, err := io.ReadAll(Stdin)
			if err != nil {
				return nil, err
			}
			if err := loadBytes(inv, "<stdin>", b); err != nil {
				return nil, err
			}
			continue
		}
		err := filepath.WalkDir(p, func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() {
				// .git, .github and the like never hold manifests to scan.
				if path != p && strings.HasPrefix(d.Name(), ".") {
					return filepath.SkipDir
				}
				return nil
			}
			switch strings.ToLower(filepath.Ext(path)) {
			case ".yaml", ".yml", ".json":
			default:
				return nil
			}
			return loadFile(inv, path)
		})
		if err != nil {
			return nil, err
		}
	}
	return inv, nil
}

func loadFile(inv *model.Inventory, path string) error {
	b, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	return loadBytes(inv, path, b)
}

func loadBytes(inv *model.Inventory, path string, b []byte) error {
	for i, doc := range splitDocs(b) {
		js, err := yaml.YAMLToJSON(doc)
		if err != nil {
			return fmt.Errorf("%s: doc %d: %w", path, i+1, err)
		}
		if err := add(inv, js, model.Source{File: path, Doc: i + 1}); err != nil {
			return fmt.Errorf("%s: doc %d: %w", path, i+1, err)
		}
	}
	return nil
}

func splitDocs(b []byte) [][]byte {
	var docs [][]byte
	var cur bytes.Buffer
	sc := bufio.NewScanner(bytes.NewReader(b))
	sc.Buffer(make([]byte, 0, 64*1024), 16*1024*1024)
	for sc.Scan() {
		line := sc.Text()
		if strings.HasPrefix(line, "---") && strings.TrimSpace(strings.TrimPrefix(line, "---")) == "" {
			docs = append(docs, bytes.Clone(cur.Bytes()))
			cur.Reset()
			continue
		}
		cur.WriteString(line)
		cur.WriteByte('\n')
	}
	docs = append(docs, cur.Bytes())
	return docs
}

func decode[T any](js []byte, dst *[]T, src model.Source, set func(*T, model.Source)) error {
	var v T
	if err := json.Unmarshal(js, &v); err != nil {
		return err
	}
	set(&v, src)
	*dst = append(*dst, v)
	return nil
}

type podObject struct {
	Metadata model.ObjectMeta `json:"metadata"`
	Spec     model.PodSpec    `json:"spec"`
}

type controllerObject struct {
	Metadata model.ObjectMeta `json:"metadata"`
	Spec     struct {
		Template model.PodTemplate `json:"template"`
	} `json:"spec"`
}

type list struct {
	Items []json.RawMessage `json:"items"`
}

func add(inv *model.Inventory, js []byte, src model.Source) error {
	if len(bytes.TrimSpace(js)) == 0 || string(bytes.TrimSpace(js)) == "null" {
		return nil
	}
	var tm typeMeta
	if err := json.Unmarshal(js, &tm); err != nil {
		return err
	}
	// kubectl get -o yaml wraps several objects in a List; typed lists
	// (PeerAuthenticationList and so on) come from the API directly.
	if strings.HasSuffix(tm.Kind, "List") {
		var l list
		if err := json.Unmarshal(js, &l); err != nil {
			return err
		}
		for _, item := range l.Items {
			if err := add(inv, item, src); err != nil {
				return err
			}
		}
		return nil
	}
	switch tm.Kind {
	case "PeerAuthentication":
		return decode(js, &inv.PeerAuthentications, src, func(v *model.PeerAuthentication, s model.Source) {
			defaultNS(&v.Metadata)
			v.Source = s
		})
	case "DestinationRule":
		return decode(js, &inv.DestinationRules, src, func(v *model.DestinationRule, s model.Source) {
			defaultNS(&v.Metadata)
			v.Source = s
		})
	case "AuthorizationPolicy":
		return decode(js, &inv.AuthorizationPolicies, src, func(v *model.AuthorizationPolicy, s model.Source) {
			defaultNS(&v.Metadata)
			v.Source = s
		})
	case "Gateway":
		if !strings.HasPrefix(tm.APIVersion, "networking.istio.io/") {
			return nil
		}
		return decode(js, &inv.Gateways, src, func(v *model.Gateway, s model.Source) {
			defaultNS(&v.Metadata)
			v.Source = s
		})
	case "Namespace":
		return decode(js, &inv.Namespaces, src, func(v *model.Namespace, s model.Source) { v.Source = s })
	case "Service":
		return decode(js, &inv.Services, src, func(v *model.Service, s model.Source) {
			defaultNS(&v.Metadata)
			v.Source = s
		})
	case "Pod":
		var p podObject
		if err := json.Unmarshal(js, &p); err != nil {
			return err
		}
		// Pods made by a controller are covered by the controller, when the
		// controller is in the input too. Dumps from a cluster usually have
		// both; keep the pod if its owner is a kind we do not read.
		if ownedByWorkload(p.Metadata) {
			return nil
		}
		defaultNS(&p.Metadata)
		inv.Workloads = append(inv.Workloads, model.Workload{
			Kind: tm.Kind, Name: p.Metadata.Name, Namespace: p.Metadata.Namespace,
			Labels: p.Metadata.Labels, Annotations: p.Metadata.Annotations,
			Containers: p.Spec.Containers, Source: src,
		})
	case "Deployment", "StatefulSet", "DaemonSet", "ReplicaSet", "Job":
		var c controllerObject
		if err := json.Unmarshal(js, &c); err != nil {
			return err
		}
		if tm.Kind != "Deployment" && ownedByWorkload(c.Metadata) {
			return nil
		}
		addController(inv, tm.Kind, c.Metadata, c.Spec.Template, src)
	case "CronJob":
		var c cronJobObject
		if err := json.Unmarshal(js, &c); err != nil {
			return err
		}
		addController(inv, tm.Kind, c.Metadata, c.Spec.JobTemplate.Spec.Template, src)
	}
	return nil
}

type cronJobObject struct {
	Metadata model.ObjectMeta `json:"metadata"`
	Spec     struct {
		JobTemplate struct {
			Spec struct {
				Template model.PodTemplate `json:"template"`
			} `json:"spec"`
		} `json:"jobTemplate"`
	} `json:"spec"`
}

func addController(inv *model.Inventory, kind string, m model.ObjectMeta, t model.PodTemplate, src model.Source) {
	defaultNS(&m)
	inv.Workloads = append(inv.Workloads, model.Workload{
		Kind: kind, Name: m.Name, Namespace: m.Namespace,
		Labels: t.Metadata.Labels, Annotations: t.Metadata.Annotations,
		Containers: t.Spec.Containers, Source: src,
	})
}

// ownedByWorkload reports whether a controller kind we read also produced
// this object.
func ownedByWorkload(m model.ObjectMeta) bool {
	for _, o := range m.OwnerReferences {
		switch o.Kind {
		case "ReplicaSet", "StatefulSet", "DaemonSet", "Job", "Deployment", "CronJob":
			return true
		}
	}
	return false
}

func defaultNS(m *model.ObjectMeta) {
	if m.Namespace == "" {
		m.Namespace = "default"
	}
}
