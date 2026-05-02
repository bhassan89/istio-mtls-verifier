// Package manifest reads YAML or JSON dumps into a model.Inventory.
package manifest

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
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

// Load reads every .yaml, .yml and .json file under the given paths.
func Load(paths ...string) (*model.Inventory, error) {
	inv := &model.Inventory{}
	for _, p := range paths {
		err := filepath.WalkDir(p, func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() {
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

func add(inv *model.Inventory, js []byte, src model.Source) error {
	var tm typeMeta
	if err := json.Unmarshal(js, &tm); err != nil {
		return err
	}
	switch tm.Kind {
	case "PeerAuthentication":
		var pa model.PeerAuthentication
		if err := json.Unmarshal(js, &pa); err != nil {
			return err
		}
		pa.Source = src
		inv.PeerAuthentications = append(inv.PeerAuthentications, pa)
	case "DestinationRule":
		var dr model.DestinationRule
		if err := json.Unmarshal(js, &dr); err != nil {
			return err
		}
		dr.Source = src
		inv.DestinationRules = append(inv.DestinationRules, dr)
	case "AuthorizationPolicy":
		var ap model.AuthorizationPolicy
		if err := json.Unmarshal(js, &ap); err != nil {
			return err
		}
		ap.Source = src
		inv.AuthorizationPolicies = append(inv.AuthorizationPolicies, ap)
	}
	return nil
}
