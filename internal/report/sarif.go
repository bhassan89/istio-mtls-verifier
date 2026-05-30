package report

import (
	"encoding/json"
	"fmt"
	"io"
	"path/filepath"
	"strings"

	"github.com/bhassan89/istio-mtls-verifier/internal/check"
)

// Minimal SARIF 2.1.0, enough for GitHub code scanning.

type sarifLog struct {
	Schema  string     `json:"$schema"`
	Version string     `json:"version"`
	Runs    []sarifRun `json:"runs"`
}

type sarifRun struct {
	Tool    sarifTool     `json:"tool"`
	Results []sarifResult `json:"results"`
}

type sarifTool struct {
	Driver sarifDriver `json:"driver"`
}

type sarifDriver struct {
	Name           string      `json:"name"`
	InformationURI string      `json:"informationUri"`
	Version        string      `json:"version,omitempty"`
	Rules          []sarifRule `json:"rules"`
}

type sarifRule struct {
	ID               string         `json:"id"`
	Name             string         `json:"name"`
	ShortDescription sarifText      `json:"shortDescription"`
	FullDescription  sarifText      `json:"fullDescription"`
	DefaultConfig    sarifConfig    `json:"defaultConfiguration"`
	Properties       map[string]any `json:"properties,omitempty"`
}

type sarifText struct {
	Text string `json:"text"`
}

type sarifConfig struct {
	Level string `json:"level"`
}

type sarifResult struct {
	RuleID     string          `json:"ruleId"`
	Level      string          `json:"level"`
	Message    sarifText       `json:"message"`
	Locations  []sarifLocation `json:"locations"`
	Properties map[string]any  `json:"properties,omitempty"`
}

type sarifLocation struct {
	PhysicalLocation *sarifPhysical `json:"physicalLocation,omitempty"`
	LogicalLocations []sarifLogical `json:"logicalLocations"`
}

type sarifPhysical struct {
	ArtifactLocation sarifArtifact `json:"artifactLocation"`
}

type sarifArtifact struct {
	URI string `json:"uri"`
}

type sarifLogical struct {
	FullyQualifiedName string `json:"fullyQualifiedName"`
	Kind               string `json:"kind"`
}

func level(s check.Severity) string {
	switch s {
	case check.Critical, check.High:
		return "error"
	case check.Medium:
		return "warning"
	default:
		return "note"
	}
}

// securitySeverity is what GitHub uses to bucket alerts.
func securitySeverity(s check.Severity) string {
	switch s {
	case check.Critical:
		return "9.5"
	case check.High:
		return "8.0"
	case check.Medium:
		return "5.5"
	case check.Low:
		return "3.0"
	}
	return "0.0"
}

func SARIF(w io.Writer, fs []check.Finding, version string) error {
	driver := sarifDriver{
		Name:           "mtls-verify",
		InformationURI: "https://github.com/bhassan89/istio-mtls-verifier",
		Version:        version,
	}
	for _, r := range check.Rules {
		driver.Rules = append(driver.Rules, sarifRule{
			ID:               r.ID,
			Name:             r.Title,
			ShortDescription: sarifText{r.Title},
			FullDescription:  sarifText{r.Description},
			DefaultConfig:    sarifConfig{level(r.Severity)},
			Properties: map[string]any{
				"security-severity": securitySeverity(r.Severity),
				"tags":              []string{"security", "kubernetes", "istio"},
			},
		})
	}

	results := []sarifResult{}
	for _, f := range fs {
		msg := fmt.Sprintf("%s: %s (%s)", f.Resource, f.Title, f.Detail)
		if f.Namespace != "" {
			msg = fmt.Sprintf("%s in %s: %s (%s)", f.Resource, f.Namespace, f.Title, f.Detail)
		}
		loc := f.Resource
		if f.Namespace != "" && strings.Count(loc, "/") == 1 {
			kind, name, _ := strings.Cut(loc, "/")
			loc = kind + "/" + f.Namespace + "/" + name
		}
		l := sarifLocation{LogicalLocations: []sarifLogical{{FullyQualifiedName: loc, Kind: "resource"}}}
		if f.Source != "" {
			l.PhysicalLocation = &sarifPhysical{ArtifactLocation: sarifArtifact{URI: filepath.ToSlash(f.Source)}}
		}
		results = append(results, sarifResult{
			RuleID:    f.RuleID,
			Level:     level(f.Severity),
			Message:   sarifText{msg},
			Locations: []sarifLocation{l},
			Properties: map[string]any{
				"security-severity": securitySeverity(f.Severity),
			},
		})
	}

	log := sarifLog{
		Schema:  "https://json.schemastore.org/sarif-2.1.0.json",
		Version: "2.1.0",
		Runs:    []sarifRun{{Tool: sarifTool{Driver: driver}, Results: results}},
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(log)
}
