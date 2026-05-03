package model

import (
	"encoding/json"
	"strconv"
)

type Namespace struct {
	Metadata ObjectMeta `json:"metadata"`
	Source   Source     `json:"-"`
}

// IntOrString mirrors the Kubernetes type of the same name.
type IntOrString struct {
	Int int
	Str string
}

func (v *IntOrString) UnmarshalJSON(b []byte) error {
	if len(b) > 0 && b[0] == '"' {
		return json.Unmarshal(b, &v.Str)
	}
	return json.Unmarshal(b, &v.Int)
}

func (v IntOrString) MarshalJSON() ([]byte, error) {
	if v.Str != "" {
		return json.Marshal(v.Str)
	}
	return json.Marshal(v.Int)
}

func (v IntOrString) String() string {
	if v.Str != "" {
		return v.Str
	}
	return strconv.Itoa(v.Int)
}

type ServicePort struct {
	Name       string      `json:"name,omitempty"`
	Protocol   string      `json:"protocol,omitempty"`
	Port       int         `json:"port"`
	TargetPort IntOrString `json:"targetPort,omitempty"`
}

type Service struct {
	Metadata ObjectMeta `json:"metadata"`
	Spec     struct {
		Type     string            `json:"type,omitempty"`
		Selector map[string]string `json:"selector,omitempty"`
		Ports    []ServicePort     `json:"ports,omitempty"`
	} `json:"spec"`
	Source Source `json:"-"`
}

type ContainerPort struct {
	Name          string `json:"name,omitempty"`
	ContainerPort int    `json:"containerPort"`
}

type Container struct {
	Name  string          `json:"name"`
	Ports []ContainerPort `json:"ports,omitempty"`
}

type PodSpec struct {
	Containers []Container `json:"containers"`
}

type PodTemplate struct {
	Metadata ObjectMeta `json:"metadata"`
	Spec     PodSpec    `json:"spec"`
}

// Workload is a pod or a pod controller, flattened to what the checks use.
type Workload struct {
	Kind        string
	Name        string
	Namespace   string
	Labels      map[string]string
	Annotations map[string]string
	Containers  []Container
	Source      Source
}

func (w Workload) ID() string { return w.Namespace + "/" + w.Kind + "/" + w.Name }
