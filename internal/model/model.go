// Package model holds the subset of Kubernetes and Istio fields the checks need.
// Field names follow the JSON form of the real APIs so manifests decode directly.
package model

type ObjectMeta struct {
	Name        string            `json:"name"`
	Namespace   string            `json:"namespace,omitempty"`
	Labels      map[string]string `json:"labels,omitempty"`
	Annotations map[string]string `json:"annotations,omitempty"`
}

// Source records where an object was read from.
type Source struct {
	File string `json:"file,omitempty"`
	Doc  int    `json:"doc,omitempty"`
}

type WorkloadSelector struct {
	MatchLabels map[string]string `json:"matchLabels,omitempty"`
}

type MTLS struct {
	Mode string `json:"mode,omitempty"`
}

type PeerAuthentication struct {
	Metadata ObjectMeta `json:"metadata"`
	Spec     struct {
		Selector      *WorkloadSelector `json:"selector,omitempty"`
		Mtls          *MTLS             `json:"mtls,omitempty"`
		PortLevelMtls map[uint32]MTLS   `json:"portLevelMtls,omitempty"`
	} `json:"spec"`
	Source Source `json:"-"`
}

type Inventory struct {
	PeerAuthentications []PeerAuthentication
}
