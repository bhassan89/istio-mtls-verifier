// Package model holds the subset of Kubernetes and Istio fields the checks need.
// Field names follow the JSON form of the real APIs so manifests decode directly.
package model

type ObjectMeta struct {
	Name        string            `json:"name"`
	Namespace   string            `json:"namespace,omitempty"`
	Labels      map[string]string `json:"labels,omitempty"`
	Annotations map[string]string `json:"annotations,omitempty"`
	// OwnerReferences is set on objects created by a controller, such as
	// the pods of a ReplicaSet.
	OwnerReferences []OwnerReference `json:"ownerReferences,omitempty"`
}

type OwnerReference struct {
	Kind string `json:"kind"`
	Name string `json:"name"`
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

type ClientTLS struct {
	Mode string `json:"mode,omitempty"`
}

type PortSelector struct {
	Number uint32 `json:"number,omitempty"`
}

type PortTrafficPolicy struct {
	Port *PortSelector `json:"port,omitempty"`
	TLS  *ClientTLS    `json:"tls,omitempty"`
}

type TrafficPolicy struct {
	TLS               *ClientTLS          `json:"tls,omitempty"`
	PortLevelSettings []PortTrafficPolicy `json:"portLevelSettings,omitempty"`
}

type Subset struct {
	Name          string            `json:"name"`
	Labels        map[string]string `json:"labels,omitempty"`
	TrafficPolicy *TrafficPolicy    `json:"trafficPolicy,omitempty"`
}

type DestinationRule struct {
	Metadata ObjectMeta `json:"metadata"`
	Spec     struct {
		Host          string         `json:"host"`
		TrafficPolicy *TrafficPolicy `json:"trafficPolicy,omitempty"`
		Subsets       []Subset       `json:"subsets,omitempty"`
		ExportTo      []string       `json:"exportTo,omitempty"`
	} `json:"spec"`
	Source Source `json:"-"`
}

type AuthzSource struct {
	Principals           []string `json:"principals,omitempty"`
	NotPrincipals        []string `json:"notPrincipals,omitempty"`
	RequestPrincipals    []string `json:"requestPrincipals,omitempty"`
	NotRequestPrincipals []string `json:"notRequestPrincipals,omitempty"`
	Namespaces           []string `json:"namespaces,omitempty"`
	NotNamespaces        []string `json:"notNamespaces,omitempty"`
	IPBlocks             []string `json:"ipBlocks,omitempty"`
	NotIPBlocks          []string `json:"notIpBlocks,omitempty"`
	RemoteIPBlocks       []string `json:"remoteIpBlocks,omitempty"`
	NotRemoteIPBlocks    []string `json:"notRemoteIpBlocks,omitempty"`
}

type Operation struct {
	Hosts      []string `json:"hosts,omitempty"`
	NotHosts   []string `json:"notHosts,omitempty"`
	Ports      []string `json:"ports,omitempty"`
	NotPorts   []string `json:"notPorts,omitempty"`
	Methods    []string `json:"methods,omitempty"`
	NotMethods []string `json:"notMethods,omitempty"`
	Paths      []string `json:"paths,omitempty"`
	NotPaths   []string `json:"notPaths,omitempty"`
}

type Condition struct {
	Key       string   `json:"key"`
	Values    []string `json:"values,omitempty"`
	NotValues []string `json:"notValues,omitempty"`
}

type RuleFrom struct {
	Source *AuthzSource `json:"source,omitempty"`
}

type RuleTo struct {
	Operation *Operation `json:"operation,omitempty"`
}

type Rule struct {
	From []RuleFrom  `json:"from,omitempty"`
	To   []RuleTo    `json:"to,omitempty"`
	When []Condition `json:"when,omitempty"`
}

type AuthorizationPolicy struct {
	Metadata ObjectMeta `json:"metadata"`
	Spec     struct {
		Selector *WorkloadSelector `json:"selector,omitempty"`
		Action   string            `json:"action,omitempty"`
		Rules    []Rule            `json:"rules,omitempty"`
	} `json:"spec"`
	Source Source `json:"-"`
}

type Inventory struct {
	PeerAuthentications   []PeerAuthentication
	DestinationRules      []DestinationRule
	AuthorizationPolicies []AuthorizationPolicy
	Gateways              []Gateway
	Namespaces            []Namespace
	Services              []Service
	Workloads             []Workload
}
