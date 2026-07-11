package model

type GatewayPort struct {
	Number   uint32 `json:"number"`
	Name     string `json:"name,omitempty"`
	Protocol string `json:"protocol,omitempty"`
}

type ServerTLS struct {
	HTTPSRedirect bool   `json:"httpsRedirect,omitempty"`
	Mode          string `json:"mode,omitempty"`
}

type Server struct {
	Port  GatewayPort `json:"port"`
	Hosts []string    `json:"hosts,omitempty"`
	TLS   *ServerTLS  `json:"tls,omitempty"`
}

// Gateway is the networking.istio.io Gateway, not the Kubernetes Gateway API
// resource of the same kind.
type Gateway struct {
	Metadata ObjectMeta `json:"metadata"`
	Spec     struct {
		Selector map[string]string `json:"selector,omitempty"`
		Servers  []Server          `json:"servers,omitempty"`
	} `json:"spec"`
	Source Source `json:"-"`
}
