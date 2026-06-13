package check

import "testing"

func TestDestinationRules(t *testing.T) {
	fs := run(t, fixture("destinationrules.yaml"))

	f := want(t, fs, "DR001", "DestinationRule/reviews", High)
	if f.Detail != "host reviews (catalog/reviews): subset[v1]" {
		t.Errorf("reviews detail = %q", f.Detail)
	}
	f = want(t, fs, "DR002", "DestinationRule/products-tls", Medium)
	if f.Detail != "host products.catalog.svc.cluster.local (catalog/products): trafficPolicy.port[8443]=SIMPLE" {
		t.Errorf("products detail = %q", f.Detail)
	}
	f = want(t, fs, "DR001", "DestinationRule/no-tls", High)
	if f.Namespace != "istio-system" || f.Detail != "host *.local (catalog/products,catalog/ratings,catalog/reviews): trafficPolicy" {
		t.Errorf("no-tls = %+v", f)
	}
	none(t, fs, "DR001", "DestinationRule/ratings")
	none(t, fs, "DR002", "DestinationRule/payments-api")
	none(t, fs, "DR001", "DestinationRule/mainframe-plain")
}

func TestFQDN(t *testing.T) {
	for _, tc := range []struct{ host, ns, want string }{
		{"reviews", "catalog", "reviews.catalog.svc.cluster.local"},
		{"reviews.catalog", "x", "reviews.catalog.svc.cluster.local"},
		{"reviews.catalog.svc", "x", "reviews.catalog.svc.cluster.local"},
		{"reviews.catalog.svc.cluster.local", "x", "reviews.catalog.svc.cluster.local"},
		{"api.example.com", "x", "api.example.com"},
		{"*.local", "x", "*.local"},
	} {
		if got := fqdn(tc.host, tc.ns, "cluster.local"); got != tc.want {
			t.Errorf("fqdn(%q, %q) = %q, want %q", tc.host, tc.ns, got, tc.want)
		}
	}
	if !hostMatches("*.catalog.svc.cluster.local", "reviews.catalog.svc.cluster.local") ||
		hostMatches("*.catalog.svc.cluster.local", "reviews.other.svc.cluster.local") ||
		!hostMatches("*", "anything") {
		t.Error("hostMatches")
	}
}
