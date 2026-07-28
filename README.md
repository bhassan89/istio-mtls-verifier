# istio-mtls-verifier

Checks Istio mesh configuration for places where mutual TLS and authorization
are weaker than they look. Reads manifests or `kubectl get -o yaml` dumps, so it
runs in CI against a GitOps repo without cluster access.

## Threat model

A service mesh is usually adopted to get two things: every hop encrypted and
authenticated with workload certificates, and AuthorizationPolicies that say
which identity may call what. Both fail quietly. Nothing breaks when a
namespace is left PERMISSIVE; requests just keep working in plaintext too.

The attacker this tool has in mind already runs code somewhere in the cluster:
a compromised pod, a workload outside the mesh, or a node-level foothold. From
there:

- A workload that accepts PERMISSIVE or DISABLE mTLS can be called in plaintext,
  with no client certificate. Any port excepted with `portLevelMtls` is the same.
- Plaintext requests carry no peer identity. `principals`, `namespaces` and the
  `source.principal` / `source.namespace` conditions cannot match them, so a
  DENY rule keyed on identity simply does not apply to a plaintext caller.
- A DestinationRule with `tls.mode: DISABLE` (or SIMPLE/MUTUAL) makes the client
  side drop Istio's mTLS, often added once to "fix" a connection and forgotten.
- A workload with no ALLOW AuthorizationPolicy accepts every request. So does
  one whose ALLOW policy has an empty rule (`rules: [{}]`).
- An ingress gateway is the one place that takes traffic from outside the
  cluster. An ALLOW rule there with no source and no host restriction admits the
  internet to every host routed through it, including ones added later.

## What it checks

| ID       | Check | Severity |
|----------|-------|----------|
| MTLS001  | no mesh-wide PeerAuthentication, or it is not STRICT | medium/high |
| MTLS002  | namespace-wide PeerAuthentication is PERMISSIVE or DISABLE | medium/high |
| MTLS003  | workload's effective mode accepts plaintext | medium/high |
| MTLS004  | portLevelMtls lowers a port below the workload's mode | medium/high |
| MTLS005  | portLevelMtls on a policy without a selector (ignored by Istio) | low |
| MESH001  | workload is not in the mesh | low |
| DR001    | DestinationRule sets tls DISABLE for a meshed host | high |
| DR002    | DestinationRule sets tls SIMPLE/MUTUAL for a meshed host | medium |
| AUTHZ001 | meshed workload with no ALLOW AuthorizationPolicy (allow-all) | medium |
| AUTHZ002 | ALLOW policy with a rule that matches every request | high |
| AUTHZ003 | ALLOW rule that does not restrict the caller | low |
| AUTHZ004 | principals/namespaces rules on a workload that accepts plaintext | medium, high for DENY |
| GW001    | ingress gateway ALLOW rule from any source to any host | medium, high if also any path |
| GW002    | ingress gateway with no ALLOW policy | medium |
| GW003    | Gateway server on plain HTTP without httpsRedirect | low, medium for `*` hosts |

For the mTLS checks PERMISSIVE is medium and DISABLE is high.

Effective mode follows Istio's precedence: a workload policy (with a
selector) beats the namespace policy, which beats the mesh policy in the root
namespace; with none at all the default is PERMISSIVE. `UNSET` inherits from
the level above. `portLevelMtls` only counts on policies with a selector.

## Usage

```
go install github.com/bhassan89/istio-mtls-verifier/cmd/mtls-verify@latest

# a directory of manifests
mtls-verify scan -f deploy/

# a dump from a cluster, or stdin
kubectl get peerauthentications,authorizationpolicies,destinationrules -A -o yaml > mesh.yaml
mtls-verify scan -f mesh.yaml -f workloads/
kubectl get pa,ap -A -o yaml | mtls-verify scan -f - -f deploy/

# effective mode of every workload and which policy set it
mtls-verify modes -f deploy/
```

The checks need workloads and namespaces as well as Istio objects: mesh
membership comes from injection labels, and policy selectors are matched
against pod template labels. Feed the scan everything that is deployed
together.

`--root-namespace` sets the mesh root namespace if it is not `istio-system`.

## Example

```
$ mtls-verify scan -f testdata/shop
SEVERITY  RULE      NAMESPACE  RESOURCE              DETAIL
high      MTLS004   shop       Deployment/cart       workload mode STRICT, ports 9090=DISABLE
medium    AUTHZ001  payments   Deployment/ledger     no AuthorizationPolicy applies, all requests allowed
medium    AUTHZ001  shop       Deployment/cart       no AuthorizationPolicy applies, all requests allowed
medium    AUTHZ001  shop       Deployment/frontend   no AuthorizationPolicy applies, all requests allowed
medium    MTLS002   payments   Namespace/payments    namespace-wide mode is PERMISSIVE
medium    MTLS003   payments   Deployment/ledger     effective mode PERMISSIVE from namespace level
low       MESH001   legacy     Deployment/inventory  no injection or ambient label on namespace
```

```
$ mtls-verify modes -f testdata/shop
NAMESPACE  WORKLOAD              MESH  MODE        LEVEL      POLICY                PORTS         ALLOW/DENY
legacy     Deployment/inventory  no    -           -          -                     -             - (no injection or ambient label on namespace)
payments   Deployment/ledger     yes   PERMISSIVE  namespace  payments/default      -             0/0
shop       Deployment/cart       yes   STRICT      workload   shop/cart-metrics     9090=DISABLE  0/0
shop       Deployment/frontend   yes   STRICT      mesh       istio-system/default  -             0/0
```

`-o json` and `-o sarif` give the same findings in machine-readable form. The
SARIF output sets `security-severity`, so GitHub code scanning sorts alerts
correctly:

```yaml
- run: mtls-verify scan -f deploy/ -o sarif > mtls.sarif
- uses: github/codeql-action/upload-sarif@v3
  with:
    sarif_file: mtls.sarif
```

`--fail-on high` exits 3 if anything at or above that level is found.
`--min-severity` drops findings below a level from the output. Exit 1 is an
error reading input, 2 a usage error.

## Live cluster

Without `-f`, `scan` and `modes` run `kubectl get ... -o yaml` for namespaces,
services, workloads and the Istio resources, using the current kubeconfig
context. `--kubeconfig` and `--context` are passed through.

```
mtls-verify scan --context prod-eu -o sarif > mtls.sarif
```

Each resource type is listed separately. If one is forbidden or its CRD is
missing, the scan warns and carries on with the rest, so check stderr before
trusting a clean result.

## Design notes

- Offline first. Manifests are what gets reviewed in a pull request. Live mode
  shells out to kubectl instead of linking client-go, which keeps the binary
  small and means it works with whatever auth plugin kubectl already uses.
- Findings for mTLS are per workload, not per policy. One PERMISSIVE namespace
  with ten deployments gives one MTLS002 and ten MTLS003. That is noisier, but
  each workload is a separate thing to fix or accept.
- Namespaces missing from the input are assumed to be meshed. Dumps of a
  single namespace often leave the Namespace object out, and treating its
  workloads as unmeshed would hide every other finding for them.
- Pods and ReplicaSets with an owner reference to a controller are skipped, so
  a live dump with Deployments, ReplicaSets and Pods counts each workload once.
- Any-source ALLOW rules on ingress gateways are expected; they are only
  reported (GW001) when they also leave the host open. AUTHZ002/003 skip
  policies that only apply to gateways so the same rule is not reported twice.
- DestinationRule hosts are expanded the way Istio does (`reviews` in
  `catalog` becomes `reviews.catalog.svc.cluster.local`) and matched against
  Services in the input. Hosts that match nothing meshed, such as external APIs,
  are left alone: SIMPLE is correct there.
- Conflicting PeerAuthentications at the same level are resolved by name,
  not age. Istio uses the oldest, but dumps rarely carry creationTimestamp.

## Limitations

- Only the YAML is read. Istiod's actual config (`istioctl proxy-config`) can
  differ, for example while a revision upgrade is in progress.
- AuthorizationPolicies using `targetRef`/`targetRefs` (Gateway API and
  waypoints) are not attached to anything and are ignored. Ambient waypoints
  are not modelled; ambient namespaces are treated like sidecar ones.
- `meshConfig` is not read. A custom root namespace needs `--root-namespace`;
  a different cluster domain is not supported yet.
- AUTHZ003 cannot tell a health-check rule from a mistake. It is low for that
  reason.
- CUSTOM (ext_authz) and AUDIT policies are ignored for coverage. A workload
  protected only by an external authorizer shows up as AUTHZ001.
- Sidecar resources and `exportTo` are not considered, so a DestinationRule
  that is not visible to any client is still reported.
