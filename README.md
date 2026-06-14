# istio-mtls-verifier

Checks Istio mesh configuration for places where mutual TLS is weaker than it
looks. Reads manifests or `kubectl get -o yaml` dumps, so it runs in CI
against a GitOps repo without cluster access.

## What it checks

| ID      | Check | Severity |
|---------|-------|----------|
| MTLS001 | no mesh-wide PeerAuthentication, or it is not STRICT | medium/high |
| MTLS002 | namespace-wide PeerAuthentication is PERMISSIVE or DISABLE | medium/high |
| MTLS003 | workload's effective mode accepts plaintext | medium/high |
| MTLS004 | portLevelMtls lowers a port below the workload's mode | medium/high |
| MTLS005 | portLevelMtls on a policy without a selector (ignored by Istio) | low |
| MESH001 | workload is not in the mesh | low |
| DR001   | DestinationRule sets tls DISABLE for a meshed host | high |
| DR002   | DestinationRule sets tls SIMPLE/MUTUAL for a meshed host | medium |

PERMISSIVE is reported as medium and DISABLE as high.

## Usage

```
go install github.com/bhassan89/istio-mtls-verifier/cmd/mtls-verify@latest

mtls-verify scan -f deploy/
mtls-verify scan -f mesh.yaml -o sarif > mtls.sarif
mtls-verify scan -f deploy/ --fail-on high
```

`--root-namespace` sets the mesh root namespace if it is not `istio-system`.
