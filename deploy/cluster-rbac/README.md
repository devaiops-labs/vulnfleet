# Cluster RBAC

The [Trivy Operator](https://aquasecurity.github.io/trivy-operator/) must already be installed
in the cluster (the portal has a guide: **Trivy Operator > Installation**). Then apply
[`vulnfleet-reader.yaml`](vulnfleet-reader.yaml) to **each monitored cluster**. It
creates, in the operator's namespace:

| Resource           | Name                                  | Purpose                                          |
| ------------------ | ------------------------------------- | ------------------------------------------------ |
| ServiceAccount     | `trivy-system/vulnfleet-reader`       | Identity used by the Vulnfleet collector         |
| ClusterRole        | `vulnfleet-reader`                    | `get`, `list`, `watch` on the report CRDs only   |
| ClusterRoleBinding | `vulnfleet-reader`                    | Binds the role to the ServiceAccount             |
| Secret             | `trivy-system/vulnfleet-reader-token` | Long-lived `kubernetes.io/service-account-token` |

The role covers `vulnerabilityreports`, `clustervulnerabilityreports`, `sbomreports`,
`clustersbomreports`, `exposedsecretreports`, `configauditreports`, and
`clusterconfigauditreports` in the `aquasecurity.github.io` group. It
grants no access to Kubernetes Secrets, Pods, or any other resource. (`exposedsecretreports`
are Trivy reports about secrets found in container images, already masked by Trivy; they are
not Kubernetes Secrets.)

**Upgrading to 0.10.0:** clusters already registered need nothing; the permissions did not
change. Up to 0.9.0 these objects lived in a `vulnfleet-system` namespace of their own. The
ClusterRoleBinding can point to only one of them, so applying this file there moves the access
to `trivy-system` and the token in use stops working. Either keep the old namespace:

```bash
sed 's/trivy-system/vulnfleet-system/' deploy/cluster-rbac/vulnfleet-reader.yaml | kubectl apply -f -
```

or apply the file as it is, replace the token of the cluster in Vulnfleet (step 3), and then
delete the old namespace with `kubectl delete namespace vulnfleet-system`.

**Upgrading from before 0.9.0:** apply the manifest again in clusters registered earlier
(the token Secret is kept; use `vulnfleet-system` as above). Without the
`configauditreports` permission the portal shows "config audit unavailable" for that cluster,
without `exposedsecretreports` (added in 0.8.0) "exposed secrets unavailable", and without the
SBOM permissions (added in 0.7.0) "SBOM unavailable"; vulnerabilities are collected as before.

> **Shortcut:** the Register cluster form in Vulnfleet (**System > Clusters**) has a
> **Show setup commands** button. It generates one POSIX shell script (sh, bash, or zsh) for your kube context and
> namespace that runs steps 1 to 3 below (after checking that the Trivy Operator is installed) and
> prints the three values without writing files. It applies the same objects as
> `vulnfleet-reader.yaml`, so the rest of this page (rotation, removal) applies unchanged,
> with your namespace in place of `trivy-system`.

> Run these commands with a kubeconfig context that points to the cluster you are
> onboarding. Double-check `kubectl config current-context` first.

## 1. Apply

```bash
kubectl apply -f deploy/cluster-rbac/vulnfleet-reader.yaml
```

## 2. Verify the permissions

```bash
SA=system:serviceaccount:trivy-system:vulnfleet-reader
kubectl auth can-i list vulnerabilityreports.aquasecurity.github.io -A --as=$SA        # yes
kubectl auth can-i list clustervulnerabilityreports.aquasecurity.github.io --as=$SA    # yes
kubectl auth can-i list sbomreports.aquasecurity.github.io -A --as=$SA                 # yes
kubectl auth can-i list clustersbomreports.aquasecurity.github.io --as=$SA             # yes
kubectl auth can-i list exposedsecretreports.aquasecurity.github.io -A --as=$SA        # yes
kubectl auth can-i list configauditreports.aquasecurity.github.io -A --as=$SA          # yes
kubectl auth can-i list clusterconfigauditreports.aquasecurity.github.io --as=$SA      # yes
kubectl auth can-i list secrets -A --as=$SA                                           # no
kubectl auth can-i list pods -A --as=$SA                                              # no
```

## 3. Extract the values for registration

```bash
# API server URL as seen from the Vulnfleet collector (must be reachable over HTTPS)
kubectl config view --minify -o jsonpath='{.clusters[0].cluster.server}'; echo

# CA certificate (PEM)
kubectl -n trivy-system get secret vulnfleet-reader-token \
  -o jsonpath='{.data.ca\.crt}' | base64 -d > cluster-ca.pem

# ServiceAccount token
kubectl -n trivy-system get secret vulnfleet-reader-token \
  -o jsonpath='{.data.token}' | base64 -d > cluster-token.txt
```

### Amazon EKS

On EKS the ServiceAccount token works as on any cluster: Vulnfleet needs no IAM credentials
and no `aws-auth` or access entry. You can take the endpoint and CA from EKS instead:

```bash
aws eks describe-cluster --name <cluster> --query 'cluster.endpoint' --output text
aws eks describe-cluster --name <cluster> \
  --query 'cluster.certificateAuthority.data' --output text | base64 -d > cluster-ca.pem
```

With a private endpoint, run the collector in a network that can reach it and allow HTTPS
from the collector in the cluster security group.

Register the cluster in Vulnfleet (System > Clusters, or `POST /api/v1/admin/clusters`)
with the URL, the content of `cluster-ca.pem`, and the token. Then **delete the local files**:

```bash
shred -u cluster-token.txt 2>/dev/null || rm -f cluster-token.txt
rm -f cluster-ca.pem
```

The token is write-only in Vulnfleet: it is encrypted at rest and never returned by the API.

## 4. Rotate the token

Rotation replaces the token without downtime longer than one sync interval:

```bash
kubectl -n trivy-system delete secret vulnfleet-reader-token
kubectl apply -f deploy/cluster-rbac/vulnfleet-reader.yaml   # re-creates the Secret
kubectl -n trivy-system get secret vulnfleet-reader-token \
  -o jsonpath='{.data.token}' | base64 -d > cluster-token.txt
```

Deleting the Secret invalidates the old token immediately. Upload the new one with
`PUT /api/v1/admin/clusters/{id}/token` (or the admin screen), then delete the local file.
Until the new token is uploaded, syncs fail with `401 Unauthorized` and **no data is deleted**:
the portal keeps showing the last successful data, marked as stale.

Rotate at least yearly, and immediately if the token may have leaked.

## 5. Remove

```bash
kubectl delete -f deploy/cluster-rbac/vulnfleet-reader.yaml
```

This removes only the objects of the table above. The namespace and the Trivy Operator stay.
