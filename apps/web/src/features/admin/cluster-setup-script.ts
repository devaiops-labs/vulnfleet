/**
 * Builds the bash script shown on the Register cluster form. It applies the same objects as
 * deploy/cluster-rbac/vulnfleet-reader.yaml (a test keeps the two in sync), in a namespace the
 * user picks, and prints the three values the form needs. Nothing is written to disk.
 */

/** The namespace the Trivy Operator is installed in: Vulnfleet does not need its own. */
export const DEFAULT_SETUP_NAMESPACE = 'trivy-system';

const NAMESPACE_PATTERN = /^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$/;

export function isValidNamespace(value: string): boolean {
  return NAMESPACE_PATTERN.test(value);
}

/** Quotes a value for bash: double quotes when it is plainly safe, single quotes otherwise. */
export function shellQuote(value: string): string {
  if (/^[A-Za-z0-9._:@/+=-]*$/.test(value)) return `"${value}"`;
  return `'${value.replaceAll("'", `'\\''`)}'`;
}

/** The objects of deploy/cluster-rbac/vulnfleet-reader.yaml. */
export const READER_MANIFEST = `apiVersion: v1
kind: ServiceAccount
metadata:
  name: vulnfleet-reader
  namespace: \${NAMESPACE}
  labels:
    app.kubernetes.io/name: vulnfleet-reader
    app.kubernetes.io/part-of: vulnfleet
automountServiceAccountToken: false
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: vulnfleet-reader
  labels:
    app.kubernetes.io/name: vulnfleet-reader
    app.kubernetes.io/part-of: vulnfleet
rules:
  - apiGroups: ['aquasecurity.github.io']
    resources:
      - vulnerabilityreports
      - clustervulnerabilityreports
      - sbomreports
      - clustersbomreports
      - exposedsecretreports
      - configauditreports
      - clusterconfigauditreports
    verbs: ['get', 'list', 'watch']
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata:
  name: vulnfleet-reader
  labels:
    app.kubernetes.io/name: vulnfleet-reader
    app.kubernetes.io/part-of: vulnfleet
roleRef:
  apiGroup: rbac.authorization.k8s.io
  kind: ClusterRole
  name: vulnfleet-reader
subjects:
  - kind: ServiceAccount
    name: vulnfleet-reader
    namespace: \${NAMESPACE}
---
apiVersion: v1
kind: Secret
metadata:
  name: vulnfleet-reader-token
  namespace: \${NAMESPACE}
  labels:
    app.kubernetes.io/name: vulnfleet-reader
    app.kubernetes.io/part-of: vulnfleet
  annotations:
    kubernetes.io/service-account.name: vulnfleet-reader
type: kubernetes.io/service-account-token`;

export function clusterSetupScript(context: string, namespace: string): string {
  return `#!/bin/sh
# Vulnfleet: read-only access for one monitored cluster.
# Paste it into a terminal, or save it as a file and run it with sh or bash (POSIX shell).
# List your contexts with: kubectl config get-contexts
CONTEXT=${shellQuote(context)}
NAMESPACE=${shellQuote(namespace)}

(
set -eu
[ -n "$CONTEXT" ] || { echo "Set CONTEXT first (kubectl config get-contexts)." >&2; exit 1; }
[ -n "$NAMESPACE" ] || { echo "Set NAMESPACE first." >&2; exit 1; }

# 1. Select the cluster
kubectl config use-context "$CONTEXT"

# 2. The Trivy Operator must already be installed: Vulnfleet only reads its reports
if ! kubectl get crd vulnerabilityreports.aquasecurity.github.io >/dev/null; then
  echo "Could not find the Trivy Operator in this cluster (see the kubectl error above)." >&2
  echo "Install it first: Trivy Operator > Installation in Vulnfleet. Nothing was changed." >&2
  exit 1
fi

# 3. Namespace: the Trivy Operator's by default (created only if it does not exist)
if ! kubectl get namespace "$NAMESPACE" >/dev/null 2>&1; then
  kubectl create namespace "$NAMESPACE"
fi
# Where this cluster was set up before, if it was
PREVIOUS=$(kubectl get clusterrolebinding vulnfleet-reader -o jsonpath='{.subjects[0].namespace}' 2>/dev/null || true)

# 4. ServiceAccount, read-only ClusterRole, binding and long-lived token Secret
#    (same objects as deploy/cluster-rbac/vulnfleet-reader.yaml)
kubectl apply -f - <<EOF
${READER_MANIFEST}
EOF

# 5. Wait until the control plane fills in the token and the CA
TOKEN=""
CA=""
tries=0
while [ "$tries" -lt 30 ]; do
  TOKEN=$(kubectl -n "$NAMESPACE" get secret vulnfleet-reader-token -o jsonpath='{.data.token}' 2>/dev/null || true)
  CA=$(kubectl -n "$NAMESPACE" get secret vulnfleet-reader-token -o jsonpath='{.data.ca\\.crt}' 2>/dev/null || true)
  if [ -n "$TOKEN" ] && [ -n "$CA" ]; then break; fi
  tries=$((tries + 1))
  sleep 1
done
if [ -z "$TOKEN" ] || [ -z "$CA" ]; then
  echo "The token Secret was not populated after 30 s." >&2
  exit 1
fi
SERVER=$(kubectl config view --minify --context "$CONTEXT" -o jsonpath='{.clusters[0].cluster.server}')

# 6. Check the permissions: yes, yes, yes, yes, yes, yes, yes, no, no
SA="system:serviceaccount:$NAMESPACE:vulnfleet-reader"
echo "list vulnerabilityreports:        $(kubectl auth can-i list vulnerabilityreports.aquasecurity.github.io -A --as="$SA" || true)"
echo "list clustervulnerabilityreports: $(kubectl auth can-i list clustervulnerabilityreports.aquasecurity.github.io --as="$SA" || true)"
echo "list sbomreports:                 $(kubectl auth can-i list sbomreports.aquasecurity.github.io -A --as="$SA" || true)"
echo "list clustersbomreports:          $(kubectl auth can-i list clustersbomreports.aquasecurity.github.io --as="$SA" || true)"
echo "list exposedsecretreports:        $(kubectl auth can-i list exposedsecretreports.aquasecurity.github.io -A --as="$SA" || true)"
echo "list configauditreports:          $(kubectl auth can-i list configauditreports.aquasecurity.github.io -A --as="$SA" || true)"
echo "list clusterconfigauditreports:   $(kubectl auth can-i list clusterconfigauditreports.aquasecurity.github.io --as="$SA" || true)"
echo "list secrets:                     $(kubectl auth can-i list secrets -A --as="$SA" || true)"
echo "list pods:                        $(kubectl auth can-i list pods -A --as="$SA" || true)"

# 7. Values for the Register cluster form
echo
echo "===== API server URL ====="
echo "$SERVER"
echo
echo "===== CA certificate (PEM) ====="
printf '%s' "$CA" | base64 -d
echo
echo "===== ServiceAccount token ====="
printf '%s' "$TOKEN" | base64 -d
echo
echo
if [ -n "$PREVIOUS" ] && [ "$PREVIOUS" != "$NAMESPACE" ]; then
  echo "NOTE: access moved from namespace $PREVIOUS to $NAMESPACE. If the cluster is already"
  echo "registered, replace its token in Vulnfleet now: the previous one can no longer read reports."
  echo
fi
echo "Paste the values into Vulnfleet, then clear the terminal: the token is a credential."
)
`;
}
