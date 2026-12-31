/**
 * The commands and values of Trivy Operator > Installation. Versions were checked together;
 * change them together (docs/RELEASING.md).
 */
export const CHART_VERSION = '0.39.0';
export const OPERATOR_VERSION = '0.37.0';
export const TRIVY_VERSION = '0.77.0';

export const VALUES_YAML = `operator:
  builtInTrivyServer: true
  scannerReportTTL: "24h"
  scanJobsConcurrentLimit: 2
  scanNodeCollectorLimit: 1

  # scanners
  vulnerabilityScannerEnabled: true
  sbomGenerationEnabled: true
  exposedSecretScannerEnabled: true
  configAuditScannerEnabled: true
  rbacAssessmentScannerEnabled: true
  infraAssessmentScannerEnabled: true
trivy:
  ignoreUnfixed: true
  image:
    tag: ${TRIVY_VERSION}
  mode: ClientServer
  resources:
    limits:
      cpu: 500m
      memory: 512Mi
    requests:
      cpu: 100m
      memory: 128Mi
  severity: HIGH,CRITICAL
`;

export const CHECK_CLUSTER = `kubectl config current-context
kubectl get storageclass`;

export const ADD_REPOSITORY = `helm repo add aqua https://aquasecurity.github.io/helm-charts/
helm repo update aqua`;

export const INSTALL = `helm install trivy-operator aqua/trivy-operator \\
  --namespace trivy-system \\
  --create-namespace \\
  --version ${CHART_VERSION} \\
  --values values.yaml`;

export const INSTALL_OCI = `helm install trivy-operator \\
  oci://ghcr.io/aquasecurity/helm-charts/trivy-operator \\
  --namespace trivy-system \\
  --create-namespace \\
  --version ${CHART_VERSION} \\
  --values values.yaml`;

export const VERIFY_PODS = `kubectl -n trivy-system rollout status deployment/trivy-operator
kubectl -n trivy-system rollout status statefulset/trivy-server
kubectl -n trivy-system get pods`;

export const VERIFY_REPORTS = `kubectl get vulnerabilityreports -A
kubectl get configauditreports -A`;

export const APPLY_VALUES = `helm upgrade trivy-operator aqua/trivy-operator \\
  --namespace trivy-system \\
  --version ${CHART_VERSION} \\
  --values values.yaml`;

export const UPGRADE = `NEW_VERSION=${CHART_VERSION}   # the chart version to move to
helm repo update aqua

# Helm does not update CRDs on upgrade: apply those of the new version first
helm show crds aqua/trivy-operator --version "$NEW_VERSION" |
  kubectl apply --server-side --force-conflicts -f -

helm upgrade trivy-operator aqua/trivy-operator \\
  --namespace trivy-system \\
  --version "$NEW_VERSION" \\
  --values values.yaml`;

export const LOGS = `kubectl -n trivy-system logs deployment/trivy-operator --tail=100
kubectl -n trivy-system logs statefulset/trivy-server --tail=100
kubectl -n trivy-system get pods,pvc
kubectl -n trivy-system get events --sort-by=.lastTimestamp`;

export const UNINSTALL = `helm uninstall trivy-operator --namespace trivy-system`;

export const DELETE_CRDS = `kubectl get crd -o name | grep '\\.aquasecurity\\.github\\.io$' | xargs kubectl delete`;
