# Trivy Operator CRDs (test fixtures)

`aquasecurity.github.io_vulnerabilityreports.yaml` and
`aquasecurity.github.io_clustervulnerabilityreports.yaml` are unmodified copies
of the CustomResourceDefinitions published by the
[Trivy Operator](https://github.com/aquasecurity/trivy-operator)
(`deploy/helm/crds`), licensed under the Apache License 2.0.

They are used only by the kind end-to-end tests (`pnpm test:kind`) to install
the report types in a disposable cluster. Fixtures applied to that cluster must
satisfy these schemas, which is why `shop-frontend` (severity `negligible`),
`legacy-minimal`, and `invalid-missing-artifact` are not applied there.
