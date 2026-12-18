# Trivy Operator CRDs (test fixtures)

`aquasecurity.github.io_vulnerabilityreports.yaml`,
`aquasecurity.github.io_clustervulnerabilityreports.yaml`,
`aquasecurity.github.io_sbomreports.yaml`,
`aquasecurity.github.io_clustersbomreports.yaml`,
`aquasecurity.github.io_exposedsecretreports.yaml`,
`aquasecurity.github.io_configauditreports.yaml`, and
`aquasecurity.github.io_clusterconfigauditreports.yaml` are unmodified copies
of the CustomResourceDefinitions published by the
[Trivy Operator](https://github.com/aquasecurity/trivy-operator)
(`deploy/helm/crds`), licensed under the Apache License 2.0.

They are used only by the kind end-to-end tests (`pnpm test:kind`) to install
the report types in a disposable cluster. Fixtures applied to that cluster must
satisfy these schemas, which is why `shop-frontend` (severity `negligible`),
`legacy-minimal`, and `invalid-missing-artifact` are not applied there. Of the SBOM
fixtures, `sbom-payments-api`, `sbom-payments-worker`, and `sbom-cluster-node` are applied. All
exposed secret fixtures but `secret-invalid-missing-artifact` are applied, and all config audit
fixtures but `config-invalid-missing-timestamp`.
