# Releasing

Vulnfleet follows [Semantic Versioning](https://semver.org/). A release is a version tag on
`main`; the [Release images](.github/workflows/release.yml) workflow publishes the container
images from it. Nothing is published from branches or pull requests.

## Steps

1. In a pull request, set the new version in:
   - `package.json`, `apps/api/package.json`, `apps/web/package.json`, and
     `packages/shared/package.json`;
   - `deploy/helm/vulnfleet/Chart.yaml` (`version` and `appVersion`) and
     `deploy/helm/vulnfleet/ci/full-values.yaml`;
   - the image tags in `README.md` and `deploy/helm/README.md`, the placeholder in
     `.github/ISSUE_TEMPLATE/bug_report.yml`, and the image in `scripts/helm-test.ts`.
2. Move the _Unreleased_ entries of `CHANGELOG.md` to a section for the new version, with
   upgrade notes, and add the comparison link at the bottom.
3. Merge once CI passes (including the Trivy scan of the three images).
4. Tag the merge commit and push the tag:

   ```bash
   git switch main && git pull
   git tag -a v0.3.0 -m "v0.3.0"
   git push origin v0.3.0
   ```

5. Follow the **Release images** run in Actions. Then create the GitHub release from the tag
   with the CHANGELOG section as notes.

## What the workflow does

1. Checks that the tag (without `v`) equals the version in `package.json` and the chart's
   `appVersion`.
2. Builds the three images for `linux/amd64` and scans them with Trivy (HIGH and CRITICAL
   with a fix fail the run). If any scan fails, nothing is published.
3. Builds `linux/amd64` and `linux/arm64`, pushes to `ghcr.io/<owner>/vulnfleet-api`,
   `vulnfleet-api-migrate`, and `vulnfleet-web` with the tags `0.3.0`, `0.3`, and `latest`
   (`latest` is skipped for pre-releases such as `v0.3.0-rc.1`), with an SBOM and build
   provenance, and records a GitHub attestation for each image.

It authenticates with the workflow's `GITHUB_TOKEN` (`packages: write`); no secret is needed.

## First release to GHCR

New packages in an organization start private. After the first run, open each package
(`vulnfleet-api`, `vulnfleet-api-migrate`, `vulnfleet-web`) under the organization's
**Packages**, and in **Package settings**:

- set the visibility to **Public**;
- under **Manage Actions access**, check that this repository has the **Write** role.

## If the scan fails on a tag

Fix the vulnerability in a pull request, bump the patch version, and release again. Do not
move or reuse a published tag.
