# 0025. Suppressions scoped to a cluster, namespace, image, or package

- Status: accepted
- Date: 2026-12-31

## Context

A suppression ([ADR 0015](0015-vulnerability-settings.md)) left one vulnerability out
everywhere. Accepting a risk is usually narrower: it holds for one image that never calls the
affected function, or for one internal cluster, and the same vulnerability must stay visible
everywhere else. ADR 0015 left the scope for later.

## Decision

- **Four optional fields** on `vulnerability_suppressions`: `cluster_id`, `namespace`,
  `image`, and `package_name`. Null means any. A finding is suppressed when every field that
  is set matches (AND); several suppressions of one vulnerability add up (OR). All null is
  the suppression of 0.9 and earlier: existing rows keep their meaning.
- **Image** is written as the portal shows it: `registry/repository` for every tag, or
  `registry/repository:tag` for one. A digest is refused: it changes with every build, so
  the suppression would silently stop matching. **Package** is the exact package name.
- **The scope cannot be edited.** `PATCH` changes only the expiry date and the description.
  Another scope is another decision: create it and delete the old one, both audited.
- One suppression per vulnerability and scope: a unique index with `NULLS NOT DISTINCT`
  (PostgreSQL 15+).
- **Same mechanism**: the collector matches the scope when it sets `findings.counted`, after a
  sync and when the policy fingerprint changes. The API still filters nothing by itself.
  Without scoped suppressions the fingerprint is the one of 0.9, so the upgrade recounts
  nothing.
- Deleting a cluster deletes its suppressions.

## Consequences

- A vulnerability suppressed in one place still has its page and still counts elsewhere.
- Renaming an image or moving a workload to another namespace takes it out of a scope: the
  vulnerability is counted again, which is the safe side.
- Exposed secrets and config audit are still not affected by suppressions.
