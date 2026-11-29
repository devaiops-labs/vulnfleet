# 0011. Groups and grants managed in the portal

- Status: accepted
- Date: 2026-11-29

## Context

Users who are not platform admins must see only the clusters and namespaces they are
responsible for. Users come from two sources (local accounts and single sign-on,
[ADR 0010](0010-authentication.md)), so access cannot depend on identity provider groups
alone. The scope filter itself already exists ([ADR 0009](0009-access-scope.md)).

## Decision

- **Model.** `groups` N:N `users` through `group_members`; `groups` 1:N `grants`. A grant
  is a cluster plus an optional namespace: `null` means the whole cluster, including its
  cluster-scoped reports. The namespace is free text validated as a DNS label, so a grant
  can exist before the namespace has a report; it can never be `''`, which is how
  cluster-scoped reports are stored. `(group, cluster, namespace)` is unique with
  `NULLS NOT DISTINCT`; group names are unique case-insensitively.
- **Effective access** is the union of the grants of all the user's groups, read from the
  database on every request (`GrantsRepository`, one indexed query). No cache: removing a
  member, a grant, or a group takes effect at the next request. A whole-cluster grant
  absorbs namespace grants of the same cluster.
- **Deletes cascade from the owner:** deleting a cluster deletes its grants, deleting a
  group deletes its memberships and grants, deleting a user (not offered yet) would delete
  their memberships. Audit records are never deleted by these cascades.
- **Administration** is for platform admins only: `/api/v1/admin/groups` (CRUD, members,
  grants), `/api/v1/admin/users/{id}/access` (groups and effective grants of a user), and
  `/api/v1/admin/audit-events` (newest first, filtered by action or prefix, actor, target,
  time). The web app has Clusters, Groups, Users and Audit screens.
- **Audit:** `group.created`, `group.updated`, `group.deleted`, `group.member_added`,
  `group.member_removed`, `grant.created`, `grant.deleted`, with names and ids in the
  details so the record stays readable after the group or cluster is gone.
- **No mapping from identity provider groups yet.** Keycloak group claims could feed
  memberships later; that needs a decision on precedence and removal, so it is left out.

## Consequences

- Platform admins see everything regardless of groups; groups matter for everyone else.
- The integration test `groups-api.integration.test.ts` checks the scope with real
  sessions and real grants: no group sees nothing, a namespace grant hides other
  namespaces and cluster-scoped reports, the union of groups, and immediate revocation.
