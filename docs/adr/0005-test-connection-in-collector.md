# 0005. Test connection runs in the collector

- Status: accepted
- Date: 2026-11-28

## Context

CLAUDE.md allows one exception to "only the collector talks to clusters": the admin
"test connection" action, reusing the collector's client code. Running it inside the
api process means the api needs network egress to every cluster API server.

## Decision

The api records a test request; the collector executes it with the same client and
stores the sanitized result; the UI polls for a few seconds. The api never needs egress
to clusters, and its NetworkPolicy only allows PostgreSQL and Keycloak.

## Consequences

A small table and a few seconds of latency for the admin action. CLAUDE.md was updated:
the collector is now the only component that talks to clusters, without exceptions.
