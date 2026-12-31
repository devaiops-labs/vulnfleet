# syntax=docker/dockerfile:1
# Backend image: runs the HTTP API (default), the collector, or migrations,
# selected by the command:
#   api:        node dist/main.js
#   collector:  node dist/collector.js
# Migrations use a separate build target (`--target migrate`) because the
# Prisma CLI is large and is not needed by the api or the collector.
# Build from the repository root: docker build -f apps/api/Dockerfile .

ARG NODE_IMAGE=node:26.15.1-alpine3.24@sha256:dd6f241b9c59c6b93629e3b597f4581a834bce342b9834a68cd6cb264abe113f
ARG PNPM_VERSION=12.31.0

# pnpm, pinned, on top of the Node.js image. Corepack is not bundled with Node 25+.
# Behind a TLS-inspecting corporate proxy, pass its CA bundle as an optional
# build secret: --secret id=ca_bundle,src=/path/to/ca.pem (never baked in).
FROM ${NODE_IMAGE} AS base
ARG PNPM_VERSION
# The install is frozen to the lockfile. Without verify_deps_before_run=false, pnpm may run
# another install (needing the network) when a cached layer is older than the sources.
ENV PNPM_HOME=/pnpm \
    PATH=/pnpm:$PATH \
    CI=true \
    pnpm_config_verify_deps_before_run=false \
    NODE_EXTRA_CA_CERTS=/run/secrets/ca_bundle
RUN --mount=type=secret,id=ca_bundle,required=false \
    npm install --global "pnpm@${PNPM_VERSION}" && npm cache clean --force
WORKDIR /repo

# Same as base, but always on the build host's own platform (no emulation).
FROM --platform=$BUILDPLATFORM ${NODE_IMAGE} AS base-native
ARG PNPM_VERSION
ENV PNPM_HOME=/pnpm \
    PATH=/pnpm:$PATH \
    CI=true \
    pnpm_config_verify_deps_before_run=false \
    NODE_EXTRA_CA_CERTS=/run/secrets/ca_bundle
RUN --mount=type=secret,id=ca_bundle,required=false \
    npm install --global "pnpm@${PNPM_VERSION}" && npm cache clean --force
WORKDIR /repo

# Compiles the code (prisma generate + tsc) natively on the build host. The output is
# plain JavaScript, identical for every target platform. Under QEMU emulation (arm64
# images built on amd64 runners), the Prisma CLI's WebAssembly schema engine returns
# corrupted JSON and `prisma generate` fails with "[Context: getDmmf]".
FROM base-native AS compile
COPY pnpm-lock.yaml pnpm-workspace.yaml package.json ./
COPY packages/shared/package.json packages/shared/
COPY apps/api/package.json apps/api/
RUN --mount=type=secret,id=ca_bundle,required=false \
    --mount=type=cache,id=pnpm-store,target=/pnpm/store \
    --mount=type=cache,id=pnpm-cache,target=/root/.cache/pnpm \
    pnpm install --frozen-lockfile --filter "@vulnfleet/api..."
COPY tsconfig.base.json ./
COPY packages/shared packages/shared
COPY apps/api apps/api
RUN pnpm --filter "@vulnfleet/api..." build

# Download dependencies using only the lockfile, so this layer is reused
# until pnpm-lock.yaml changes.
FROM base AS fetch
COPY pnpm-lock.yaml pnpm-workspace.yaml ./
RUN --mount=type=secret,id=ca_bundle,required=false \
    --mount=type=cache,id=pnpm-store,target=/pnpm/store \
    --mount=type=cache,id=pnpm-cache,target=/root/.cache/pnpm \
    pnpm fetch

# Installs the dependencies for the target platform (native modules, Prisma engines)
# and assembles the bundles with the code compiled above.
FROM fetch AS build
COPY package.json ./
COPY packages/shared/package.json packages/shared/
COPY apps/api/package.json apps/api/
RUN --mount=type=secret,id=ca_bundle,required=false \
    --mount=type=cache,id=pnpm-store,target=/pnpm/store \
    --mount=type=cache,id=pnpm-cache,target=/root/.cache/pnpm \
    pnpm install --prefer-offline --frozen-lockfile --filter "@vulnfleet/api..."
COPY packages/shared packages/shared
COPY apps/api apps/api
COPY --from=compile /repo/packages/shared/dist packages/shared/dist
COPY --from=compile /repo/apps/api/dist apps/api/dist
# Production-only node_modules plus the built output.
RUN --mount=type=secret,id=ca_bundle,required=false \
    --mount=type=cache,id=pnpm-store,target=/pnpm/store \
    --mount=type=cache,id=pnpm-cache,target=/root/.cache/pnpm \
    pnpm --filter @vulnfleet/api deploy --prod --legacy /out \
 && cp -R apps/api/dist /out/dist
# Migration bundle: includes the Prisma CLI (a devDependency).
RUN --mount=type=secret,id=ca_bundle,required=false \
    --mount=type=cache,id=pnpm-store,target=/pnpm/store \
    --mount=type=cache,id=pnpm-cache,target=/root/.cache/pnpm \
    pnpm --filter @vulnfleet/api deploy --legacy /migrate

FROM ${NODE_IMAGE} AS runtime-base
# The Node.js base image lags behind Alpine security fixes (openssl, busybox, ... at the
# time of writing): apply them at build time. ALPINE_UPGRADE=false skips this step for
# builds without access to the Alpine package mirrors; such images fail the Trivy scan.
ARG ALPINE_UPGRADE=true
# npm, npx, and yarn are not needed at runtime: removed to shrink the attack surface.
RUN --mount=type=secret,id=ca_bundle,required=false \
    if [ "$ALPINE_UPGRADE" = true ]; then \
      if [ -f /run/secrets/ca_bundle ]; then export SSL_CERT_FILE=/run/secrets/ca_bundle; fi; \
      apk upgrade --no-cache; \
    fi \
 && rm -rf /usr/local/lib/node_modules /usr/local/bin/npm /usr/local/bin/npx \
           /usr/local/bin/corepack /opt/yarn* /usr/local/bin/yarn /usr/local/bin/yarnpkg
ENV NODE_ENV=production
WORKDIR /app
LABEL org.opencontainers.image.source="https://github.com/devaiops-labs/vulnfleet" \
      org.opencontainers.image.licenses="Apache-2.0" \
      org.opencontainers.image.vendor="DevAIOps Labs"

# Job image: applies pending migrations and exits.
FROM runtime-base AS migrate
LABEL org.opencontainers.image.title="vulnfleet-api-migrate" \
      org.opencontainers.image.description="Vulnfleet database migrations"
COPY --from=build --chown=0:0 /migrate ./
USER 10001:10001
CMD ["node", "node_modules/prisma/build/index.js", "migrate", "deploy"]

# Default target: api (default command) or collector (node dist/collector.js).
FROM runtime-base AS runtime
LABEL org.opencontainers.image.title="vulnfleet-api" \
      org.opencontainers.image.description="Vulnfleet api and collector"
COPY --from=build --chown=0:0 /out ./
USER 10001:10001
EXPOSE 3000 3001
# Node runs as PID 1 and handles SIGTERM/SIGINT through NestJS shutdown hooks.
# It spawns no child processes, so no init process is needed for reaping.
CMD ["node", "dist/main.js"]
