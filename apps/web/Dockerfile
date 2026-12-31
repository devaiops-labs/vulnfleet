# syntax=docker/dockerfile:1
# Web image: static React build served by nginx-unprivileged on port 8080,
# proxying /api and /health to the api (same origin).
# Build from the repository root: docker build -f apps/web/Dockerfile .

ARG NODE_IMAGE=node:26.15.1-alpine3.24@sha256:dd6f241b9c59c6b93629e3b597f4581a834bce342b9834a68cd6cb264abe113f
ARG NGINX_IMAGE=nginxinc/nginx-unprivileged:1.31.7-alpine3.24@sha256:b5047b9b76845eac124358373c6852377c52e4b05834a47647e955dd91cb8f1e
ARG PNPM_VERSION=12.31.0

FROM ${NODE_IMAGE} AS base
ARG PNPM_VERSION
# The install is frozen to the lockfile. Without verify_deps_before_run=false, pnpm may run
# another install (needing the network) when a cached layer is older than the sources.
ENV PNPM_HOME=/pnpm \
    PATH=/pnpm:$PATH \
    CI=true \
    pnpm_config_verify_deps_before_run=false \
    NODE_EXTRA_CA_CERTS=/run/secrets/ca_bundle
# Optional build secret for TLS-inspecting proxies: --secret id=ca_bundle,src=ca.pem
RUN --mount=type=secret,id=ca_bundle,required=false \
    npm install --global "pnpm@${PNPM_VERSION}" && npm cache clean --force
WORKDIR /repo

FROM base AS fetch
COPY pnpm-lock.yaml pnpm-workspace.yaml ./
RUN --mount=type=secret,id=ca_bundle,required=false \
    --mount=type=cache,id=pnpm-store,target=/pnpm/store \
    --mount=type=cache,id=pnpm-cache,target=/root/.cache/pnpm \
    pnpm fetch

FROM fetch AS build
COPY package.json ./
COPY packages/shared/package.json packages/shared/
COPY apps/web/package.json apps/web/
RUN --mount=type=secret,id=ca_bundle,required=false \
    --mount=type=cache,id=pnpm-store,target=/pnpm/store \
    --mount=type=cache,id=pnpm-cache,target=/root/.cache/pnpm \
    pnpm install --prefer-offline --frozen-lockfile --filter "@vulnfleet/web..."
COPY tsconfig.base.json ./
COPY packages/shared packages/shared
COPY apps/web apps/web
RUN pnpm --filter "@vulnfleet/web..." build

FROM ${NGINX_IMAGE} AS runtime
LABEL org.opencontainers.image.title="vulnfleet-web" \
      org.opencontainers.image.description="Vulnfleet web (React app served by nginx)" \
      org.opencontainers.image.source="https://github.com/devaiops-labs/vulnfleet" \
      org.opencontainers.image.licenses="Apache-2.0" \
      org.opencontainers.image.vendor="DevAIOps Labs"
ENV VULNFLEET_API_UPSTREAM=api:3000 \
    VULNFLEET_TRUSTED_PROXIES= \
    VULNFLEET_SIGNIN_RATE_PER_MINUTE=10 \
    NGINX_ENVSUBST_OUTPUT_DIR=/tmp
COPY apps/web/nginx/nginx.conf /etc/nginx/nginx.conf
COPY apps/web/nginx/security-headers.conf /etc/nginx/snippets/security-headers.conf
COPY apps/web/nginx/default.conf.template /etc/nginx/templates/default.conf.template
COPY --chmod=0755 apps/web/nginx/40-vulnfleet-real-ip.sh /docker-entrypoint.d/40-vulnfleet-real-ip.sh
COPY --from=build /repo/apps/web/dist /usr/share/nginx/html
# Source maps are for debugging builds, not for production.
USER 0
# The nginx base image lags behind Alpine security fixes (musl, zlib, libxml2, ... at the
# time of writing): apply them at build time. ALPINE_UPGRADE=false skips this step for
# builds without access to the Alpine package mirrors; such images fail the Trivy scan.
ARG ALPINE_UPGRADE=true
RUN --mount=type=secret,id=ca_bundle,required=false \
    if [ "$ALPINE_UPGRADE" = true ]; then \
      if [ -f /run/secrets/ca_bundle ]; then export SSL_CERT_FILE=/run/secrets/ca_bundle; fi; \
      apk upgrade --no-cache; \
    fi \
 && find /usr/share/nginx/html -name '*.map' -delete \
 && rm -f /etc/nginx/conf.d/default.conf
USER 101:101
EXPOSE 8080
