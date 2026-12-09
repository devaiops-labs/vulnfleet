{{/* Names */}}
{{- define "vulnfleet.name" -}}
{{- default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" }}
{{- end }}

{{- define "vulnfleet.fullname" -}}
{{- if .Values.fullnameOverride }}
{{- .Values.fullnameOverride | trunc 63 | trimSuffix "-" }}
{{- else }}
{{- $name := default .Chart.Name .Values.nameOverride }}
{{- if contains $name .Release.Name }}
{{- .Release.Name | trunc 63 | trimSuffix "-" }}
{{- else }}
{{- printf "%s-%s" .Release.Name $name | trunc 63 | trimSuffix "-" }}
{{- end }}
{{- end }}
{{- end }}

{{- define "vulnfleet.component" -}}
{{- printf "%s-%s" (include "vulnfleet.fullname" .root) .component | trunc 63 | trimSuffix "-" }}
{{- end }}

{{- define "vulnfleet.labels" -}}
helm.sh/chart: {{ printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" }}
app.kubernetes.io/name: {{ include "vulnfleet.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
app.kubernetes.io/part-of: vulnfleet
{{- end }}

{{/* Selector labels: call with (dict "root" $ "component" "api") */}}
{{- define "vulnfleet.selectorLabels" -}}
app.kubernetes.io/name: {{ include "vulnfleet.name" .root }}
app.kubernetes.io/instance: {{ .root.Release.Name }}
app.kubernetes.io/component: {{ .component }}
{{- end }}

{{- define "vulnfleet.componentLabels" -}}
{{ include "vulnfleet.labels" .root }}
app.kubernetes.io/component: {{ .component }}
{{- end }}

{{- define "vulnfleet.serviceAccountName" -}}
{{- if .Values.serviceAccount.create }}
{{- default (include "vulnfleet.fullname" .) .Values.serviceAccount.name }}
{{- else }}
{{- default "default" .Values.serviceAccount.name }}
{{- end }}
{{- end }}

{{/* Image reference: call with (dict "root" $ "image" .Values.api.image) */}}
{{- define "vulnfleet.image" -}}
{{- $registry := .root.Values.imageRegistry -}}
{{- $repository := required "image repository is required" .image.repository -}}
{{- $tag := default .root.Chart.AppVersion .image.tag -}}
{{- $ref := ternary $repository (printf "%s/%s" $registry $repository) (empty $registry) -}}
{{- if .image.digest -}}
{{- if not (regexMatch "^sha256:[a-f0-9]{64}$" .image.digest) -}}
{{- fail (printf "image digest %q must look like sha256:<64 hex characters>" .image.digest) -}}
{{- end -}}
{{- printf "%s:%s@%s" $ref $tag .image.digest -}}
{{- else -}}
{{- printf "%s:%s" $ref $tag -}}
{{- end -}}
{{- end }}

{{/* Host of config.publicUrl, without the port. */}}
{{- define "vulnfleet.publicHost" -}}
{{- (urlParse (include "vulnfleet.publicUrl" .)).hostname -}}
{{- end }}

{{- define "vulnfleet.secretName" -}}
{{- required "secrets.existingSecret is required: create the Secret first (see deploy/helm/README.md)" .Values.secrets.existingSecret }}
{{- end }}

{{- define "vulnfleet.publicUrl" -}}
{{- $url := required "config.publicUrl is required (the browser-facing https origin)" .Values.config.publicUrl -}}
{{- if not (hasPrefix "https://" $url) -}}
{{- fail "config.publicUrl must start with https:// (secure session cookies)" -}}
{{- end -}}
{{- $url -}}
{{- end }}

{{/* Name of the bundled PostgreSQL (StatefulSet and Service). */}}
{{- define "vulnfleet.postgresql.fullname" -}}
{{- include "vulnfleet.component" (dict "root" . "component" "postgresql") }}
{{- end }}

{{/* Secret with the password of the bundled PostgreSQL (default: secrets.existingSecret). */}}
{{- define "vulnfleet.postgresql.secretName" -}}
{{- default (include "vulnfleet.secretName" .) .Values.postgresql.auth.existingSecret }}
{{- end }}

{{/* Host of the bundled PostgreSQL Service. */}}
{{- define "vulnfleet.postgresql.host" -}}
{{- printf "%s.%s.svc" (include "vulnfleet.postgresql.fullname" .) .Release.Namespace }}
{{- end }}

{{/* PostgreSQL image (not prefixed with imageRegistry): call with the image values. */}}
{{- define "vulnfleet.postgresql.image" -}}
{{- $repository := required "postgresql.image.repository is required" .repository -}}
{{- $tag := required "postgresql.image.tag is required" (toString .tag) -}}
{{- if .digest -}}
{{- if not (regexMatch "^sha256:[a-f0-9]{64}$" .digest) -}}
{{- fail (printf "image digest %q must look like sha256:<64 hex characters>" .digest) -}}
{{- end -}}
{{- printf "%s:%s@%s" $repository $tag .digest -}}
{{- else -}}
{{- printf "%s:%s" $repository $tag -}}
{{- end -}}
{{- end }}

{{/*
DATABASE_URL for api, collector, and migrate. With the bundled PostgreSQL, it is built from
the Service and the password in the Secret ($(DATABASE_PASSWORD) is expanded by the kubelet),
so the password never appears in the manifests. Otherwise it is read from the Secret.
*/}}
{{- define "vulnfleet.databaseEnv" -}}
{{- if .Values.postgresql.enabled }}
- name: DATABASE_PASSWORD
  valueFrom:
    secretKeyRef:
      name: {{ include "vulnfleet.postgresql.secretName" . }}
      key: {{ .Values.postgresql.auth.passwordKey }}
- name: DATABASE_URL
  value: {{ printf "postgresql://%s:$(DATABASE_PASSWORD)@%s:%v/%s" .Values.postgresql.auth.username (include "vulnfleet.postgresql.host" .) .Values.postgresql.service.port .Values.postgresql.auth.database | quote }}
{{- else }}
- name: DATABASE_URL
  valueFrom:
    secretKeyRef:
      name: {{ include "vulnfleet.secretName" . }}
      key: {{ .Values.secrets.databaseUrlKey }}
{{- end }}
{{- end }}

{{/* Environment shared by api and collector. */}}
{{- define "vulnfleet.backendEnv" -}}
{{ include "vulnfleet.databaseEnv" . }}
- name: TOKEN_ENCRYPTION_KEYS
  valueFrom:
    secretKeyRef:
      name: {{ include "vulnfleet.secretName" . }}
      key: {{ .Values.secrets.tokenEncryptionKeysKey }}
{{- if .Values.oidc.enabled }}
- name: OIDC_CLIENT_SECRET
  valueFrom:
    secretKeyRef:
      name: {{ include "vulnfleet.secretName" . }}
      key: {{ .Values.secrets.oidcClientSecretKey }}
{{- end }}
{{- if .Values.extraCaCertificates.existingConfigMap }}
- name: NODE_EXTRA_CA_CERTS
  value: /etc/vulnfleet/ca/{{ .Values.extraCaCertificates.key }}
{{- end }}
{{- with .Values.config.extraEnv }}
{{ toYaml . }}
{{- end }}
{{- end }}

{{- define "vulnfleet.backendEnvFrom" -}}
- configMapRef:
    name: {{ include "vulnfleet.fullname" . }}
{{- with .Values.config.extraEnvFrom }}
{{ toYaml . }}
{{- end }}
{{- end }}

{{- define "vulnfleet.backendVolumes" -}}
- name: tmp
  emptyDir:
    sizeLimit: 64Mi
{{- if .Values.extraCaCertificates.existingConfigMap }}
- name: extra-ca
  configMap:
    name: {{ .Values.extraCaCertificates.existingConfigMap }}
{{- end }}
{{- end }}

{{- define "vulnfleet.backendVolumeMounts" -}}
- name: tmp
  mountPath: /tmp
{{- if .Values.extraCaCertificates.existingConfigMap }}
- name: extra-ca
  mountPath: /etc/vulnfleet/ca
  readOnly: true
{{- end }}
{{- end }}

{{/* Pod-level fields shared by every workload: call with (dict "root" $ "uid" 10001) */}}
{{- define "vulnfleet.podSecurityContext" -}}
{{- $context := merge (dict "runAsUser" .uid "runAsGroup" .uid "fsGroup" .uid) .root.Values.podSecurityContext -}}
{{- toYaml $context }}
{{- end }}
