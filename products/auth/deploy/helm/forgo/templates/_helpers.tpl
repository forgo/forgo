{{/*
Expand the name of the chart.
*/}}
{{- define "forgo.name" -}}
{{- default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" }}
{{- end }}

{{/*
Create a default fully qualified app name.
We truncate at 63 chars because some Kubernetes name fields are limited to
this (by the DNS naming spec). If the release name contains the chart name
it will not be duplicated.
*/}}
{{- define "forgo.fullname" -}}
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

{{/*
Create chart name and version as used by the chart label.
*/}}
{{- define "forgo.chart" -}}
{{- printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" | trunc 63 | trimSuffix "-" }}
{{- end }}

{{/*
Common labels.
*/}}
{{- define "forgo.labels" -}}
helm.sh/chart: {{ include "forgo.chart" . }}
{{ include "forgo.selectorLabels" . }}
{{- if .Chart.AppVersion }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
{{- end }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- end }}

{{/*
Selector labels.
*/}}
{{- define "forgo.selectorLabels" -}}
app.kubernetes.io/name: {{ include "forgo.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end }}

{{/*
Name of the Secret to use (supports existing external secrets).
*/}}
{{- define "forgo.secretName" -}}
{{- if .Values.secret.existingSecret }}
{{- .Values.secret.existingSecret }}
{{- else }}
{{- include "forgo.fullname" . }}
{{- end }}
{{- end }}

{{/*
Name of the ServiceAccount to use.
*/}}
{{- define "forgo.serviceAccountName" -}}
{{- if .Values.serviceAccount.create }}
{{- default (include "forgo.fullname" .) .Values.serviceAccount.name }}
{{- else }}
{{- default "default" .Values.serviceAccount.name }}
{{- end }}
{{- end }}

{{/*
Container image reference.
*/}}
{{- define "forgo.image" -}}
{{- $variant := ternary "-postgres" "" (hasPrefix "postgres" .Values.forgoAuth.store) -}}
{{- $tag := default (printf "%s%s" .Chart.AppVersion $variant) .Values.image.tag -}}
{{- printf "%s:%s" .Values.image.repository $tag }}
{{- end }}

{{/*
Not empty if there can be more than one replica.
*/}}
{{- define "forgo.many" -}}
{{- if or .Values.autoscaling.enabled (gt (int .Values.replicaCount) 1) }}yes{{ end }}
{{- end }}

{{/*
What can't work, or loses data, isn't installed.
*/}}
{{- define "forgo.check" -}}
{{- $s := .Values.secret }}
{{- $store := .Values.forgoAuth.store }}
{{- $many := include "forgo.many" . }}
{{- if not $s.existingSecret }}
{{- if not $s.adminToken }}
{{- fail "secret.adminToken is required. Make one with: head -c 32 /dev/urandom | base64" }}
{{- end }}
{{- if not $store }}
{{- fail "forgoAuth.store is required, unless secret.existingSecret has it" }}
{{- end }}
{{- if and (not (hasPrefix "memory" $store)) (not $s.encryptionKey) }}
{{- fail "secret.encryptionKey is required for this store. Make one with: head -c 32 /dev/urandom | base64" }}
{{- end }}
{{- if and $many (not $s.signingKey) (not .Values.forgoAuth.keyringPath) }}
{{- fail "several replicas need the same secret.signingKey. Make one with: openssl genpkey -algorithm ed25519" }}
{{- end }}
{{- end }}
{{- if and $many $store (not (hasPrefix "postgres" $store)) }}
{{- fail "several replicas need a postgres:// store" }}
{{- end }}
{{- if and (hasPrefix "sqlite:" $store) (not .Values.persistence.enabled) }}
{{- fail "a sqlite: store needs persistence.enabled" }}
{{- end }}
{{- if and .Values.forgoAuth.keyringPath (not .Values.persistence.enabled) }}
{{- fail "forgoAuth.keyringPath needs persistence.enabled" }}
{{- end }}
{{- if and $many .Values.persistence.enabled (not .Values.persistence.existingClaim) (ne .Values.persistence.accessMode "ReadWriteMany") }}
{{- fail "several replicas can't share a volume unless persistence.accessMode is ReadWriteMany" }}
{{- end }}
{{- end }}
