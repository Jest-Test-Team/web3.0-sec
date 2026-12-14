{{- define "ceg.labels" -}}
app.kubernetes.io/part-of: chainevidence-guard
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
helm.sh/chart: {{ .Chart.Name }}-{{ .Chart.Version }}
{{- end }}

{{- define "ceg.selector" -}}
app.kubernetes.io/instance: {{ .root.Release.Name }}
app.kubernetes.io/name: {{ .name }}
{{- end }}

{{- define "ceg.secretName" -}}
{{- default (printf "%s-secrets" .Release.Name) .Values.secrets.existingSecret -}}
{{- end }}

{{- define "ceg.image" -}}
{{- $g := .root.Values.global -}}
{{- $tag := $g.tag | toString -}}
{{- $sep := ternary "@" ":" (hasPrefix "sha256:" $tag) -}}
{{- if contains "/" .image -}}{{ .image }}{{- else -}}{{ printf "%s/%s%s%s" $g.registry .image $sep $tag }}{{- end -}}
{{- end }}

{{/* Restricted-profile container security context. */}}
{{- define "ceg.containerSecurity" -}}
allowPrivilegeEscalation: false
readOnlyRootFilesystem: true
runAsNonRoot: true
capabilities:
  drop: [ALL]
seccompProfile:
  type: RuntimeDefault
{{- end }}

{{/* Database URL env: in-cluster Postgres (password from the secret) or database-url. */}}
{{- define "ceg.databaseEnv" -}}
{{- if .root.Values.postgres.enabled }}
- name: CEG_PG_PASSWORD
  valueFrom: { secretKeyRef: { name: {{ include "ceg.secretName" .root }}, key: postgres-password } }
- name: {{ .var }}
  value: "postgres://ceg:$(CEG_PG_PASSWORD)@{{ .root.Release.Name }}-postgres:5432/ceg?sslmode=disable"
{{- else }}
- name: {{ .var }}
  valueFrom: { secretKeyRef: { name: {{ include "ceg.secretName" .root }}, key: database-url } }
{{- end }}
{{- end }}

{{- define "ceg.intelClientEnv" -}}
- name: CEG_INTEL_PROVIDERS
  value: {{ .Values.intelClient.providers | quote }}
- name: CEG_INTEL_URL
  value: "http://{{ .Release.Name }}-intel-api:8080"
- name: CEG_INTEL_API_KEY
  valueFrom: { secretKeyRef: { name: {{ include "ceg.secretName" . }}, key: intel-api-key } }
{{- end }}

{{/* Labels for pod templates (the selector labels are added separately). */}}
{{- define "ceg.podLabels" -}}
app.kubernetes.io/part-of: chainevidence-guard
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- end }}
