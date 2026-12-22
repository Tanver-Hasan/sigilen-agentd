{{- define "sigilen-agentd.name" -}}
{{- default .Chart.Name .Values.nameOverride | trunc 50 | trimSuffix "-" -}}
{{- end -}}

{{/* At most 50 characters: Kubernetes appends "-<ordinal>" and a revision hash. */}}
{{- define "sigilen-agentd.fullname" -}}
{{- if .Values.fullnameOverride -}}
{{- .Values.fullnameOverride | trunc 50 | trimSuffix "-" -}}
{{- else -}}
{{- $name := include "sigilen-agentd.name" . -}}
{{- if contains $name .Release.Name -}}
{{- .Release.Name | trunc 50 | trimSuffix "-" -}}
{{- else -}}
{{- printf "%s-%s" .Release.Name $name | trunc 50 | trimSuffix "-" -}}
{{- end -}}
{{- end -}}
{{- end -}}

{{- define "sigilen-agentd.selectorLabels" -}}
app.kubernetes.io/name: {{ include "sigilen-agentd.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end -}}

{{- define "sigilen-agentd.labels" -}}
{{ include "sigilen-agentd.selectorLabels" . }}
app.kubernetes.io/version: {{ .Values.image.tag | default .Chart.AppVersion | trunc 63 | trimSuffix "-" | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
helm.sh/chart: {{ printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" | trunc 63 | trimSuffix "-" }}
{{- end -}}

{{- define "sigilen-agentd.serviceAccountName" -}}
{{- if .Values.serviceAccount.create -}}
{{- default (include "sigilen-agentd.fullname" .) .Values.serviceAccount.name -}}
{{- else -}}
{{- default "default" .Values.serviceAccount.name -}}
{{- end -}}
{{- end -}}

{{- define "sigilen-agentd.image" -}}
{{- if .Values.image.digest -}}
{{- printf "%s@%s" .Values.image.repository .Values.image.digest -}}
{{- else if .Values.image.tag -}}
{{- printf "%s:%s" .Values.image.repository .Values.image.tag -}}
{{- else if hasPrefix "0.0.0" .Chart.AppVersion -}}
{{- fail "this chart is from a source checkout: set image.tag or image.digest, or install a released chart version" -}}
{{- else -}}
{{- printf "%s:%s" .Values.image.repository .Chart.AppVersion -}}
{{- end -}}
{{- end -}}

{{/* Settings that would start an agent that cannot work. */}}
{{- define "sigilen-agentd.validate" -}}
{{- if not .Values.enrollment.existingSecret -}}
{{- fail "enrollment.existingSecret is required: the name of a Secret that holds the enrollment code" -}}
{{- end -}}
{{- if gt (int .Values.replicas) 1 -}}
{{- if not .Values.enrollment.perReplica -}}
{{- fail "replicas is more than 1: one enrollment code enrolls one agent. Create a connector and a code for each replica and set enrollment.perReplica=true" -}}
{{- end -}}
{{- if and .Values.bridge.existingSecret (not .Values.bridge.perReplica) -}}
{{- fail "replicas is more than 1: each bridge config names its own connector. Add one config for each replica and set bridge.perReplica=true" -}}
{{- end -}}
{{- end -}}
{{- end -}}
