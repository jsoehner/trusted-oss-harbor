{{- define "trusted-oss.name" -}}
{{- default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{- define "trusted-oss.fullname" -}}
{{- if .Values.fullnameOverride -}}
{{- .Values.fullnameOverride | trunc 63 | trimSuffix "-" -}}
{{- else -}}
{{- printf "%s" .Release.Name | trunc 63 | trimSuffix "-" -}}
{{- end -}}
{{- end -}}

{{- define "trusted-oss.labels" -}}
app.kubernetes.io/name: {{ include "trusted-oss.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
app.kubernetes.io/part-of: trusted-oss-harbor
{{- end -}}

{{- define "trusted-oss.secretName" -}}
{{- if .Values.secrets.existingSecret -}}
{{- .Values.secrets.existingSecret -}}
{{- else -}}
{{- printf "%s-secrets" (include "trusted-oss.fullname" .) -}}
{{- end -}}
{{- end -}}

{{- define "trusted-oss.busUrl" -}}
{{- printf "redis://%s-valkey-master:6379/0" (include "trusted-oss.fullname" .) -}}
{{- end -}}

{{- define "trusted-oss.sentinelHosts" -}}
{{- if ge (int .Values.valkey.replicas) 3 -}}
{{- $full := include "trusted-oss.fullname" . -}}
{{- $hosts := list -}}
{{- range $i := until (int .Values.valkey.replicas) -}}
{{- $hosts = append $hosts (printf "%s-valkey-%d.%s-valkey-headless:26379" $full $i $full) -}}
{{- end -}}
{{- join "," $hosts -}}
{{- end -}}
{{- end -}}

{{- define "trusted-oss.topologySpread" -}}
{{- $component := index . 0 -}}
{{- $root := index . 1 -}}
{{- if $root.Values.global.topology.spreadAcrossZones }}
topologySpreadConstraints:
  - maxSkew: 1
    topologyKey: topology.kubernetes.io/zone
    whenUnsatisfiable: DoNotSchedule
    labelSelector:
      matchLabels:
        app.kubernetes.io/instance: {{ $root.Release.Name }}
        app.kubernetes.io/component: {{ $component }}
  - maxSkew: 1
    topologyKey: kubernetes.io/hostname
    whenUnsatisfiable: ScheduleAnyway
    labelSelector:
      matchLabels:
        app.kubernetes.io/instance: {{ $root.Release.Name }}
        app.kubernetes.io/component: {{ $component }}
{{- end -}}
{{- end -}}

{{- define "trusted-oss.downwardEnv" -}}
- name: HOME
  value: "/tmp"
- name: TOPOLOGY_REGION
  value: {{ .Values.global.topology.region | quote }}
- name: POD_NAME
  valueFrom:
    fieldRef:
      fieldPath: metadata.name
- name: NODE_NAME
  valueFrom:
    fieldRef:
      fieldPath: spec.nodeName
{{- end -}}
