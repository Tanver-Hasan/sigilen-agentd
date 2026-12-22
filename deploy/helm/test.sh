#!/usr/bin/env bash
# Lints the chart and checks what it renders. Needs helm 3 (HELM: its path);
# with kubeconform on PATH (or KUBECONFORM) also checks the Kubernetes schemas.
set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")"
chart=sigilen-agentd
helm="${HELM:-helm}"
kubeconform="${KUBECONFORM:-$(command -v kubeconform || true)}"
kube=1.31.0
digest="sha256:$(printf '0%.0s' {1..64})"
out="$(mktemp)"
trap 'rm -f "${out}"' EXIT

fail() { echo "FAIL: $*" >&2; exit 1; }

# render <name> <helm arguments>: renders into ${out}.
render() {
  local name="$1"; shift
  "${helm}" template t "${chart}" --kube-version "${kube}" --set enrollment.existingSecret=code "$@" > "${out}" || fail "${name}: did not render"
  if [ -n "${kubeconform}" ]; then
    "${kubeconform}" -strict -kubernetes-version "${kube}" "${out}" || fail "${name}: invalid manifest"
  fi
  echo "ok: ${name}"
}
has() { grep -qF -- "$1" "${out}" || fail "missing: $1"; }
lacks() { if grep -qF -- "$1" "${out}"; then fail "unexpected: $1"; fi; }

# refuses <message> <helm arguments>: rendering must fail with the message.
refuses() {
  local want="$1"; shift
  if "${helm}" template t "${chart}" --kube-version "${kube}" "$@" > /dev/null 2> "${out}"; then
    fail "rendered, expected: ${want}"
  fi
  has "${want}"
  echo "ok: refused (${want})"
}

"${helm}" lint --strict "${chart}" --set enrollment.existingSecret=code --set image.tag=1.2.3 > /dev/null || fail "lint"

render "defaults" --set image.tag=1.2.3
has 'image: "ghcr.io/tanver-hasan/sigilen-agentd:1.2.3"'
has 'replicas: 1'
has '- "/enrollment/code"'
has '- --skip-if-enrolled'
has 'automountServiceAccountToken: false'
has 'readOnlyRootFilesystem: true'
has 'runAsNonRoot: true'
has 'kubernetes.io/os: linux'
has 'fsGroupChangePolicy: OnRootMismatch'
has 'kind: PodDisruptionBudget'
lacks 'kind: NetworkPolicy'
lacks 'SIGILEN_BRIDGE_CONFIG'

render "digest wins over tag" --set image.tag=1.2.3 --set "image.digest=${digest}"
has "image: \"ghcr.io/tanver-hasan/sigilen-agentd@${digest}\""
lacks 'sigilen-agentd:1.2.3'

render "one connector per replica, bridge and network policy" --set image.tag=1.2.3 --set replicas=3 \
  --set enrollment.perReplica=true --set bridge.existingSecret=bridge --set bridge.perReplica=true \
  --set-json 'nodeSelector={"pool":"edge"}' \
  --set networkPolicy.enabled=true --set persistence.storageClass=fast \
  --set-json 'networkPolicy.extraEgress=[{"to":[{"ipBlock":{"cidr":"10.0.0.10/32"}}],"ports":[{"protocol":"TCP","port":636}]}]' \
  --set-json 'extraEnv=[{"name":"HTTPS_PROXY","value":"http://proxy.example:3128"}]'
has 'replicas: 3'
has 'kubernetes.io/os: linux'
has 'pool: edge'
# Kubernetes expands $(POD_NAME), not the shell.
# shellcheck disable=SC2016
has '- "/enrollment/$(POD_NAME)"'
# shellcheck disable=SC2016
has 'value: "/etc/sigilen-agentd/bridge/$(POD_NAME).json"'
has 'kind: NetworkPolicy'
has 'cidr: 10.0.0.10/32'
has 'storageClassName: "fast"'

ok=(--set enrollment.existingSecret=code --set image.tag=1.2.3)
refuses 'enrollment.existingSecret is required' --set image.tag=1.2.3
refuses 'set image.tag or image.digest' --set enrollment.existingSecret=code
refuses 'one enrollment code enrolls one agent' "${ok[@]}" --set replicas=2
refuses 'each bridge config names its own connector' "${ok[@]}" --set replicas=2 --set enrollment.perReplica=true --set bridge.existingSecret=b
refuses 'digest' "${ok[@]}" --set image.digest=sha256:abc
refuses 'url' "${ok[@]}" --set controlPlane.url=http://cp.example
refuses 'replica' "${ok[@]}" --set replica=2
echo "chart checks passed"
