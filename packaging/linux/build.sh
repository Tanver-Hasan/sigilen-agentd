#!/usr/bin/env bash
# Builds the deb and the rpm for one architecture from an unpacked release
# archive folder (agent, transport, licences).
#
# usage: packaging/linux/build.sh <version> <amd64|arm64> <stage folder> <output folder>
# needs nfpm on PATH, or its path in NFPM.
set -euo pipefail

if [ "$#" -ne 4 ]; then
  echo "usage: $0 <version> <amd64|arm64> <stage folder> <output folder>" >&2
  exit 2
fi
export VERSION="$1" ARCH="$2"
STAGE="$(realpath "$3")"
export STAGE
out="$(realpath "$4")"

cd "$(dirname "${BASH_SOURCE[0]}")/../.."
for format in deb rpm; do
  "${NFPM:-nfpm}" package --config packaging/linux/nfpm.yaml --packager "${format}" \
    --target "${out}/sigilen-agentd_${VERSION}_linux_${ARCH}.${format}"
done
