# sigilen-agentd — customer-network connector image.
# Multi-stage: static Go binary + the pinned connector transport on
# distroless/nonroot.
#
# Build:  docker build -t sigilen-agentd .
# Enroll (writes state to a mounted volume, run once):
#   docker run --rm -i -v sigilen-agentd-state:/state \
#     sigilen-agentd enroll --code-file - --control-plane https://api.sigilen.com
# Run:
#   docker run -d --name sigilen-agentd \
#     -v sigilen-agentd-state:/state \
#     sigilen-agentd run
# Kubernetes: use the chart in deploy/helm/sigilen-agentd.

# The Go stage runs on the build host and cross-compiles for TARGETARCH, so a
# multi-arch build does not compile Go under emulation. VERSION is set by the
# release workflow (.github/workflows/release.yml); a build without it
# reports the development version "dev" (cmd/sigilen-agentd/version.go).
FROM --platform=$BUILDPLATFORM golang:1.26-bookworm AS build
ARG TARGETOS
ARG TARGETARCH
ARG VERSION
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 GOOS=${TARGETOS:-linux} GOARCH=${TARGETARCH} go build -trimpath \
      -ldflags="-s -w ${VERSION:+-X main.version=${VERSION}}" \
      -o /out/sigilen-agentd ./cmd/sigilen-agentd
# Empty state directory, copied into the final image owned by nonroot so a new
# named volume mounted at /state is writable without a separate chown step.
RUN mkdir -p /out/state

# Connector transport: the upstream cloudflared release binary (Apache-2.0,
# see THIRD_PARTY_NOTICES), unmodified, installed as sigilen-transport.
# The version and the SHA-256 of each architecture's binary are pinned in
# third_party/transport/ (VERSION, SHA256SUMS: the upstream release's
# published checksums). The build fails if TRANSPORT_VERSION differs from
# VERSION or if the download does not match its checksum.
FROM debian:bookworm-slim AS transport
# Declared inside the stage: an ARG placed before FROM here would belong to the
# previous stage and reach this one empty.
ARG TRANSPORT_VERSION=2026.11.1
ARG TARGETARCH
COPY third_party/transport/VERSION third_party/transport/SHA256SUMS /pins/
ADD https://github.com/cloudflare/cloudflared/releases/download/${TRANSPORT_VERSION}/cloudflared-linux-${TARGETARCH} /pins/cloudflared-linux-${TARGETARCH}
RUN set -eu; \
    test "$(cat /pins/VERSION)" = "${TRANSPORT_VERSION}" || { echo "TRANSPORT_VERSION ${TRANSPORT_VERSION} is not third_party/transport/VERSION" >&2; exit 1; }; \
    cd /pins; \
    grep -E "  cloudflared-linux-${TARGETARCH}\$" SHA256SUMS > expected; \
    test -s expected || { echo "no pinned checksum for linux-${TARGETARCH}" >&2; exit 1; }; \
    sha256sum -c expected; \
    mkdir -p /out; \
    mv "cloudflared-linux-${TARGETARCH}" /out/sigilen-transport; \
    chmod 0755 /out/sigilen-transport; \
    /out/sigilen-transport --version > /dev/null

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/sigilen-agentd /usr/local/bin/sigilen-agentd
COPY --from=transport /out/sigilen-transport /usr/local/libexec/sigilen-transport
COPY --from=build --chown=65532:65532 /out/state /state
COPY LICENSE THIRD_PARTY_NOTICES /licenses/
COPY third_party/transport/LICENSE /licenses/sigilen-transport/LICENSE
ENV SIGILEN_TRANSPORT=/usr/local/libexec/sigilen-transport
ENV SIGILEN_AGENTD_STATE=/state/state.json
VOLUME ["/state"]
USER nonroot
ENTRYPOINT ["sigilen-agentd"]
