ARG HAPPY_PRODUCT_STAGE=source-product
FROM --platform=$BUILDPLATFORM node:24-bookworm-slim@sha256:c86ecead9e55a5210ac1727de38a4ca840bf03dcaf34dc9749addbf383b1920c AS frontend
WORKDIR /build/web
COPY web/package.json web/package-lock.json ./
RUN npm ci --ignore-scripts
COPY web/ ./
COPY internal/core/service_bulk_stop.go /build/internal/core/service_bulk_stop.go
COPY internal/server/oidc_callback_page.go /build/internal/server/oidc_callback_page.go
COPY internal/server/regional_assets/workspace.js /build/internal/server/regional_assets/workspace.js
RUN npm run lint && npm run typecheck && npm run test:product && npm run build

# The new console is built the same way from the same clean tree; its build
# output is embedded next to the old console's.
FROM --platform=$BUILDPLATFORM node:24-bookworm-slim@sha256:c86ecead9e55a5210ac1727de38a4ca840bf03dcaf34dc9749addbf383b1920c AS console
WORKDIR /build/console
COPY console/package.json console/package-lock.json ./
RUN npm ci --ignore-scripts
COPY console/ ./
RUN npm run lint && npm run typecheck && npm run test && npm run build

FROM --platform=$BUILDPLATFORM golang:1.27.5-bookworm@sha256:d4287285014a0f2664e06158c254c19ac707abbdc2120e66cf6a5b6b6d29ed8f AS toolchain
ENV GOTOOLCHAIN=local CGO_ENABLED=0
WORKDIR /build

FROM toolchain AS source-product
COPY go.mod go.sum ./
COPY third_party/ third_party/
RUN go mod download && go mod verify
COPY cmd/ cmd/
COPY internal/ internal/
COPY packaging/native/linux-systemd/bootstrap/ packaging/native/linux-systemd/bootstrap/
COPY packaging/native/linux-systemd/internal/native/ packaging/native/linux-systemd/internal/native/
COPY web/embed.go web/embed.go
COPY --from=frontend /build/web/dist web/dist
COPY console/embed.go console/embed.go
COPY --from=console /build/console/dist console/dist
ARG TARGETOS
ARG TARGETARCH
RUN GOOS=$TARGETOS GOARCH=$TARGETARCH go build -trimpath -ldflags='-s -w' -o /out/happy ./cmd/happy
COPY --from=frontend /build/web/node_modules/vue/LICENSE /out/Vue-MIT.txt

# A native release supplies exactly one product from the same clean Git tree.
# An absent or wrong-architecture input must never fall back to recompiling.
FROM toolchain AS native-product
ARG TARGETOS
ARG TARGETARCH
ARG HAPPY_NATIVE_SHA256
ARG HAPPY_NATIVE_AMD64_SHA256
ARG HAPPY_NATIVE_ARM64_SHA256
COPY --chmod=0755 docker/happy-native/$TARGETARCH/happy /out/happy
# Check the actual ELF64 header without executing a foreign-architecture binary.
# od emits individual bytes; ELF e_type and e_machine begin at offsets 16 and 18.
RUN set -eu; \
    test "$TARGETOS" = linux; \
    valid_pin() { test "${#1}" -eq 64 && case "$1" in *[!0-9a-f]*) return 1 ;; esac; }; \
    selected=${HAPPY_NATIVE_SHA256:-}; \
    pair_x86=${HAPPY_NATIVE_AMD64_SHA256:-}; pair_arm=${HAPPY_NATIVE_ARM64_SHA256:-}; \
    if [ -n "$pair_x86$pair_arm" ]; then \
        test -z "$selected"; valid_pin "$pair_x86"; valid_pin "$pair_arm"; test "$pair_x86" != "$pair_arm"; \
        case "$TARGETARCH" in amd64) selected=$pair_x86 ;; arm64) selected=$pair_arm ;; *) exit 1 ;; esac; \
    fi; \
    valid_pin "$selected"; \
    printf '%s  /out/happy\n' "$selected" | sha256sum -c -; \
    set -- $(od -An -v -tu1 -N64 /out/happy); \
    test "$#" -eq 64; \
    test "$1:$2:$3:$4:$5:$6:$7" = 127:69:76:70:2:1:1; \
    case "${17}:${18}" in 2:0|3:0) ;; *) exit 1 ;; esac; \
    case "$TARGETARCH:${19}:${20}" in amd64:62:0|arm64:183:0) ;; *) exit 1 ;; esac
COPY web/public/licenses/Vue-MIT.txt /out/Vue-MIT.txt

# Only the optional native distribution carries this target's pinned FRP archive.
# /build is the toolchain working directory; the archive stays out of the final image.
FROM native-product AS native-frp-product
ARG TARGETARCH
COPY docker/happy-native/$TARGETARCH/frp.tar.gz /build/frp.tar.gz
ENV HAPPY_FRP_INPUT=local

FROM ${HAPPY_PRODUCT_STAGE} AS core
ARG TARGETARCH
ARG TARGETVARIANT
COPY docker/install-pinned-frp.sh /build/install-pinned-frp.sh
RUN sh /build/install-pinned-frp.sh "$TARGETARCH" "$TARGETVARIANT" /out/frp
RUN mkdir -p /out/runtime/happy /out/runtime/happy-storage \
    && chmod 0700 /out/runtime/happy /out/runtime/happy-storage \
    && chown 10001:10001 /out/runtime/happy /out/runtime/happy-storage

# Explicit BuildKit export only. The normal image never depends on this branch.
# Unpinned example: v1 diagnostics only, rejected by the v2 pair verifier.
# For v2, see scripts/docker-source-pair.cjs for the pinned selection and Git tar context.
# docker buildx build --platform linux/amd64,linux/arm64 --target source-evidence --output type=local,dest=./evidence .
FROM core AS source-inspect
ARG HAPPY_PRODUCT_STAGE
ARG TARGETOS
ARG TARGETARCH
COPY go.mod go.sum /original/
RUN --network=none test "$HAPPY_PRODUCT_STAGE:$TARGETOS" = source-product:linux \
    && cmp /original/go.mod go.mod && cmp /original/go.sum go.sum \
    && go version -m -json /out/happy > /build/happy.modules

FROM frontend AS source-report
ARG TARGETARCH
ARG HAPPY_EVIDENCE_SELECTION_SHA256
COPY docker/source-evidence.cjs /source-evidence.cjs
COPY --from=console /build/console/package-lock.json /console/package-lock.json
RUN --network=none --mount=type=bind,from=source-inspect,source=/build,target=/inputs \
    --mount=type=bind,from=source-inspect,source=/out,target=/products \
    --mount=type=bind,from=console,source=/build/console/node_modules,target=/console/node_modules \
    --mount=type=bind,source=.,target=/context \
    node /source-evidence.cjs "$TARGETARCH" "$HAPPY_EVIDENCE_SELECTION_SHA256" > /report.json

FROM scratch AS source-evidence
ARG TARGETARCH
COPY --from=source-report /report.json /linux-${TARGETARCH}.json

FROM debian:trixie-slim@sha256:f6b08b09a05725f9431502d3b5714f5c4576e82c1a84fa1debe0c24a7e0c3ec4
COPY --from=core /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY --from=core /usr/share/doc/ca-certificates/copyright /usr/share/doc/happy/licenses/ca-certificates-copyright.txt
COPY --from=core /out/frp/ /
COPY --from=core /usr/local/go/LICENSE /usr/share/doc/happy/licenses/Go-BSD.txt
COPY --from=core --chown=10001:10001 /out/runtime/ /var/lib/
COPY THIRD_PARTY_NOTICES.md /usr/share/doc/happy/THIRD_PARTY_NOTICES.md
COPY web/public/brand/licenses/ /usr/share/doc/happy/licenses/brand/
COPY docs/reference/licenses/ /usr/share/doc/happy/licenses/go/
COPY docs/terminal/xterm-LICENSE.txt /usr/share/doc/happy/licenses/xterm-MIT.txt
COPY web/public/licenses/ip2region-MIT.md /usr/share/doc/happy/licenses/ip2region-MIT.md
COPY --from=core /out/Vue-MIT.txt /usr/share/doc/happy/licenses/Vue-MIT.txt
# The platform cohort verifier checks Happy in the final filesystem layer.
COPY --from=core /out/happy /usr/local/bin/happy
USER 10001:10001
WORKDIR /var/lib/happy
EXPOSE 16666/tcp
STOPSIGNAL SIGTERM
HEALTHCHECK --interval=10s --timeout=3s --start-period=5s --retries=3 CMD ["/usr/local/bin/happy", "-healthcheck"]
ENTRYPOINT ["/usr/local/bin/happy"]
CMD ["-data", "/var/lib/happy", "-listen", "127.0.0.1:16666", "-container-bind", "0.0.0.0:16666", "-password-policy", "/var/lib/happy/password-policy.json"]
