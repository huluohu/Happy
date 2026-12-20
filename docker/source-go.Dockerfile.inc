# Append to the approved checkout's Dockerfile only for this BuildKit target.
# The frontend (including npm) uses its original policy. Only the Go steps are
# network-isolated. This is a binary export, not an image or native release.
# From the same reviewed revision & BUILDPLATFORM take modSHA256/sumSHA256
# from dependency-inputs, and sumsSHA256 from the approved stage-go-proxy run.
# cat Dockerfile docker/source-go.Dockerfile.inc | docker buildx build -f - \
#   --target source-go-binary --platform linux/amd64,linux/arm64 \
#   --build-context happy-go-input="$GO_PROXY_DIRECTORY" \
#   --build-arg HAPPY_GO_MOD_SHA256 --build-arg HAPPY_GO_SUM_SHA256 \
#   --build-arg HAPPY_GO_SUMS_SHA256 --output type=local,dest="$NEW_OUTPUT" .
#
# Missing named context resolves to an empty stage, never an image pull.
FROM scratch AS happy-go-input
FROM toolchain AS source-go-deps
COPY go.mod go.sum ./
COPY third_party/ third_party/
ARG HAPPY_GO_MOD_SHA256
ARG HAPPY_GO_SUM_SHA256
ARG HAPPY_GO_SUMS_SHA256
ENV GOENV=off GOWORK=off GOVCS=*:off GONOPROXY=none GONOSUMDB=none \
    GOSUMDB="sum.golang.org file:///build/.no-sumdb" \
    GOPATH=/build/.state/path GOMODCACHE=/build/.state/mod GOCACHE=/build/.state/cache
RUN --network=none --mount=type=bind,from=happy-go-input,target=/build/.proxy,ro <<'HAPPY_DEPS'
set -eu
export LC_ALL=C
pin() {
    case "$1" in ''|*[!0-9a-f]*) exit 1 ;; esac
    test "${#1}" -eq 64
    printf '%s  %s\n' "$1" "$2" | sha256sum --strict -c - >/dev/null
}
test ! -e .state && test ! -L .state || exit 1
mkdir -m 0700 .state
pin "$HAPPY_GO_MOD_SHA256" go.mod
pin "$HAPPY_GO_SUM_SHA256" go.sum
find .proxy -mindepth 1 ! -type d ! -type f -print > .state/nonregular
test ! -s .state/nonregular
pin "$HAPPY_GO_SUMS_SHA256" .proxy/SHA256SUMS
# Compare the full ordered, relative roster before allowing sha256sum to
# consume names. The two local replacements come from the same COPY as usual.
awk '
  $1=="require" && $2=="(" { block=1; next }
  $1==")" { block=0; next }
  !block { next }
  $1=="github.com/go-filesystems/smb" || $1=="github.com/fclairamb/ftpserverlib" { next }
  {
    if ($1 !~ /^[a-z0-9_][a-z0-9_.\/-]*$/ || $1 ~ /(^|\/)\./ || $1 ~ /\/\// || $2 !~ /^v[0-9a-z.+-]+$/) exit 1
    p=$1 "/@v/" $2
    print p ".mod"; print p ".zip"; print p ".info"
  }
' go.mod > .state/expected
test -s .state/expected
awk 'length($1)!=64 || $1 !~ /^[0-9a-f]+$/ || $0 != $1 "  " $2 { exit 1 }
     { print $2 }' .proxy/SHA256SUMS > .state/listed
cmp .state/expected .state/listed
find .proxy -type f ! -path .proxy/SHA256SUMS -printf '%P\0' > .state/actual
sort -z .state/actual > .state/files
sort .state/expected > .state/sorted
tr '\n' '\000' < .state/sorted > .state/names
cmp .state/names .state/files
(cd .proxy && sha256sum --strict -c SHA256SUMS >/dev/null)
export GOPROXY=file:///build/.proxy
go mod download
go mod verify
pin "$HAPPY_GO_MOD_SHA256" go.mod
pin "$HAPPY_GO_SUM_SHA256" go.sum
HAPPY_DEPS

FROM source-go-deps AS source-go-compile
COPY cmd/ cmd/
COPY internal/ internal/
COPY packaging/native/linux-systemd/bootstrap/ packaging/native/linux-systemd/bootstrap/
COPY packaging/native/linux-systemd/internal/native/ packaging/native/linux-systemd/internal/native/
COPY web/embed.go web/embed.go
COPY --from=frontend /build/web/dist web/dist
ARG TARGETOS
ARG TARGETARCH
RUN --network=none <<'HAPPY_COMPILE'
set -eu
case "$TARGETOS/$TARGETARCH" in linux/amd64|linux/arm64) ;; *) exit 1 ;; esac
sha256sum go.mod go.sum > .state/before
GOPROXY=off GOOS="$TARGETOS" GOARCH="$TARGETARCH" go build -mod=readonly -trimpath -ldflags='-s -w' -o bin/happy ./cmd/happy
sha256sum --strict -c .state/before >/dev/null
test -s bin/happy && test -x bin/happy
HAPPY_COMPILE

FROM scratch AS source-go-binary
COPY --from=source-go-compile /build/bin/happy /happy
