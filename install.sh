#!/bin/sh
# Happy one-click installer: downloads the latest release, verifies its
# checksums and installs either the portable binary or the systemd service.
#
#   curl -fsSL https://raw.githubusercontent.com/huluohu/Happy/main/install.sh -o install-happy.sh
#   sh install-happy.sh                # portable: install to ~/.local/share/happy
#   sudo sh install-happy.sh --systemd # systemd: install /opt/happy + happy.service
#
# Every download is checked against the release's SHA256SUMS before use.
set -eu

REPO="huluohu/Happy"
BASE="https://github.com/$REPO/releases/latest/download"
PORTABLE_DIR="${HAPPY_DIR:-$HOME/.local/share/happy}"
PORT="16666"

fail() { printf '%s\n' "install-happy: $*" >&2; exit 1; }
say() { printf '%s\n' "install-happy: $*"; }

need() { command -v "$1" >/dev/null 2>&1 || fail "missing tool: $1"; }
need uname
need tar
need sha256sum || need shasum
need curl || need wget

fetch() {
    if command -v curl >/dev/null 2>&1; then curl -fsSL "$1" -o "$2"
    else wget -qO "$2" "$1"; fi
}

arch() {
    case "$(uname -m)" in
        x86_64) echo amd64 ;;
        aarch64 | arm64) echo arm64 ;;
        *) fail "unsupported architecture: $(uname -m)" ;;
    esac
}

sum() {
    if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1" | cut -d' ' -f1
    else shasum -a 256 "$1" | cut -d' ' -f1; fi
}

ARCH=$(arch)
SYSTEMD=0
[ "${1:-}" = "--systemd" ] && SYSTEMD=1
[ "${1:-}" = "-h" ] || [ "${1:-}" = "--help" ] && {
    printf 'usage: sh install-happy.sh [--systemd]\n'
    exit 0
}

work=$(mktemp -d) || fail "cannot create a temporary directory"
trap 'rm -rf "$work"' EXIT

# The latest release tag, read from the releases/latest redirect (no API,
# no rate limit).
tag=$(curl -fsSI "https://github.com/$REPO/releases/latest" 2>/dev/null \
    | tr -d '\r' \
    | sed -n 's|^[Ll]ocation:.*releases/tag/\([^?/]*\).*|\1|p' | head -1)
[ -n "$tag" ] || fail "cannot read the latest release tag"
say "latest release: $tag ($ARCH)"

bundle="happy-$tag-linux-$ARCH.tar.gz"
fetch "$BASE/$bundle" "$work/$bundle" || fail "cannot download $bundle"
fetch "$BASE/SHA256SUMS.release" "$work/SHA256SUMS.release" || fail "cannot download SHA256SUMS.release"

expected=$(grep " $bundle\$" "$work/SHA256SUMS.release" | cut -d' ' -f1)
[ -n "$expected" ] || fail "the release checksums do not list $bundle"
actual=$(sum "$work/$bundle")
[ "$actual" = "$expected" ] || fail "checksum mismatch for $bundle"
say "checksum verified: $bundle"

tar -xzf "$work/$bundle" -C "$work"
binary=$(find "$work" -type f -name happy | head -1)
[ -n "$binary" ] || fail "the archive holds no happy binary"
chmod 755 "$binary"

if [ "$SYSTEMD" = 1 ]; then
    [ "$(id -u)" = 0 ] || fail "--systemd needs root"
    need systemctl
    user=${HAPPY_SERVICE_USER:-happy}
    id "$user" >/dev/null 2>&1 || useradd --system --home-dir /var/lib/happy --shell /usr/sbin/nologin "$user"
    mkdir -p -m 700 /var/lib/happy /opt/happy/bin
    chown "$user" /var/lib/happy
    install -m 755 "$binary" /opt/happy/bin/happy
    cat > /etc/systemd/system/happy.service <<EOF
[Unit]
Description=Happy
After=network.target

[Service]
User=$user
ExecStart=/opt/happy/bin/happy -data /var/lib/happy -listen 127.0.0.1:$PORT
Restart=on-failure

[Install]
WantedBy=multi-user.target
EOF
    systemctl daemon-reload
    systemctl enable --now happy
    say "installed: systemd service happy is running"
    say "open http://127.0.0.1:$PORT and create the first administrator"
    exit 0
fi

mkdir -p -m 700 "$PORTABLE_DIR"
install -m 755 "$binary" "$PORTABLE_DIR/happy"
say "installed: $PORTABLE_DIR/happy"
say "start it with:"
printf '  %s -data %s -listen 127.0.0.1:%s\n' "$PORTABLE_DIR/happy" "$PORTABLE_DIR" "$PORT"
printf 'then open http://127.0.0.1:%s and create the first administrator\n' "$PORT"
