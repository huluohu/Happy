#!/usr/bin/env bash
# Initialize the first Happy OpenWrt signing cohort from an owner's terminal.
set +x
set -euo pipefail
umask 077
export GH_HOST=github.com GH_PROMPT_DISABLED=1
unset GH_DEBUG
repo=huluohu/Happy
environment=openwrt-signing
key_dir="${1:-$HOME/.config/happy/openwrt-signing}"
case "$key_dir" in /*) ;; *) echo "Use an absolute private keystore path." >&2; exit 2;; esac
for tool in gh git cc openssl python3; do
    command -v "$tool" >/dev/null || { printf 'Missing local tool: %s\n' "$tool" >&2; exit 2; }
done
gh api --hostname github.com "repos/$repo" --jq '.id == 1443073202 and .permissions.admin == true' | grep -qx true ||
    { echo "Sign in to gh as a Happy repository administrator first." >&2; exit 2; }
gh api --hostname github.com "repos/$repo/environments/$environment" --jq '.name' | grep -qx "$environment"
existing_secrets=$(gh secret list --repo "$repo" --env "$environment" --json name --jq '.[].name')
existing_vars=$(gh variable list --repo "$repo" --env "$environment" --json name --jq '.[].name')
if printf '%s\n' "$existing_secrets" "$existing_vars" | grep -Eq '^OPENWRT_(APK|INDEX|IPK)_(PRIVATE_B64|PUBLIC_B64|PUBLIC_SHA256)$'; then
    echo "Signing entries already exist; nothing was changed. Keep the original key files and do not regenerate." >&2
    exit 3
fi
work=$(mktemp -d "${TMPDIR:-/tmp}/happy-openwrt-setup.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT
revision=f1f65026a94137c91b5466b149ef3ea3f20091e9
git init -q "$work/usign"
git -C "$work/usign" fetch --quiet --depth=1 https://github.com/openwrt/usign.git "$revision"
test "$(git -C "$work/usign" rev-parse FETCH_HEAD)" = "$revision"
git -C "$work/usign" checkout -q --detach "$revision"
(
    cd "$work/usign"
    cc -O2 -std=gnu99 -o "$work/usign-bin" ed25519.c edsign.c f25519.c fprime.c sha512.c main.c base64.c
)
mkdir -p -- "$(dirname -- "$key_dir")"
mkdir -m 700 -- "$key_dir" || { echo "Refusing to replace an existing local keystore." >&2; exit 3; }
trap 'echo "Setup stopped. Keep the private keystore at $key_dir. Do not rerun with a new key directory." >&2' ERR
for role in APK INDEX; do
    openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out "$key_dir/$role.key" 2>"$work/openssl.log"
    openssl pkey -in "$key_dir/$role.key" -pubout -out "$key_dir/$role.pub"
done
"$work/usign-bin" -G -s "$key_dir/IPK.key" -p "$key_dir/IPK.pub"
printf 'Happy OpenWrt signing setup check\n' > "$work/challenge"
"$work/usign-bin" -S -s "$key_dir/IPK.key" -m "$work/challenge" -x "$work/challenge.sig"
"$work/usign-bin" -V -p "$key_dir/IPK.pub" -m "$work/challenge" -x "$work/challenge.sig" >/dev/null
for role in APK INDEX; do
    openssl dgst -sha256 -sign "$key_dir/$role.key" -out "$work/$role.sig" "$work/challenge"
    openssl dgst -sha256 -verify "$key_dir/$role.pub" -signature "$work/$role.sig" "$work/challenge" >/dev/null
done
emit_b64() {
    python3 -c 'import base64, pathlib, sys; sys.stdout.write(base64.b64encode(pathlib.Path(sys.argv[1]).read_bytes()).decode("ascii"))' "$1"
}
emit_sha() {
    python3 -c 'import hashlib, pathlib, sys; sys.stdout.write(hashlib.sha256(pathlib.Path(sys.argv[1]).read_bytes()).hexdigest())' "$1"
}
for role in APK INDEX IPK; do
    emit_b64 "$key_dir/$role.pub" | gh variable set "OPENWRT_${role}_PUBLIC_B64" --repo "$repo" --env "$environment"
    emit_sha "$key_dir/$role.pub" | gh variable set "OPENWRT_${role}_PUBLIC_SHA256" --repo "$repo" --env "$environment"
    emit_b64 "$key_dir/$role.key" | gh secret set "OPENWRT_${role}_PRIVATE_B64" --repo "$repo" --env "$environment"
done
for role in APK INDEX IPK; do
    gh variable list --repo "$repo" --env "$environment" --json name --jq '.[].name' | grep -Fx "OPENWRT_${role}_PUBLIC_B64" >/dev/null
    gh variable list --repo "$repo" --env "$environment" --json name --jq '.[].name' | grep -Fx "OPENWRT_${role}_PUBLIC_SHA256" >/dev/null
    gh secret list --repo "$repo" --env "$environment" --json name --jq '.[].name' | grep -Fx "OPENWRT_${role}_PRIVATE_B64" >/dev/null
done
echo "Happy OpenWrt signing configured. Keep a secure backup of: $key_dir"
