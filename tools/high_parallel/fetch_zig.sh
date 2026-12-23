#!/usr/bin/env bash
# Download the Zig release the image builds with and verify it before unpacking.
#
# Usage: fetch_zig.sh <amd64|arm64> <destination directory>
#
# The hashes are the "shasum" values for 0.16.0 in
# https://ziglang.org/download/index.json. Update them with ZIG_VERSION.
set -euo pipefail

ZIG_VERSION="0.16.0"

case "${1:-}" in
  amd64)
    zig_arch="x86_64-linux"
    zig_sha256="70e49664a74374b48b51e6f3fdfbf437f6395d42509050588bd49abe52ba3d00"
    ;;
  arm64)
    zig_arch="aarch64-linux"
    zig_sha256="ea4b09bfb22ec6f6c6ceac57ab63efb6b46e17ab08d21f69f3a48b38e1534f17"
    ;;
  *)
    echo "unsupported TARGETARCH=${1:-}" >&2
    exit 1
    ;;
esac
destination="${2:?destination directory is required}"

work="$(mktemp -d)"
trap 'rm -rf "${work}"' EXIT

curl -fsSL "https://ziglang.org/download/${ZIG_VERSION}/zig-${zig_arch}-${ZIG_VERSION}.tar.xz" \
  -o "${work}/zig.tar.xz"
echo "${zig_sha256}  ${work}/zig.tar.xz" | sha256sum --check --strict
mkdir -p "${destination}"
tar -xJf "${work}/zig.tar.xz" -C "${destination}" --strip-components=1
