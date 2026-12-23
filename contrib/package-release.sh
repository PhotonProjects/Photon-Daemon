#!/bin/sh
# Packages the release binaries into a directory ready to attach to a GitHub
# release. Used by .github/workflows/release.yml, and by hand to build a
# release locally:
#
#   cargo zigbuild --release --locked --target x86_64-unknown-linux-gnu.2.28
#   cargo zigbuild --release --locked --target aarch64-unknown-linux-gnu.2.28
#   contrib/package-release.sh v0.1.0 dist
#
# Output:
#   photon-daemon_linux_amd64, photon-daemon_linux_arm64
#       bare binaries, what the install one-liner of the README downloads;
#   photon-daemon_<version>_linux_<arch>.tar.gz
#       the binary with LICENSE, README.md and the systemd unit;
#   SHA256SUMS
#       checksums of all of the above.
set -eu

usage="usage: package-release.sh <version> <output dir> [cargo target dir]"
version=${1:?$usage}
out=${2:?$usage}
target=${3:-${CARGO_TARGET_DIR:-target}}
version=${version#v}

cd "$(dirname "$0")/.."
mkdir -p "$out"
# Fixed timestamp and ownership, so packaging the same binaries twice gives
# the same archives.
mtime=$(git log -1 --format=%cI 2>/dev/null || date -u +%Y-%m-%dT%H:%M:%SZ)

for pair in amd64:x86_64 arm64:aarch64; do
    arch=${pair%%:*}
    bin="$target/${pair##*:}-unknown-linux-gnu/release/photon-daemon"
    if [ ! -x "$bin" ]; then
        echo "missing $bin, build it first" >&2
        exit 1
    fi
    install -m 0755 "$bin" "$out/photon-daemon_linux_$arch"

    name="photon-daemon_${version}_linux_$arch"
    stage=$(mktemp -d)
    install -d -m 0755 "$stage/$name"
    install -m 0755 "$bin" "$stage/$name/photon-daemon"
    install -m 0644 LICENSE README.md contrib/photon-daemon.service "$stage/$name/"
    tar -C "$stage" --sort=name --owner=0 --group=0 --numeric-owner --mtime="$mtime" \
        -cf - "$name" | gzip -9n > "$out/$name.tar.gz"
    rm -rf "$stage"
done

(cd "$out" && sha256sum photon-daemon_* > SHA256SUMS)
echo "release files in $out:"
ls -l "$out"
