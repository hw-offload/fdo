#!/usr/bin/env bash
# Build fdo-tools_<version>_arm64.deb from hw-offload/fdo/tools/ + uapi/fdo.yaml.
set -euo pipefail

VERSION="${1:-1.0.0}"
ARCH="${2:-arm64}"
OUT_DIR="${3:-$(pwd)/build}"
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"

# fdo-ctl is compiled with $CC, so a foreign ARCH needs a matching cross CC.
HOST_ARCH="$(dpkg --print-architecture)"
if [[ "$ARCH" != "$HOST_ARCH" && -z "${CC:-}" ]]; then
  echo "ERROR: ARCH=$ARCH differs from host $HOST_ARCH; set CC to a $ARCH compiler" >&2
  exit 2
fi

STAGE="$(mktemp -d)"
trap 'rm -rf "$STAGE"' EXIT

make -C "$ROOT/tools/fdo-ctl" clean all

mkdir -p \
  "$STAGE/DEBIAN" \
  "$STAGE/usr/local/bin" \
  "$STAGE/usr/lib/fdo-tools/python" \
  "$STAGE/usr/share/ynl/specs"

install -m 0755 "$ROOT/tools/fdo-ctl/fdo-ctl" "$STAGE/usr/local/bin/fdo-ctl"
install -m 0755 "$ROOT/tools/fdo-check/fdo-check" "$STAGE/usr/local/bin/fdo-check"
install -m 0644 "$ROOT/tools/fdo-check/fdo_check_capability.py" "$STAGE/usr/lib/fdo-tools/python/fdo_check_capability.py"
install -m 0644 "$ROOT/tools/fdo-check/frontier_capability.py" "$STAGE/usr/lib/fdo-tools/python/frontier_capability.py"
install -m 0755 "$ROOT/tools/pcd-snapshot/pcd-snapshot" "$STAGE/usr/local/bin/pcd-snapshot"
install -m 0755 "$ROOT/tools/fdo-ipfix-exporter/fdo-ipfix-exporter.py" "$STAGE/usr/local/bin/fdo-ipfix-exporter"
install -m 0644 "$ROOT/uapi/fdo.yaml" "$STAGE/usr/share/ynl/specs/fdo.yaml"

cat > "$STAGE/DEBIAN/control" <<EOF
Package: fdo-tools
Version: ${VERSION}
Architecture: ${ARCH}
Maintainer: VyOS Frontier Maintainers <maintainers@hw-offload.invalid>
Depends: libc6, libmnl0, python3
Description: FDO DPAA1 hardware offload userspace CLI, diagnostics and IPFIX exporter
EOF

mkdir -p "$OUT_DIR"
dpkg-deb --build --root-owner-group "$STAGE" "$OUT_DIR/fdo-tools_${VERSION}_${ARCH}.deb"
echo "Built $OUT_DIR/fdo-tools_${VERSION}_${ARCH}.deb"
