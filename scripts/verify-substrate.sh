#!/usr/bin/env bash
# verify-substrate.sh — Apply linux/substrate/<series>/ onto a pristine Linux
# kernel, cross-compile all patched DPAA1/FMan/QBMan/CAAM/Netfilter/XFRM
# subsystems + out-of-tree linux/kmod/fdo.o, and audit symbol resolution.
# --full-module also links vmlinux and all modules, then builds fdo.ko through
# modpost against the resulting Module.symvers (much slower).
#
# Usage:
#   scripts/verify-substrate.sh --version 6.18.71 --substrate 6.18 \
#       [--source-url https://...] [--tarball /path/to/linux.tar.xz] \
#       [--cache-dir /path/to/cache] [--work-dir /tmp/dir] [--full-module]
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"

VERSION=""
SUBSTRATE=""
SOURCE_URL=""
TARBALL=""
CACHE_DIR="${TMPDIR:-/tmp}/fdo-kernel-cache"
WORK_DIR=""
KEEP_WORK=0
FULL_MODULE=0

while (( $# )); do
    case "$1" in
        --version)    VERSION="$2"; shift 2 ;;
        --substrate)  SUBSTRATE="$2"; shift 2 ;;
        --source-url) SOURCE_URL="$2"; shift 2 ;;
        --tarball)    TARBALL="$2"; shift 2 ;;
        --cache-dir)  CACHE_DIR="$2"; shift 2 ;;
        --work-dir)   WORK_DIR="$2"; KEEP_WORK=1; shift 2 ;;
        --full-module) FULL_MODULE=1; shift ;;
        -h|--help)
            sed -n '2,11p' "$0"
            exit 0
            ;;
        *)
            echo "ERROR: unknown argument '$1'" >&2
            exit 2
            ;;
    esac
done

if [[ -z "$VERSION" || -z "$SUBSTRATE" ]]; then
    echo "ERROR: --version and --substrate are required" >&2
    exit 2
fi

SERIES_DIR="$REPO_ROOT/linux/substrate/$SUBSTRATE"
if [[ ! -f "$SERIES_DIR/series" ]]; then
    echo "ERROR: missing $SERIES_DIR/series" >&2
    exit 1
fi

ARCH="${ARCH:-arm64}"
if [[ -z "${CROSS_COMPILE+x}" ]]; then
    if [[ "$(uname -m)" == "aarch64" ]]; then
        CROSS_COMPILE=""
    else
        CROSS_COMPILE="aarch64-linux-gnu-"
    fi
fi
export ARCH CROSS_COMPILE

if [[ -z "$WORK_DIR" ]]; then
    WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/fdo-verify-${VERSION}.XXXXXX")"
fi
cleanup() {
    if [[ "$KEEP_WORK" -eq 0 && -n "$WORK_DIR" && -d "$WORK_DIR" ]]; then
        cd /
        rm -rf "$WORK_DIR" 2>/dev/null || true
    fi
}
trap cleanup EXIT

mkdir -p "$CACHE_DIR" "$WORK_DIR"

KDIR="$WORK_DIR/linux-$VERSION"

# 1. Obtain pristine kernel source (tarball if available, else shallow git tag)
if [[ -z "$TARBALL" && -n "$SOURCE_URL" ]]; then
    TAR_NAME="$(basename "$SOURCE_URL")"
    TARBALL="$CACHE_DIR/$TAR_NAME"
    if [[ ! -s "$TARBALL" ]]; then
        echo "=== Downloading $SOURCE_URL -> $TARBALL ==="
        curl -fSL --retry 3 --retry-delay 5 -o "${TARBALL}.tmp" "$SOURCE_URL"
        mv "${TARBALL}.tmp" "$TARBALL"
    else
        echo "=== Reusing cached tarball $TARBALL ==="
    fi
fi

if [[ -n "$TARBALL" && -s "$TARBALL" ]]; then
    echo "=== Extracting $TARBALL ==="
    mkdir -p "$KDIR"
    tar -xf "$TARBALL" --strip-components=1 -C "$KDIR"
else
    echo "=== Shallow cloning v$VERSION from torvalds/linux.git ==="
    git clone --depth 1 --branch "v$VERSION" \
        https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git "$KDIR"
fi

# 2. Apply linux/substrate/<series>/series cleanly via git apply --3way
cd "$KDIR"
if [[ ! -d .git ]]; then
    git init -q
    git config user.name "fdo-ci"
    git config user.email "fdo-ci@localhost"
    git config commit.gpgsign false
    git add -A
    git commit -q --no-gpg-sign -m "pristine linux-$VERSION"
fi

echo "=== Applying linux/substrate/$SUBSTRATE/series onto linux-$VERSION ==="
while read -r p; do
    echo "  -> $p"
    git apply --3way "$SERIES_DIR/$p"
done < <(grep -vE '^\s*(#|$)' "$SERIES_DIR/series")

# 3. Configure minimal ARM64 DPAA1/FDO kernel
echo "=== Configuring ARM64 DPAA1/FDO Kconfig ==="
make ARCH="$ARCH" CROSS_COMPILE="$CROSS_COMPILE" defconfig >/dev/null
KCONFIG_ALLCONFIG=0 "$KDIR/scripts/kconfig/merge_config.sh" -m -O "$KDIR" \
    "$KDIR/.config" "$REPO_ROOT/scripts/fdo-ci.config" >/dev/null
make ARCH="$ARCH" CROSS_COMPILE="$CROSS_COMPILE" olddefconfig >/dev/null
make ARCH="$ARCH" CROSS_COMPILE="$CROSS_COMPILE" -j"$(nproc)" prepare modules_prepare >/dev/null

# Verify critical substrate symbols stuck in .config
for sym in CONFIG_FSL_FMAN=y CONFIG_FSL_DPAA_ETH=y \
           CONFIG_FSL_QMAN_CEETM=y CONFIG_DPAA_FLAVOR_OPS=y \
           CONFIG_CRYPTO_DEV_FSL_CAAM_CRYPTO_API_QI=y CONFIG_XFRM_OFFLOAD=y; do
    if ! grep -qx "$sym" "$KDIR/.config"; then
        echo "ERROR: expected $sym missing from merged .config" >&2
        exit 1
    fi
done

# 4. Build patched kernel subsystems
echo "=== Building patched subsystems (ARCH=$ARCH CROSS_COMPILE=${CROSS_COMPILE:-native}) ==="
# Linux 6.12 keeps the flow path lookup in nft_flow_offload.c.
PATH_OBJ=()
[[ -f net/netfilter/nf_flow_table_path.c ]] && PATH_OBJ=(net/netfilter/nf_flow_table_path.o)
make ARCH="$ARCH" CROSS_COMPILE="$CROSS_COMPILE" -j"$(nproc)" \
    drivers/net/ethernet/freescale/fman/built-in.a \
    drivers/net/ethernet/freescale/dpaa/built-in.a \
    drivers/soc/fsl/qbman/built-in.a \
    drivers/crypto/caam/caam.o \
    drivers/crypto/caam/caam_jr.o \
    net/core/dev.o \
    net/netfilter/nf_flow_table_core.o \
    net/netfilter/nf_flow_table_ip.o \
    net/netfilter/nf_flow_table_offload.o \
    "${PATH_OBJ[@]}" \
    net/netfilter/nft_flow_offload.o \
    net/xfrm/built-in.a

# 5. Build out-of-tree linux/kmod/fdo.o in sandbox copy (keeps repo tree clean)
echo "=== Building out-of-tree linux/kmod/fdo.o ==="
mkdir -p "$WORK_DIR/fdo-src"
cp -a "$REPO_ROOT/core" "$REPO_ROOT/linux" "$REPO_ROOT/uapi" "$WORK_DIR/fdo-src/"
make -C "$KDIR" M="$WORK_DIR/fdo-src/linux/kmod" \
    ARCH="$ARCH" CROSS_COMPILE="$CROSS_COMPILE" CONFIG_NET_FDO=m \
    -j"$(nproc)" fdo.o

FDO_O="$WORK_DIR/fdo-src/linux/kmod/fdo.o"
NM_BIN="${CROSS_COMPILE}nm"

# 6. Symbol audits
if "$NM_BIN" -u "$FDO_O" | grep -E 'fman_pcd_'; then
    echo "FAIL: fdo.o still imports in-kernel fman_pcd_* symbols!" >&2
    exit 1
fi
echo "PASS: 0 in-kernel fman_pcd_* imports in fdo.o"

EXP_SYMS="$WORK_DIR/exported_syms.txt"
"$NM_BIN" \
    drivers/net/ethernet/freescale/fman/built-in.a \
    drivers/net/ethernet/freescale/dpaa/built-in.a \
    drivers/soc/fsl/qbman/built-in.a \
    drivers/crypto/caam/caam.o \
    drivers/crypto/caam/caam_jr.o \
    net/core/dev.o \
    net/netfilter/nf_flow_table_*.o \
    net/netfilter/nft_flow_offload.o \
    net/xfrm/built-in.a 2>/dev/null | \
    awk '$2=="T" || $2=="D" || $2=="R" {print $3}' | sort -u > "$EXP_SYMS"

MISSING=0
CHECKED=0
for sym in $("$NM_BIN" -u "$FDO_O" | awk '{print $2}' | \
    grep -E '^(fman_|dpaa_|fdo_substrate_|fdo_get_substrate_info|caam_esp_|qman_|bman_|nf_flow_)'); do
    CHECKED=$((CHECKED + 1))
    if ! grep -qx "$sym" "$EXP_SYMS"; then
        echo "MISSING SYMBOL on linux-$VERSION: $sym" >&2
        MISSING=$((MISSING + 1))
    fi
done

echo "PASS: linux-$VERSION (substrate $SUBSTRATE) checked $CHECKED DPAA/FMan/QMan/BMan/CAAM/substrate/nf_flow imports -> $MISSING missing"
if [[ "$MISSING" -ne 0 ]]; then
    exit 1
fi

if [[ "$FULL_MODULE" -eq 0 ]]; then
    exit 0
fi

# 7. Link the whole kernel: vmlinux catches built-in callers of symbols that
# only fdo.ko provides, and Module.symvers gives modpost real export data.
echo "=== Linking vmlinux and all modules (full Module.symvers) ==="
make ARCH="$ARCH" CROSS_COMPILE="$CROSS_COMPILE" -j"$(nproc)" vmlinux modules >/dev/null
echo "PASS: linux-$VERSION vmlinux links with substrate $SUBSTRATE"

echo "=== Building linux/kmod/fdo.ko through modpost ==="
MODPOST_LOG="$WORK_DIR/fdo-modpost.log"
make -C "$KDIR" M="$WORK_DIR/fdo-src/linux/kmod" \
    ARCH="$ARCH" CROSS_COMPILE="$CROSS_COMPILE" CONFIG_NET_FDO=m \
    -j"$(nproc)" modules 2>&1 | tee "$MODPOST_LOG"
if grep -E 'modpost: .*(undefined|Module\.symvers is missing)' "$MODPOST_LOG"; then
    echo "FAIL: modpost could not resolve fdo.ko against linux-$VERSION" >&2
    exit 1
fi

FDO_KO="$WORK_DIR/fdo-src/linux/kmod/fdo.ko"
KREL="$(make -s ARCH="$ARCH" CROSS_COMPILE="$CROSS_COMPILE" kernelrelease)"
"${CROSS_COMPILE}objcopy" -O binary --only-section=.modinfo "$FDO_KO" "$WORK_DIR/fdo.modinfo"
MODINFO="$(tr '\0' '\n' < "$WORK_DIR/fdo.modinfo")"
VERMAGIC="$(sed -n 's/^vermagic=//p' <<<"$MODINFO")"
if [[ "$VERMAGIC" != "$KREL "* ]]; then
    echo "FAIL: fdo.ko vermagic '$VERMAGIC' does not match kernel release '$KREL'" >&2
    exit 1
fi
echo "PASS: fdo.ko vermagic '$VERMAGIC'; depends=$(sed -n 's/^depends=//p' <<<"$MODINFO")"
