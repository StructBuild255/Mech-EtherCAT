#!/usr/bin/env bash
# Deterministic v1.2 Debian amd64 Package Builder & Gate Runner for Mech-EtherCAT
# Statically compiles vendored SOEM v1.4.0 + Dlang CiA 402 master for portable baseline x86-64 (Atom-safe).
set -euo pipefail
umask 022

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
ABI_ROOT="${MECH_ABI_DIR:-$REPO_ROOT/../Mech-ABI}"

PKG_NAME="mech-ethercat"
PKG_VERSION="${PKG_VERSION:-0.2.2}"
ARCH="amd64"
DEB_FILE="${PKG_NAME}_${PKG_VERSION}_${ARCH}.deb"
DIST_DIR="$REPO_ROOT/dist"

if [ ! -d "$ABI_ROOT/source/mech/abi" ]; then
    echo "[FAIL] Mech-ABI not found at $ABI_ROOT" >&2
    exit 1
fi

STAGE_TMP="$(mktemp -d /tmp/mech-ethercat-deb.XXXXXX)"
cleanup() {
    rm -rf "$STAGE_TMP"
}
trap cleanup EXIT

echo "==> [1/6] Running Mech-ABI v0.5.0 contract verification gate..."
"$ABI_ROOT/scripts/test_abi.sh"

echo "==> [2/6] Compiling vendored SOEM v1.4.0 + C99 shim static archive (baseline x86-64)..."
CMAKE_BUILD="$STAGE_TMP/cmake_soem"
cmake -S "$REPO_ROOT" -B "$CMAKE_BUILD" -DCMAKE_BUILD_TYPE=Release >/dev/null
cmake --build "$CMAKE_BUILD" -j"$(nproc)" >/dev/null
SOEM_A="$CMAKE_BUILD/libsoem_shim.a"
[ -f "$SOEM_A" ] || { echo "[FAIL] libsoem_shim.a was not produced" >&2; exit 1; }

echo "==> [3/6] Linking standalone mech-ethercat binary (Atom Goldmont -mcpu=goldmont ISA)..."
ECAT_BIN="$STAGE_TMP/mech-ethercat"
ldc2 -O3 -release -boundscheck=on -wi \
    -mcpu=goldmont -mattr=-avx,-avx2,-bmi,-bmi2,-fma,-lzcnt \
    -link-defaultlib-shared=false \
    -I="$ABI_ROOT/source" \
    "$ABI_ROOT/source/mech/abi/package.d" \
    "$ABI_ROOT/source/mech/abi/shm.d" \
    "$ABI_ROOT/source/mech/abi/io_shm.d" \
    "$ABI_ROOT/source/mech/abi/intercom.d" \
    "$ABI_ROOT/source/mech/abi/motion.d" \
    "$REPO_ROOT/src/mech_ethercat.d" \
    "$SOEM_A" \
    -L=-lpthread \
    -L=-lrt \
    -L=-lm \
    -L=-ldl \
    -od="$STAGE_TMP/d_objs" \
    -of="$ECAT_BIN"

strip --strip-unneeded "$ECAT_BIN"

verify_atom_isa() {
    local bin_path="$1"
    local dis_file="$STAGE_TMP/disasm.txt"
    local isa_regex='%ymm|%zmm|\b(vmov[a-z0-9]*|vpxor[a-z0-9]*|vxorps|vxorpd|vpadd[a-z0-9]*|vpsub[a-z0-9]*|vpcmpeq[a-z0-9]*|vzeroupper|vzeroall|vfmadd[a-z0-9]*|vfmsub[a-z0-9]*|vfnmadd[a-z0-9]*|vfnmsub[a-z0-9]*|andn|bextr|blsi|blsmsk|blsr|shlx|shrx|sarx|mulx|rorx|bzhi|pdep|pext|lzcnt)\b'
    objdump -d "$bin_path" > "$dis_file"
    local hits
    hits="$(grep -Ec "$isa_regex" "$dis_file" || true)"
    if [ "$hits" -ne 0 ]; then
        echo "[FAIL] Non-portable AVX/AVX2/BMI1/BMI2/FMA/LZCNT instructions ($hits hits) leaked into $bin_path!" >&2
        grep -E "$isa_regex" "$dis_file" | head -n 15 >&2
        exit 1
    fi
    echo "[PASS] Atom-ISA gate verified: 0 AVX/AVX2/BMI1/BMI2/FMA/LZCNT instructions in $(basename "$bin_path")."
}

echo "==> [4/6] Enforcing objdump Atom-ISA baseline gate (zero AVX/AVX2/BMI1/BMI2/FMA/LZCNT)..."
verify_atom_isa "$ECAT_BIN"

# Verify zero non-glibc dynamic library dependencies
readelf -d "$ECAT_BIN" > "$STAGE_TMP/dyn.txt"
if grep -Eq "libsoem|libphobos" "$STAGE_TMP/dyn.txt"; then
    echo "[FAIL] Unexpected external shared library dependency in mech-ethercat!" >&2
    cat "$STAGE_TMP/dyn.txt" >&2
    exit 1
fi

echo "==> [5/6] Running deterministic CiA 402 ECR60 --selftest, --discover-json, --scan, --status & MECH_ECAT_IFACE=none gates..."
"$ECAT_BIN" --version
"$ECAT_BIN" --selftest
bash "$REPO_ROOT/scripts/apply-ethercat-conf" --selftest
DISC_JSON="$("$ECAT_BIN" --discover-json)"
echo "$DISC_JSON" | grep -q '"subsystem":"ethercat_discovery"'
if "$ECAT_BIN" --discover-json --discovery-out "$STAGE_TMP/disc.json" >/dev/null 2>&1; then
    echo "[FAIL] --discover-json failed to reject extra arguments!" >&2
    exit 1
fi
SCAN_OUT="$("$ECAT_BIN" --scan)"
echo "$SCAN_OUT"
SCAN_JSON="$("$ECAT_BIN" --scan --json)"
echo "$SCAN_JSON" | grep -q '"ok":true'
STATUS_JSON="$("$ECAT_BIN" --status --json --shm "$STAGE_TMP/no_shm" --manifest "$STAGE_TMP/no_manifest.json" --config "$REPO_ROOT/packaging/ethercat.conf")"
echo "$STATUS_JSON" | grep -q '"ok":true'
IDLE_OUT="$("$ECAT_BIN" --iface none --config "$REPO_ROOT/packaging/ethercat.conf")"
echo "$IDLE_OUT"
echo "$IDLE_OUT" | grep -q "MECH_ECAT_IFACE=none"

echo "==> [6/6] Staging FHS v1.2 rootfs & running Debian smoke checks..."
PKGROOT="$STAGE_TMP/pkgroot"
mkdir -p \
    "$PKGROOT/DEBIAN" \
    "$PKGROOT/usr/lib/mech/mech-ethercat/libexec" \
    "$PKGROOT/usr/bin" \
    "$PKGROOT/etc/mech/packages.d" \
    "$PKGROOT/lib/systemd/system"

sed \
    -e "s/@VERSION@/${PKG_VERSION}/g" \
    -e "s/@ARCH@/${ARCH}/g" \
    "$REPO_ROOT/packaging/DEBIAN/control.in" > "$PKGROOT/DEBIAN/control"

install -m 0644 "$REPO_ROOT/packaging/DEBIAN/conffiles" "$PKGROOT/DEBIAN/conffiles"
install -m 0755 "$REPO_ROOT/packaging/DEBIAN/postinst"  "$PKGROOT/DEBIAN/postinst"
install -m 0755 "$REPO_ROOT/packaging/DEBIAN/prerm"     "$PKGROOT/DEBIAN/prerm"
install -m 0755 "$REPO_ROOT/packaging/DEBIAN/postrm"    "$PKGROOT/DEBIAN/postrm"

install -m 0755 "$ECAT_BIN"                                   "$PKGROOT/usr/lib/mech/mech-ethercat/mech-ethercat"
install -m 0755 "$REPO_ROOT/scripts/tune-ethercat-nic"        "$PKGROOT/usr/lib/mech/mech-ethercat/libexec/tune-ethercat-nic"
install -m 0755 "$REPO_ROOT/scripts/apply-ethercat-conf"      "$PKGROOT/usr/lib/mech/mech-ethercat/libexec/apply-ethercat-conf"
install -m 0644 "$REPO_ROOT/LICENSE"                          "$PKGROOT/usr/lib/mech/mech-ethercat/LICENSE"
install -m 0644 "$REPO_ROOT/NOTICE"                           "$PKGROOT/usr/lib/mech/mech-ethercat/NOTICE"
install -m 0644 "$REPO_ROOT/vendor/soem/LICENSE"              "$PKGROOT/usr/lib/mech/mech-ethercat/LICENSE.SOEM"
ln -s ../lib/mech/mech-ethercat/mech-ethercat                 "$PKGROOT/usr/bin/mech-ethercat"

install -m 0644 "$REPO_ROOT/packaging/ethercat.conf"          "$PKGROOT/etc/mech/ethercat.conf"
install -m 0644 "$REPO_ROOT/packaging/mech-ethercat.json"     "$PKGROOT/etc/mech/packages.d/mech-ethercat.json"
install -m 0644 "$REPO_ROOT/packaging/mech-ethercat.service"  "$PKGROOT/lib/systemd/system/mech-ethercat.service"

OUT_TMP_DEB="$STAGE_TMP/$DEB_FILE"
dpkg-deb --build --root-owner-group "$PKGROOT" "$OUT_TMP_DEB" >/dev/null

dpkg-deb --contents "$OUT_TMP_DEB" > "$STAGE_TMP/contents.txt"
awk '{print $6}' "$STAGE_TMP/contents.txt" > "$STAGE_TMP/paths.txt"
dpkg-deb --info "$OUT_TMP_DEB" > "$STAGE_TMP/info.txt"

grep -q "Architecture: amd64" "$STAGE_TMP/info.txt"
grep -q "Depends: libc6, iproute2, ethtool" "$STAGE_TMP/info.txt"

for req in \
    "./usr/lib/mech/mech-ethercat/mech-ethercat" \
    "./usr/lib/mech/mech-ethercat/libexec/tune-ethercat-nic" \
    "./usr/lib/mech/mech-ethercat/libexec/apply-ethercat-conf" \
    "./usr/bin/mech-ethercat" \
    "./etc/mech/ethercat.conf" \
    "./etc/mech/packages.d/mech-ethercat.json" \
    "./lib/systemd/system/mech-ethercat.service"; do
    if ! grep -Fxq "$req" "$STAGE_TMP/paths.txt"; then
        echo "[FAIL] Missing required FHS path in .deb: $req" >&2
        exit 1
    fi
done

while IFS= read -r cf; do
    [ -z "$cf" ] && continue
    case "$cf" in
        /etc/mech/*) ;;
        *) echo "[FAIL] Conffile $cf outside /etc/mech/" >&2; exit 1 ;;
    esac
    [ -f "$PKGROOT$cf" ] || { echo "[FAIL] Conffile $cf missing" >&2; exit 1; }
done < "$PKGROOT/DEBIAN/conffiles"

UNIT_FILE="$PKGROOT/lib/systemd/system/mech-ethercat.service"
grep -q "^Restart=on-failure" "$UNIT_FILE"
grep -q "^After=network-online.target mech-studio.service" "$UNIT_FILE"
grep -q "^ReadWritePaths=/var/lib/mech/mech-ethercat" "$UNIT_FILE"
grep -q "^AmbientCapabilities=CAP_NET_RAW CAP_NET_ADMIN CAP_SYS_NICE CAP_IPC_LOCK" "$UNIT_FILE"

mkdir -p "$DIST_DIR"
cp -f "$OUT_TMP_DEB" "$DIST_DIR/$DEB_FILE"
echo "[PASS] Built and verified $DIST_DIR/$DEB_FILE ($(stat -c '%s' "$DIST_DIR/$DEB_FILE") bytes)"
