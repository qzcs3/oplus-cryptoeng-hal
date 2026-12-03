#!/usr/bin/env bash
# Offline verification of the ColorOS 17 V1 A52s SM7325 OPlus CryptoEng HAL.
set -uo pipefail

HERE_VERIFY="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_VERIFY="$(cd "$HERE_VERIFY/.." && pwd)"
WORK="$HERE_VERIFY/build/verify_work"
mkdir -p "$WORK"
trap 'rm -rf "$WORK"' EXIT

BIN="${1:-$HERE_VERIFY/dist/vendor/bin/hw/vendor.oplus.hardware.cryptoeng@1.0-service}"
[ -f "$BIN" ] || { echo "FAIL: $BIN does not exist"; exit 1; }

fail=0
check() {
    local name="$1"; shift
    if "$@" >/dev/null 2>&1; then
        echo "PASS  $name"
    else
        echo "FAIL  $name"
        fail=1
    fi
}

echo "== artifact =="
file "$BIN"

check "ELF64 AArch64 PIE" bash -c "file '$BIN' | grep -q 'ELF 64-bit LSB pie executable, ARM aarch64'"
check "Android linker64" bash -c "file '$BIN' | grep -q '/system/bin/linker64'"

echo
echo "== dynamic dependencies (strict LL-NDK) =="
NEEDED="$(llvm-readelf -d "$BIN" 2>/dev/null | grep NEEDED | sed 's/.*\[\(.*\)\]/\1/')"
echo "$NEEDED" | sed 's/^/  /'
for lib in $NEEDED; do
    case "$lib" in
        libc.so|libdl.so|libm.so|liblog.so|libbinder_ndk.so)
            echo "PASS  $lib is LL-NDK / bionic core" ;;
        *)
            echo "FAIL  $lib is NOT allowed in vendor LL-NDK binary"
            fail=1 ;;
    esac
done

echo
echo "== VINTF stability import =="
llvm-nm -D --undefined-only "$BIN" > "$WORK/undef.txt" 2>/dev/null
if grep -q 'AIBinder_markVintfStability' "$WORK/undef.txt"; then
    echo "PASS  AIBinder_markVintfStability imported"
else
    echo "FAIL  AIBinder_markVintfStability NOT imported (VINTF stability broken!)"
    fail=1
fi

echo
echo "== interface identity (ColorOS 17 V1) =="
llvm-strings -n 6 "$BIN" > "$WORK/strings.txt"
if grep -qx 'vendor.oplus.hardware.cryptoeng.ICryptoeng' "$WORK/strings.txt"; then
    echo "PASS  AIDL descriptor matches vendor.oplus.hardware.cryptoeng.ICryptoeng"
else
    echo "FAIL  AIDL descriptor missing"
    fail=1
fi
if grep -qx '765136eb397eb5b85ee1e089d8fec72c15e266b3' "$WORK/strings.txt"; then
    echo "PASS  ColorOS 17 V1 interface hash present"
else
    echo "FAIL  ColorOS 17 V1 interface hash missing"
    fail=1
fi
if grep -qx 'vendor.oplus.hardware.cryptoeng.ICryptoeng/default' "$WORK/strings.txt"; then
    echo "PASS  service instance vendor.oplus.hardware.cryptoeng.ICryptoeng/default present"
else
    echo "FAIL  service instance missing"
    fail=1
fi

echo
echo "== ABI parity vs donor V1-ndk.so (if present) =="
DONOR_NDK="$ROOT_VERIFY/../../Decompilation/oplus-cryptoeng/oplus-cryptoeng_V1/bin/vendor.oplus.hardware.cryptoeng-V1-ndk.so"
GEN_OBJ="$(find "$HERE_VERIFY/build/obj" -name '*ICryptoeng.cpp.o' 2>/dev/null | head -n 1 || true)"
if [ -f "$DONOR_NDK" ] && [ -n "$GEN_OBJ" ] && [ -f "$GEN_OBJ" ]; then
    llvm-nm -D --defined-only "$DONOR_NDK" | awk '$3 ~ /^_ZN4aidl.*11BpCryptoeng[0-9]/ {print $3}' | sort -u > "$WORK/donor_bp.txt"
    llvm-nm --defined-only "$GEN_OBJ" | awk '$3 ~ /^_ZN4aidl.*11BpCryptoeng[0-9]/ {print $3}' | sed 's/St6__ndk1/St3__1/g' | sort -u > "$WORK/gen_bp.txt"
    DONOR_CNT="$(wc -l < "$WORK/donor_bp.txt")"
    if diff -u "$WORK/donor_bp.txt" "$WORK/gen_bp.txt" > "$WORK/bp_diff.txt"; then
        echo "PASS  BpCryptoeng method signatures 100% identical to donor V1-ndk.so ($DONOR_CNT/$DONOR_CNT)"
    else
        echo "FAIL  BpCryptoeng symbol mismatch vs donor V1-ndk.so:"
        cat "$WORK/bp_diff.txt"
        fail=1
    fi
else
    echo "SKIP  donor V1-ndk.so or generated ICryptoeng.cpp.o not found"
fi

echo
echo "== verified A52s paths =="
for needle in \
    /data/vendor_de/0/cryptoeng/cryptoeng_state.bin \
    /vendor/lib64/liboemcrypto.so; do
    if grep -qxF "$needle" "$WORK/strings.txt"; then
        echo "PASS  $needle"
    else
        echo "FAIL  $needle missing from binary"
        fail=1
    fi
done

echo
echo "== forbidden proprietary / Treble-violation strings =="
for bad in \
    /proc/oplus_secure_common/ \
    libQSEEComAPI.so \
    libGPTEE_vendor.so \
    librpmbengclient.so \
    persist.sys. \
    /system/bin/service \
    /dev/block/by-name/; do
    if grep -qF "$bad" "$WORK/strings.txt"; then
        echo "FAIL  forbidden string still present: $bad"
        fail=1
    else
        echo "PASS  absent: $bad"
    fi
done

echo
if [ "$fail" -eq 0 ]; then
    echo "ALL CHECKS PASSED"
else
    echo "SOME CHECKS FAILED"
fi
exit "$fail"
