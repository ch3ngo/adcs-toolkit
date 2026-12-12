#!/usr/bin/env bash
#
# build.sh - cross-compile MockKSP for x64 Windows from WSL.
#
# Requires: x86_64-w64-mingw32-gcc (mingw-w64). No C++ toolchain needed.
# Output:   bin/mockksp.dll, bin/mockksp-broker.exe, bin/ksptest.exe
#
set -euo pipefail

ROOT="$(cd "$(dirname "$0")" && pwd)"
CC="${CC:-x86_64-w64-mingw32-gcc}"
OBJDUMP="${OBJDUMP:-x86_64-w64-mingw32-objdump}"
BIN="$ROOT/bin"

CFLAGS=(
    -O2
    -Wall
    -Wextra
    -Wno-unused-parameter
    -D_WIN32_WINNT=0x0A00
    -DUNICODE
    -D_UNICODE
    -I"$ROOT/include"
)
LIBS=(-lncrypt -lbcrypt -ladvapi32)

if ! command -v "$CC" >/dev/null 2>&1; then
    echo "error: $CC not found. Install with: apt install gcc-mingw-w64-x86-64" >&2
    exit 1
fi

mkdir -p "$BIN"

echo "[1/3] mockksp.dll"
"$CC" "${CFLAGS[@]}" -shared -static-libgcc \
    -o "$BIN/mockksp.dll" \
    "$ROOT/src/mockksp.c" "$ROOT/src/wire.c" \
    "${LIBS[@]}"

echo "[2/3] mockksp-broker.exe"
"$CC" "${CFLAGS[@]}" -municode -static-libgcc \
    -o "$BIN/mockksp-broker.exe" \
    "$ROOT/src/broker.c" "$ROOT/src/wire.c" \
    "${LIBS[@]}"

echo "[3/3] ksptest.exe"
"$CC" "${CFLAGS[@]}" -municode -static-libgcc \
    -o "$BIN/ksptest.exe" \
    "$ROOT/test/ksptest.c" "$ROOT/src/wire.c" \
    "${LIBS[@]}"

# The brief names test/ksptest.exe; keep a copy next to the source too.
cp -f "$BIN/ksptest.exe" "$ROOT/test/ksptest.exe"

echo
echo "verifying exports"
EXPORTS="$("$OBJDUMP" -p "$BIN/mockksp.dll" | grep "GetKeyStorageInterface" || true)"
if [ -z "$EXPORTS" ]; then
    echo "error: GetKeyStorageInterface is not exported" >&2
    exit 1
fi
echo "  $EXPORTS"

echo
ls -l "$BIN"
echo "build ok"
