#!/usr/bin/env bash
# Offline. Reuse W62's patched DXVK source only in an independent work tree.
set -euo pipefail
n=$(cd "$(dirname "$0")" && pwd)
base=${AOTX_W62_STAGING_DIR:-$HOME/aotx64_staging/w62}
b=${AOTX_W10_I386_DIR:-$base/../w10_i386}
s=${AOTX_W11_DIR:-$base/../w11_compat}
export GIT_OPTIONAL_LOCKS=0 PATH="$base/toolchain/llvm-mingw/bin:$base/toolchain/venv/bin:$PATH"
mkdir -p "$s"; cd "$s"
[[ $(git -C "$base/src/dxvk" rev-parse HEAD) == 9d6f54a1ade20d1d27dd421024717a636f3d8c68 ]]
if [[ ! -d dxvk ]]; then cp -a --reflink=auto "$base/src/dxvk" .; fi
cp "$base/build/dxvk-arm64x.cross.txt" arm.txt
for a in arm i386; do
    cross=arm.txt; if [[ $a == i386 ]]; then cross=dxvk/build-win32.txt; fi
    meson setup "build-$a" dxvk --wrap-mode=nodownload --cross-file "$cross" --buildtype release --strip
    ninja -C "build-$a" -j"${JOBS:-8}"
    mkdir -p "$a"
    for name in d3d8 d3d9 d3d10core d3d11 dxgi; do
        cp "$(find "build-$a/src" -name "$name.dll")" "$a/"
    done
done
sha256sum -c "$n/w11_dxvk.sha256"
# Configured W10 tree. Separate PE-only media build (no host GStreamer).
cd "$b"
mapfile -t roots < <(head -4 "$n/w11_layers.txt" | tr ' ' '\n' | grep -vx vcruntime140_1 | sed 's/$/.dll/')
bash build.sh "${roots[@]}" d3dcompiler_39.dll msdmo.dll dxva2.dll jsproxy.dll avicap32.dll msvfw32.dll rtworkq.dll msimg32.dll
mkdir -p w11-media
sed -e 's/; cd build$/; cd w11-media/' -e 's/--without-gstreamer/--enable-winegstreamer --without-gstreamer/' -e '/^if \[\[ \$# = 0/,$d' build.sh >w11-media.sh
cat >>w11-media.sh <<'MORE'
make -s -j6 dlls/winegstreamer/{i386,aarch64}-windows/winegstreamer.dll
for a in i386 aarch64; do "$STRIP" --strip-all dlls/winegstreamer/$a-windows/winegstreamer.dll -o "$a.dll"; done
MORE
bash w11-media.sh
