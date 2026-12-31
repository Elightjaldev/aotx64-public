#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/../../.."
native=crates/runtime-core/native
arm=target/native-arm64
work=target/w21
mkdir -p "$work" "$arm"
# Example (trusted local fixture only): --live target/w21/probe.aot target/w21/probe.exe
if [[ ${1:-} == --live ]]; then
    [[ $# == 3 ]] || exit 2
    target/debug/recomp-cli verify-map "$2" >&2
    python3 - "$2" "$3" <<'PY'
import hashlib, pathlib, sys
with open(sys.argv[1], 'rb') as f:
    header = f.read(256)
if hashlib.sha256(pathlib.Path(sys.argv[2]).read_bytes()).digest() != header[16:48]:
    sys.exit('guest_image_sha256 mismatch')
PY
    dev=(adb)
    [[ -z ${ANDROID_SERIAL:-} ]] || dev+=(-s "$ANDROID_SERIAL")
    [[ $("${dev[@]}" shell getprop ro.product.model) == RMX5051 ]]
    dir=$("${dev[@]}" shell 'mktemp -d /data/local/tmp/aotx21.XXXXXXXX')
    [[ $dir =~ ^/data/local/tmp/aotx21\.[a-zA-Z0-9]+$ ]]
    cleanup() { "${dev[@]}" shell "rm -rf $dir && test ! -e $dir" || exit 1; }
    trap cleanup EXIT
    "${dev[@]}" push "$arm/w2_1_aot_loader" "$dir/loader" >&2
    "${dev[@]}" push "$2" "$dir/code.aot" >&2
    "${dev[@]}" push "$3" "$dir/input.exe" >&2
    "${dev[@]}" shell "cd $dir && chmod 700 loader && ./loader code.aot input.exe"
    exit 0
fi
# Actual Windows COFF + unwind records, no CRT. Fixed function spacing is
# shared by the independent Rust synthetic PE and the loader assertions.
if [[ ${1:-} == --pe ]]; then
    cat > "$work/probe.s" <<'ASM'
.intel_syntax noprefix
.text
.globl entry
.macro function name, index
.org 32*\index,0xcc
.seh_proc \name
\name:
.seh_endprologue
.endm
function entry,0
 mov eax,37
 call helper_add_sse
 ret
.seh_endproc
function helper_add_sse,1
 mov r10,[rsp]
 add eax,5
 addsd xmm0,xmm1
 ret
.seh_endproc
function indirect,2
 mov ecx,4
again:
 mov rax,[rip+table]
 call rax
 dec ecx
 jnz again
 ret
.seh_endproc
function tail,3
 mov rbx,[rip+table+8]
 jmp rbx
.seh_endproc
function bump,4
 inc rdx
 ret
.seh_endproc
function unsupported,5
 mov eax,41
 mov ebx,23
 addsd xmm0,xmm1
 add eax,1
 ud2
.seh_endproc
function garbage,6
 .byte 0xf3,0x0f
.seh_endproc
function missing,7
 call rax
 ret
.seh_endproc
function divide,8
 div ecx
 ret
.seh_endproc
function aligned,9
 movaps xmm0,[rax]
 ret
.seh_endproc
function memory_call,10
 call qword ptr [rip+table]
 ret
.seh_endproc
function direct_jump,11
 jmp helper_add_sse
.seh_endproc
.data
table: .quad tail,bump
ASM
    clang --target=x86_64-pc-windows-msvc -c "$work/probe.s" -o "$work/probe.obj"
    lld-link /entry:entry /nodefaultlib /subsystem:console /machine:x64 /timestamp:0 \
        /base:0x140000000 /out:"$work/probe.exe" "$work/probe.obj"
    exit 0
fi
revision=26.3.11579264
for ndk in "${ANDROID_NDK_HOME:-}" "${ANDROID_HOME:-$HOME/Android/Sdk}/ndk/$revision" \
    "${ANDROID_SDK_ROOT:-$HOME/Android/Sdk}/ndk/$revision" "$HOME/Android/Sdk/ndk/$revision"; do
    [[ -x $ndk/toolchains/llvm/prebuilt/linux-x86_64/bin/clang ]] || continue
    grep -Fxq "Pkg.Revision = $revision" "$ndk/source.properties" || continue
    cc="$ndk/toolchains/llvm/prebuilt/linux-x86_64/bin/clang"
    break
done
: "${cc:?Android NDK 26.3.11579264 required}"
flags=(--target=aarch64-linux-android21 -ffixed-x18 -Wall -Wextra -Werror -O2)
if [[ ${1:-} == --emitted ]]; then
    target/debug/recomp-cli verify-map "$2"
    python3 - "$2" > "$arm/w2_1_emitted_check.S" <<'PY'
import pathlib, struct, sys
data = pathlib.Path(sys.argv[1]).read_bytes()
off, size = struct.unpack_from('<QQ', data, 0x40)
print('.text')
for word, in struct.iter_unpack('<I', data[off:off+size]):
    print('.inst 0x%08x' % word)
PY
    "$cc" "${flags[@]}" -c "$arm/w2_1_emitted_check.S" -o "$arm/w2_1_emitted_check.o"
    exit 0
fi
bash "$native/build_native.sh"
for src in w2_1_aot_loader.c w2_1_trampoline.S; do
    "$cc" "${flags[@]}" -c "$native/$src" -o "$arm/${src%.*}.o"
done
"$cc" "${flags[@]}" -Wl,-z,max-page-size=16384 -Wl,-z,noexecstack \
   "$arm"/{w2_1_aot_loader.o,w2_1_trampoline.o,libaotx_rt.a} -o "$arm/w2_1_aot_loader"
