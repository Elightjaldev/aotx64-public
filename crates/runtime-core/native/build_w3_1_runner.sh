#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/../../.."

native=crates/runtime-core/native
arm=target/native-arm64
work=target/w31
mkdir -p "$work" "$arm"

find_ndk_cc() {
    local revision=26.3.11579264 ndk
    for ndk in "${ANDROID_NDK_HOME:-}" "${ANDROID_HOME:-$HOME/Android/Sdk}/ndk/$revision" \
        "${ANDROID_SDK_ROOT:-$HOME/Android/Sdk}/ndk/$revision" "$HOME/Android/Sdk/ndk/$revision"; do
        [[ -x $ndk/toolchains/llvm/prebuilt/linux-x86_64/bin/clang ]] || continue
        grep -Fxq "Pkg.Revision = $revision" "$ndk/source.properties" || continue
        echo "$ndk/toolchains/llvm/prebuilt/linux-x86_64/bin/clang"
        return 0
    done
    echo "Android NDK $revision required" >&2
    return 1
}

build_fault_probe_pe() {
    cat > "$work/fault_probe.s" <<'ASM'
.intel_syntax noprefix
.text

.globl entry
.seh_proc entry
entry:
.seh_endprologue
    xor eax, eax
    ret
.seh_endproc

/* 1. SIGSEGV read (10-byte movabs before faulting mov) */
.globl probe_segv_read
.seh_proc probe_segv_read
probe_segv_read:
.seh_endprologue
    movabs r11, 0x123456789ABCDEF0
    mov rax, qword ptr [r8]
    ret
.seh_endproc

/* 2. SIGSEGV write to PROT_READ with known arithmetic flags (INV-3) */
.globl probe_segv_write_inv3
.seh_proc probe_segv_write_inv3
probe_segv_write_inv3:
.seh_endprologue
    mov eax, 0x7fffffff
    mov edx, 1
    add eax, edx
    mov dword ptr [r8], eax
    ret
.seh_endproc

/* 3a. NZCV_WITH_MASK (Add): followed by add eax, 1 so PF|AF are dead */
.globl probe_nzcv_add
.seh_proc probe_nzcv_add
probe_nzcv_add:
.seh_endprologue
    mov eax, 0x7fffffff
    mov edx, 1
    add eax, edx
    mov ecx, dword ptr [r8]
    add eax, 1
    ret
.seh_endproc

/* 3b. NZCV_WITH_MASK (Sub, ARM C borrow inversion): followed by xor eax, eax */
.globl probe_nzcv_sub
.seh_proc probe_nzcv_sub
probe_nzcv_sub:
.seh_endprologue
    xor eax, eax
    mov edx, 1
    sub eax, edx
    mov ecx, dword ptr [r8]
    xor eax, eax
    ret
.seh_endproc

/* 3c. MATERIALIZED_REG(19, undef=AF): PF/AF live across ret */
.globl probe_mat_reg
.seh_proc probe_mat_reg
probe_mat_reg:
.seh_endprologue
    xor eax, eax
    mov ecx, dword ptr [r8]
    ret
.seh_endproc

/* 4. W3-0-F2: SSE memory fault BEFORE fp_begin() with dirty FPSR */
.globl probe_sse_mem_fault
.seh_proc probe_sse_mem_fault
probe_sse_mem_fault:
.seh_endprologue
    addsd xmm0, qword ptr [r8]
    ret
.seh_endproc

/* 5. W3-0-F5: GsBaseNull with indexed gs:[rcx*8 + 0x1480] -> x24 = rcx*8+0x1480 */
.globl probe_gs_null
.seh_proc probe_gs_null
probe_gs_null:
.seh_endprologue
    movabs rax, 0x1122334455667788
    mov rax, qword ptr gs:[rcx*8 + 0x1480]
    ret
.seh_endproc

/* 6. ALIGN_FAULT (unaligned movaps) */
.globl probe_align_fault
.seh_proc probe_align_fault
probe_align_fault:
.seh_endprologue
    movaps xmm2, xmmword ptr [r8]
    ret
.seh_endproc

/* 7. DIV_ZERO / DIV_OVERFLOW */
.globl probe_div
.seh_proc probe_div
probe_div:
.seh_endprologue
    div ecx
    ret
.seh_endproc

/* 8. UD2 -> STATUS_ILLEGAL_INSTRUCTION */
.globl probe_ud2
.seh_proc probe_ud2
probe_ud2:
.seh_endprologue
    ud2
    ret
.seh_endproc

/* 9. W3-0-F1 live PAGE_GUARD-style resume at fault_arm64_pc */
.globl probe_guard_write_resume
.seh_proc probe_guard_write_resume
probe_guard_write_resume:
.seh_endprologue
    mov r12, 0x1000
    movabs rax, 0xCAFE123456789ABC
    mov qword ptr [rcx], rax
    add r12, 1
    mov rax, r12
    ret
.seh_endproc

/* Multi-safepoint bulk helper to exercise v1.1 delta pc_word_off on >128 words. */
.globl bulk_safepoints_bench
.seh_proc bulk_safepoints_bench
bulk_safepoints_bench:
.seh_endprologue
.rept 24
    add eax, edx
    mov ecx, dword ptr [r8 + 8]
    sub eax, edx
    mov dword ptr [r8 + 16], ecx
.endr
    ret
.seh_endproc
ASM

    clang --target=x86_64-pc-windows-msvc -c "$work/fault_probe.s" -o "$work/fault_probe.obj"
    lld-link /entry:entry /nodefaultlib /subsystem:console /machine:x64 \
        /timestamp:0 /base:0x140000000 /fixed /incremental:no \
        /export:probe_segv_read /export:probe_segv_write_inv3 \
        /export:probe_nzcv_add /export:probe_nzcv_sub /export:probe_mat_reg \
        /export:probe_sse_mem_fault /export:probe_gs_null /export:probe_align_fault \
        /export:probe_div /export:probe_ud2 /export:probe_guard_write_resume \
        /export:bulk_safepoints_bench \
        /out:"$work/fault_probe.exe" "$work/fault_probe.obj"
}

if [[ ${1:-} == --pe ]]; then
    build_fault_probe_pe
    echo "BUILT $work/fault_probe.exe ($(wc -c < "$work/fault_probe.exe") bytes)"
    exit 0
fi

if [[ ${1:-} == --emitted ]]; then
    [[ $# == 2 ]] || exit 2
    cc=$(find_ndk_cc)
    target/debug/recomp-cli verify-map "$2"
    python3 - "$2" > "$arm/w3_1_emitted_check.S" <<'PY'
import pathlib, struct, sys
data = pathlib.Path(sys.argv[1]).read_bytes()
off, size = struct.unpack_from('<QQ', data, 0x40)
print('.text')
for word, in struct.iter_unpack('<I', data[off:off+size]):
    print('.inst 0x%08x' % word)
PY
    "$cc" --target=aarch64-linux-android21 -ffixed-x18 -Wall -Wextra -Werror -O2 \
        -c "$arm/w3_1_emitted_check.S" -o "$arm/w3_1_emitted_check.o"
    exit 0
fi

if [[ ${1:-} == --live ]]; then
    [[ $# == 4 ]] || exit 2
    target/debug/recomp-cli verify-map "$2" >&2
    target/debug/recomp-cli verify-map "$3" >&2
    dev=(adb)
    [[ -z ${ANDROID_SERIAL:-} ]] || dev+=(-s "$ANDROID_SERIAL")
    [[ $("${dev[@]}" shell getprop ro.product.model | tr -d '\r') == RMX5051 ]]
    dir=$("${dev[@]}" shell 'mktemp -d /data/local/tmp/aotx31.XXXXXXXX' | tr -d '\r')
    [[ $dir =~ ^/data/local/tmp/aotx31\.[a-zA-Z0-9]+$ ]]
    cleanup() { "${dev[@]}" shell "rm -rf $dir && test ! -e $dir" || exit 1; }
    trap cleanup EXIT
    "${dev[@]}" push "$arm/w3_1_runner" "$dir/runner" >&2
    "${dev[@]}" push "$2" "$dir/v1_0.aot" >&2
    "${dev[@]}" push "$3" "$dir/v1_1.aot" >&2
    "${dev[@]}" push "$4" "$dir/fault_probe.exe" >&2
    "${dev[@]}" shell "cd $dir && chmod 700 runner && ./runner v1_0.aot v1_1.aot fault_probe.exe"
    exit 0
fi

cc=$(find_ndk_cc)
flags=(--target=aarch64-linux-android21 -ffixed-x18 -Wall -Wextra -Werror -O2)
bash "$native/build_native.sh"
for src in w3_1_fault_recon.c w3_1_trampoline.S w3_1_runner.c; do
    "$cc" "${flags[@]}" -c "$native/$src" -o "$arm/${src%.*}.o"
done
"$cc" "${flags[@]}" -Wl,-z,max-page-size=16384 -Wl,-z,noexecstack \
    "$arm"/{w3_1_fault_recon.o,w3_1_trampoline.o,w3_1_runner.o,libaotx_rt.a} \
    -o "$arm/w3_1_runner"
