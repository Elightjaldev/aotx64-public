#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/../../.."
export CARGO_NET_OFFLINE=true
native=crates/runtime-core/native
arm=target/native-arm64
work=target/w52b
mkdir -p "$arm" "$work"
case ${1:-} in
    ''|--live|--host-asan|--host-tsan|--probe) ;;
    *) echo "usage: $0 [--probe|--live|--host-asan|--host-tsan]" >&2; exit 2 ;;
esac

# File offsets == RVAs, with no BSS, imports or relocations. The SHA in the
# compact container is over the original file, not a rebased or bound image.
cargo build -q --offline --locked -p cli
cat > "$work/hodll64_probe.s" <<'ASM'
.text
.globl probe, nested, fault, leaf
.seh_proc probe
probe:
    .seh_endprologue
    movl $42, %eax
    ret
.seh_endproc
.p2align 4
.seh_proc nested
nested:
    subq $40, %rsp
    .seh_stackalloc 40
    .seh_endprologue
    callq *%rdx
    addq $40, %rsp
    addl $1, %eax
    ret
.seh_endproc
.p2align 4
.seh_proc fault
fault:
    subq $40, %rsp
    .seh_stackalloc 40
    .seh_endprologue
    movq (%rcx), %rax
    addq $40, %rsp
    ret
.seh_endproc
.p2align 4
.seh_proc leaf
leaf:
    .seh_endprologue
    movl $7, %eax
    ret
.seh_endproc
ASM
clang --target=x86_64-pc-windows-msvc -c "$work/hodll64_probe.s" -o "$work/probe.obj"
lld-link /machine:x64 /entry:probe /subsystem:console /nodefaultlib /timestamp:0 \
    /fixed /base:0x40000000 /filealign:4096 /export:nested /export:leaf /export:fault \
    /out:"$work/hodll64_probe.exe" "$work/probe.obj"
target/debug/recomp-cli compile "$work/hodll64_probe.exe" --preserve-flags --compact-map \
    -o "$work/hodll64_probe.aot" --stats-json
target/debug/recomp-cli verify-map "$work/hodll64_probe.aot" --format json
python3 - "$work" <<'PY'
import pathlib, struct, hashlib, sys
p = pathlib.Path(sys.argv[1])
pe = (p/'hodll64_probe.exe').read_bytes()
aot = bytearray((p/'hodll64_probe.aot').read_bytes())
def u32(data, off): return struct.unpack_from('<I',data,off)[0]
nt = u32(pe,60)
assert pe[nt:nt+6] == b'PE\0\0\x64\x86' and pe[nt+24:nt+26] == b'\x0b\x02'
assert len(pe) == u32(pe,nt+80) == u32(aot,56) and u32(aot,48)==0x40000000
assert hashlib.sha256(pe).digest()==aot[16:48] and (u32(aot,12)&0x19)==0x19
assert u32(pe,nt+40)==0x1000 and u32(aot,88)==4
assert [u32(aot,u32(aot,80)+i*32+8) for i in range(4)] == [0x1000,0x1010,0x1020,0x1030]
for off in range(nt+264,nt+264+40*int.from_bytes(pe[nt+6:nt+8],'little'),40):
    assert u32(pe,off+12)==u32(pe,off+20)
# Header mutations have valid CRCs; the map mutation leaves the header intact.
for name,off in [('version',8),('hash',16),('map',u32(aot,112)),('tail',len(aot)-1)]:
    bad = bytearray(aot)
    bad[off] ^= 0x80
    bad[160:164] = bytes(4)
    crc = 0xffffffff
    for b in bad[:256]:
        crc ^= b
        for _ in range(8): crc = (crc>>1) ^ (0x82f63b78 if crc&1 else 0)
    struct.pack_into('<I',bad,160,crc^0xffffffff)
    (p/(name+'.aot')).write_bytes(bad)
PY
[[ ${1:-} != --probe ]] || exit 0

# Keep the W4/W3 objects in a private build directory. Function sections
# discard the old single-thread entry points and process-global SEH runtime.
cat > "$work/exports.map" <<'MAP'
{ global: aotx_hodll64_*; local: *; };
MAP
common=(-Wall -Wextra -Werror -fvisibility=hidden -fPIC -ffunction-sections -fdata-sections -pthread)
shared=(-shared -Wl,--gc-sections -Wl,--version-script="$work/exports.map" -Wl,-soname,libaotx_hodll64.so)
support=(w4_1_interp.c w4_2_vmem.c w4_2_mt.c)
if [[ ${1:-} == --host-* ]]; then
    case $1 in
        --host-asan) san=address,undefined ;;
        --host-tsan) san=thread ;;
    esac
    out="$work/$san"
    mkdir -p "$out"
    opts=("${common[@]}" -O1 -g -fno-omit-frame-pointer -fsanitize="$san" -fno-sanitize-recover=all)
    clang "${opts[@]}" "${shared[@]}" "${support[@]/#/$native/}" "$native/w5_2_hodll64.c" \
        -o "$out/libaotx_hodll64.so"
    clang "${opts[@]}" "$native/w5_2_hodll64_harness.c" -ldl -o "$out/w5_2_hodll64_harness"
    out=$(realpath "$out")
    cd "$work"
    export ASAN_OPTIONS=detect_leaks=1:halt_on_error=1 UBSAN_OPTIONS=halt_on_error=1 TSAN_OPTIONS=halt_on_error=1
    "$out/w5_2_hodll64_harness" --host "$out/libaotx_hodll64.so"
    exit 0
fi

revision=26.3.11579264
for ndk in "${ANDROID_NDK_HOME:-}" "${ANDROID_HOME:-$HOME/Android/Sdk}/ndk/$revision" \
           "${ANDROID_SDK_ROOT:-$HOME/Android/Sdk}/ndk/$revision" "$HOME/Android/Sdk/ndk/$revision"; do
    bin="$ndk/toolchains/llvm/prebuilt/linux-x86_64/bin"
    [[ -x $bin/clang ]] && grep -Fxq "Pkg.Revision = $revision" "$ndk/source.properties" && break
    bin=''
done
[[ $bin ]] || { echo "Missing NDK $revision" >&2; exit 1; }
cc="$bin/clang"
flags=(--target=aarch64-linux-android21 -ffixed-x18 -O2 "${common[@]}")
ldopts=(-Wl,-z,max-page-size=16384 -Wl,-z,noexecstack -Wl,-z,now -Wl,-z,defs)
mkdir -p "$arm/w52b"
objs=()
for src in "${support[@]}" rt_memfd.c w4_1_jit.c w3_1_fault_recon.c w3_2_seh.c \
           w5_2_hodll64.c w5_2_hodll64_trampoline.S; do
    dest=$arm/w52b
    [[ $src != w5_2_* ]] || dest=$arm
    obj="$dest/${src%.*}.o"
    "$cc" "${flags[@]}" -c "$native/$src" -o "$obj"
    objs+=("$obj")
done
lib="$arm/libaotx_hodll64.so"
exe="$arm/w5_2_hodll64_harness"
"$cc" "${flags[@]}" "${ldopts[@]}" "${shared[@]}" "${objs[@]}" -o "$lib"
"$cc" "${flags[@]}" -c "$native/w5_2_hodll64_harness.c" -o "$exe.o"
"$cc" "${flags[@]}" "${ldopts[@]}" -pie "$exe.o" -ldl -o "$exe"
# G2 takes an ELF, not a raw AOTX container. Preserve every instruction,
# including the shared deopt tail and NOP padding; never link this object.
python3 - "$work/hodll64_probe.aot" > "$work/probe-code.S" <<'PY'
import pathlib, struct, sys
aot=pathlib.Path(sys.argv[1]).read_bytes()
off,n=struct.unpack_from('<QQ',aot,64)
print('.text')
for word, in struct.iter_unpack('<I',aot[off:off+n]): print('.inst %#x' % word)
PY
"$cc" "${flags[@]}" -c "$work/probe-code.S" -o "$arm/w52b/probe-code.o"

# ELF policy applies to the actual linked pair. Inspect static calls reachable
# from the signal handler and trampoline, not unrelated loader allocations.
LC_ALL=C python3 - "$bin" "$lib" "$exe" "${objs[@]}" "$exe.o" <<'PY'
import re, subprocess, sys
bin,lib,exe,*objs=sys.argv[1:]
def read(*args): return subprocess.check_output(args,text=True)
for path in [lib,exe]:
    info=read('readelf','-lWd',path)
    loads=[s.split() for s in info.splitlines() if s.strip().startswith('LOAD ')]
    stack=[s.split() for s in info.splitlines() if s.strip().startswith('GNU_STACK ')]
    assert loads and all(s[-1]=='0x4000' and not set('WE').issubset(''.join(s[6:-1])) for s in loads)
    assert len(stack)==1 and stack[0][6:-1]==['RW']
    deps=set(re.findall(r'\(NEEDED\).*?\[(.*?)\]',info))
    assert deps and deps <= {'libc.so','libdl.so'}, deps
exports=read(bin+'/llvm-nm','-D','--defined-only',lib).splitlines()
api = """version process_init process_shutdown thread_attach thread_detach register_module
register_module_bytes enter_x64 exit_thunk notify_memory_protect notify_memory_unmap
notify_code_write register_veh unregister_veh dispatch_fault get_stats""".split()
assert len(exports)==16 and {row.split()[-1] for row in exports} == {'aotx_hodll64_'+name for name in api}, exports
assert '__emutls_get_address' not in read('readelf','-rW',*objs,lib,exe)
assert '__emutls_get_address' not in read(bin+'/llvm-objdump','-dr',*objs,lib,exe)
# No indirect target is inferred here: the guest/JIT, user callbacks and
# previous signal disposition are external to this static call graph.
fn={}
for line in read(bin+'/llvm-objdump','-d','--no-show-raw-insn',lib).splitlines():
    head=re.match(r'^[0-9a-f]+ <([^>]+)>:',line)
    if head: edges=fn.setdefault(head[1],set())
    call=re.search(r'\s(?:bl|b(?:\.\w+)?|cbn?z|tbn?z)\s+.*?<([^+>]+)',line)
    if call: edges.add(call[1])
roots={'fault_handler','hd_enter','hd_exit_gate','hd_fault_return','record_deopt',
       'aotx_hodll64_exit_thunk','aotx_w4_1_run_jit_block','aotx_mt_current_tls',
       'aotx_w3_1_reconstruct_from_sig'}
assert roots <= fn.keys(), roots-fn.keys()
seen=set()
while roots:
    name=roots.pop()
    assert not re.search(r'pthread_|malloc|calloc|realloc|__emutls_get_address',name), name
    seen.add(name)
    roots.update(fn.get(name,set())-seen)
print('PASS ELF LOAD=0x4000 GNU_STACK=RW libc/libdl exports=16 emutls=0 static signal/bridge checks')
PY
if [[ ${1:-} == --live ]]; then
    dev=(adb)
    [[ -z ${ANDROID_SERIAL:-} ]] || dev+=(-s "$ANDROID_SERIAL")
    [[ $("${dev[@]}" shell getprop ro.product.model | tr -d '\r') == RMX5051 ]]
    dir=$("${dev[@]}" shell 'mktemp -d /data/local/tmp/aotx-hodll64.XXXXXXXX' | tr -d '\r')
    [[ $dir =~ ^/data/local/tmp/aotx-hodll64\.[a-zA-Z0-9]{8}$ ]]
    clean() { "${dev[@]}" shell "rm -rf '$dir' && test ! -e '$dir'"; }
    trap clean EXIT
    "${dev[@]}" push "$lib" "$exe" "$work"/{hodll64_probe.exe,hodll64_probe.aot,hash.aot,version.aot,map.aot,tail.aot} "$dir/" >&2
    "${dev[@]}" shell "cd '$dir' && chmod 700 w5_2_hodll64_harness && timeout 60 ./w5_2_hodll64_harness --live"
    clean
    trap - EXIT
fi
