#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/../../.."
export CARGO_NET_OFFLINE=true
native=crates/runtime-core/native
arm=target/native-arm64
work=target/w63a
name=w6_3a_isa_probe
mkdir -p "$work" "$arm"
case ${1:-} in
    ''|--live|--host-asan|--host-tsan|--probe) ;;
    *) echo "usage: $0 [--probe|--live|--host-asan|--host-tsan]" >&2; exit 2 ;;
esac
# Enumerate both vector lengths, all relevant W forms and register/memory
# directions. No disassembler, external assembler corpus or network needed.
python3 - "$work/cases.inc" <<'PY'
import sys,itertools,pathlib
cases=[]
def case(group,k,key,u,n,mem,hot,asm):
    ident='probe' if not cases else 'vx_case_'+str(len(cases))
    cases.append(f'CASE({ident},{group},{k},{key},{u},{n},{int(mem)},{int(hot)},"{asm}")')
for i in range(8): case(0,'Zero',i,0,0,0,0,'cpuid')
case(0,'Zero',8,0,0,0,0,'xgetbv')
case(1,'Move',0,4,16,0,0,'movups %xmm10, %xmm8')
case(1,'Move',0,4,16,0,1,'vmovups %xmm2, %xmm8')
case(1,'Zero',0,4,16,0,1,'vzeroupper')
case(1,'Zero',0,4,32,0,1,'vzeroall')
for line in pathlib.Path('crates/guest-ir/src/vex.inc').read_text().splitlines():
    if not line.startswith('V('): continue
    code,p,w,l,k,u,neon,f=line[2:-1].split(',')
    code=int(code,16); p,w,l,u=map(int,(p,w,l,u));mp,op=divmod(code,256)
    if k=='Zero': continue
    widths=[w] if w!=2 else [0,1] if u==0 or k in ('FromInt','ToInt') else [0]
    regs=[1,2,3] if k=='Bls' else ([2,3,6,7] if u==8 else [2,4,6]) if k=='ShiftImm' else [8]
    if k=='Mulx': regs+=[9]
    group=2 if 'b' in f else 4 if k=='Fma' else 5 if k in ('Gather','MaskMov') else 3
    hot=(group==2 and k not in ('Pdep','Pext')) or int(neon,16)!=0 or k in ('Move','Gmov','Qmov','Dup','Half','Mask','Fma','Min','Max')
    for W,L,reg,mem in itertools.product(widths,[0,1] if l==2 else [l],regs,[False,True]):
        if (mem and 'r' in f) or (not mem and 'm' in f): continue
        v=9 if ('v' in f or 'n' in f) and not (k=='Move' and mem) else 0
        rm=4 if k=='Gather' else 3 if mem else 2
        modrm=(0 if mem else 192)|((reg&7)<<3)|rm
        prefix=[0xf3,0x45|(W<<3),15] if mp==4 else [196, (128 if reg<8 else 0)|64|mp, (W<<7)|((15-v)<<3)|(L<<2)|p]
        # VSIB selects vector register 4 (X=0), with r11 as the base.
        data=prefix+[op,modrm]+([0x23] if k=='Gather' else [])
        imms=range(32) if k=='Cmp' and not mem else [0x75 if k=='BlendV' else 6 if k in ('Align','ShiftImm') else 0x93]
        for imm in imms:
            asm='.byte '+','.join(map(str,data+([imm] if 'i' in f else [])))
            case(group,k,code,u or 4<<W,16<<L,mem,hot,asm)
pathlib.Path(sys.argv[1]).write_text('\n'.join(cases)+'\n')
print('ISA functions:',len(cases))
PY
cargo build -q --offline --locked -p cli
isa=(-mavx2 -mfma -mbmi -mbmi2 -I"$work")
for run in first second; do
    out="$work/$run"
    mkdir -p "$out"
    clang --target=x86_64-pc-windows-msvc "${isa[@]}" -c "$native/${name}_src.c" -o "$out/probe.obj"
    lld-link /machine:x64 /entry:probe /subsystem:console /nodefaultlib /timestamp:0 \
        /fixed /base:0x40000000 /filealign:4096 /out:"$out/$name.exe" "$out/probe.obj"
    target/debug/recomp-cli compile "$out/$name.exe" --preserve-flags --compact-map -o "$out/$name.aot" --stats-json
    target/debug/recomp-cli verify-map "$out/$name.aot" --format json
done
for ext in exe aot; do
    cmp "$work/first/$name.$ext" "$work/second/$name.$ext"
    cp "$work/first/$name.$ext" "$work/"
done
sha256sum "$work/$name.aot"
python3 - "$work" "$name" <<'PY'
import sys,pathlib,struct,hashlib
work=pathlib.Path(sys.argv[1]);name=sys.argv[2]
aot=(work/(name+'.aot')).read_bytes();pe=(work/(name+'.exe')).read_bytes()
assert aot[16:48]==hashlib.sha256(pe).digest() and aot[12]&0x19==0x19
off,size,fn,count=struct.unpack_from('<QQQI',aot,64)
assert count==len((work/'cases.inc').read_text().splitlines())
for i in range(count):
    pc,n,rva,m=struct.unpack_from('<IIII',aot,fn+32*i)
    assert pc+n<=size and pe[rva+m-1]==195 and 1<m<=16
(work/'emitted.bin').write_bytes(aot[off:off+size])
PY
[[ ${1:-} != --probe ]] || exit 0
common=(-O2 -Wall -Wextra -Werror -I"$work")
clang "${common[@]}" "${isa[@]}" -DORACLE "$native/w6_3a_runner.c" "$native/${name}_src.c" -o "$work/oracle"
"$work/oracle" "$work/refs.bin"
if [[ ${1:-} == --host-* ]]; then
    san=address,undefined
    if [[ $1 == --host-tsan ]]; then san=thread; fi
    clang "${common[@]}" -O1 -g -pthread -fsanitize="$san" -fno-sanitize-recover=all -fno-omit-frame-pointer \
        "$native/w6_3a_runner.c" "$native/w4_1_interp.c" -o "$work/$san"
    ASAN_OPTIONS=detect_leaks=1:halt_on_error=1 UBSAN_OPTIONS=halt_on_error=1 TSAN_OPTIONS=halt_on_error=1 \
        "$work/$san" --host "$work/$name.exe" "$work/$name.aot" "$work/refs.bin"
    exit 0
fi
bash "$native/build_native.sh"
revision=26.3.11579264
for ndk in "${ANDROID_NDK_HOME:-}" "${ANDROID_HOME:-$HOME/Android/Sdk}/ndk/$revision" \
           "${ANDROID_SDK_ROOT:-$HOME/Android/Sdk}/ndk/$revision" "$HOME/Android/Sdk/ndk/$revision"; do
    bin=$ndk/toolchains/llvm/prebuilt/linux-x86_64/bin
    [[ -x $bin/clang ]] && grep -Fxq "Pkg.Revision = $revision" "$ndk/source.properties" && break
    bin=''
done
[[ $bin ]] || exit 1
cc=("$bin/clang" --target=aarch64-linux-android28 -ffixed-x18 "${common[@]}")
for src in w4_1_interp.c w4_1_jit.c w4_1_trampoline.S w6_3a_runner.c; do
    "${cc[@]}" -c "$native/$src" -o "$work/${src%.*}.o"
done
"${cc[@]}" -Wl,-z,max-page-size=16384 -Wl,-z,noexecstack "$work"/{w4_1_interp,w4_1_jit,w4_1_trampoline,w6_3a_runner}.o \
    "$arm/libaotx_rt.a" -o "$arm/w6_3a_runner"
if [[ ${1:-} == --live ]]; then
    dev=(adb -s "${ANDROID_SERIAL:?set ANDROID_SERIAL}")
    [[ $("${dev[@]}" shell getprop ro.product.model | tr -d '\r') == RMX5051 ]]
    dir=/data/local/tmp/aotx_w63a_$$
    "${dev[@]}" shell "mkdir '$dir'"
    trap '"${dev[@]}" shell "rm -rf -- $dir"' EXIT
    "${dev[@]}" push "$arm/w6_3a_runner" "$work/$name.exe" "$work/$name.aot" "$work/refs.bin" "$dir/" >/dev/null
    "${dev[@]}" shell "cd '$dir' && chmod 700 w6_3a_runner && timeout 60 ./w6_3a_runner --live $name.exe $name.aot refs.bin"
    "${dev[@]}" pull "$dir/jit.bin" "$work/jit.bin" >/dev/null
    cat "$work/jit.bin" >>"$work/emitted.bin"
fi
python3 - "$work/emitted.bin" <<'PY' | "${cc[@]}" -x assembler -c - -o "$arm/w6_3a_emitted_check.o"
import struct,sys
print('.text')
for word, in struct.iter_unpack('<I',open(sys.argv[1],'rb').read()): print(f'.inst 0x{word:08x}')
PY
scan=()
for obj in "$work"/*.o "$arm"/w6_3a_{runner,emitted_check.o}; do scan+=(--scan "$obj"); done
bash scripts/gates/g2_abi_audit.sh --require-scan "${scan[@]}"
