#!/usr/bin/env bash
set -euo pipefail
n=$(dirname "$0"); bin=${AOTX_LLVM_MINGW_BIN:-$1/toolchain/llvm-mingw/bin}; out=$2
mkdir -p "$out"
dll=$out/aotx_wow64cpu.dll
"$bin/aarch64-w64-mingw32-clang" -Wall -Wextra -Werror -O2 -ffixed-x18 -nostdlib -shared \
    -Wl,--entry,DllMain -Wl,--no-insert-timestamp "$n/w10_wow64cpu_dll.c" "$n/w10_wow64cpu.def" -lntdll -o "$dll"
"$bin/llvm-objdump" -d "$dll" > "$out/w10.dis"
"$bin/llvm-readobj" --file-headers --coff-exports --coff-imports "$dll" > "$out/w10.pe"
grep -q 'Machine: IMAGE_FILE_MACHINE_ARM64 ' "$out/w10.pe"
if grep -Ew 'x18|w18|__emutls_get_address' "$out/w10.dis" "$out/w10.pe"; then exit 1; fi
[[ $(awk '/^Import /{i=1} /^}/{i=0} i && / Name:/{print tolower($2)}' "$out/w10.pe") == ntdll.dll ]]
diff -u <(awk 'NR>2{print $1}' "$n/w10_wow64cpu.def" | sort) \
        <(awk '/^Export /{e=1} /^}/{e=0} e && / Name:/{print $2}' "$out/w10.pe" | sort)
# Resolve every import against the native personality of the exact staged
# ARM64X ntdll, not the import library of the host toolchain or an EC export.
win=$1/out/wine/lib/wine/aarch64-windows
"$bin/llvm-readobj" --coff-exports "$win/ntdll.dll" > "$out/w10.ntdll"
"$bin/llvm-readobj" --coff-exports "$win/wow64.dll" > "$out/w10.wow64"
grep -qx '  Name: Wow64SystemServiceEx' "$out/w10.wow64"
while read -r name; do
    grep -Fxq "  Name: $name" "$out/w10.ntdll" || { echo "Missing native ntdll export: $name" >&2; exit 1; }
done < <(awk '/^  Symbol:/{print $2}' "$out/w10.pe"; echo __wine_unix_call_dispatcher)

# Keep the signed test preset identical to the MRE.
"$bin/i686-w64-mingw32-clang" -nostdlib -Wl,--entry,_entry@0 -Wl,--image-base,0x400000 -Wl,--no-insert-timestamp \
    tests/mre/w10_hello_x86.c -lkernel32 -o "$out/hello_x86.exe"
"$bin/llvm-readobj" --file-headers --coff-imports "$out/hello_x86.exe" > "$out/hello.pe"
grep -q 'Machine: IMAGE_FILE_MACHINE_I386 ' "$out/hello.pe"; grep -q '^  Magic: 0x10B$' "$out/hello.pe"
grep -q 'ImageBase: 0x400000' "$out/hello.pe"; grep -q 'Symbol: ExitProcess' "$out/hello.pe"
"$bin/i686-w64-mingw32-clang" -nostdlib -Wl,--entry,_entry@0 -Wl,--image-base,0x400000 -Wl,--no-insert-timestamp \
    tests/mre/w10_seh_x86.c -lkernel32 -o "$out/seh_x86.exe"
grep -qx '  Name: Wow64PassExceptionToGuest' "$out/w10.wow64"
"$bin/i686-w64-mingw32-clang" -nostdlib -Wl,--entry,_entry@0 -Wl,--image-base,0x400000 -Wl,--no-insert-timestamp \
    tests/mre/w10_x87_dx9_probe.c -lkernel32 -lxinput1_3 -ld3d9 -o "$out/x87_probe.exe"
for arch in x86 x64; do
    cc=i686; entry=_entry
    if [[ $arch == x64 ]]; then cc=x86_64; entry=entry; fi
    "$bin/$cc-w64-mingw32-clang" -Wall -Werror -Os -nostdlib -ffreestanding -fno-stack-protector \
        -Wl,--entry,"$entry",--no-insert-timestamp -o "$out/compat_probe_$arch.exe" \
        "tests/mre/w11_compat_probe_$arch.c" -l ole32 -lkernel32
    "$bin/llvm-objdump" -d "$out/compat_probe_$arch.exe" >"$out/compat_$arch.dis"
    if grep -E '\s(fld|fst|fild|fist|fadd|fsub|fmul|fdiv|fnst|fwait)' "$out/compat_$arch.dis"; then exit 1;fi
done
