#!/usr/bin/env bash
# W7-2c offline build: host ASan/TSan, pure-JVM tests, APK + ELF/G2 audit, and live RMX5051 Scenarios A+B.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/../../.."
export CARGO_NET_OFFLINE=true LC_ALL=C.UTF-8

native=crates/runtime-core/native arm=target/native-arm64 work=target/w72c
if [[ ${AOTX_BUILD_W81:-} == 1 ]]; then work=target/w81; fi
if [[ ${AOTX_BUILD_W82:-} == 1 ]]; then work=target/w82; fi
if [[ ${AOTX_BUILD_W82B:-} == 1 ]]; then work=target/w82b; fi
stage=${AOTX_W62_STAGING_DIR:-$HOME/aotx64_staging/w62}
probe_pgo=target/w64/dx11_window_probe.pgo
pkg=dev.aotx64.launcher apk="$work/aotx64-launcher-debug.apk"
mkdir -p "$arm" "$work"; mode=--apk
while [[ $# -gt 0 ]]; do case "$1" in --host-asan|--host-tsan|--jvm-tests|--dev-apk|--apk|--live) mode="$1"; shift ;; *) echo "usage: $0 [--host-asan|--host-tsan|--jvm-tests|--dev-apk|--apk|--live]" >&2; exit 2 ;; esac; done

find_sdk_root() { for d in "${ANDROID_HOME:-}" "${ANDROID_SDK_ROOT:-}" "$HOME/Android/Sdk" /opt/android-sdk; do [[ -n $d && -d $d/platforms && -d $d/build-tools ]] && { echo "$d"; return 0; }; done; echo "Missing Android SDK" >&2; return 1; }
find_ndk_bin() { local rev=26.3.11579264; for ndk in "${ANDROID_NDK_HOME:-}" "${ANDROID_NDK_ROOT:-}" "${ANDROID_HOME:-$HOME/Android/Sdk}/ndk/$rev" "${ANDROID_SDK_ROOT:-$HOME/Android/Sdk}/ndk/$rev" "$HOME/Android/Sdk/ndk/$rev" "/opt/android-sdk/ndk/$rev"; do [[ -x $ndk/toolchains/llvm/prebuilt/linux-x86_64/bin/clang ]] && grep -Fxq "Pkg.Revision = $rev" "$ndk/source.properties" 2>/dev/null && { echo "$ndk/toolchains/llvm/prebuilt/linux-x86_64/bin"; return 0; }; done; echo "Missing Android NDK $rev" >&2; return 1; }
find_build_tools() { for v in 35.0.0 34.0.0; do [[ -x $1/build-tools/$v/aapt2 && -x $1/build-tools/$v/d8 && -x $1/build-tools/$v/zipalign && -x $1/build-tools/$v/apksigner ]] && { echo "$1/build-tools/$v"; return 0; }; done; echo "Missing build-tools" >&2; return 1; }
compile_shaders() {
    python3 - "$native/shaders" "$work/spv" "$work/w7_2b_shaders_spv.h" <<'PY'
import pathlib, shutil, struct, subprocess, sys
sdir, odir, hdr = map(pathlib.Path, sys.argv[1:4]); odir.mkdir(parents=True, exist_ok=True)
tool = shutil.which('glslc') or shutil.which('glslangValidator'); assert tool
out = ['#ifndef AOTX_W7_2B_SHADERS_SPV_H','#define AOTX_W7_2B_SHADERS_SPV_H','#include <stddef.h>','#include <stdint.h>']
for fn, name in [('w7_2b_fullscreen.vert','vert'),('w7_2b_bilinear.frag','bilinear'),('w7_2b_sgsr1.frag','sgsr1'),('w7_2b_sgsr1_hq.frag','sgsr1_hq'),('w7_2b_nis.frag','nis'),('w7_2b_integer.frag','integer')]:
    src, spv = sdir/fn, odir/f'{name}.spv'; assert src.is_file()
    cmd = [tool,'--target-env=vulkan1.0','-O',str(src),'-o',str(spv)] if tool.endswith('glslc') else [tool,'-V','--target-env','vulkan1.0',str(src),'-o',str(spv)]
    subprocess.run(cmd, check=True, stdout=subprocess.DEVNULL); raw = spv.read_bytes(); words = struct.unpack(f'<{len(raw)//4}I', raw); assert words[0] == 0x07230203
    out += [f'static const uint32_t k_w72b_spv_{name}[{len(words)}] = {{'] + ['    '+', '.join(f'0x{w:08x}u' for w in words[i:i+8])+',' for i in range(0,len(words),8)] + ['};']
hdr.write_text('\n'.join(out + ['#endif']) + '\n', encoding='utf-8')
PY
}
ensure_presets() {
    local pdir="$work/preset" cli=target/debug/recomp-cli; mkdir -p "$pdir"
    [[ -f target/w52c/dx11_window_probe.exe ]] || bash "$native/build_w5_2c_runner.sh" --probe
    cp -f target/w52c/dx11_window_probe.exe "$pdir/dx11_window_probe.exe"; cargo build -q --offline --locked -p cli
    "$cli" compile "$pdir/dx11_window_probe.exe" --compact-map --preserve-flags --emit-hwcap-meta "$pdir/dx11_window_probe.aot.hwcap" -o "$pdir/dx11_window_probe.aot" --stats-json > "$pdir/base.stats.json"; "$cli" verify-map "$pdir/dx11_window_probe.aot" --format json > "$pdir/base.verify.json"
    [[ -f "$probe_pgo" ]] || { echo "Missing $probe_pgo" >&2; exit 1; }
    "$cli" compile "$pdir/dx11_window_probe.exe" --compact-map --preserve-flags --pgo-profile "$probe_pgo" --pdata-stack-opt --emit-hwcap-meta "$pdir/dx11_window_probe.pgo.aot.hwcap" -o "$pdir/dx11_window_probe.pgo.aot" --stats-json > "$pdir/pgo.stats.json"; "$cli" verify-map "$pdir/dx11_window_probe.pgo.aot" --format json > "$pdir/pgo.verify.json"
}
common=(-std=gnu11 -Wall -Wextra -Werror -fvisibility=hidden -fPIC -ffunction-sections -fdata-sections -pthread); jni_srcs=(w9_audio_aaudio w7_2a_launcher_jni w7_1_platform w7_2b_audio w7_2b_driver w7_2b_upscaler w7_2b_input w7_2b_metrics)
if [[ $mode == --host-* ]]; then
    [[ $mode == --host-asan ]] && san=address,undefined || san=thread; out="$work/host-$san"; mkdir -p "$out"; compile_shaders
    cfiles=("$native/w7_2a_surface_bridge.c"); for s in "${jni_srcs[@]}"; do [[ $s == w7_2b_upscaler ]] || cfiles+=("$native/$s.c"); done
    host_flags=("${common[@]}" -O1 -g -fno-omit-frame-pointer -fsanitize="$san" -fno-sanitize-recover=all -I"$native")
    export ASAN_OPTIONS=detect_leaks=1:halt_on_error=1 UBSAN_OPTIONS=halt_on_error=1:print_stacktrace=1 TSAN_OPTIONS=halt_on_error=1
    clang "${host_flags[@]}" -DW82_HOST_TEST "$native/w8_2_readonly.c" -o "$out/w82_ro_test"
    "$out/w82_ro_test"
    clang "${common[@]}" -DW82_PREINIT_TEST -shared "$native/w8_2_readonly.c" -ldl -o "$out/early_ro.so"
    LD_PRELOAD="$out/early_ro.so" /bin/true
    clang "${host_flags[@]}" "$native/w7_2a_host_test.c" "${cfiles[@]}" "$native/w7_2b_upscaler.c" -ldl -lm -o "$out/w7_2a_host_test"
    clang "${host_flags[@]}" -I"$work" -idirafter "$(find_ndk_bin)/../sysroot/usr/include" "$native/w7_2b_host_test.c" "${cfiles[@]}" -ldl -lm -o "$out/w7_2b_host_test"
    clang "${host_flags[@]}" "$native/w7_2c_host_test.c" "${cfiles[@]}" "$native/w7_2b_upscaler.c" -ldl -lm -o "$out/w7_2c_host_test"
    if [[ $work == target/w8[12] || $work == target/w82b ]]; then
        clang "${host_flags[@]}" "$native/w8_1_host_test.c" "${cfiles[@]}" "$native/w7_2b_upscaler.c" -ldl -lm -o "$out/w8_1_host_test"
        "$out/w8_1_host_test" | tee "$out/w81.json"
    fi
    python3 -c 'import os,sys; os.closerange(3,4096); os.execv(sys.argv[1],sys.argv[1:])' "$out/w7_2a_host_test" > "$out/w72a.json"
    "$out/w7_2b_host_test" > "$out/w72b.json"; json=$("$out/w7_2c_host_test"); echo "$json" | tee "$out/w72c.json"
    python3 -c 'import json,sys; d=json.loads(sys.argv[1]); t=d["telemetry"]; req=("aspect_6_modes_ok","env_filter_ok","audio_safe_mult_ok","drive_d_canonical_ok","launch_modes_ok","bridge_input_ctx_ok","metrics_ex_ok","aot_cache_list_ok"); assert all(d.get(k) is True for k in req) and t["maps_scan_ok"] and t["aotx_wx_count"]==0 and t["total_wx_count"]==0, d' "$json"; exit 0
fi
if [[ $mode == --jvm-tests ]]; then
    sdk=$(find_sdk_root); android_jar="$sdk/platforms/android-35/android.jar"; ui_dir=android/w7_2a_launcher; jdir="$work/jvm-test"; rm -rf "$jdir"; mkdir -p "$jdir/org/json" "$jdir/orgjson" "$jdir/classes"
    python3 - "$jdir/org/json" <<'PY'
import pathlib, sys; d = pathlib.Path(sys.argv[1])
(d/'JSONException.java').write_text('package org.json; public class JSONException extends Exception { private static final long serialVersionUID=1L; public JSONException(String m){super(m);} }\n')
(d/'JSONTokener.java').write_text('''package org.json;
public class JSONTokener { final String s; int i; public JSONTokener(String s){this.s=s==null?"":s;}
    void ws(){while(i<s.length()&&" \\t\\r\\n".indexOf(s.charAt(i))>=0)i++;}
    public Object nextValue() throws JSONException { ws(); if(i>=s.length()) throw new JSONException("EOF"); char c=s.charAt(i);
        if(c=='{') return rObj(); if(c=='[') return rArr(); if(c=='"') return rStr();
        int st=i; while(i<s.length()&&",]} \\t\\r\\n".indexOf(s.charAt(i))<0)i++; String t=s.substring(st,i);
        if("true".equals(t)) return Boolean.TRUE; if("false".equals(t)) return Boolean.FALSE; if("null".equals(t)) return JSONObject.NULL;
        try{return t.indexOf('.')>=0||t.indexOf('e')>=0||t.indexOf('E')>=0?(Object)Double.valueOf(t):Long.valueOf(t);}catch(NumberFormatException e){throw new JSONException(t);} }
    String rStr() throws JSONException { if(i>=s.length()||s.charAt(i++)!='"') throw new JSONException("\\""); StringBuilder b=new StringBuilder();
        while(i<s.length()){char c=s.charAt(i++); if(c=='"') return b.toString();
            if(c=='\\\\'&&i<s.length()){char e=s.charAt(i++); if(e=='u'&&i+4<=s.length()){b.append((char)Integer.parseInt(s.substring(i,i+4),16));i+=4;} else b.append(e=='n'?'\\n':e=='r'?'\\r':e=='t'?'\\t':e);} else b.append(c);}
        throw new JSONException("str"); }
    JSONObject rObj() throws JSONException { i++; JSONObject o=new JSONObject(); ws(); if(i<s.length()&&s.charAt(i)=='}'){i++;return o;}
        for(;;){ws(); String k=rStr(); ws(); if(i>=s.length()||s.charAt(i++)!=':') throw new JSONException(":"); o.put(k,nextValue()); ws();
            if(i>=s.length()) throw new JSONException("}"); char c=s.charAt(i++); if(c=='}') return o; if(c!=',') throw new JSONException(",");} }
    JSONArray rArr() throws JSONException { i++; JSONArray a=new JSONArray(); ws(); if(i<s.length()&&s.charAt(i)==']'){i++;return a;}
        for(;;){a.put(nextValue()); ws(); if(i>=s.length()) throw new JSONException("]"); char c=s.charAt(i++); if(c==']') return a; if(c!=',') throw new JSONException(",");} }
    static String esc(String v){StringBuilder b=new StringBuilder().append('"'); for(int k=0;k<v.length();k++){char c=v.charAt(k);
        if(c=='"'||c=='\\\\')b.append('\\\\').append(c); else if(c=='\\n')b.append("\\\\n"); else if(c=='\\r')b.append("\\\\r"); else if(c=='\\t')b.append("\\\\t"); else if(c<0x20)b.append(String.format("\\\\u%04x",(int)c)); else b.append(c);} return b.append('"').toString();}
    static String vs(Object v){return v==null||v==JSONObject.NULL?"null":v instanceof String?esc((String)v):v.toString();} }
''')
(d/'JSONArray.java').write_text('''package org.json; import java.util.*;
public class JSONArray { final List<Object> l=new ArrayList<>(); public JSONArray(){}
    public JSONArray(String s) throws JSONException {Object o=new JSONTokener(s).nextValue(); if(!(o instanceof JSONArray)) throw new JSONException("arr"); l.addAll(((JSONArray)o).l);}
    public int length(){return l.size();} public JSONArray put(Object v){l.add(v);return this;} public JSONArray put(int v){l.add(v);return this;} public JSONArray put(double v){l.add(v);return this;} public JSONArray put(boolean v){l.add(v);return this;}
    public Object opt(int i){return i>=0&&i<l.size()?l.get(i):null;} public JSONObject optJSONObject(int i){Object v=opt(i);return v instanceof JSONObject?(JSONObject)v:null;} public JSONObject getJSONObject(int i) throws JSONException {JSONObject o=optJSONObject(i); if(o==null) throw new JSONException("obj"); return o;}
    public String optString(int i, String d){Object v=opt(i);return v==null||v==JSONObject.NULL?d:v.toString();} public String optString(int i){return optString(i,"");} public int optInt(int i, int d){Object v=opt(i);return v instanceof Number?((Number)v).intValue():d;}
    public String toString(){StringBuilder b=new StringBuilder("["); for(int k=0;k<l.size();k++){if(k>0)b.append(','); b.append(JSONTokener.vs(l.get(k)));} return b.append(']').toString();} public String toString(int n){return toString();} }
''')
(d/'JSONObject.java').write_text('''package org.json; import java.util.*;
public class JSONObject { public static final Object NULL=new Object(){public String toString(){return "null";}}; final Map<String,Object> m=new LinkedHashMap<>();
    public JSONObject(){} public JSONObject(String s) throws JSONException {Object o=new JSONTokener(s).nextValue(); if(!(o instanceof JSONObject)) throw new JSONException("obj"); m.putAll(((JSONObject)o).m);}
    public JSONObject put(String k, Object v) throws JSONException {if(k==null)throw new JSONException("k"); m.put(k,v==null?NULL:v); return this;} public JSONObject put(String k, int v) throws JSONException {return put(k,Integer.valueOf(v));} public JSONObject put(String k, long v) throws JSONException {return put(k,Long.valueOf(v));} public JSONObject put(String k, double v) throws JSONException {return put(k,Double.valueOf(v));} public JSONObject put(String k, boolean v) throws JSONException {return put(k,Boolean.valueOf(v));}
    public boolean has(String k){return m.containsKey(k);} public Object opt(String k){return m.get(k);} public Iterator<String> keys(){return m.keySet().iterator();}
    public String optString(String k, String d){Object v=m.get(k); return v==null||v==NULL?d:v.toString();} public String optString(String k){return optString(k,"");} public String getString(String k) throws JSONException {Object v=m.get(k); if(v==null||v==NULL)throw new JSONException(k); return v.toString();}
    public int optInt(String k, int d){Object v=m.get(k); return v instanceof Number?((Number)v).intValue():d;} public int optInt(String k){return optInt(k,0);} public long optLong(String k, long d){Object v=m.get(k); return v instanceof Number?((Number)v).longValue():d;} public long optLong(String k){return optLong(k,0L);} public double optDouble(String k, double d){Object v=m.get(k); return v instanceof Number?((Number)v).doubleValue():d;} public double optDouble(String k){return optDouble(k,Double.NaN);} public boolean optBoolean(String k, boolean d){Object v=m.get(k); return v instanceof Boolean?(Boolean)v:d;} public boolean optBoolean(String k){return optBoolean(k,false);}
    public JSONObject optJSONObject(String k){Object v=m.get(k); return v instanceof JSONObject?(JSONObject)v:null;} public JSONArray optJSONArray(String k){Object v=m.get(k); return v instanceof JSONArray?(JSONArray)v:null;}
    public String toString(){StringBuilder b=new StringBuilder("{"); boolean f=true; for(Map.Entry<String,Object> e:m.entrySet()){if(!f)b.append(','); f=false; b.append(JSONTokener.esc(e.getKey())).append(':').append(JSONTokener.vs(e.getValue()));} return b.append('}').toString();} public String toString(int n){return toString();} }
''')
PY
    javac -source 11 -target 11 -encoding UTF-8 -d "$jdir/orgjson" "$jdir"/org/json/*.java
    mapfile -t java_srcs < <(find "$ui_dir/src" "$ui_dir/test" -name '*.java' -type f | sort)
    javac -Werror -source 11 -target 11 -encoding UTF-8 -Xlint:all -Xlint:-options -cp "$jdir/orgjson:$android_jar" -d "$jdir/classes" "${java_srcs[@]}"
    java -cp "$jdir/orgjson:$jdir/classes:$android_jar" dev.aotx64.launcher.W72cJvmTest | tee "$work/jvm_tests.log"; exit 0
fi
# A development build is not a gate run. Keep independent PE/runtime inputs
# separate from the ELF objects edited in the JIT loop.
current() {
    local out=$1 src; shift
    [[ -s $out ]] || return 1
    for src; do [[ -e $src && ! $src -nt $out ]] || return 1; done
}
# The release bundle contains the two patched Wine modules, not a configured
# Wine source tree. Never reuse them with different patches or for gate builds.
prebuilt=0
if [[ $work == target/w82b && $mode == --dev-apk && -f $stage/patches.sha256 ]]; then
    (cd "$stage" && sha256sum --quiet -c contents.sha256)
    sha256sum --quiet -c "$stage/patches.sha256"
    probe_pgo=$stage/dx11_window_probe.pgo
    prebuilt=1
elif [[ $work == target/w82b ]] && ! current "$work/ntdll.so" "$native"/w8_2c_ntdll.{sh,patch} \
    "$stage/src/wine/dlls/ntdll/unix/virtual.c" "$stage/out/wine/lib/wine/aarch64-unix/ntdll.so" "$stage/build/wine-bionic/Makefile"; then
    bash "$native/w8_2c_ntdll.sh" "$work"
fi
w62_mode=--arm64
if [[ $mode == --dev-apk ]]; then
    w62_mode=--dev-apk
    if [[ $work == target/w82b && $prebuilt == 0 ]]; then
        win=$stage/src/wine/dlls/win32u
        if ! current "$work/win32u.so" "$native"/w8_1_win32u.{sh,h,patch} "$win"/{dce,driver,sysparams,vulkan,rawinput}.c \
             "$stage/out/wine/lib/wine/aarch64-unix/win32u.so" "$stage/build/wine-bionic/Makefile"; then
            bash "$native/w8_1_win32u.sh"
            cp -f "$stage/build/w81/win32u.so" "$work/"
        else echo 'Reusing win32u.so'; fi
    fi
fi
if [[ $mode == --dev-apk ]] && current "$work/w7_2b_shaders_spv.h" "$native"/shaders/w7_2b_*; then
    echo 'Reusing shaders'
else compile_shaders; fi
if ! current "$arm/aotx64ec.so" "$native"/{w6_2_jit,w6_2_unixlib,w7_1_platform}.{c,h} "$native"/{w5_maps.h,w5_2_hodll64.h,w10_va.h,w10_wow64.h,w10_i386_step.h,w10_fp.h,w10_fp_step.h,w10_fp_jit.h,w10_i386_run.h,build_w6_2_runner.sh} ||
   ! current "$arm/aotx64ec.dll" "$native"/{w6_2_aotx64ec_dll.c,w6_2_aotx64ec.def,w6_2_unixlib.h,build_w6_2_runner.sh} ||
   ! current "$arm/w6_2_runner.o" "$native/w6_2_runner.c" || [[ ! -s $arm/w6_2_jit.o || ! -s $arm/libaotx_hodll64.so ]]; then
    bash "$native/build_w6_2_runner.sh" "$w62_mode" > "$work/w62-build.log" 2>&1 || { tail -n 40 "$work/w62-build.log"; exit 1; }
fi
presets_current() {
    local out
    for out in "$work"/preset/dx11_window_probe.{exe,aot,aot.hwcap,pgo.aot,pgo.aot.hwcap}; do
        current "$out" target/w52c/dx11_window_probe.exe "$probe_pgo" target/debug/recomp-cli || return 1
    done
    [[ -z $(find crates -type f \( -name '*.rs' -o -name Cargo.toml \) -newer "$out" -print -quit) ]]
}
if [[ $mode == --dev-apk ]] && presets_current; then echo 'Reusing presets'; else ensure_presets; fi
sdk=$(find_sdk_root); android_jar="$sdk/platforms/android-35/android.jar"; bt=$(find_build_tools "$sdk"); ndk_bin=$(find_ndk_bin); cc="$ndk_bin/clang"
flags=(--target=aarch64-linux-android29 -ffixed-x18 -O2 "${common[@]}"); ldopts=(-Wl,-z,max-page-size=16384 -Wl,-z,noexecstack -Wl,-z,now -Wl,-z,defs -Wl,--gc-sections); mkdir -p "$work/arm64"; jni_objs=()
for s in "${jni_srcs[@]}"; do "$cc" "${flags[@]}" -I"$native" -I"$work" -c "$native/$s.c" -o "$work/arm64/$s.o"; jni_objs+=("$work/arm64/$s.o"); done
"$cc" "${flags[@]}" "${ldopts[@]}" -shared -Wl,-soname,libaotx_launcher_jni.so "${jni_objs[@]}" -laaudio -lm -ldl -o "$arm/libaotx_launcher_jni.so"
"$cc" "${flags[@]}" -I"$native" -c "$native/w8_2_readonly.c" -o "$work/arm64/w8_2_readonly.o"
"$cc" "${flags[@]}" -I"$native" -c "$native/w7_2a_surface_bridge.c" -o "$work/arm64/w7_2a_surface_bridge.o"
"$cc" "${flags[@]}" "${ldopts[@]}" -shared -Wl,-soname,libaotx_surface_bridge.so "$work/arm64/w7_2a_surface_bridge.o" "$work/arm64/w8_2_readonly.o" -ldl -o "$arm/libaotx_surface_bridge.so"
if [[ $mode != --dev-apk ]]; then
w62_objs=("$arm"/w52b/*.o "$arm"/{w5_2_hodll64,w5_2_hodll64_trampoline,w5_2_hodll64_harness,w6_2_runner,w6_2_unixlib,w7_1_platform}.o)
[[ ! -f $arm/w6_2_jit.o ]] || w62_objs+=("$arm/w6_2_jit.o")
LC_ALL=C python3 - "$ndk_bin" "$arm/libaotx_launcher_jni.so" "$arm/libaotx_surface_bridge.so" "$arm/aotx64ec.so" "$arm/libaotx_hodll64.so" \
    --objs "${jni_objs[@]}" "$work/arm64/w7_2a_surface_bridge.o" "$work/arm64/w8_2_readonly.o" "${w62_objs[@]}" <<'PY'
import re, subprocess, sys; ndk_bin, sep = sys.argv[1], sys.argv.index('--objs'); sos, objs = sys.argv[2:sep], sys.argv[sep+1:]; out = lambda *c: subprocess.check_output(c, text=True)
for path in sos:
    info = out('readelf','-lWd',path); loads = [s.split() for s in info.splitlines() if s.strip().startswith('LOAD ')]; stack = [s.split() for s in info.splitlines() if s.strip().startswith('GNU_STACK ')]
    assert loads and all(s[-1]=='0x4000' and not set('WE').issubset(''.join(s[6:-1])) for s in loads) and len(stack)==1 and stack[0][6:-1]==['RW'], (path, loads, stack)
    deps = set(re.findall(r'\(NEEDED\).*?\[(.*?)\]', info)); assert deps and deps <= ({'libc.so','libdl.so','libaaudio.so','libm.so'} if path == sos[0] else {'libc.so','libdl.so'}), (path, deps)
assert '__emutls_get_address' not in out('readelf','-rW',*(sos+objs)) and '__emutls_get_address' not in out(ndk_bin+'/llvm-objdump','-dr',*(sos+objs))
syms = {r.split()[-1] for r in out(ndk_bin+'/llvm-nm','-D','--defined-only',sos[0]).splitlines()}
for m in ('nativeSetUpscalerConfig','nativeConfigureVulkanDriver','nativeRunDriverFallbackSelfTest','nativeIpcSelfTest','nativeAudioSelfTest','nativeSendMouseEvent','nativeSendKeyEvent','nativeSendGamepadState','nativeSetInputPreset','nativeGetMetricsSnapshot','nativeSetDriveD','nativeStartSessionEx','nativeSetAspectMode','nativeSetAudioConfig','nativeGetLastStderrTail','nativeListAotCacheJson','nativeFinishImportAny'):
    assert f'Java_dev_aotx64_launcher_LauncherBridge_{m}' in syms, f'Missing JNI: {m}'
print(f'PASS W7-2c ELF: {len(sos)} sos + {len(objs)} objs, LOAD=0x4000, GNU_STACK=RW, NEEDED checked per library, emutls=0')
PY
scan=(); for p in "${jni_objs[@]}" "$work/arm64/w7_2a_surface_bridge.o" "$work/arm64/w8_2_readonly.o" "${w62_objs[@]}" "$arm/libaotx_launcher_jni.so" "$arm/libaotx_surface_bridge.so" "$arm/aotx64ec.so" "$arm/libaotx_hodll64.so"; do scan+=(--scan "$p"); done
if [[ $work == target/w82b ]]; then scan+=(--scan "$work/ntdll.so"); fi
if [[ $work == target/w8[12] || $work == target/w82b ]]; then scan+=(--scan "$work/win32u.so"); fi
bash scripts/gates/g2_abi_audit.sh --self-test --require-scan "${scan[@]}" | tee "$work/g2.log"
fi

if [[ $work == target/w82b ]]; then
    python3 "$native/w9_wine.py" "$stage" "$work/w9"
    bash "$native/w10_pe.sh" "$stage" "$work/w10"
fi
# 4. Compile Java -> dex, package wine_runtime.zip (incl. explorer/winecfg/taskmgr + transitive DLLs), align & sign APK.
ui_dir=android/w7_2a_launcher
mapfile -t jinputs < <(find "$ui_dir/src" -name '*.java' -type f | sort)
java_key=$(sha256sum "${jinputs[@]}" | sha256sum)
if [[ $mode == --dev-apk && -s $work/dex/inputs && $(<"$work/dex/inputs") == "$java_key" ]] &&
   current "$work/dex/classes.dex" "$bt/d8" "$android_jar"; then
    echo 'Reusing classes.dex'
else
    rm -rf "$work/classes" "$work/dex"; mkdir -p "$work/classes" "$work/dex"
    javac -Werror -source 11 -target 11 -encoding UTF-8 -Xlint:all -Xlint:-options -cp "$android_jar" -d "$work/classes" "${jinputs[@]}"
    mapfile -t class_files < <(find "$work/classes" -name '*.class' -type f | sort)
    "$bt/d8" --min-api 29 --lib "$android_jar" --output "$work/dex" "${class_files[@]}"
    echo "$java_key" > "$work/dex/inputs"
fi
aapt_ver=(); [[ $work != target/w82b ]] || aapt_ver=(--version-name 0.8.2b --replace-version)
"$bt/aapt2" link "${aapt_ver[@]}" --manifest "$ui_dir/AndroidManifest.xml" -I "$android_jar" -o "$work/base.apk"
python3 - "$stage/out" "$arm" "$work" "$arm/libaotx_surface_bridge.so" "$mode" "$prebuilt" "$ndk_bin/llvm-objdump" <<'PY'
import hashlib, pathlib, re, struct, subprocess, sys, zipfile
stage_out, arm, work, bridge_so = map(pathlib.Path, sys.argv[1:5]); wine_out, dxvk_out = stage_out/'wine', stage_out/'dxvk'; w_win, w_unix = wine_out/'lib/wine/aarch64-windows', wine_out/'lib/wine/aarch64-unix'
curated = set('advapi32.dll advpack.dll apisetschema.dll atl100.dll avicap32.dll bcrypt.dll bcryptprimitives.dll cabinet.dll cfgmgr32.dll cmd.exe colorcnv.dll combase.dll comctl32.dll comctl32_v6.dll comdlg32.dll coml2.dll compstui.dll concrt140.dll conhost.exe control.exe crypt32.dll cryptbase.dll cryptdlg.dll cryptnet.dll cryptsp.dll cryptui.dll d3dcompiler_47.dll dbghelp.dll devenum.dll dhcpcsvc.dll dinput8.dll dnsapi.dll dsound.dll dwmapi.dll dwrite.dll explorer.exe explorerframe.dll gdi32.dll gdiplus.dll hid.dll hidclass.sys hidparse.sys ieframe.dll iexplore.exe imaadp32.acm imagehlp.dll imm32.dll iphlpapi.dll kernel32.dll kernelbase.dll l3codeca.acm l3codecx.ax localspl.dll mfasfsrcsnk.dll mfh264enc.dll mfmp4srcsnk.dll mfplat.dll mlang.dll mmdevapi.dll mountmgr.sys mp3dmod.dll mpr.dll msacm32.dll msadp32.acm msauddecmft.dll msdmo.dll msg711.acm msgsm32.acm msimg32.dll msisip.dll msmpeg2vdec.dll msvcp120.dll msvcp140.dll msvcr120.dll msvcrt.dll msvdsp.dll msvfw32.dll msvproc.dll ndis.sys netapi32.dll netutils.dll newdev.dll nsi.dll nsiproxy.sys ntdll.dll ntoskrnl.exe ole32.dll oleacc.dll oleaut32.dll openal32.dll opengl32.dll plugplay.exe powrprof.dll propsys.dll psapi.dll qcap.dll qedit.dll quartz.dll resampledmo.dll rpcrt4.dll rpcss.exe rsaenh.dll rtworkq.dll rundll32.exe sechost.dll secur32.dll services.exe setupapi.dll shcore.dll shdocvw.dll shell32.dll shlwapi.dll spoolss.dll start.exe svchost.exe taskmgr.exe ucrtbase.dll urlmon.dll user32.dll userenv.dll uxtheme.dll vcruntime140.dll vcruntime140_1.dll version.dll vidreszr.dll wevtsvc.dll win32u.dll windowscodecs.dll wineboot.exe winebth.sys winebus.sys winecfg.exe winedevice.exe winedmo.dll winefile.exe winehid.sys wineps.drv winevulkan.dll winhttp.dll wininet.dll winmm.dll winprint.dll winspool.drv wintrust.dll wmvdecod.dll ws2_32.dll wsock32.dll wtsapi32.dll xaudio2_7.dll xinput1_3.dll xinput1_4.dll'.split())
dx11_23 = set('wined3d.dll pdh.dll avrt.dll msvcp140_1.dll ncrypt.dll vcomp140.dll msvcp140_2.dll d3d10core.dll d3d9.dll d3dcompiler_43.dll d3dx11_43.dll vulkan-1.dll xaudio2_8.dll x3daudio1_7.dll xapofx1_5.dll xinput9_1_0.dll evr.dll wmvcore.dll schannel.dll wer.dll ddraw.dll glu32.dll dxva2.dll'.split())
def wbytes(zf, arc, data, comp): zi = zipfile.ZipInfo(arc, date_time=(2024,1,1,0,0,0)); zi.compress_type, zi.external_attr = comp, 0o644<<16; zf.writestr(zi, data, compress_type=comp)
wfile = lambda zf, src, arc, comp: wbytes(zf, arc, src.read_bytes(), comp)
rz, adll = work/'wine_runtime.zip', arm/'aotx64ec.dll'
w81 = work.name in ('w81', 'w82', 'w82b')
if work.name in ('w82', 'w82b'):
    curated.update('wintypes.dll xaudio2_9.dll jsproxy.dll uiautomationcore.dll mf.dll mfreadwrite.dll mfplat.dll d3dcompiler_47.dll xinput1_4.dll xinput1_3.dll dinput8.dll bcrypt.dll winhttp.dll dbghelp.dll ucrtbase.dll vcruntime140.dll vcruntime140_1.dll'.split())
if work.name == 'w82b':
    curated.update(dx11_23)
    curated.update(("wow64.dll", "wow64win.dll"))
    assert 'd3d11.dll' not in curated and 'dxgi.dll' not in curated, 'Wine d3d11/dxgi must never overwrite DXVK'
    miss_23 = sorted(n for n in dx11_23 if not (w_win/n).is_file())
    assert not miss_23, f'Missing DX11 staging DLLs: {miss_23}'
if work.name in ('w82', 'w82b'):
    print(f'{work.name.upper()} unavailable standalone Wine modules:', sorted(n for n in curated if not (w_win/n).exists()))
triggers = [pathlib.Path('crates/runtime-core/native/build_w7_2c_apk.sh'), adll, dxvk_out/'d3d11.dll', dxvk_out/'dxgi.dll']
if pathlib.Path('crates/runtime-core/native/build_w8_2b_apk.sh').is_file(): triggers.append(pathlib.Path('crates/runtime-core/native/build_w8_2b_apk.sh'))
sw = wine_out/'share/wine'
triggers += [sw/'wine.inf', *sorted((sw/'nls').iterdir()), *sorted((sw/'fonts').iterdir())]
triggers += sorted(p for p in w_win.iterdir() if p.name.lower() in curated or p.name.lower().startswith(('api-ms-', 'ext-ms-')))
w9 = work/'w9'
if work.name=='w82b':
    sys.dont_write_bytecode = True
    sys.path.insert(0, 'crates/runtime-core/native')
    import w10_i386
    import os
    pe_root, pe_manifest = w10_i386.verify(stage_out.parent, out=work/'w10/i386_manifest.json')
    dxvk_out = w10_i386.graphics(stage_out.parent)/'arm'
    media = pathlib.Path(os.environ.get('AOTX_W10_I386_DIR', stage_out.parent.parent/'w10_i386'))/'w11-media/aarch64.dll'
    curated.update(w10_i386.COMPAT | {'d3dcompiler_39.dll', 'd3dxof.dll'})
    curated.difference_update(w10_i386.DXVK)
    triggers += [media] + sorted(dxvk_out/d for d in w10_i386.DXVK)
    triggers += sorted(p for p in w_win.iterdir() if p.name.lower() in curated)
    triggers += [pathlib.Path(f.get('source',pe_root/f['name'])) for f in pe_manifest['files']]
    cpu32 = work/"w10/aotx_wow64cpu.dll"
    triggers += [cpu32,w_win/"wow64.dll",w_win/"wow64win.dll"]
    triggers += [w9/n for n in ('winepulse.drv','xinput1_3.dll','xinput1_4.dll','xinput9_1_0.dll')]
stamp = rz.with_suffix('.inputs')
sig = hashlib.sha256(repr([(str(p), p.stat().st_size, p.stat().st_mtime_ns) for p in triggers]).encode()).hexdigest()
if work.name=='w82b': sig += ''.join(f['sha256'] for f in pe_manifest['files'])
if not rz.is_file() or not stamp.is_file() or stamp.read_text() != sig:
    tmp = work/'wine_runtime.zip.tmp'
    with zipfile.ZipFile(tmp, 'w', compression=zipfile.ZIP_DEFLATED, compresslevel=6) as z:
        if work.name=='w82b':
            # Separate WINEDLLPATH root: never expose PE32 to 64-bit wineboot.
            for row in pe_manifest['files']:
                data = pathlib.Path(row.get('source',pe_root/row['name'])).read_bytes()
                if hashlib.sha256(data).hexdigest()!=row['sha256']: raise SystemExit('i386 stage changed')
                wbytes(z,'wine/x86/lib/wine/i386-windows/'+row['name'],data,zipfile.ZIP_DEFLATED)
            wfile(z,cpu32,'wine/lib/wine/aarch64-windows/aotx_wow64cpu.dll',zipfile.ZIP_DEFLATED)
        if work.name=='w82b': wfile(z,w9/'winepulse.drv','wine/lib/wine/aarch64-windows/winepulse.drv',zipfile.ZIP_DEFLATED)
        for p in sorted(w_win.iterdir()):
            if work.name=='w82b' and p.name in ('xinput1_3.dll','xinput1_4.dll','xinput9_1_0.dll'): p=w9/p.name
            if p.is_file() and (p.name.lower() in curated or p.name.lower().startswith(('api-ms-','ext-ms-'))): wfile(z, p, f'wine/lib/wine/aarch64-windows/{p.name}', zipfile.ZIP_DEFLATED)
        wfile(z, adll, 'wine/lib/wine/aarch64-windows/aotx64ec.dll', zipfile.ZIP_DEFLATED)
        if work.name == 'w82b':
            wfile(z, media, 'wine/lib/wine/aarch64-windows/winegstreamer.dll', zipfile.ZIP_DEFLATED)
            wbytes(z, 'w11-backend', pe_manifest['d3d9'].encode(), zipfile.ZIP_DEFLATED)
        for d in (sorted(w10_i386.DXVK) if work.name == 'w82b' else ('d3d11.dll','dxgi.dll')): wfile(z, dxvk_out/d, f'dxvk/{d}', zipfile.ZIP_DEFLATED)
        sw = wine_out/'share/wine'
        winf = ((sw/'wine.inf').read_text(encoding='utf-8').replace('RegisterDlls=RegisterDllsSection', ';RegisterDlls=RegisterDllsSection').replace('CopyFiles=ColorFiles,EtcFiles,InfFiles,NlsFiles,SortFiles,WinmdFiles', 'CopyFiles=NlsFiles,SortFiles').replace('CopyFiles=NlsFiles,WinmdFiles', 'CopyFiles=NlsFiles').replace('[Misc]\n', '[Misc]\nHKCU,Software\\Wine\\Drivers,"Graphics",,"null"\n', 1))
        if work.name=='w82b':
            # Preserve a seeded HKLM default; untouched prefixes keep Wine's own default.
            key = r'HKLM,Software\Microsoft\Wow64\x86,,,' + '"libwow64fex.dll"'
            assert winf.count(key)==1
            winf=winf.replace(key,key.replace(',,,',',,2,'))
        wbytes(z, 'wine/share/wine/wine.inf' , winf.encode('utf-8'), zipfile.ZIP_DEFLATED)
        reg = b'WINE REGISTRY Version 2\n;; All keys relative to \\\\User\\\\S-1-5-21-0-0-0-1000\n#arch=win64\n\n[Software\\\\Wine\\\\Drivers] 1704067200\n"Graphics"="null"\n'
        if w81: reg += b'\n[Software\\\\Wine\\\\Explorer\\\\Desktops\\\\aotx] 1704067200\n"EnableShell"=dword:00000001\n'
        wbytes(z, 'prefix/user.reg', reg, zipfile.ZIP_DEFLATED)
        for sub in ('nls','fonts'):
            for p in sorted((sw/sub).iterdir()):
                if p.is_file(): wfile(z, p, f'wine/share/wine/{sub}/{p.name}', zipfile.ZIP_DEFLATED)
    tmp.replace(rz)
    stamp.write_text(sig)
else: print('Reusing wine_runtime.zip')
if work.name == 'w82b' and sys.argv[5] != '--dev-apk':
    def parse_pe(buf):
        if len(buf) < 0x40 or buf[:2] != b'MZ': return None
        pe_off = struct.unpack_from('<I', buf, 0x3c)[0]
        if pe_off + 24 > len(buf) or buf[pe_off:pe_off+4] != b'PE\0\0': return None
        _, nsec, _, _, _, opt_sz, _ = struct.unpack_from('<HHIIIHH', buf, pe_off + 4)
        opt_off = pe_off + 24; magic = struct.unpack_from('<H', buf, opt_off)[0]
        if magic == 0x20b: dd_off, ndd, ib = opt_off + 112, struct.unpack_from('<I', buf, opt_off + 108)[0], struct.unpack_from('<Q', buf, opt_off + 24)[0]
        elif magic == 0x10b: dd_off, ndd, ib = opt_off + 96, struct.unpack_from('<I', buf, opt_off + 92)[0], struct.unpack_from('<I', buf, opt_off + 28)[0]
        else: return None
        secs = []
        for i in range(nsec):
            so = opt_off + opt_sz + i * 40; vsize, vaddr, rsize, rptr = struct.unpack_from('<4I', buf, so + 8)
            secs.append((buf[so:so+8].rstrip(b'\x00'), vaddr, max(vsize, rsize), rptr, rsize))
        def r2o(rva):
            for _, va, sp, rp, _ in secs:
                if va <= rva < va + sp:
                    o = rp + (rva - va)
                    return o if o < len(buf) else None
            return None
        def cstr(rva):
            o = r2o(rva)
            if o is None: return None
            e = buf.find(b'\x00', o)
            return buf[o:e].decode('ascii', 'replace').lower() if e != -1 else None
        imp, delay = [], []
        if ndd > 1:
            irva, isz = struct.unpack_from('<2I', buf, dd_off + 8); o = r2o(irva) if irva and isz else None
            while o is not None and o + 20 <= len(buf):
                f0, f1, f2, nr, f4 = struct.unpack_from('<5I', buf, o)
                if not (f0 or f1 or f2 or nr or f4): break
                nm = cstr(nr)
                if nm: imp.append(nm)
                o += 20
        if ndd > 13:
            drva, dsz = struct.unpack_from('<2I', buf, dd_off + 13 * 8); o = r2o(drva) if drva and dsz else None
            while o is not None and o + 32 <= len(buf):
                at, nr, mr, ir, jr, _, _, _ = struct.unpack_from('<8I', buf, o)
                if not (at or nr or mr or ir or jr): break
                nm = cstr(nr if (at & 1) else (nr - ib if nr >= ib else 0xffffffff))
                if nm: delay.append(nm)
                o += 32
        return imp, delay, secs
    with zipfile.ZipFile(rz) as z:
        infos = {i.filename: i for i in z.infolist()}
        for bad in ('wine/lib/wine/aarch64-windows/d3d11.dll', 'wine/lib/wine/aarch64-windows/dxgi.dll'):
            assert bad not in infos, f'Wine {bad} must not be packed over DXVK'
        for d in sorted(w10_i386.DXVK):
            want = hashlib.sha256((dxvk_out/d).read_bytes()).hexdigest()
            got = hashlib.sha256(z.read(f'dxvk/{d}')).hexdigest()
            assert got == want, f'DXVK {d} mismatch: {got} != {want}'
        pe_files, dx11_comp, dx11_raw = {}, 0, 0
        for fn, info in infos.items():
            if not info.file_size: continue
            if fn.startswith('wine/lib/wine/aarch64-windows/') or fn.startswith('dxvk/'):
                low = fn.rsplit('/', 1)[-1].lower(); pe_files[low] = z.read(fn)
                if low in dx11_23: dx11_comp += info.compress_size; dx11_raw += info.file_size
        miss_in_zip = sorted(dx11_23 - set(pe_files))
        assert not miss_in_zip, f'DX11 DLLs missing from wine_runtime.zip: {miss_in_zip}'
        ap_parsed = parse_pe(pe_files['apisetschema.dll']); assert ap_parsed is not None
        ap_sec = next(s for s in ap_parsed[2] if s[0] == b'.apiset'); ap_buf = pe_files['apisetschema.dll'][ap_sec[3]:ap_sec[3]+ap_sec[4]]
        ver, _, _, cnt, eoff, _, _ = struct.unpack_from('<7I', ap_buf, 0); assert ver == 6, f'Expected apiset v6, got {ver}'
        apiset = {}
        for i in range(cnt):
            _, noff, _, hlen, voff, vcnt = struct.unpack_from('<6I', ap_buf, eoff + i * 24)
            hkey = ap_buf[noff:noff+hlen].decode('utf-16le').lower(); hosts = []
            for j in range(vcnt):
                _, vnoff, vnlen, vvoff, vvlen = struct.unpack_from('<5I', ap_buf, voff + j * 20)
                hosts.append((ap_buf[vnoff:vnoff+vnlen].decode('utf-16le').lower() if vnlen else '', ap_buf[vvoff:vvoff+vvlen].decode('utf-16le').lower() if vvlen else ''))
            apiset[hkey] = hosts
        packed = set(pe_files)
        def resolve(dep, importer):
            if dep in packed: return True, None
            stem = dep[:-4] if dep.endswith('.dll') else dep
            if stem.startswith(('api-', 'ext-')) and '-' in stem:
                hosts = apiset.get(stem[:stem.rfind('-')])
                if not hosts: return False, 'unmapped_apiset'
                for alias, host in hosts:
                    if alias and alias == importer: return (bool(host) and host in packed), f'apiset->{host}'
                for alias, host in hosts:
                    if not alias: return (bool(host) and host in packed), f'apiset->{host}'
                return False, 'empty_apiset'
            return False, None
        miss_norm, miss_delay, pe_n, dll_n = {}, {}, 0, 0
        for fn, data in sorted(pe_files.items()):
            parsed = parse_pe(data)
            if parsed is None: continue
            pe_n += 1; dll_n += fn.endswith('.dll')
            for dep in parsed[0]:
                ok, why = resolve(dep, fn)
                if not ok: miss_norm.setdefault(dep, []).append(f'{fn}({why})' if why else fn)
            for dep in parsed[1]:
                ok, why = resolve(dep, fn)
                if not ok: miss_delay.setdefault(dep, []).append(fn)
        if miss_norm:
            raise SystemExit(f'FAIL W8-2b PE closure: dangling normal imports: {miss_norm}')
        dsum = {k: sorted(set(v)) for k, v in sorted(miss_delay.items())}
        print(f'PASS W8-2b PE closure: {pe_n} PEs ({dll_n} DLLs, +23 DX11 = +{dx11_comp} B / +{dx11_comp/1048576:.2f} MiB compressed, +{dx11_raw/1048576:.2f} MiB raw), apiset_v6={cnt}, normal_missing=0, delay_missing={dsum}, dxvk_intact=true')
libs = [('libaotx_launcher_jni.so',arm/'libaotx_launcher_jni.so'),('libaotx_surface_bridge.so',bridge_so),('libaotx_hodll64.so',arm/'libaotx_hodll64.so'),('libaotx64ec.so',arm/'aotx64ec.so'),('aotx64ec.so',arm/'aotx64ec.so'),('libandroid-shmem.so',wine_out/'lib/libandroid-shmem.so'),('libfreetype.so',wine_out/'lib/libfreetype.so'),('libwine_bin.so',w_unix/'wine'),('libwine_preloader.so',w_unix/'wine-preloader'),('libwine_wineserver.so',wine_out/'bin/wineserver')] + [(f'libwine_unix_{p.name}',p) for p in sorted(w_unix.iterdir()) if p.is_file() and p.suffix=='.so']
patched = w_unix if sys.argv[6] == '1' else work
if work.name == 'w82b':
    libs += [('libwine_unix_winepulse.so',w9/'winepulse.so')]
    libs += [('libwine_unix_'+n+'.so', w9/'xinput1_3.so') for n in ('xinput1_3','xinput1_4','xinput9_1_0')]
    assert any(n == 'libwine_unix_ntdll.so' for n, _ in libs)
    libs = [(n, patched/'ntdll.so' if n == 'libwine_unix_ntdll.so' else p) for n,p in libs]
if w81: libs = [(n, patched/'win32u.so' if n == 'libwine_unix_win32u.so' else p) for n,p in libs]
for name, src in libs:
    elf = subprocess.check_output(['readelf','-lWs',str(src)], text=True)
    loads = [l.split() for l in elf.splitlines() if l.strip().startswith('LOAD ')]
    if work.name == 'w82b':
        assert '__emutls_get_address' not in elf, name
        if name.startswith(('libaotx', 'libwine_unix_xinput', 'libwine_unix_winepulse')):
            asm = subprocess.check_output([sys.argv[7],'-d','--no-show-raw-insn',str(src)])
            assert not re.search(rb'\b[wx]18\b',asm), name
    assert loads and all(s[-1]=='0x4000' and not set('WE').issubset(''.join(s[6:-1])) for s in loads), (name, loads)
asm = work/'assembled.apk'; asm.write_bytes((work/'base.apk').read_bytes())
with zipfile.ZipFile(asm, 'a') as z:
    wfile(z, work/'dex/classes.dex', 'classes.dex', zipfile.ZIP_DEFLATED)
    for p in sorted((work/'preset').iterdir()):
        if p.is_file() and p.name.startswith('dx11_window_probe.') and not p.name.endswith('.json'): wfile(z, p, f'assets/preset/{p.name}', zipfile.ZIP_DEFLATED)
    if work.name=='w82b': wfile(z,work/'w10/hello_x86.exe','assets/preset/hello_x86.exe',zipfile.ZIP_DEFLATED)
    if work.name=='w82b': wfile(z,work/'w10/x87_probe.exe','assets/preset/x87_probe.exe',zipfile.ZIP_DEFLATED)
    if work.name=='w82b': wfile(z,work/'w10/seh_x86.exe','assets/preset/seh_x86.exe',zipfile.ZIP_DEFLATED)
    if work.name=="w82b":
        for probe in ("compat_probe_x86.exe", "compat_probe_x64.exe"):
            wfile(z,work/"w10"/probe,"assets/preset/"+probe,zipfile.ZIP_DEFLATED)
    wfile(z, rz, 'assets/wine_runtime.zip', zipfile.ZIP_STORED)
    for name, src in libs: wfile(z, src, f'lib/arm64-v8a/{name}', zipfile.ZIP_STORED)
print(f'Assembled W7-2c APK: {len(libs)} libs, size={asm.stat().st_size/1048576:.2f} MiB')
PY
if [[ $work == target/w82b ]]; then
    python3 tests/mre/w11-compat-audit.py "$work/wine_runtime.zip" --json "$work/w11-symbols.json"
fi
"$bt/zipalign" -f -P 16 4 "$work/assembled.apk" "$work/aligned.apk"; keystore="$work/debug.keystore"
[[ -f $keystore ]] || keytool -genkeypair -keystore "$keystore" -storetype PKCS12 -storepass aotx64debug -keypass aotx64debug -alias aotxdebug -dname 'CN=aotx64 local debug,O=aotx64' -keyalg RSA -keysize 2048 -validity 3650 >&2
"$bt/apksigner" sign --ks "$keystore" --ks-key-alias aotxdebug --ks-pass pass:aotx64debug --key-pass pass:aotx64debug --out "$apk" "$work/aligned.apk"
"$bt/zipalign" -c -P 16 4 "$apk"; "$bt/apksigner" verify --verbose "$apk" | tee "$work/apksigner.verify.log"
if [[ $work == target/w82b ]]; then grep -q '^Verified using v3 scheme .*: true$' "$work/apksigner.verify.log"; fi
python3 - "$bt/aapt2" "$apk" "$work" <<'PY'
import subprocess, sys; aapt2, apk, work = sys.argv[1:4]
perms = [l for l in subprocess.check_output([aapt2,'dump','permissions',apk], text=True).splitlines() if l.strip().startswith('uses-permission:')]
assert len(perms) == 1 and "'android.permission.MANAGE_EXTERNAL_STORAGE'" in perms[0], perms
xml = subprocess.check_output([aapt2,'dump','xmltree',apk,'--file','AndroidManifest.xml'], text=True)
idx = xml.find('GameSurfaceActivity'); assert idx >= 0 and ('exported(0x01010010)=false' in xml[idx:idx+600] or 'exported=(type 0x12)0x0' in xml[idx:idx+600])
if work == 'target/w82b':
    badg = subprocess.check_output([aapt2,'dump','badging',apk], text=True)
    assert "versionName='0.8.2b'" in badg, badg.splitlines()[:3]
print('PASS W7-2c APK manifest: only MANAGE_EXTERNAL_STORAGE, GameSurfaceActivity exported=false' + (', versionName=0.8.2b' if work == 'target/w82b' else ''))
PY
sha256sum "$apk"; echo "PASS W7-2c APK built and verified: $apk"
[[ $mode == --live ]] || exit 0

# 5. Live RMX5051 verification (Scenario A + Scenario B).
dev=(adb); [[ -z ${ANDROID_SERIAL:-} ]] || dev+=(-s "$ANDROID_SERIAL")
[[ $("${dev[@]}" shell getprop ro.product.model | tr -d '\r') == RMX5051 ]] || { echo "Expected RMX5051" >&2; exit 1; }
installed=0 logcat_pid=''
cleanup() {
    local rc=$? ws tmp_left; trap - EXIT
    [[ -z $logcat_pid ]] || { kill "$logcat_pid" >/dev/null 2>&1 || true; wait "$logcat_pid" >/dev/null 2>&1 || true; logcat_pid=''; }
    if (( installed )); then
        "${dev[@]}" shell am broadcast -a "$pkg.ACTION_CONTROL" -p "$pkg" --es cmd stop >/dev/null 2>&1 || true; sleep 0.5
        "${dev[@]}" shell am force-stop "$pkg" >/dev/null 2>&1 || true; sleep 0.5; "${dev[@]}" uninstall "$pkg" >&2 || rc=1
        [[ -z $("${dev[@]}" shell pm path "$pkg" | tr -d '\r') ]] || { echo "CLEANUP FAIL: $pkg installed" >&2; rc=1; }
    fi
    ws=$("${dev[@]}" shell "ps -A -o PID,NAME,ARGS | grep -E 'wineserver|libwine_wineser' | grep -v grep || true" | tr -d '\r')
    tmp_left=$("${dev[@]}" shell "find /data/local/tmp -maxdepth 1 -name 'aotx_*' -print 2>/dev/null || true" | tr -d '\r')
    [[ -z $ws && -z $tmp_left ]] || { echo "CLEANUP FAIL: ws='$ws' tmp='$tmp_left'" >&2; rc=1; }
    echo "CLEANUP VERIFIED (rc=$rc): pm_path=empty wineserver=0 aotx_tmp=0" >&2; exit "$rc"
}
trap cleanup EXIT
"${dev[@]}" install -r --no-incremental "$apk" >&2; installed=1; "${dev[@]}" shell input keyevent KEYCODE_WAKEUP >/dev/null 2>&1 || true
since=$("${dev[@]}" shell 'date +"%m-%d %H:%M:%S.%3N"' | tr -d '\r'); : > "$work/live_logcat.log"
"${dev[@]}" logcat -T "$since" -v time 'AOTX_W7_2A:V' 'AndroidRuntime:E' 'DEBUG:I' 'auditd:I' '*:S' >> "$work/live_logcat.log" 2>&1 & logcat_pid=$!
launch_preset() { "${dev[@]}" shell am start -W --activity-single-top -n "$pkg/.MainActivity" --es aotx.preset "$1" >&2; }
control() { "${dev[@]}" shell am broadcast -a "$pkg.ACTION_CONTROL" -p "$pkg" --es cmd "$@" >/dev/null; }
app_pid() { "${dev[@]}" shell pidof "$pkg" | tr -d '\r'; }
stop_and_wait() {
    [[ -n $app_uid ]] || return 1; control stop
    for ((k=0;k<60;k++)); do sleep 0.2; [[ $(grep -c 'session_stopped' "$work/live_logcat.log" || :) -ge $1 ]] && ! "${dev[@]}" shell ps -A | tr -d '\r' | grep -E "^$app_uid +.*(wineserver|libwine_|dx11_window_probe|explorer)" && [[ $(app_pid) == "$first_pid" ]] && return 0; done
    echo "FAIL session $1 teardown" >&2; return 1
}

launch_preset dx11_window_probe; first_pid=$(app_pid); [[ $first_pid =~ ^[0-9]+$ ]]
rendered=0 ipc_sent=0 ps_z_a='' app_uid=''
for ((i=0; i<90; ++i)); do
    (( ipc_sent )) || ! grep -Fq '"event":"start_session"' "$work/live_logcat.log" || { control ipc_selftest; ipc_sent=1; }
    control telemetry || true; sleep 0.5
    [[ -n $app_uid ]] || app_uid=$("${dev[@]}" shell "ps -A | grep -F '$pkg' | head -n 1" | awk '{print $1}' | tr -d '\r')
    cur_ps=$("${dev[@]}" shell ps -A -Z | tr -d '\r' | awk -v u="$app_uid" '$2==u'); [[ -z $cur_ps ]] || ps_z_a="$cur_ps"
    ! grep -F 'Session failed:' "$work/live_logcat.log" || exit 1
    last_json=$(grep -F '"frames_presented"' "$work/live_logcat.log" | tail -n 1 || true)
    if [[ -n $last_json ]]; then
        read -r frames is_run ec < <(python3 -c 'import json,sys; d=json.loads("{"+sys.argv[1].split("{",1)[1]); print(d.get("frames_presented",0), int(bool(d.get("running",False))), d.get("exit_code",-1))' "$last_json" 2>/dev/null || echo "0 1 -1")
        (( frames < 10 )) || { rendered=1; break; }; (( is_run || ec < 0 || frames > 0 || i < 6 )) || break
    fi
done
(( ipc_sent )) || { control ipc_selftest; ipc_sent=1; }
for ((k=0; k<40; ++k)); do grep -Fq '"event":"ipc_selftest"' "$work/live_logcat.log" && break; sleep 0.25; done
control audio_selftest; sleep 1.0; control driver_selftest; sleep 0.8
for h in 0 1 2 3 4; do control hud_mode --ei mode "$h" --ei alpha 65; sleep 0.45; "${dev[@]}" exec-out screencap -p > "$work/live_hud_${h}.png"; done
control csv_start; sleep 1.5; control csv_stop; sleep 0.5
control telemetry; sleep 0.4; control drawer --ez open true; sleep 0.45; "${dev[@]}" exec-out screencap -p > "$work/live_drawer_open.png"
control upscaler --ei mode 2 --ef sharpness 0.6 --ei preset 2; sleep 0.45
for a in 1 2 3 4 5 0; do control aspect --ei mode "$a"; sleep 0.3; done
"${dev[@]}" exec-out screencap -p > "$work/live_aspect_after.png"; control drawer --ez open false; sleep 0.35; control telemetry; sleep 0.4
"${dev[@]}" shell input keyevent KEYCODE_HOME >/dev/null; sleep 1.2; launch_preset dx11_window_probe; sleep 1.2; control telemetry; sleep 0.5; stop_and_wait 1
launch_preset dx11_window_probe; [[ $(app_pid) == "$first_pid" ]]
for ((i=0;i<60;i++)); do control telemetry; sleep 0.3; grep -E '"frames_presented":[1-9][0-9]*,.*"session":2,"paused":false' "$work/live_logcat.log" >/dev/null && break || true; done
sleep 0.4; control telemetry; sleep 0.3; stop_and_wait 2

launch_preset wine_explorer; sleep 2.5
ps_z_b=''; for ((i=0;i<20;i++)); do control telemetry || true; sleep 0.4; cur_ps=$("${dev[@]}" shell ps -A -Z | tr -d '\r' | awk -v u="$app_uid" '$2==u'); [[ -z $cur_ps ]] || ps_z_b="$cur_ps"; echo "$ps_z_b" | grep -qE 'explorer|libwine_|wineserver' && break || true; done
"${dev[@]}" exec-out screencap -p > "$work/live_explorer.png"; control telemetry; sleep 0.4; stop_and_wait 3
[[ -z $logcat_pid ]] || { kill "$logcat_pid" >/dev/null 2>&1 || true; wait "$logcat_pid" >/dev/null 2>&1 || true; logcat_pid=''; }
printf '%s\n' "$ps_z_a" > "$work/live_ps_z_a.txt"; printf '%s\n' "$ps_z_b" > "$work/live_ps_z_b.txt"

python3 - "$work" "$rendered" "$first_pid" <<'PY'
import json, pathlib, re, sys; from PIL import Image
work, rendered, fpid = pathlib.Path(sys.argv[1]), int(sys.argv[2]), int(sys.argv[3])
log_txt, ps_a, ps_b = (work/'live_logcat.log').read_text(errors='replace'), (work/'live_ps_z_a.txt').read_text(errors='replace'), (work/'live_ps_z_b.txt').read_text(errors='replace')
tels, csv_ev = [], None
for line in log_txt.splitlines():
    i = line.find('{')
    if i >= 0:
        try:
            o = json.loads(line[i:])
            if isinstance(o, dict) and 'frames_presented' in o and 'maps_scan_ok' in o: tels.append(o)
            elif isinstance(o, dict) and o.get('event')=='csv_export' and o.get('action')=='stop': csv_ev = o
        except ValueError: pass
s1 = [t for t in tels if t.get('session')==1 and t['frames_presented']>0 and not t['paused']]
s2 = [t for t in tels if t.get('session')==2 and t['frames_presented']>0 and not t['paused']]
s3 = [t for t in tels if t.get('session')==3]
assert s1 and s2 and s3 and rendered, f'Missing sessions s1={len(s1)} s2={len(s2)} s3={len(s3)}\n{log_txt[-1200:]}'
tel = next(t for t in reversed(s1) if t.get('resume_count')==1 and t.get('pause_count')==1); r, exp = s2[0], s3[-1]
s1_p0 = [t for t in s1 if t.get('pause_count',0)==0]
rec_before = next((t.get('upscaler_swapchain_recreates',0) for t in s1_p0 if t.get('upscaler_vulkan_active')), 0)
rec_after = max(t.get('upscaler_swapchain_recreates',0) for t in s1_p0 if t.get('upscaler_mode')==2)
delta_rec = rec_after - rec_before
for f in [f'live_hud_{h}.png' for h in range(5)] + ['live_drawer_open.png','live_aspect_after.png','live_explorer.png']: assert Image.open(work/f).size[0] > 0
fatal = bool(re.search(r'FATAL EXCEPTION|Fatal signal 11|Fatal signal 6', log_txt))
avc = [l for l in log_txt.splitlines() if 'avc: denied' in l and 'untrusted_app' in l]
wine_a = [l for l in ps_a.splitlines() if any(k in l for k in ('libwine_','wineserver','dx11_window_probe')) or l.endswith(' wine')]
wine_b = [l for l in ps_b.splitlines() if any(k in l for k in ('libwine_','wineserver','explorer')) or l.endswith(' wine')]
selinux_ok = bool(wine_a) and all(l.startswith('u:r:untrusted_app') for l in (ps_a.splitlines()+ps_b.splitlines()) if l.strip())
dd_link = exp.get('drive_d_symlink','')
out = dict(scenario_a=tel, relaunch_same_pid_ok=(r['pid']==tel['pid']==fpid and r['child_pid']!=tel['child_pid']), drawer_aspect_swapchain_recreates_delta=delta_rec, csv_export=csv_ev,
    scenario_b=dict(launch_mode=exp.get('launch_mode'), drive_d_mounted=exp.get('drive_d_mounted'), drive_d_path=exp.get('drive_d_path'), drive_d_symlink=dd_link, running=exp.get('running'), frames_presented=exp.get('frames_presented'), bridge_pid=exp.get('bridge_pid'), maps_scan_ok=exp.get('maps_scan_ok'), total_wx_count=exp.get('total_wx_count'), ps_z_wine=wine_b),
    live_verification=dict(selinux_untrusted_app_ok=selinux_ok, fatal_crash=fatal, avc_denial_count=len(avc), ps_z_wine_a=wine_a))
(work/'live_telemetry.json').write_text(json.dumps(out, indent=2)+'\n'); print(json.dumps(out, indent=2))
assert not fatal and not avc and selinux_ok and out['relaunch_same_pid_ok'] and delta_rec==0
assert csv_ev and csv_ev.get('ok') and csv_ev.get('bytes',0)>0 and csv_ev.get('lines',0)>=2 and 'ts_ms,fps' in csv_ev.get('header','').lower() and '/benchmarks/' in csv_ev.get('path',''), csv_ev
assert tel['maps_scan_ok'] and tel['aotx_wx_count']==0 and tel['total_wx_count']==0 and tel['w7_2b_input_drain_ok'] and tel['input_dropped']==0 and tel['w7_2b_aaudio_live_ok'] and tel['w7_2b_audio_shm_pcm_ok'] and tel['w7_2b_driver_fallback_ok']
assert exp['launch_mode']==1 and exp['drive_d_mounted'] and bool(dd_link) and exp['maps_scan_ok'] and exp['total_wx_count']==0 and bool(wine_b)
print('PASS LIVE RMX5051 W7-2c Scenarios A+B!')
PY
cleanup
