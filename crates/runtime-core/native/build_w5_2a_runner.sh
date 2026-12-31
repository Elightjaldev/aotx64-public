#!/usr/bin/env bash
# Offline only. Default builds both ELFs and, when possible, the APK.
# --host-asan runs injected failures; --live builds and runs both Android probes.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/../../.."
native=crates/runtime-core/native
arm=target/native-arm64
work=target/w52
mkdir -p "$work" "$arm"
revision=26.3.11579264
sdks=("${ANDROID_HOME:-}" "${ANDROID_SDK_ROOT:-}" "$HOME/Android/Sdk" /opt/android-sdk)
find_ndk() {
    local root
    for root in "${ANDROID_NDK_HOME:-}" "${ANDROID_NDK_ROOT:-}" "${sdks[@]/%//ndk/$revision}"; do
        [[ -x $root/toolchains/llvm/prebuilt/linux-x86_64/bin/clang ]] || continue
        grep -Fxq "Pkg.Revision = $revision" "$root/source.properties" || continue
        echo "$root"
        return 0
    done
    echo "Missing NDK $revision" >&2
    return 1
}
ndk=$(find_ndk)
toolchain="$ndk/toolchains/llvm/prebuilt/linux-x86_64"
glslc="$ndk/shader-tools/linux-x86_64/glslc"
cat >"$work/w5_2_tri.vert" <<'GLSL'
#version 450
layout(push_constant) uniform Animation { float phase; } anim;
layout(location=0) out vec3 color;
const vec2 positions[3] = vec2[](vec2(0,-0.65),vec2(-0.80,0.55),vec2(0.80,0.55));
const vec3 colors[3] = vec3[](vec3(1,0.20,0.14),vec3(0.10,1,0.55),vec3(0.15,0.65,1));
void main() {
    vec2 p = positions[gl_VertexIndex];
    p.x += 0.09 * sin(anim.phase);
    p.y += 0.04 * cos(anim.phase);
    gl_Position = vec4(p, 0, 1);
    color = colors[gl_VertexIndex];
}
GLSL
cat >"$work/w5_2_tri.frag" <<'GLSL'
#version 450
layout(location=0) in vec3 color;
layout(location=0) out vec4 pixel;
void main() { pixel = vec4(color, 1); }
GLSL
for stage in vert frag; do
    "$glslc" -O --target-env=vulkan1.0 "$work/w5_2_tri.$stage" -o "$work/$stage.spv"
done
python3 - "$work" <<'PY'
import pathlib, struct, sys
base = pathlib.Path(sys.argv[1])
with (base/'w5_2_shaders_spv.h').open('w') as f:
    for stage in ['vert', 'frag']:
        data = (base/(stage+'.spv')).read_bytes()
        words = [x for x, in struct.iter_unpack('<I', data)]
        assert len(words) >= 5 and words[0] == 0x07230203
        print('static const uint32_t W5_2_'+stage.upper()+'[] = {', file=f)
        for i in range(0,len(words),6):
            print('    '+', '.join('0x%08xu' % x for x in words[i:i+6])+',', file=f)
        print('};',file=f)
PY
common=(-std=c11 -Wall -Wextra -Werror -I"$work")
if [[ ${1:-} == --host-asan ]]; then
    # Use only the NDK Vulkan headers; never substitute Bionic for host libc.
    mkdir -p "$work/include"
    ln -sfn "$toolchain/sysroot/usr/include/vulkan" "$work/include/vulkan"
    san=("${common[@]}" -I"$work/include" -g -O1 -fno-omit-frame-pointer
         -fsanitize=address,undefined -fno-sanitize-recover=all)
    for flavor in primary fallback; do
        defs=(-DW5_2_MOCK_ICD)
        if [[ $flavor == fallback ]]; then defs+=(-DW5_2_FALLBACK); fi
        clang "${san[@]}" "${defs[@]}" -fPIC -shared "$native/w5_2_runner.c" -o "$work/$flavor.so"
    done
    clang "${san[@]}" "$native"/w5_2_{icd,wsi,runner}.c -ldl -o "$work/host-asan"
    ASAN_OPTIONS=detect_leaks=1:halt_on_error=1 UBSAN_OPTIONS=halt_on_error=1:print_stacktrace=1 \
        "$work/host-asan" --host-asan "$work/primary.so" "$work/fallback.so" | tee "$work/host.json"
    exit 0
fi
if [[ $# -gt 1 || ( $# -eq 1 && $1 != --live ) ]]; then
    echo 'Usage: build_w5_2a_runner.sh [--host-asan|--live]' >&2
    exit 2
fi
cc="$toolchain/bin/clang"
flags=(--target=aarch64-linux-android21 -ffixed-x18 -O2 -fPIC -fvisibility=hidden "${common[@]}")
link=(-Wl,-z,max-page-size=16384 -Wl,-z,noexecstack -Wl,-z,defs)
for src in w5_2_icd w5_2_wsi w5_2_runner w5_2_native_activity; do
    "$cc" "${flags[@]}" -c "$native/$src.c" -o "$arm/$src.o"
done
"$cc" "${flags[@]}" "${link[@]}" "$arm"/w5_2_{icd,wsi,runner}.o -ldl -o "$arm/w5_2_runner"
"$cc" "${flags[@]}" "${link[@]}" -shared -Wl,-soname,libaotx_w5_2_app.so \
    "$arm"/w5_2_{icd,wsi,native_activity}.o -ldl -landroid -llog -o "$arm/libaotx_w5_2_app.so"

# Catch incompatible ELF output before deployment, even without APK tools.
LC_ALL=C python3 - "$arm/w5_2_runner" "$arm/libaotx_w5_2_app.so" <<'PY'
import subprocess, sys
for elf in sys.argv[1:]:
    info = subprocess.check_output(['readelf','-lWd',elf],text=True)
    loads = [s.split() for s in info.splitlines() if s.strip().startswith('LOAD ')]
    stack = [s.split() for s in info.splitlines() if s.strip().startswith('GNU_STACK ')]
    assert loads and all(s[-1]=='0x4000' and not set('WE').issubset(''.join(s[6:-1])) for s in loads)
    assert len(stack)==1 and stack[0][6:-1]==['RW']
    assert not any(lib in info for lib in ['libvulkan.so', 'libnativewindow.so'])
PY

pkg=org.aotx.w52a
apk="$work/w5_2a.apk"
keys=''
remote=''
installed=0
cleanup() {
    local rc=$?
    trap - EXIT
    if (( installed )); then
        "${dev[@]}" uninstall "$pkg" >&2 || rc=1
        [[ -z $("${dev[@]}" shell pm path "$pkg") ]] || rc=1
    fi
    if [[ $remote =~ ^/data/local/tmp/aotx52\.[a-zA-Z0-9]+$ ]]; then
        "${dev[@]}" shell "rm -rf $remote && test ! -e $remote" || rc=1
    fi
    if [[ -n $keys ]]; then rm -rf -- "$keys"; fi
    exit "$rc"
}
trap cleanup EXIT

find_apk_tools() {
    local sdk dir
    jar=''
    for sdk in "${sdks[@]}"; do
        [[ -n $sdk && -d $sdk ]] || continue
        if [[ -z $jar ]]; then
            jar=$(find "$sdk/platforms" -name android.jar -type f 2>/dev/null | sort -V | tail -1 || :)
        fi
        while read -r dir; do
            [[ -x $dir/aapt2 || -x $dir/aapt ]] || continue
            [[ -x $dir/zipalign ]] || continue
            PATH="$dir:$PATH"
            break
        done < <(find "$sdk/build-tools" -mindepth 1 -maxdepth 1 -type d 2>/dev/null | sort -Vr)
        [[ -n $jar ]] && command -v apksigner >/dev/null && break
    done
    [[ -f $jar ]] && (command -v aapt2 || command -v aapt) >/dev/null &&
        command -v zipalign >/dev/null && command -v keytool >/dev/null &&
        (command -v apksigner || command -v jarsigner) >/dev/null
}

make_apk() {
    local target=35
    command -v apksigner >/dev/null || target=29 # v1-only fallback
    cat >"$work/AndroidManifest.xml" <<XML
<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="$pkg"
    android:versionCode="1" android:versionName="1.0">
    <uses-sdk android:minSdkVersion="21" android:targetSdkVersion="$target"/>
    <application android:hasCode="false" android:label="aotx W5-2a"
        android:theme="@android:style/Theme.Material.NoActionBar.Fullscreen">
        <activity android:name="android.app.NativeActivity" android:exported="true"
            android:configChanges="orientation|screenSize|keyboardHidden">
            <meta-data android:name="android.app.lib_name" android:value="aotx_w5_2_app"/>
        </activity>
    </application>
</manifest>
XML
    if command -v aapt2 >/dev/null; then
        aapt2 link --manifest "$work/AndroidManifest.xml" -I "$jar" -o "$work/base.apk"
    else
        aapt package -f -M "$work/AndroidManifest.xml" -I "$jar" -F "$work/base.apk"
    fi
    python3 - "$work/base.apk" "$arm/libaotx_w5_2_app.so" <<'PY'
import sys, zipfile
with zipfile.ZipFile(sys.argv[1],'a') as z:
    assert 'classes.dex' not in z.namelist()
    z.write(sys.argv[2],'lib/arm64-v8a/libaotx_w5_2_app.so',compress_type=zipfile.ZIP_STORED)
PY
    keys=$(mktemp -d "$work/sign.XXXXXXXX")
    export AOTX_STORE_PASS
    AOTX_STORE_PASS=$(python3 -c 'import secrets; print(secrets.token_hex(16))')
    keytool -genkeypair -keystore "$keys/test.p12" -storetype PKCS12 -storepass:env AOTX_STORE_PASS \
        -alias test -dname 'CN=aotx local test' -keyalg RSA -keysize 2048 -validity 2 >&2
    if command -v apksigner >/dev/null; then
        zipalign -f -P 16 4 "$work/base.apk" "$work/aligned.apk"
        apksigner sign --ks "$keys/test.p12" --ks-pass env:AOTX_STORE_PASS --out "$apk" "$work/aligned.apk"
        apksigner verify "$apk"
    else
        jarsigner -keystore "$keys/test.p12" -storepass:env AOTX_STORE_PASS "$work/base.apk" test >&2
        zipalign -f -P 16 4 "$work/base.apk" "$apk"
        jarsigner -verify "$apk" >&2
    fi
    unset AOTX_STORE_PASS
    rm -rf -- "$keys"
    keys=''
    zipalign -c -P 16 4 "$apk"
}

have_apk=0
if find_apk_tools; then
    make_apk
    have_apk=1
else
    echo '{"anativewindow_present_ok":"SKIP (android_sdk_apk_tools_missing)"}' | tee "$work/activity.json"
fi
[[ ${1:-} == --live ]] || exit 0

dev=(adb)
[[ -z ${ANDROID_SERIAL:-} ]] || dev+=(-s "$ANDROID_SERIAL")
[[ $("${dev[@]}" shell getprop ro.product.model | tr -d '\r') == RMX5051 ]]
remote=$("${dev[@]}" shell 'mktemp -d /data/local/tmp/aotx52.XXXXXXXX' | tr -d '\r')
[[ $remote =~ ^/data/local/tmp/aotx52\.[a-zA-Z0-9]+$ ]]
"${dev[@]}" push "$arm/w5_2_runner" "$remote/w5_2_runner" >&2
# An explicit local file wins. Do not fetch, install or modify any ICD.
turnip=${AOTX_TURNIP_SO:-}
if [[ -z $turnip ]]; then
    while IFS= read -r -d '' candidate; do
        if LC_ALL=C readelf -h "$candidate" 2>/dev/null | grep -q 'Machine:.*AArch64'; then
            turnip=$candidate
            break
        fi
    done < <(find "$PWD" "$HOME/Документы" "$HOME/Downloads" -type f \
        \( -name libvulkan_freedreno.so -o -name '*turnip*.so' \) -print0 2>/dev/null)
fi
args='--live --validation'
if [[ -n $turnip ]]; then
    sha256sum "$turnip" >&2
    "${dev[@]}" push "$turnip" "$remote/libvulkan_freedreno.so" >&2
    args+=' --custom-icd ./libvulkan_freedreno.so'
fi
"${dev[@]}" shell "cd $remote && chmod 700 w5_2_runner && ./w5_2_runner $args" | tee "$work/runner.json"
(( have_apk )) || exit 0
if [[ -n $("${dev[@]}" shell pm path "$pkg") ]]; then
    echo "Refusing to overwrite existing $pkg" >&2
    exit 1
fi
"${dev[@]}" install --no-incremental "$apk" >&2
installed=1
"${dev[@]}" shell input keyevent KEYCODE_WAKEUP
since=$("${dev[@]}" shell 'date +"%m-%d %H:%M:%S.%3N"' | tr -d '\r')
"${dev[@]}" shell am start -W -n "$pkg/android.app.NativeActivity" >&2
# Do not unlock the screen or store screenshots. Only the pixel check survives.
python3 - "$work/screen.json" "${dev[@]}" <<'PY'
import io, json, pathlib, re, subprocess, sys, time
dev = sys.argv[2:]
policy = subprocess.check_output(dev+['shell','dumpsys','window','policy'],text=True)
if not re.search(r'^\s*showing=false\s*$',policy,re.M):
    result = {'screen_check':'SKIP (screen_locked)'}
else:
    from PIL import Image
    time.sleep(0.35)
    for _ in range(3):
        img = Image.open(io.BytesIO(subprocess.check_output(dev+['exec-out','screencap','-p']))).convert('RGB')
        def sample(x,y):
            return img.getpixel((int(img.width*x),int(img.height*y)))
        bg, top, left, right = sample(.06,.45), sample(.5,.33), sample(.31,.67), sample(.69,.67)
        ok = (bg[0] < bg[1] < bg[2] < 100 and top[0] > max(top[1:]) and
              left[1] > max(left[0],left[2]) and right[2] > max(right[:2]) and min(top[0],left[1],right[2]) > 120)
        result = dict(screen_check='PASS' if ok else 'FAIL', size=img.size, background=bg,
                      top=top, left=left, right=right)
        if ok: break
        time.sleep(0.12)
text=json.dumps(result)
pathlib.Path(sys.argv[1]).write_text(text+'\n')
print(text)
PY
# Device time bounds the log search; don't clear unrelated log buffers.
line=''
for ((i=0;i<100;++i)); do
    line=$("${dev[@]}" logcat -t "$since" -v raw 'AOTX_W5_2A:I' '*:S' | sed -n '/^{/p')
    [[ -n $line ]] && break
    sleep .25
done
[[ -n $line ]] || { echo 'No NativeActivity result in logcat' >&2; exit 1; }
printf '%s\n' "$line" | tee "$work/activity.json"
python3 - "$work" <<'PY'
import json, pathlib, sys
base=pathlib.Path(sys.argv[1])
a=json.loads((base/'activity.json').read_text())
assert a['anativewindow_present_ok'] and a['swapchain_recreate_ok'] and a['teardown_ok']
assert a['surface_width'] and a['surface_height'] and a['swapchain_image_count']
assert a['forced_recreate_at_measured']==90
assert a['frame_ms_warmup_discarded']==30 and a['measured_frames']==180
assert 0 < a['frame_ms_p50'] <= a['frame_ms_p99'] and a['frame_ms_avg'] > 0
assert a['maps_read_ok'] and not (a['aotx_rwxp_count'] or a['total_rwxp_count'] or a['total_wx_count'])
assert json.loads((base/'screen.json').read_text())['screen_check'] != 'FAIL'
PY
