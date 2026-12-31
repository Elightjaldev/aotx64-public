#!/usr/bin/env bash
# W6-2 idempotent external staging builder: llvm-mingw, minimal Bionic sysroot,
# Bionic Wine ARM64EC (proton-wine + Android Vulkan/AImageReader + HODLL64 env),
# DXVK-ARM64X (d3d11.dll, dxgi.dll), ELF/PE verification, MANIFEST.json & SHA256SUMS.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd -P)"
STAGING_ROOT="${AOTX_W62_STAGING_DIR:-$HOME/aotx64_staging/w62}"
FORCE=0 VERIFY_ONLY=0
for arg in "$@"; do
    case "$arg" in
        --force) FORCE=1 ;; --verify-only) VERIFY_ONLY=1 ;;
        *) echo "usage: $0 [--force|--verify-only]" >&2; exit 2 ;;
    esac
done

mkdir -p "$STAGING_ROOT"
case "$(cd "$STAGING_ROOT" && pwd -P)/" in
    "$REPO_ROOT/"*) echo "ERROR: STAGING_ROOT must be outside repo ($REPO_ROOT)" >&2; exit 1 ;;
esac

NDK_REV="26.3.11579264" NDK_DIR=""
for cand in "${ANDROID_NDK_HOME:-}" "${ANDROID_NDK_ROOT:-}" "${ANDROID_HOME:-$HOME/Android/Sdk}/ndk/$NDK_REV" \
            "$HOME/Android/Sdk/ndk/$NDK_REV" "/opt/android-sdk/ndk/$NDK_REV"; do
    if [[ -n "$cand" && -x "$cand/toolchains/llvm/prebuilt/linux-x86_64/bin/aarch64-linux-android28-clang" ]] \
       && grep -Fxq "Pkg.Revision = $NDK_REV" "$cand/source.properties" 2>/dev/null; then
        NDK_DIR="$cand"; break
    fi
done
[[ -n "$NDK_DIR" ]] || { echo "ERROR: Missing Android NDK $NDK_REV" >&2; exit 1; }
TC="$NDK_DIR/toolchains/llvm/prebuilt/linux-x86_64" NPROC="$(nproc)"

LLVM_MINGW_TAG="20261215" WINE_TAG="proton-11.0-3-20261226" DXVK_TAG="v2.6.2"
LIBANDROID_SHMEM_REV="7f0bd7e25dbdd146265aff7c6a890029e374622d" MESON_VER="1.13.1"
ZLIB_VER="1.3.1" LIBPNG_VER="1.6.44" FREETYPE_VER="2.13.3"
LLVM_MINGW_ARC="llvm-mingw-${LLVM_MINGW_TAG}-ucrt-ubuntu-22.04-x86_64.tar.xz"
LLVM_MINGW_SHA256="7f4e94c4c3a22644d55d161c15c3c0cb4aae2373a83af87e460bb8c0af7058be"
ZLIB_SHA256="38ef96b8dfe510d42707d9c781877914792541133e1870841463bfa73f883e32"
LIBPNG_SHA256="60c4da1d5b7f0aa8d158da48e8f8afa9773c1c8baa5d21974df61f1886b8ce8e"
FREETYPE_SHA256="0550350666d427c74daeb85d5ac7bb353acba5f76956395995311a9c6f063289"
DL="$STAGING_ROOT/dl" SRC="$STAGING_ROOT/src" BLD="$STAGING_ROOT/build" TOOL="$STAGING_ROOT/toolchain"
OUT="$STAGING_ROOT/out" SYSROOT="$OUT/sysroot" WINE_OUT="$OUT/wine" DXVK_OUT="$OUT/dxvk" VVL_OUT="$OUT/vvl"
mkdir -p "$DL" "$SRC" "$BLD" "$TOOL" "$SYSROOT" "$WINE_OUT" "$DXVK_OUT" "$VVL_OUT"

verify_sha256() {
    local got; got="$(sha256sum "$1" | awk '{print $1}')"
    if [[ "$got" != "$2" ]]; then
        echo "ERROR: SHA-256 mismatch for $1 (got $got want $2)" >&2
        rm -f "$1"; exit 1
    fi
}
fetch() { [[ -f "$2" ]] || { curl -fL --retry 3 -o "$2.part" "$1" && mv "$2.part" "$2"; }; verify_sha256 "$2" "$3"; }

step_tools() {
    if [[ "$FORCE" -eq 1 || ! -x "$TOOL/venv/bin/meson" ]]; then
        python3 -m venv "$TOOL/venv"
        if command -v uv >/dev/null 2>&1; then uv pip install --python "$TOOL/venv/bin/python" "meson==${MESON_VER}"
        else "$TOOL/venv/bin/pip" install "meson==${MESON_VER}"; fi
    fi
    "$TOOL/venv/bin/meson" --version >/dev/null
    local dir="$TOOL/llvm-mingw"
    if [[ "$FORCE" -eq 1 || ! -x "$dir/bin/arm64ec-w64-mingw32-clang" || ! -x "$dir/bin/aarch64-w64-mingw32-clang" ]]; then
        fetch "https://github.com/mstorsjo/llvm-mingw/releases/download/${LLVM_MINGW_TAG}/${LLVM_MINGW_ARC}" "$DL/$LLVM_MINGW_ARC" "$LLVM_MINGW_SHA256"
        rm -rf "$dir.tmp" && mkdir -p "$dir.tmp"
        tar -xf "$DL/$LLVM_MINGW_ARC" -C "$dir.tmp" --strip-components=1
        rm -rf "$dir" && mv "$dir.tmp" "$dir"
    fi
    "$dir/bin/arm64ec-w64-mingw32-clang" --version | head -n 1
    "$dir/bin/aarch64-w64-mingw32-clang" --version | head -n 1
}

step_sysroot() {
    if [[ "$FORCE" -eq 0 && -f "$SYSROOT/lib/libfreetype.so" && -f "$SYSROOT/lib/libandroid-shmem.so" \
          && -f "$SYSROOT/lib/libz.a" && -f "$SYSROOT/lib/libpng16.a" ]]; then return 0; fi
    [[ -d "$SRC/libandroid-shmem/.git" ]] || git clone https://github.com/termux/libandroid-shmem.git "$SRC/libandroid-shmem"
    git -C "$SRC/libandroid-shmem" fetch --depth 1 origin "$LIBANDROID_SHMEM_REV" 2>/dev/null || true
    git -C "$SRC/libandroid-shmem" checkout --detach "$LIBANDROID_SHMEM_REV"
    fetch "https://github.com/madler/zlib/releases/download/v${ZLIB_VER}/zlib-${ZLIB_VER}.tar.xz" "$DL/zlib-${ZLIB_VER}.tar.xz" "$ZLIB_SHA256"
    fetch "https://downloads.sourceforge.net/project/libpng/libpng16/${LIBPNG_VER}/libpng-${LIBPNG_VER}.tar.xz" "$DL/libpng-${LIBPNG_VER}.tar.xz" "$LIBPNG_SHA256"
    fetch "https://download.savannah.gnu.org/releases/freetype/freetype-${FREETYPE_VER}.tar.xz" "$DL/freetype-${FREETYPE_VER}.tar.xz" "$FREETYPE_SHA256"
    (
        mkdir -p "$SYSROOT"/{include/sys,lib/pkgconfig} "$BLD/sysroot"
        export PATH="$TC/bin:$PATH" CC="$TC/bin/aarch64-linux-android28-clang" AR="$TC/bin/llvm-ar" RANLIB="$TC/bin/llvm-ranlib"
        export CFLAGS="-O2 -ffixed-x18 -fPIC" LDFLAGS="-Wl,-z,max-page-size=16384 -Wl,-z,noexecstack" PKG_CONFIG_LIBDIR="$SYSROOT/lib/pkgconfig"
        cp -f "$SRC/libandroid-shmem/shm.h" "$SYSROOT/include/sys/shm.h"
        "$CC" $CFLAGS -std=c11 -D_PATH_TMP='"/data/local/tmp/"' -I"$SRC/libandroid-shmem" -c "$SRC/libandroid-shmem/shmem.c" -o "$BLD/sysroot/shmem.o"
        "$AR" rcs "$SYSROOT/lib/libandroid-shmem.a" "$BLD/sysroot/shmem.o"
        "$CC" $CFLAGS -shared -Wl,-soname,libandroid-shmem.so -Wl,--version-script="$SRC/libandroid-shmem/exports.txt" $LDFLAGS \
            "$BLD/sysroot/shmem.o" -o "$SYSROOT/lib/libandroid-shmem.so" -llog -landroid
        rm -rf "$BLD/sysroot"/{zlib,libpng,freetype} && mkdir -p "$BLD/sysroot"/{zlib,libpng,freetype}
        tar -xf "$DL/zlib-${ZLIB_VER}.tar.xz" -C "$BLD/sysroot/zlib" --strip-components=1
        (cd "$BLD/sysroot/zlib" && CHOST=aarch64-linux-android ./configure --prefix="$SYSROOT" --static && make -j"$NPROC" && make install)
        tar -xf "$DL/libpng-${LIBPNG_VER}.tar.xz" -C "$BLD/sysroot/libpng" --strip-components=1
        (cd "$BLD/sysroot/libpng" && CPPFLAGS="-I$SYSROOT/include" LDFLAGS="$LDFLAGS -L$SYSROOT/lib" \
            ./configure --host=aarch64-linux-android --prefix="$SYSROOT" --disable-shared --enable-static --enable-arm-neon=yes && make -j"$NPROC" && make install)
        tar -xf "$DL/freetype-${FREETYPE_VER}.tar.xz" -C "$BLD/sysroot/freetype" --strip-components=1
        (cd "$BLD/sysroot/freetype" && CPPFLAGS="-I$SYSROOT/include" LDFLAGS="$LDFLAGS -L$SYSROOT/lib" \
            ZLIB_CFLAGS="-I$SYSROOT/include" ZLIB_LIBS="-L$SYSROOT/lib -lz" \
            LIBPNG_CFLAGS="-I$SYSROOT/include/libpng16" LIBPNG_LIBS="-L$SYSROOT/lib -lpng16 -lz -lm" \
            ./configure --host=aarch64-linux-android --prefix="$SYSROOT" --enable-shared --disable-static \
                --with-zlib=yes --with-png=yes --with-bzip2=no --with-harfbuzz=no --with-brotli=no && make -j"$NPROC" && make install)
    )
}

patch_wine_source() {
    local w="$SRC/wine" p
    local patches=(
        tools/tools_winebuild_arm64ec_x86_64_asm.patch tools/tools_winebuild_spec32_c_import_thunks.patch
        common/loader_main_c_heap_tagging.patch common/server_main_c_heap_tagging.patch
        common/loader_preloader_c.patch common/server_mapping_c_image_pool.patch
        common/server_token_c.patch common/server_unicode_c.patch
        common/server_fsync_c.patch common/dlls_ntdll_unix_fsync_c.patch common/include_winternl_h.patch
        common/dlls_ntdll_unix_env_c.patch common/dlls_ntdll_unix_env_c_android_language.patch
        common/dlls_ntdll_unix_env_c_nls_fallback.patch common/dlls_dnsapi_libresolv_c.patch
        common/dlls_dnsapi_record_c.patch common/dlls_nsiproxy_sys_ip_c.patch
        common/dlls_nsiproxy_sys_ip_c_android_default_route.patch common/dlls_nsiproxy_sys_ndis_c.patch
        common/dlls_nsiproxy_sys_ndis_c_android_mac.patch common/dlls_nsiproxy_sys_nsi_common_h.patch
        common/dlls_ws2_32_socket_c.patch common/dlls_crypt32_cert_c.patch
        common/dlls_shell32_shlfileop_c.patch common/dlls_advapi32_advapi_c.patch
        common/dlls_win32u_sysparams_c.patch common/dlls_win32u_sysparams_c_virtual_desktop_edid.patch
        common/dlls_win32u_opengl_c_gl_gpus_egl.patch arm64ec/dlls_ntdll_unix_loader_c.patch
        arm64ec/dlls_ntdll_unix_virtual_c.patch common/dlls_ntdll_unix_virtual_c_relocate_high_allocs.patch
        common/dlls_ntdll_unix_virtual_c_reserve_within_host_limit.patch common/dlls_ntdll_unix_virtual_c_arena_layout_39bit.patch
        arm64ec/dlls_ntdll_signal_arm64ec_c.patch arm64ec/dlls_ntdll_signal_arm64ec_c_ffwd_import.patch
        arm64ec/dlls_ntdll_signal_arm64ec_c_fast_continue.patch arm64ec/dlls_ntdll_cpsr_reserved_bits.patch
        arm64ec/dlls_ntdll_ntdll_spec.patch arm64ec/dlls_ntdll_unwind_h.patch arm64ec/dlls_sechost_makefile_in.patch
        arm64ec/dlls_kernelbase_memory_c_native_system_info.patch arm64ec/programs_wineboot_wineboot_c.patch
        arm64ec/dlls_ntdll_arm64_copyable_syscall_thunks.patch arm64ec/dlls_ntdll_unix_signal_arm64_c_zero_debug_registers.patch
        arm64ec/dlls_ntdll_signal_arm64_c_no_unwind_progress.patch
    )
    (cd "$w" && for p in "${patches[@]}"; do
        git apply --reverse --check "./android/patches/$p" 2>/dev/null || git apply "./android/patches/$p"
    done)
    python3 - "$w" <<'PY'
import pathlib, sys
W = pathlib.Path(sys.argv[1])
def patch(rel, old, new, mark):
    p = W / rel; s = p.read_text(encoding='utf-8')
    if mark not in s:
        assert old in s, f"Missing target in {rel}"
        p.write_text(s.replace(old, new, 1), encoding='utf-8')
patch('dlls/ntdll/unix/virtual.c', '#include "../../android/shm_utils/shm_utils.h"',
      '#include "../../../android/shm_utils/shm_utils.h"', '../../../android/shm_utils/shm_utils.h')
patch('dlls/winevulkan/make_vulkan', '    "VK_SEC_amigo_profiling", # Angle specific.\n',
      '    "VK_SEC_amigo_profiling", # Angle specific.\n    "VK_ANDROID_external_memory_android_hardware_buffer",\n    "VK_ANDROID_external_format_resolve",\n',
      'VK_ANDROID_external_memory_android_hardware_buffer')
patch('dlls/winevulkan/make_vulkan', '    "VK_EXT_metal_surface",\n',
      '    "VK_EXT_metal_surface",\n    "VK_KHR_android_surface",\n', '"VK_KHR_android_surface"')
patch('dlls/winevulkan/make_vulkan', 'UNEXPOSED_PLATFORMS = {\n    "macos",\n',
      'UNEXPOSED_PLATFORMS = {\n    "android",\n    "macos",\n', '"android",\n    "macos",')
patch('dlls/win32u/vulkan.c',
      'static VkResult nulldrv_vulkan_surface_create( HWND hwnd, BOOL raw, const struct vulkan_instance *instance,\n'
      '                                               VkSurfaceKHR *surface, struct client_surface **client )\n{\n'
      '    VkHeadlessSurfaceCreateInfoEXT create_info = {.sType = VK_STRUCTURE_TYPE_HEADLESS_SURFACE_CREATE_INFO_EXT};\n    VkResult res;\n',
      '#ifdef __ANDROID__\n#include <dlfcn.h>\ntypedef struct AImageReader AImageReader; typedef struct AImage AImage;\n'
      'typedef struct { void *context; void (*onImageAvailable)(void *, AImageReader *); } AImageReader_ImageListener;\n'
      'struct android_nulldrv_surface { struct client_surface base; void *lib; AImageReader *r;\n'
      '  void (*del)(AImageReader*); int32_t (*setl)(AImageReader*,AImageReader_ImageListener*); int32_t (*acq)(AImageReader*,AImage**); void (*idel)(AImage*);\n'
      '  int32_t (*gw)(const AImage*,int32_t*); int32_t (*gh)(const AImage*,int32_t*); int32_t (*pd)(const AImage*,int,uint8_t**,int*); int32_t (*rs)(const AImage*,int,int32_t*); int32_t (*ps)(const AImage*,int,int32_t*);\n'
      '  uint32_t frames; int32_t lw, lh; };\n'
      'static void and_px(const uint8_t *d,int l,int32_t w,int32_t h,int32_t rs,int32_t ps,int32_t x,int32_t y,uint8_t o[4]){\n'
      '  size_t off; o[0]=o[1]=o[2]=o[3]=0; if(!d||w<=0||h<=0||rs<=0||ps<=0||l<=0) return;\n'
      '  x=x<0?0:(x>=w?w-1:x); y=y<0?0:(y>=h?h-1:y); off=(size_t)y*(size_t)rs+(size_t)x*(size_t)ps; if(off+4<=(size_t)l) memcpy(o,d+off,4); }\n'
      'static void and_on_img(void *c, AImageReader *r){ struct android_nulldrv_surface *s=c; AImage *i=NULL; const char *dp;\n'
      '  if(!s||!s->acq||!s->idel||s->acq(r,&i)!=0||!i) return; uint32_t f=++s->frames;\n'
      '  if((dp=getenv("AOTX_W62_PIXEL_DUMP"))&&*dp&&s->gw&&s->gh&&s->pd&&s->rs&&s->ps){\n'
      '    int32_t w=0,h=0,rs=0,ps=0; uint8_t *d=NULL; int l=0;\n'
      '    if(s->gw(i,&w)==0&&s->gh(i,&h)==0&&w>0&&h>0&&(w!=s->lw||h!=s->lh||f==1||f==5||f==25||f==100||f==200||f==300)){\n'
      '      s->lw=w; s->lh=h; if(s->pd(i,0,&d,&l)==0&&s->rs(i,0,&rs)==0&&s->ps(i,0,&ps)==0&&d&&l>0){\n'
      '        uint8_t co[4],ce[4],tp[4],rt[4],lt[4]; FILE *fp;\n'
      '        and_px(d,l,w,h,rs,ps,4,4,co); and_px(d,l,w,h,rs,ps,w/2,h/2,ce); and_px(d,l,w,h,rs,ps,w/2,h/4,tp); and_px(d,l,w,h,rs,ps,w*3/4,h*3/4,rt); and_px(d,l,w,h,rs,ps,w/4,h*3/4,lt);\n'
      '        if((fp=fopen(dp,"a"))){ fprintf(fp,"{\\"frame\\":%u,\\"w\\":%d,\\"h\\":%d,\\"corner_rgba\\":[%u,%u,%u,%u],\\"center_rgba\\":[%u,%u,%u,%u],\\"top_rgba\\":[%u,%u,%u,%u],\\"right_rgba\\":[%u,%u,%u,%u],\\"left_rgba\\":[%u,%u,%u,%u]}\\n",\n'
      '          f,w,h,co[0],co[1],co[2],co[3],ce[0],ce[1],ce[2],ce[3],tp[0],tp[1],tp[2],tp[3],rt[0],rt[1],rt[2],rt[3],lt[0],lt[1],lt[2],lt[3]); fclose(fp); } } } }\n'
      '  s->idel(i); }\n'
      'static void and_destroy(struct client_surface *c){ struct android_nulldrv_surface *s=CONTAINING_RECORD(c,struct android_nulldrv_surface,base);\n'
      '  if(s->r){ if(s->setl){ AImageReader_ImageListener e={NULL,NULL}; s->setl(s->r,&e); } if(s->del) s->del(s->r); s->r=NULL; }\n'
      '  if(s->lib){ dlclose(s->lib); s->lib=NULL; } }\n'
      'static void and_noop(struct client_surface *c){} static void and_pres(struct client_surface *c, HDC h){}\n'
      'static const struct client_surface_funcs and_funcs = { .destroy=and_destroy, .detach=and_noop, .update=and_noop, .present=and_pres };\n#endif\n'
      'static VkResult nulldrv_vulkan_surface_create( HWND hwnd, BOOL raw, const struct vulkan_instance *instance,\n'
      '                                               VkSurfaceKHR *surface, struct client_surface **client )\n{\n'
      '    VkHeadlessSurfaceCreateInfoEXT create_info = {.sType = VK_STRUCTURE_TYPE_HEADLESS_SURFACE_CREATE_INFO_EXT};\n    VkResult res;\n'
      '#ifdef __ANDROID__\n    if (vulkan_funcs.host_extensions.has_VK_KHR_android_surface) {\n'
      '        typedef VkResult (VKAPI_PTR *pfn_c)(VkInstance,const VkAndroidSurfaceCreateInfoKHR*,const VkAllocationCallbacks*,VkSurfaceKHR*);\n'
      '        pfn_c pc = (pfn_c)p_vkGetInstanceProcAddr(instance->host.instance, "vkCreateAndroidSurfaceKHR");\n'
      '        struct android_nulldrv_surface *as; struct ANativeWindow *win=NULL; RECT rc={0,0,640,480}; int32_t w=640,h=480;\n'
      '        int32_t (*pnew)(int32_t,int32_t,int32_t,int32_t,AImageReader**); int32_t (*pwin)(AImageReader*,struct ANativeWindow**);\n'
      '        int32_t (*pnewu)(int32_t,int32_t,int32_t,uint64_t,int32_t,AImageReader**); const char *dp=getenv("AOTX_W62_PIXEL_DUMP");\n'
      '        AImageReader_ImageListener l; VkAndroidSurfaceCreateInfoKHR aci={.sType=VK_STRUCTURE_TYPE_ANDROID_SURFACE_CREATE_INFO_KHR};\n'
      '        if (!pc) return VK_ERROR_EXTENSION_NOT_PRESENT;\n'
      '        if (get_surface_rect(hwnd,&rc,NtUserGetDpiForWindow(hwnd))){ if(rc.right>rc.left) w=rc.right-rc.left; if(rc.bottom>rc.top) h=rc.bottom-rc.top; }\n'
      '        if (!(as=client_surface_create(sizeof(*as),&and_funcs,hwnd))) return VK_ERROR_OUT_OF_HOST_MEMORY;\n'
      '        if (!(as->lib=dlopen("libmediandk.so",RTLD_NOW|RTLD_LOCAL))){ client_surface_release(&as->base); return VK_ERROR_INITIALIZATION_FAILED; }\n'
      '        pnew=dlsym(as->lib,"AImageReader_new"); pnewu=dlsym(as->lib,"AImageReader_newWithUsage"); pwin=dlsym(as->lib,"AImageReader_getWindow"); as->del=dlsym(as->lib,"AImageReader_delete");\n'
      '        as->setl=dlsym(as->lib,"AImageReader_setImageListener"); as->acq=dlsym(as->lib,"AImageReader_acquireLatestImage"); as->idel=dlsym(as->lib,"AImage_delete");\n'
      '        as->gw=dlsym(as->lib,"AImage_getWidth"); as->gh=dlsym(as->lib,"AImage_getHeight"); as->pd=dlsym(as->lib,"AImage_getPlaneData");\n'
      '        as->rs=dlsym(as->lib,"AImage_getPlaneRowStride"); as->ps=dlsym(as->lib,"AImage_getPlanePixelStride");\n'
      '        if (!pnew||!pwin||!as->del||!as->setl||!as->acq||!as->idel){ client_surface_release(&as->base); return VK_ERROR_INITIALIZATION_FAILED; }\n'
      '        if (!(dp&&*dp&&pnewu&&pnewu(w,h,1,0x203ULL,16,&as->r)==0&&as->r) && (pnew(w,h,1,16,&as->r)!=0||!as->r)){ client_surface_release(&as->base); return VK_ERROR_INITIALIZATION_FAILED; }\n'
      '        l.context=as; l.onImageAvailable=and_on_img; as->setl(as->r,&l);\n'
      '        if (pwin(as->r,&win)!=0||!win){ client_surface_release(&as->base); return VK_ERROR_INITIALIZATION_FAILED; }\n'
      '        aci.window=win; if ((res=pc(instance->host.instance,&aci,NULL,surface))!=VK_SUCCESS){ client_surface_release(&as->base); return res; }\n'
      '        *client=&as->base; return VK_SUCCESS;\n    }\n#endif\n', 'android_nulldrv_surface')
patch('dlls/win32u/vulkan.c',
      'static void nulldrv_map_instance_extensions( struct vulkan_instance_extensions *extensions )\n{\n',
      'static void nulldrv_map_instance_extensions( struct vulkan_instance_extensions *extensions )\n{\n#ifdef __ANDROID__\n'
      '    if (vulkan_funcs.host_extensions.has_VK_KHR_android_surface) {\n'
      '        if (extensions->has_VK_KHR_win32_surface) extensions->has_VK_KHR_android_surface = 1;\n'
      '        if (extensions->has_VK_KHR_android_surface) extensions->has_VK_KHR_win32_surface = 1;\n        return;\n    }\n#endif\n',
      'extensions->has_VK_KHR_android_surface = 1')
patch('dlls/ntdll/loader.c',
      '    ULONG buffer[16];\n    KEY_VALUE_PARTIAL_INFORMATION *info = (KEY_VALUE_PARTIAL_INFORMATION *)buffer;\n'
      '    UNICODE_STRING nameW = RTL_CONSTANT_STRING( L"\\\\Registry\\\\Machine\\\\Software\\\\Microsoft\\\\Wow64\\\\amd64" );\n'
      '    WCHAR module[64] = L"C:\\\\windows\\\\system32\\\\libarm64ecfex.dll";\n    OBJECT_ATTRIBUTES attr;\n    WINE_MODREF *wm;\n    NTSTATUS status;\n    HANDLE key;\n\n'
      '    InitializeObjectAttributes( &attr, &nameW, OBJ_CASE_INSENSITIVE, 0, NULL );',
      '    ULONG buffer[64];\n    KEY_VALUE_PARTIAL_INFORMATION *info = (KEY_VALUE_PARTIAL_INFORMATION *)buffer;\n'
      '    UNICODE_STRING nameW = RTL_CONSTANT_STRING( L"\\\\Registry\\\\Machine\\\\Software\\\\Microsoft\\\\Wow64\\\\amd64" );\n'
      '    UNICODE_STRING hodll_env = RTL_CONSTANT_STRING( L"HODLL64" );\n    WCHAR env_buf[MAX_PATH];\n'
      '    UNICODE_STRING env_val = { 0, sizeof(env_buf) - sizeof(WCHAR), env_buf };\n'
      '    WCHAR module[MAX_PATH] = L"C:\\\\windows\\\\system32\\\\aotx64ec.dll";\n    OBJECT_ATTRIBUTES attr;\n    WINE_MODREF *wm;\n    NTSTATUS status;\n    HANDLE key;\n\n'
      '    if (!RtlQueryEnvironmentVariable_U( NULL, &hodll_env, &env_val ) && env_val.Length) {\n'
      '        ULONG chars = env_val.Length / sizeof(WCHAR); env_buf[chars] = 0;\n'
      '        if (wcschr( env_buf, \'\\\\\' ) || wcschr( env_buf, \':\' )) { ULONG c = min(chars,(ULONG)(ARRAY_SIZE(module)-1)); memcpy(module,env_buf,c*sizeof(WCHAR)); module[c]=0; }\n'
      '        else { ULONG d = wcslen(L"C:\\\\windows\\\\system32\\\\"); ULONG c = min(chars,(ULONG)(ARRAY_SIZE(module)-d-1)); memcpy(module,L"C:\\\\windows\\\\system32\\\\",d*sizeof(WCHAR)); memcpy(module+d,env_buf,c*sizeof(WCHAR)); module[d+c]=0; }\n'
      '    } else { InitializeObjectAttributes( &attr, &nameW, OBJ_CASE_INSENSITIVE, 0, NULL );', 'hodll_env')
patch('dlls/ntdll/loader.c', '        NtClose( key );\n    }\n\n    if ((status = load_dll( NULL, module,',
      '        NtClose( key );\n    } }\n\n    if ((status = load_dll( NULL, module,', '} }\n\n    if ((status = load_dll( NULL, module,')
patch('configure.ac', '    WINEPRELOADER_LDFLAGS="-static -nostartfiles -nodefaultlibs -Wl,-Ttext=0x7d400000"',
      '    WINEPRELOADER_LDFLAGS="-static -nostartfiles -nodefaultlibs -Wl,-Ttext=0x7d400000 -Wl,-z,max-page-size=16384 -Wl,-z,noexecstack"',
      '-Wl,-Ttext=0x7d400000 -Wl,-z,max-page-size=16384')
patch('configure.ac', "        aarch64) exec_prefix='${prefix}/arm64-v8a' ;;",
      "        aarch64) exec_prefix='${prefix}' ;;", "aarch64) exec_prefix='${prefix}' ;;")
patch('server/request.c',
      '    addr.sun_family = AF_UNIX;\n    strcpy( addr.sun_path, server_socket_name );\n'
      '    slen = sizeof(addr) - sizeof(addr.sun_path) + strlen(addr.sun_path) + 1;\n#ifdef HAVE_STRUCT_SOCKADDR_UN_SUN_LEN\n    addr.sun_len = slen;\n#endif',
      '#ifdef __ANDROID__\n    memset(&addr,0,sizeof(addr)); addr.sun_family=AF_UNIX; addr.sun_path[0]=0;\n'
      '    { const char *bn=strrchr(server_dir,\'/\'); bn=bn?bn+1:server_dir;\n'
      '      slen=(int)offsetof(struct sockaddr_un,sun_path)+1+snprintf(addr.sun_path+1,sizeof(addr.sun_path)-1,"wineserver-%u-%s",(unsigned)getuid(),bn); }\n#else\n'
      '    addr.sun_family = AF_UNIX;\n    strcpy( addr.sun_path, server_socket_name );\n'
      '    slen = sizeof(addr) - sizeof(addr.sun_path) + strlen(addr.sun_path) + 1;\n#ifdef HAVE_STRUCT_SOCKADDR_UN_SUN_LEN\n    addr.sun_len = slen;\n#endif\n#endif',
      'wineserver-%u-%s')
patch('server/request.c', '    atexit( socket_cleanup );\n    chmod( server_socket_name, 0600 );',
      '#ifndef __ANDROID__\n    atexit( socket_cleanup );\n    chmod( server_socket_name, 0600 );\n#endif',
      '#ifndef __ANDROID__\n    atexit( socket_cleanup );')
patch('dlls/ntdll/unix/server.c',
      '    for (retry = 0; retry < 6; retry++)\n    {\n        /* if not the first try, wait a bit to leave the previous server time to exit */',
      '    for (retry = 0; retry < 6; retry++)\n    {\n#ifdef __ANDROID__\n'
      '        if (retry) { if (retry > 1) usleep(100000*retry*retry); start_server(TRACE_ON(server)); }\n'
      '        memset(&addr,0,sizeof(addr)); addr.sun_family=AF_UNIX; addr.sun_path[0]=0;\n'
      '        { const char *bn=strrchr(server_dir,\'/\'); bn=bn?bn+1:server_dir;\n'
      '          slen=(int)offsetof(struct sockaddr_un,sun_path)+1+snprintf(addr.sun_path+1,sizeof(addr.sun_path)-1,"wineserver-%u-%s",(unsigned)getuid(),bn); }\n'
      '        if ((s = socket(AF_UNIX, SOCK_STREAM, 0)) == -1) fatal_perror("socket");\n#else\n'
      '        /* if not the first try, wait a bit to leave the previous server time to exit */',
      'wineserver-%u-%s')
patch('dlls/ntdll/unix/server.c', '        if ((s = socket( AF_UNIX, SOCK_STREAM, 0 )) == -1) fatal_perror( "socket" );\n#ifdef SO_PASSCRED',
      '        if ((s = socket( AF_UNIX, SOCK_STREAM, 0 )) == -1) fatal_perror( "socket" );\n#endif\n#ifdef SO_PASSCRED',
      'fatal_perror( "socket" );\n#endif\n#ifdef SO_PASSCRED')
patch('dlls/ntdll/signal_arm64ec.c',
      '    __os_arm64x_dispatch_ret = RtlFindExportedRoutineByName( module, "RetToEntryThunk" );\n',
      '    __os_arm64x_dispatch_ret = RtlFindExportedRoutineByName( module, "RetToEntryThunk" );\n'
      '    if (metadata) arm64ec_update_hybrid_metadata( module, RtlImageNtHeader( module ), metadata );\n',
      'if (metadata) arm64ec_update_hybrid_metadata( module,')
patch('dlls/ntdll/signal_arm64ec.c',
      '         /* check if dest is aligned */\n         "tst x11, #15\\n\\t"                 /* dest & 15 */\n         "b.ne .Ljmp\\n\\t"\n',
      '         /* allow unaligned merged .hexpthk fast-forward stubs */\n',
      'allow unaligned merged .hexpthk')
PY
}

step_wine() {
    if [[ "$FORCE" -eq 0 && -x "$WINE_OUT/bin/wine" && -x "$WINE_OUT/bin/wineserver" \
          && -f "$WINE_OUT/lib/wine/aarch64-unix/ntdll.so" && -f "$WINE_OUT/lib/wine/aarch64-unix/win32u.so" \
          && -f "$WINE_OUT/lib/wine/aarch64-windows/ntdll.dll" ]]; then return 0; fi
    [[ -d "$SRC/wine/.git" ]] || git clone --depth 1 --branch "$WINE_TAG" https://github.com/GameNative/proton-wine.git "$SRC/wine"
    patch_wine_source
    (cd "$SRC/wine" && bash autogen.sh)
    mkdir -p "$BLD/wine-tools"
    if [[ "$FORCE" -eq 1 || ! -x "$BLD/wine-tools/tools/winebuild/winebuild" || ! -x "$BLD/wine-tools/tools/sfnt2fon/sfnt2fon" ]]; then
        (cd "$BLD/wine-tools" && "$SRC/wine/configure" --enable-win64 --without-x --without-gstreamer --without-vulkan --without-wayland --disable-tests && make -j"$NPROC" __tooldeps__ nls/all)
    fi
    mkdir -p "$BLD/wine-bionic" "$WINE_OUT"
    (
        cd "$BLD/wine-bionic"
        export PATH="$TOOL/llvm-mingw/bin:$TC/bin:$PATH"
        export CC="$TC/bin/aarch64-linux-android28-clang" CXX="$TC/bin/aarch64-linux-android28-clang++" AS="$TC/bin/aarch64-linux-android28-clang"
        export AR="$TC/bin/llvm-ar" LD="$TC/bin/ld.lld" RANLIB="$TC/bin/llvm-ranlib" STRIP="$TC/bin/llvm-strip"
        export DLLTOOL="$TOOL/llvm-mingw/bin/llvm-dlltool" PKG_CONFIG="$(command -v pkg-config)" PKG_CONFIG_LIBDIR="$SYSROOT/lib/pkgconfig"
        export CPPFLAGS="--sysroot=$TC/sysroot -idirafter $SYSROOT/include"
        export CFLAGS="-O2 -g0 -ffixed-x18 -DANDROID_SUPPORT_FLEXIBLE_PAGE_SIZES -Wno-declaration-after-statement -Wno-implicit-function-declaration -Wno-int-conversion"
        export CXXFLAGS="$CFLAGS" CROSSCFLAGS="-O2 -g0" LDFLAGS="-L$SYSROOT/lib -Wl,-z,max-page-size=16384 -Wl,-z,noexecstack"
        export FREETYPE_CFLAGS="-I$SYSROOT/include/freetype2" FREETYPE_LIBS="-L$SYSROOT/lib -lfreetype" ac_cv_lib_soname_vulkan="libvulkan.so"
        "$SRC/wine/configure" --build=x86_64-pc-linux-gnu --host=aarch64-linux-android28 \
            --prefix="$WINE_OUT" --exec-prefix="$WINE_OUT" --bindir="$WINE_OUT/bin" --libdir="$WINE_OUT/lib" \
            --enable-archs=arm64ec,aarch64 --with-mingw=clang --with-wine-tools="$BLD/wine-tools" \
            --enable-win64 --disable-win16 --disable-amd_ags_x64 --disable-lsteamclient --disable-steam_helper \
            --disable-tests --enable-wineandroid_drv=no --with-vulkan --with-freetype --with-pthread \
            --without-x --without-wayland --without-alsa --without-pulse --without-oss --without-coreaudio \
            --without-gstreamer --without-ffmpeg --without-sdl --without-fontconfig --without-gnutls --without-dbus \
            --without-udev --without-usb --without-v4l2 --without-cups --without-sane --without-gphoto --without-krb5 \
            --without-gssapi --without-netapi --without-pcap --without-pcsclite --without-opencl --without-capi \
            --without-gettext --without-inotify --without-unwind
        python3 -c 'import pathlib; p=pathlib.Path("Makefile"); s=p.read_text(); s=s.replace("arm64ec_LDFLAGS =  --no-default-config -Wl,--build-id","arm64ec_LDFLAGS =  --no-default-config -Wl,--build-id -Wl,-merge:.hexpthk=.text") if "-Wl,-merge:.hexpthk=.text" not in s else s; s=s.replace("-Wl,-Ttext=0x7d400000","-Wl,-Ttext=0x7d400000 -Wl,-z,max-page-size=16384 -Wl,-z,noexecstack") if "-Wl,-Ttext=0x7d400000 -Wl,-z,max-page-size=16384" not in s else s; p.write_text(s)'
        make -j"$NPROC" && rm -rf "$WINE_OUT" && mkdir -p "$WINE_OUT" && make install
        if [[ -d "$WINE_OUT/arm64-v8a" ]]; then mv "$WINE_OUT/arm64-v8a"/{bin,lib} "$WINE_OUT/" && rmdir "$WINE_OUT/arm64-v8a" || true; fi
        cp -a "$SYSROOT/lib"/libfreetype.so* "$SYSROOT/lib/libandroid-shmem.so" "$WINE_OUT/lib/"
        ln -sf ../lib/wine/aarch64-unix/wine "$WINE_OUT/bin/wine"
        ln -sf ../lib/wine/aarch64-unix/wine-preloader "$WINE_OUT/bin/wine-preloader"
        find "$WINE_OUT/lib" "$WINE_OUT/bin" -type f \( -name '*.dll' -o -name '*.exe' -o -name '*.drv' -o -name '*.so' -o -name 'wine' -o -name 'wine-preloader' -o -name 'wineserver' \) \
            -print0 | xargs -0 -P "$NPROC" -I{} sh -c '"$1" --strip-all "$2" 2>/dev/null || "$1" --strip-debug "$2" 2>/dev/null || true' _ "$STRIP" {}
    )
}

step_dxvk() {
    if [[ "$FORCE" -eq 0 && -f "$DXVK_OUT/d3d11.dll" && -f "$DXVK_OUT/dxgi.dll" ]]; then return 0; fi
    [[ -d "$SRC/dxvk/.git" ]] || git clone --depth 1 --branch "$DXVK_TAG" --recurse-submodules --shallow-submodules https://github.com/doitsujin/dxvk.git "$SRC/dxvk"
    python3 -c 'import pathlib,sys; p=pathlib.Path(sys.argv[1]); s=p.read_text(); p.write_text("#include <algorithm>\n"+s) if "#include <algorithm>" not in s else None' "$SRC/dxvk/src/util/config/config.cpp"
    python3 -c 'import pathlib,sys; p=pathlib.Path(sys.argv[1]); s=p.read_text(); p.write_text(s.replace("std::tuple(),","std::tuple(key),",1)) if "std::tuple()," in s else None' "$SRC/dxvk/src/dxvk/dxvk_pipemanager.cpp"
    printf "[binaries]\nc = 'arm64ec-w64-mingw32-gcc'\ncpp = 'arm64ec-w64-mingw32-g++'\nar = 'arm64ec-w64-mingw32-ar'\nstrip = 'arm64ec-w64-mingw32-strip'\nwindres = 'arm64ec-w64-mingw32-windres'\n[properties]\nneeds_exe_wrapper = true\n[built-in options]\nc_args = ['-march=armv8.2-a','-mtune=cortex-x3','-marm64x']\ncpp_args = ['-march=armv8.2-a','-mtune=cortex-x3','-marm64x']\nc_link_args = ['-marm64x','-Wl,-Xlink=-merge:.hexpthk=.text']\ncpp_link_args = ['-marm64x','-Wl,-Xlink=-merge:.hexpthk=.text']\n[host_machine]\nsystem = 'windows'\ncpu_family = 'aarch64'\ncpu = 'aarch64'\nendian = 'little'\n" > "$BLD/dxvk-arm64x.cross.txt"
    (
        export PATH="$PATH:$TOOL/llvm-mingw/bin:$TOOL/venv/bin"
        rm -rf "$BLD/dxvk"
        meson setup "$BLD/dxvk" "$SRC/dxvk" --cross-file "$BLD/dxvk-arm64x.cross.txt" --buildtype release --strip \
            -Denable_dxgi=true -Denable_d3d11=true -Denable_d3d8=false -Denable_d3d9=false -Denable_d3d10=false
        ninja -C "$BLD/dxvk" -j"$NPROC"
        cp -f "$BLD/dxvk/src/d3d11/d3d11.dll" "$DXVK_OUT/d3d11.dll"
        cp -f "$BLD/dxvk/src/dxgi/dxgi.dll" "$DXVK_OUT/dxgi.dll"
    )
}

step_verify_and_manifest() {
    [[ ! -f "$DL/$LLVM_MINGW_ARC" ]] || verify_sha256 "$DL/$LLVM_MINGW_ARC" "$LLVM_MINGW_SHA256"
    [[ ! -f "$DL/zlib-${ZLIB_VER}.tar.xz" ]] || verify_sha256 "$DL/zlib-${ZLIB_VER}.tar.xz" "$ZLIB_SHA256"
    [[ ! -f "$DL/libpng-${LIBPNG_VER}.tar.xz" ]] || verify_sha256 "$DL/libpng-${LIBPNG_VER}.tar.xz" "$LIBPNG_SHA256"
    [[ ! -f "$DL/freetype-${FREETYPE_VER}.tar.xz" ]] || verify_sha256 "$DL/freetype-${FREETYPE_VER}.tar.xz" "$FREETYPE_SHA256"
    [[ ! -d "$SRC/libandroid-shmem/.git" ]] || [[ "$(git -C "$SRC/libandroid-shmem" rev-parse HEAD)" == "$LIBANDROID_SHMEM_REV" ]]
    AOTX_W52_STAGING_DIR="$OUT" bash "$REPO_ROOT/crates/runtime-core/native/build_w5_2c_runner.sh" --inventory
    LC_ALL=C python3 - "$REPO_ROOT" "$STAGING_ROOT" "$NDK_REV" "$LLVM_MINGW_TAG" "$WINE_TAG" "$DXVK_TAG" <<'PY'
import hashlib, json, pathlib, re, subprocess, sys
repo, stage, ndk_rev, mingw_tag, wine_tag, dxvk_tag = sys.argv[1:]
stage, out = pathlib.Path(stage), pathlib.Path(stage) / 'out'
inv = json.loads((pathlib.Path(repo) / 'target/w52c/staging.json').read_text())
sha = lambda p: hashlib.sha256(p.read_bytes()).hexdigest()
rev = lambda p: subprocess.check_output(['git', '-C', str(p), 'rev-parse', 'HEAD'], text=True).strip() if (p / '.git').exists() else None
elfs = []
for sub in ('wine', 'sysroot'):
    for f in sorted((out / sub).rglob('*')):
        if f.is_symlink() or not f.is_file() or f.open('rb').read(4) != b'\x7fELF': continue
        info = subprocess.check_output(['readelf', '-h', '-lW', '-dW', str(f)], text=True, errors='replace')
        needed = re.findall(r'\(NEEDED\).*?\[(.*?)\]', info)
        assert not [n for n in needed if n in ('libc.so.6','libdl.so.2','libpthread.so.0','libm.so.6','librt.so.1','ld-linux-aarch64.so.1')], f'glibc in {f}'
        assert 'AArch64' in info, f'not AArch64: {f}'
        loads = [l.split() for l in info.splitlines() if l.strip().startswith('LOAD ')]
        assert loads and all(l[-1] == '0x4000' and not ({'W','E'} <= set(''.join(l[6:-1]))) for l in loads), f'bad PT_LOAD in {f}'
        stacks = [l.split() for l in info.splitlines() if l.strip().startswith('GNU_STACK ')]
        assert len(stacks) == 1 and stacks[0][6:-1] == ['RW'], f'bad GNU_STACK in {f}'
        elfs.append({'path': str(f.relative_to(out)), 'needed': needed, 'load_align': '0x4000', 'gnu_stack': 'RW', 'sha256': sha(f), 'size': f.stat().st_size})
pe = {}
for rel, exp in [('dxvk/d3d11.dll','D3D11CreateDeviceAndSwapChain'),('dxvk/dxgi.dll','CreateDXGIFactory1'),('wine/lib/wine/aarch64-windows/ntdll.dll',None)]:
    p = out / rel
    ro = subprocess.check_output(['llvm-readobj', '--file-headers', '--coff-load-config', str(p)], text=True)
    m = re.search(r'CHPEMetadataPointer:\s*(0x[0-9A-Fa-f]+)', ro)
    assert m and int(m.group(1), 16) != 0 and ('ARM64EC' in ro or 'ARM64X' in ro), f'bad PE {rel}'
    if exp: assert re.search(r'Name:\s*' + exp + r'\b', subprocess.check_output(['llvm-readobj','--coff-exports',str(p)], text=True)), f'missing {exp}'
    pe[rel] = {'chpe_metadata_pointer': m.group(1), 'export_verified': exp, 'sha256': sha(p), 'size': p.stat().st_size}
slots = inv.get('slots', {})
ok = all(slots.get(k) == 'eligible' for k in ('wine','d3d11','dxgi')) and inv.get('wine_dx11') == 'eligible_for_live_attempt'
assert ok, f'W5-2c validator failed: {slots}'
vvl = 'eligible' if (out / 'vvl/libVkLayer_khronos_validation.so').is_file() else 'SKIP (vvl_not_built_in_w6_2)'
sums = [f'{sha(p)}  {p.relative_to(out)}' for p in [
    out/'wine/lib/wine/aarch64-unix/wine', out/'wine/lib/wine/aarch64-unix/wine-preloader', out/'wine/bin/wineserver',
    out/'wine/lib/wine/aarch64-unix/ntdll.so', out/'wine/lib/wine/aarch64-unix/win32u.so', out/'wine/lib/wine/aarch64-unix/winevulkan.so',
    out/'wine/lib/libfreetype.so', out/'wine/lib/libandroid-shmem.so', out/'wine/lib/wine/aarch64-windows/ntdll.dll',
    out/'wine/lib/wine/aarch64-windows/kernel32.dll', out/'wine/lib/wine/aarch64-windows/user32.dll',
    out/'wine/lib/wine/aarch64-windows/win32u.dll', out/'wine/lib/wine/aarch64-windows/winevulkan.dll',
    out/'dxvk/d3d11.dll', out/'dxvk/dxgi.dll'] if p.is_file()]
(out / 'SHA256SUMS').write_text('\n'.join(sums) + '\n', encoding='utf-8')
key_set = {'wine/lib/wine/aarch64-unix/wine','wine/lib/wine/aarch64-unix/wine-preloader','wine/bin/wineserver',
           'wine/lib/wine/aarch64-unix/ntdll.so','wine/lib/wine/aarch64-unix/win32u.so','wine/lib/libfreetype.so','wine/lib/libandroid-shmem.so'}
manifest = {
    'schema_version': 1, 'task_id': 'W6-2', 'staging_root': str(stage), 'ndk_revision': ndk_rev,
    'toolchains': {'llvm_mingw_tag': mingw_tag,
        'arm64ec_clang': subprocess.check_output([str(stage/'toolchain/llvm-mingw/bin/arm64ec-w64-mingw32-clang'),'--version'],text=True).splitlines()[0],
        'aarch64_clang': subprocess.check_output([str(stage/'toolchain/llvm-mingw/bin/aarch64-w64-mingw32-clang'),'--version'],text=True).splitlines()[0],
        'meson': subprocess.check_output([str(stage/'toolchain/venv/bin/meson'),'--version'],text=True).strip()},
    'sources': {'wine': {'repo':'https://github.com/GameNative/proton-wine.git','tag':wine_tag,'commit':rev(stage/'src/wine')},
        'dxvk': {'repo':'https://github.com/doitsujin/dxvk.git','tag':dxvk_tag,'commit':rev(stage/'src/dxvk')},
        'libandroid_shmem': {'repo':'https://github.com/termux/libandroid-shmem.git','commit':rev(stage/'src/libandroid-shmem')},
        'sysroot': {'zlib':'1.3.1','libpng':'1.6.44','freetype':'2.13.3'}},
    'verification': {'elf_audited_count':len(elfs),'glibc_needed_count':0,'all_load_align_0x4000':True,'all_gnu_stack_rw':True,
        'rwe_segments':0,'pe_arm64ec_checks':pe,'w5_2c_slots':slots,'w5_2c_selected':inv.get('selected',{}),'staging_validator_ok':ok},
    'validation_layers': vvl,
    'android_surface_hook': 'win32u/vulkan.c nulldrv VK_KHR_android_surface + libmediandk AImageReader',
    'hodll64_override': 'ntdll/loader.c load_arm64ec_module HODLL64 env -> registry -> aotx64ec.dll',
    'key_elfs': [e for e in elfs if e['path'] in key_set],
}
(out / 'MANIFEST.json').write_text(json.dumps(manifest, indent=2, ensure_ascii=False) + '\n', encoding='utf-8')
print(json.dumps({'staging_validator_ok': ok, 'elf_audited_count': len(elfs), 'validation_layers': vvl, 'sha256sums_count': len(sums)}))
PY
}

if [[ "$VERIFY_ONLY" -eq 0 ]]; then step_tools; step_sysroot; step_wine; step_dxvk; fi
step_verify_and_manifest
