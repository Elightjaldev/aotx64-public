#!/usr/bin/env bash
# Model desktop GPU enumeration re-entering the Vulkan once callback.
set -euo pipefail
n=crates/runtime-core/native
root=${AOTX_W62_STAGING_DIR:-$HOME/aotx64_staging/w62}
d=$(mktemp -d); trap 'rm -rf "$d"' EXIT
cp "$root/src/wine/dlls/win32u/"{dce,driver,sysparams,vulkan,rawinput}.c "$d/"
patch -s --batch --fuzz=0 -d "$d" -p0 < "$n/w8_1_win32u.patch"
cat >"$d/test.c" <<'C'
#include <assert.h>
#include <stdlib.h>
#include <pthread.h>
#define ERR(...) ((void)0)
#define WINE_VULKAN_DRIVER_VERSION 1
#define STATUS_NOT_IMPLEMENTED 2
typedef unsigned UINT;
static int nulldrv_funcs, *driver_funcs, lazy_calls;
static void *vulkan_handle;
static pthread_once_t once=PTHREAD_ONCE_INIT;
static void bootstrap(void);
static UINT lazy(UINT version, void *h, int **funcs) {
    ++lazy_calls;
    if (getenv("AOTX_WOW64_VULKAN")) pthread_once(&once,bootstrap);
    return STATUS_NOT_IMPLEMENTED;
}
static struct driver {UINT (*pVulkanInit)(UINT,void *,int **);} drv={lazy}, *user_driver=&drv;
C
sed -n '/^static void vulkan_driver_init(void)$/,/^}/p' "$d/vulkan.c" >>"$d/test.c"
cat >>"$d/test.c" <<'C'
static void bootstrap(void) { vulkan_driver_init(); }
static void *worker(void *unused) {
    pthread_once(&once,bootstrap);
    assert(driver_funcs==&nulldrv_funcs);
    return NULL;
}
int main(void) {
    pthread_t a,b;
    unsetenv("AOTX_WOW64_VULKAN");
    bootstrap(); assert(lazy_calls==1);
    driver_funcs=NULL;
    setenv("AOTX_WOW64_VULKAN","1",1);
    assert(!pthread_create(&a,NULL,worker,NULL));
    assert(!pthread_create(&b,NULL,worker,NULL));
    assert(!pthread_join(a,NULL) && !pthread_join(b,NULL));
    assert(lazy_calls==1);
}
C
for san in address,undefined thread; do
    clang -g -O1 -fsanitize=$san -pthread "$d/test.c" -o "$d/test"
    timeout 5 "$d/test"
done
