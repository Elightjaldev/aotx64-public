#include "config.h"
#include <dlfcn.h>
#include <stdlib.h>
#include <stdarg.h>
#include <stdatomic.h>
#include <stdio.h>
#include <pthread.h>
#include "ntstatus.h"
#define WIN32_NO_STATUS
#include "winternl.h"
#include "wine/unixlib.h"

static int (*connect_media)(void);
static int (*read_pad)(unsigned,void *);
static pthread_once_t once=PTHREAD_ONCE_INIT;
static void bind_pad(void)
{
    const char *path=getenv("AOTX_SURFACE_BRIDGE_PATH");
    void *lib=path?dlopen(path,RTLD_NOW|RTLD_LOCAL):NULL;
    if (lib) connect_media=dlsym(lib,"aotx_sb_connect_media");
    if (lib) read_pad=dlsym(lib,"aotx_sb_pad");
}
static NTSTATUS get_state(void *args)
{
    struct { UINT slot,caps,number; USHORT buttons; BYTE lt,rt; SHORT sticks[4]; } *p=args;
    static _Atomic unsigned last[2][2];
    pthread_once(&once,bind_pad);
    if (!read_pad || p->slot>=2 || !read_pad(p->slot,&p->number)) {
        static _Atomic unsigned warned;
        if (!p->slot && !atomic_exchange(&warned,1)) fprintf(stderr,"W9 XInput waiting: bridge=%u\n",!!read_pad);
        return STATUS_DEVICE_NOT_CONNECTED;
    }
    if (p->caps<2 && atomic_exchange(&last[p->slot][p->caps],p->number)!=p->number && p->number<100)
        fprintf(stderr,"W9 XInput %s slot=%u packet=%u buttons=%04x left=%d,%d\n",
                p->caps?"caps":"state",p->slot,p->number,p->buttons,p->sticks[0],p->sticks[1]);
    return 0;
}
const unixlib_entry_t __wine_unix_call_funcs[]={get_state};

/* The packet contains only fixed-width scalars; never return the SHM address. */
static NTSTATUS get_state32(void *args)
{
    static _Atomic unsigned seen;
    pthread_once(&once,bind_pad);
    if (!atomic_load(&seen) && connect_media && connect_media()) return STATUS_DEVICE_NOT_CONNECTED;
    NTSTATUS rc=get_state(args);
    if (!atomic_exchange(&seen,1)) fprintf(stderr,"W10 XInput WoW64 SHM rc=%08x\n",(unsigned)rc);
    return rc;
}
const unixlib_entry_t __wine_unix_call_wow64_funcs[]={get_state32};
