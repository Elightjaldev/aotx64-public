#include <pthread.h>
/* Race first compilation with a second thread at the same guest PC. Each
 * thread has its own TEB, x87 state and stack, and exits via the TLS destructor. */
static void *probe32_worker(void *arg) {
    uint32_t fs=(uintptr_t)arg;
    struct w10_call init={.mode=W62_MODE_X86_32,.op=W10_THREAD,.bop=bop,.fs_base=fs};
    assert(!table[AOTX_UC_WOW64](&init));
    for (unsigned i=0;i<32;i++) {
        struct w10_run r={.call={.mode=W62_MODE_X86_32,.op=W10_RUN,.bop=bop,.eip=0x20000000,.fs_base=fs},
                          .g={fs+i,0,0,0,fs+4096},.flags=0x203,.mxcsr=0x1f80};
        assert(table[AOTX_UC_WOW64](&r.call)==AOTX_NTSTATUS_EMULATION_SYSCALL);
        assert(r.g[0]==fs+i && r.g[4]==fs+4096 && *(uint32_t *)(uintptr_t)(fs+4)==2);
    }
    return NULL;
}
static void concurrent32(unsigned char *mem) {
    static const char code[]="\x64\xa3\0\0\0\0\xdb\xe3\xd9\xe8\xd9\xe8\xde\xc1\x64\xdb\x1d\x04\0\0\0"
                             "\x64\xa1\0\0\0\0\x68\0\0\0\x76\xc3";
    memcpy(mem,code,sizeof code);
    for (int i=0;i<10;i++) {
        BTCpuFlushInstructionCache2(mem,64);
        pthread_t a,b;
        assert(!pthread_create(&a,NULL,probe32_worker,mem+0xa000));
        assert(!pthread_create(&b,NULL,probe32_worker,mem+0xc000));
        assert(!pthread_join(a,NULL) && !pthread_join(b,NULL));
    }
}
static void fault32(unsigned char *mem) {
    static const struct { unsigned char op[7]; unsigned write, bad_sp; } cases[]={
        {{0xa1},0,0},{{0xa3},1,0},{{0xff,0x15},0,0},{{0xff,0x25},0,0},{{0xff,0x35},0,0},
        {{0xff,0x15,0xc0,0x40,0,0x20},1,1},{{0xff,0x35,0xc0,0x40,0,0x20},1,1},
        {{0x64,0xa1,0,0xc0,0xff,0xdf},0,0},{{0x64,0xa3,0,0xc0,0xff,0xdf},1,0}
    };
    for (unsigned i=0;i<sizeof cases/sizeof *cases;i++) {
        mem[0]=0x41; /* INC ECX must commit before the fault */
        memcpy(mem+1,cases[i].op,7);
        BTCpuFlushInstructionCache2(mem,64);
        uint32_t sp=cases[i].bad_sp?4:0x20008000;
        for (int pass=0;pass<2;pass++) {
            struct w10_run r={.call={.mode=W62_MODE_X86_32,.op=W10_RUN,.bop=bop,.eip=0x20000000,.fs_base=0x20004000},
                              .g={77,3,0,0,sp},.flags=0x203,.interpreter=!pass,.mxcsr=0x1f80};
            assert(bridge(&r.call)==AOTX_NTSTATUS_ACCESS_VIOLATION);
            assert(!r.fault && r.access==cases[i].write && r.call.eip==0x20000001 && r.g[4]==sp);
            assert(r.g[0]==77 && r.g[1]==4 && (r.flags&1));
        }
    }
}
/* One TEB, stack and image in a disposable guest mapping. No MAP_FIXED. */
static void matrix32(void) {
    enum { base=0x20000000, stack=base+0x8000, fs=base+0x4000 };
    unsigned char *mem=mmap((void *)(uintptr_t)base,65536,PROT_READ|PROT_WRITE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);
    assert((uintptr_t)mem==base);
    test_modes(mem);
    #define CODE(str) {str, sizeof(str)-1}
    static const struct { const char *code; size_t len; } tests[]={
        CODE("\x40\x48\x41\x49\x42\x4a\x43\x4b\x44\x4c\x45\x4d\x46\x4e\x47\x4f"),
        CODE("\x66\x40\x66\x4b\x66\x50\x66\x5a\x67\x8d\x0a"),
        CODE("\x60\x31\xc0\x31\xc9\x61\x50\x5a\x0f\xa0\x0f\xa1"),
        CODE("\x89\x05\x40\x40\0\x20\x8b\x15\x40\x40\0\x20"),
        CODE("\x64\x8b\x05\x18\0\0\0\x64\x8b\x0d\x2c\0\0\0\x64\x8b\x15\0\0\0\0"),
        CODE("\xe8\x02\0\0\0\xeb\x03\x40\x41\xc3"),
        CODE("\xf3\xa4\xb9\x04\0\0\0\xf3\xa5\xb9\x02\0\0\0\xf3\xab"),
        CODE("\x31\xc0\xf0\x0f\xb1\x0f\x87\x1f\x8b\x17"),
        CODE("\xbb\xff\xff\xff\xff\x8d\x43\x03\x8b\x93\x19\x40\0\x20"),
        CODE("\xdB\xe3\xd9\x3f\xd9\x2f\xdb\xe2\x9b\x0f\xae\x5f\x04\x0f\xae\x57\x04\xdf\xe0"),
        CODE("\x66\x0f\x6e\xc0\x66\x0f\x70\xd0\0\xf3\x0f\x7f\x17"),
        CODE("\x83\xc0\x09\xd1\xe0\x0f\xaf\xc1\x83\xe8\x08\x83\xd0\x00\x0f\xc8"),
        CODE("\x64\x67\x8b\x06\x18\x00\x67\x66\x8d\x4b\xf0"),
        CODE("\x82\xc0\x01\x27\x2f\x37\x3f\xd4\x0a\xd5\x0a\x9f\x9e\xd6"),
        CODE("\x31\xc0\x31\xd2\xf0\x0f\xc7\x0f\x8b\x17"),
        CODE("\x06\x07\x0e\x1f\x16\x17\x1e\x1f\x0f\xa8\x0f\xa9\x63\xc3\x62\x17"),
        CODE("\x0f\xa3\xc8\x0f\xab\xc8\x0f\xac\xd0\x02\x0f\xa5\xc8\x98\x99"),
        CODE("\xe2\xfe\xe3\x01\x40\x31\xd2\xe0\x00\x41\xe1\x00"),
        CODE("\xac\xad\x31\xc9\xae\xb9\x03\0\0\0\xf2\xa6"),
        CODE("\x68\x01\x00\x00\x00\xb8\x0e\x00\x00\x20\xff\xd0\xeb\x04\x41\xc2\x04\x00"),
        CODE("\x64\xff\x15\xc0\0\0\0\x40"),
        CODE("\x64\x67\x8b\x40\x0f\x66\x67\x8d\x42\x10\x66\x60\x66\x61"),
        CODE("\xdb\xe3\xd9\xe8\xd9\xe8\xde\xc1\xdb\x1f\x0f\x6e\x07\x0f\xfe\xc0\x0f\x7e\xc0\x0f\x77"),
        CODE("\xdb\xe3\xd9\xe8\xd9\xeb\xd9\xc9\xd9\xe0\xd9\xe1\xd9\xfa\xd9\xc0\xdd\xd2\xdd\xdb"),
        CODE("\xdb\xe3\xd9\xe8\xd9\xeb\xd8\xc1\xd8\xe1\xd8\xe9\xd8\xc9\xd8\xf1\xd8\xf9\xde\xc1"),
        CODE("\xdb\xe3\xd9\xe8\xd9\xeb\xde\xe9\xdd\x17\xdd\x07\xd9\x5f\x10\xd9\x47\x10\xdb\x5f\x14\xdb\x47\x14\xdf\x7f\x18"),
        CODE("\xdb\xe3\xd9\xe8\xd9\xeb\xd8\xd1\xdf\xe0\x9e\xda\xc1\xdb\xc1\xdb\xe9\xdf\xe9"),
        CODE("\xdb\xe3\xd9\xe8\xd9\xfe\xd9\xff\xd9\xfb\xd9\xf3\xd9\xe8\xd9\xf1\xd9\xeb\xd9\xfd\xd9\xf8"),
        CODE("\xdb\xe3\xd9\xeb\xdb\x3f\xdb\x2f\xdd\x77\x20\xdd\x67\x20\xd9\xf6\xd9\xf7"),
        CODE("\xdb\xe3\xd9\xe8\xd9\xe8\xd9\xe8\xd9\xe8\xd9\xe8\xd9\xe8\xd9\xe8\xd9\xe8\xd9\xe8"),
        CODE("\xdb\xe3\x0f\x6e\xc0\x0f\x6f\xc8\x0f\xdb\xc1\x0f\xeb\xc8\x0f\xfc\xc1\x0f\xfd\xc1\x0f\xfa\xc1\x0f\xef\xc8\x0f\x7f\x07\x0f\x6f\x17\x0f\x7e\xd0\x0f\x77"),
        CODE("\xdb\xe3\x0f\x6e\xc0\x0f\x70\xc8\x55\x0f\x60\xc1\x0f\xdc\xc1\x0f\x67\xc8\x0f\x71\xf0\x03\x0f\xd7\xc0\x0f\x77"),
        CODE("\xdb\xe3\xd9\xeb\x0f\xae\x07\xdb\xe3\x0f\xae\x0f"),
        CODE("\xdb\xe3\x0f\x6e\xc0\x0f\xae\x07\xdb\xe3\x0f\xae\x0f\x0f\x7e\xc1\x0f\x77"),
#define ROUND(n) CODE("\xdb\xe3\x66\xc7\x07\x7f" n "\xd9\x2f\xd9\xeb\xdb\x1f\xd9\xeb\xd9\xe0\xdb\x5f\x04")
        ROUND("\x03"),ROUND("\x07"),ROUND("\x0b"),ROUND("\x0f"),
#undef ROUND
        /* W10.4: native paths, including absolute IAT and FS:[0]. */
        CODE("\xa1\x18\x40\0\x20\xa3\x48\x40\0\x20"),
        CODE("\x64\xa3\0\0\0\0\x31\xc0\x64\xa1\0\0\0\0"),
        CODE("\xff\x35\x18\x40\0\x20\x59\xff\xf4\x5a"),
        CODE("\xff\x05\x18\x40\0\x20\xff\x0f\xff\xc0\xff\xcb"),
        CODE("\xff\x25\xc0\x40\0\x20"),
        CODE("\xff\x15\xc0\x40\0\x20"),
        CODE("\xff\x34\x8e\x59\x64\x89\x0d\0\0\0\0\x64\x8b\x15\0\0\0\0"),
        /* BSF and TZCNT share the opcode histogram, not zero-input semantics. */
        CODE("\x0f\xbc\xc2"),         /* BSF eax,edx (zero, preserve destination) */
        CODE("\x0f\xbc\xc9"),         /* BSF ecx,ecx */
        CODE("\xf3\x0f\xbc\xc2"),     /* TZCNT eax,edx (zero) */
        CODE("\xf3\x0f\xbc\xc9"),     /* TZCNT ecx,ecx */
        CODE("\xf3\x0f\xbc\x06"),     /* TZCNT eax,[esi] (odd) */
        /* cdecl strcmp prologue through MOVZX ECX,[EDX], then unwind. */
        CODE("\x57\x56\xe8\x05\0\0\0\x83\xc4\x08\xeb\x10"
             "\x66\x90\x55\x89\xe5\x8b\x45\x0c\x8b\x55\x08\x0f\xb6\x0a\x5d\xc3"),
        CODE("\x40\x49\x8b\x0d\x00\x00\x00\x00"),
    };
    #undef CODE
    const unsigned count=sizeof tests/sizeof *tests;
    unsigned total=0;
    for (unsigned i=0;i<count;i++) {
        memcpy(mem,tests[i].code,tests[i].len);
        memcpy(mem+tests[i].len,"\x68\x00\x00\x00\x76\xc3",6);
        BTCpuFlushInstructionCache2(mem,64);
        struct w10_run ref={0}; unsigned char snapshot[0x4100];
        for (int pass=0;pass<4;pass++) {
            memset(mem+0x4000,0,sizeof snapshot);
            memcpy(mem+0x40c0,&bop,4);
            memcpy(mem+0x4000,"ABCD",4); memcpy(mem+0x4018,"SELF",4); memcpy(mem+0x402c,"TLS!",4);
            struct w10_run x={.call={.mode=W62_MODE_X86_32,.op=W10_RUN,.bop=bop,.eip=base,.fs_base=fs},
                .g={0x1234ffff,4,0,9,stack,3,fs,fs+128},.flags=0x203,.interpreter=!pass,.mxcsr=0x1f80};
            NTSTATUS rc=bridge(&x.call);
            if (i+1!=count && rc!=AOTX_NTSTATUS_EMULATION_SYSCALL) fprintf(stderr,"case %u pass %d rc %x pc %x\n",i,pass,rc,x.call.eip);
            if (i+1==count) {
                assert(rc==AOTX_NTSTATUS_ACCESS_VIOLATION && x.fault==0 && x.call.eip==base+2 && x.g[4]==stack);
                assert(x.g[0]==0x12350000 && x.g[1]==3);
            } else if (i==20 || i==43) {
                assert(rc==AOTX_NTSTATUS_EMULATION_SYSCALL && x.call.eip==bop && x.g[4]==stack-4);
                assert(*(uint32_t *)(mem+0x7ffc)==base+(i==20?7:6));
            } else assert(rc==AOTX_NTSTATUS_EMULATION_SYSCALL && x.call.eip==bop && x.g[4]==stack);
            if (!pass) {
                ref=x; memcpy(snapshot,mem+0x4000,sizeof snapshot);
                if (i==45) assert(x.g[0]==0x1234ffff && (x.flags&65)==65);
                if (i==46) assert(x.g[1]==2 && (x.flags&65)==1);
                if (i==47) assert(x.g[0]==32 && (x.flags&65)==1);
                if (i==48) assert(x.g[1]==2 && !(x.flags&65));
                if (i==49) assert(!x.g[0] && (x.flags&65)==64);
                if (i==50) assert(x.g[0]==fs+128 && x.g[1]=='A' && x.g[2]==fs && x.g[5]==3);
                if (i==4) assert(x.g[0]==0x464c4553 && x.g[1]==0x21534c54 && x.g[2]==0x44434241);
                if (i==5) assert(x.g[0]==0x12350000 && x.g[1]==5);
                if (i==8) assert(x.g[0]==2 && x.g[2]==0x464c4553);
                if (i==14) assert(x.g[2]==9 && (x.flags&64));
                if (i==19) assert(x.g[1]==5);
                if (i==12) assert(x.g[0]==0x464c4553);
                if (i==22) assert(x.g[0]==4);
                if (i==29) assert((x.fp.sw&0x241)==0x241 && x.fp.top==7);
                if (i==33) assert(x.g[1]==0x1234ffff);
                if (i>=34 && i<=37) {int32_t a[2]; memcpy(a,mem+0x4080,8); assert(a[0]==3+(i==36) && a[1]==-3-(i==35));}
            } else {
                if (i>=38 && i+1<count && pass==3) {
                    fprintf(stderr,"native case %u blocks=%u S1A=%u\n",i,(unsigned)x.blocks,(unsigned)x.steps);
                    assert(x.blocks && !x.steps);
                }
                total+=x.blocks;
                x.interpreter=1; x.blocks=ref.blocks; x.steps=ref.steps;
                x.call.wow64_sim_enter=ref.call.wow64_sim_enter;
                if (memcmp(&x,&ref,sizeof x) || memcmp(snapshot,mem+0x4000,sizeof snapshot)) {
                    fprintf(stderr,"i386 mismatch #%u pass %d pc %x flags %x/%x\n",i,pass,x.call.eip,x.flags,ref.flags);
                    abort();
                }
            }
        }
    }
    assert(total);
    nt.Eip=base; nt.Esp=stack; nt.Eax=7; nt.Ecx=3;
    assert(simulate_step()==AOTX_NTSTATUS_ACCESS_VIOLATION);
    assert(!BTCpuResetToConsistentState(NULL));
    assert(nt.Eip==base+2 && nt.Esp==stack && nt.Eax==8 && nt.Ecx==2);
    fault32(mem);
    concurrent32(mem);
    /* An unreadable immediate on the next page must not become zero. */
    mem[4095]=0xb8;
    assert(!mprotect(mem+4096,4096,PROT_NONE));
    struct w10_run edge={.call={.mode=W62_MODE_X86_32,.op=W10_RUN,.bop=bop,.eip=base+4095,.fs_base=fs},
                         .g={123,0,0,0,stack},.interpreter=1};
    assert(bridge(&edge.call)==AOTX_NTSTATUS_ACCESS_VIOLATION && edge.access==8);
    assert(edge.fault==base+4096 && edge.call.eip==base+4095 && edge.g[0]==123);
    BTCpuFlushInstructionCache2(mem,65536); munmap(mem,65536);
    printf("W10.4 S1 vs JIT: %u cases blocks=%u SMC/AV PASS\n",count,total);
}
