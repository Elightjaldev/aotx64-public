#include "w10_fp_step.h"
/* Included after the checked S1 operands. Handle only legacy forms here;
 * return 2 for the common scalar, atomic, FP and vector decoder. */
static int i386_legacy(struct w62_thread *t, struct s1_cur c, unsigned op, unsigned bits,
                       int seg, int rep, uint64_t *rip_io, aotx_ntstatus_t *nt_out) {
    struct aotx_thread_context *ctx=&t->ctx;
    struct s1_modrm m;
    uint64_t *g=ctx->spill_gpr;
    uint32_t sp=g[4], n=bits/8, f=s1_gf(ctx), entry_flags=f;
    unsigned ab=(seg&0x100)?16:32;
    unsigned r=op&7;
    uint32_t mask=s1_msk(bits), v=0;
    int sr=-1, pop=0;
    unsigned key=op==15?256+*c.p:op>=0xd8&&op<=0xdf?512+(op-0xd8)*8+((*c.p>>3)&7):op;
    if (t->hot32[key]!=UINT32_MAX) t->hot32[key]++;
    if (op>=0xd8 && op<=0xdf) return fp_step(t,c,op,seg,bits==16,rip_io,nt_out);
    if (op==0x0f) {
        unsigned ext=c_u8(&c);
        if (!rep && ext==0xae) return fp_step(t,c,ext,seg,0,rip_io,nt_out);
        if (!rep && bits==32 && ((ext>=0x60 && ext<=0x77) || ext==0x7e || ext==0x7f || (ext>=0xd1 && ext<=0xfe && ext!=0xd6 && ext!=0xf0 && ext!=0xf7)))
            return mm_step(t,c,ext,seg,rip_io,nt_out);
        if ((ext&0xf6)==0xa0) { sr=4+((ext>>3)&1); pop=ext&1; }
        else if (ext>=0x80 && ext<=0x8f && bits==16) {
            int16_t rel=c_u16(&c);
            *rip_io=s1_cc(f,ext&15)?(uint16_t)(c.rip+rel):c.rip;
            return 0;
        } else if (ext==5) return -1;
        else return 2;
    } else if (op==6 || op==7 || op==14 || op==22 || op==23 || op==30 || op==31) {
        sr=op>>3; pop=op&1;
    }
    if (sr>=0) {
        if (pop) { v=s1_load_scalar(sp,n); t->seg32[sr]=(uint16_t)v; g[4]=sp+n; }
        else { v=t->seg32[sr]; goto push; }
    } else if (op==0x8c || op==0x8e) {
        s1_dec_rm(&c,ctx,0,seg,&m);
        if (m.reg>=6 || (op==0x8e && m.reg==1)) return -1;
        if (op==0x8e) t->seg32[m.reg]=s1_rd_rm(ctx,&m,c.rip,16,0);
        else s1_wr_rm(ctx,&m,c.rip,m.is_mem?16:bits,0,t->seg32[m.reg]);
    } else if (op>=0x40 && op<=0x4f) {
        v=s1_addsub(ctx,g[r],1,0,op>=0x48,bits,1);
        s1_sr(ctx,r,bits,0,v);
    } else if (op==0x60 || op==0x61) {
        uint8_t all[32];
        uint32_t base=op==0x60?sp-8*n:sp;
        if (op==0x60) {
            for (int i=0;i<8;i++) memcpy(all+(7-i)*n,&g[i],n);
            if (!s1_probe_writable(base,4*n) || !s1_probe_writable(base+4*n,4*n)) { t->fault_va=base; t->write32=1; return s1_access_fault(nt_out); }
        }
        if ((uint64_t)base+8*n>0x100000000ULL || !s1_copy_raw(base,all,8*n,op==0x60)) {
            t->fault_va=base; t->write32=op==0x60; return s1_access_fault(nt_out);
        }
        if (op==0x61) for (int i=0;i<8;i++) if (i!=4) memcpy(&g[i],all+(7-i)*n,n);
        g[4]=op==0x60?base:sp+8*n;
    } else if (op==0x62 || op==0x63) {
        s1_dec_rm(&c,ctx,0,seg,&m);
        if (op==0x62) {
            if (!m.is_mem) return -1;
            uint64_t pair=s1_load_scalar(s1_ea(&m,c.rip),2*n);
            int64_t x=s1_sxt(g[m.reg],bits);
            if (x<(int64_t)s1_sxt(pair,bits) || x>(int64_t)s1_sxt(pair>>bits,bits)) {
                *nt_out=(aotx_ntstatus_t)0xc000008c; return 1;
            }
        } else {
            v=s1_rd_rm(ctx,&m,c.rip,16,0);
            uint32_t rpl=g[m.reg]&3;
            if ((v&3)<rpl) { s1_wr_rm(ctx,&m,c.rip,16,0,(v&~3u)|rpl); f|=S1_ZF; }
            else f&=~S1_ZF;
            s1_sf(ctx,f);
        }
    } else if ((op>=0x50 && op<=0x57) || op==0x68 || op==0x6a || op==0x9c) {
        v=op==0x68?s1_imm(&c,bits,0):op==0x6a?(uint32_t)(int8_t)c_u8(&c):op==0x9c?f|0x200:g[r];
push:
        S1_TRANSFER(sp-n,&v,n,true); g[4]=sp-n;
    } else if ((op>=0x58 && op<=0x5f) || op==0x9d || op==0xc9 || op==0x8f) {
        if (op==0xc9) { sp=g[5]; r=5; }
        if (op==0x8f) {
            g[4]=sp+n; s1_dec_rm(&c,ctx,0,seg,&m); g[4]=sp;
            if (m.reg) return -1;
        }
        v=s1_load_scalar(sp,n);
        if (op==0x8f) {
            s1_wr_rm(ctx,&m,c.rip,bits,0,v);
            if (m.is_mem || m.rm!=4) g[4]=sp+n;
        } else {
            g[4]=sp+n;
            if (op==0x9d) s1_sf(ctx,v); else s1_sr(ctx,r,bits,0,v);
        }
    } else if (op==0xc2 || op==0xc3) {
        unsigned adjust=op==0xc2?c_u16(&c):0;
        *rip_io=s1_load_scalar(sp,n); g[4]=sp+n+adjust; return 0;
    } else if (op==0xe8 || op==0xe9 || op==0xff) {
        unsigned sub=op==0xe8?2:4;
        if (op==0xff) {
            s1_dec_rm(&c,ctx,0,seg,&m); sub=m.reg;
            if (sub<2) return 2;
            if (sub!=2 && sub!=4 && sub!=6) return -1;
            v=s1_rd_rm(ctx,&m,c.rip,bits,0);
            if (sub==6) goto push;
        } else { v=s1_imm(&c,bits,0); v+=c.rip; }
        if (sub==2) { uint32_t ret=c.rip; S1_TRANSFER(sp-n,&ret,n,true); g[4]=sp-n; }
        *rip_io=v&mask; return 0;
    } else if (op>=0xe0 && op<=0xe3) {
        int8_t delta=c_u8(&c);
        uint32_t cnt=s1_gr(ctx,1,ab,0);
        if (op!=0xe3) { cnt=(cnt-1)&s1_msk(ab); s1_sr(ctx,1,ab,0,cnt); }
        if (op==0xe3?!cnt:cnt && (op==0xe2 || !!(f&S1_ZF)==(int)(op&1))) c.rip+=delta;
    } else if (op>=0xa0 && op<=0xa3) {
        uint32_t addr=s1_imm(&c,ab,0);
        addr+=(seg&255)==0x64?ctx->fs_base:(seg&255)==0x65?ctx->gs_base:0;
        if (!(op&1)) bits=8;
        v=g[0]; S1_TRANSFER(addr,&v,bits/8,op&2);
        if (!(op&2)) s1_sr(ctx,0,bits,0,v);
    } else if (op==0xd6) s1_sr(ctx,0,8,0,-(f&S1_CF));
    else if (op==0xce) {
        if (f&S1_OF) { *rip_io=c.rip; *nt_out=AOTX_NTSTATUS_INTEGER_OVERFLOW; return 1; }
    } else if (op==0xd4 || op==0xd5) {
        uint32_t radix=c_u8(&c), al=g[0]&255, ah=(g[0]>>8)&255;
        if (op==0xd4 && !radix) { *nt_out=AOTX_NTSTATUS_INTEGER_DIVIDE_BY_ZERO; return 1; }
        v=op==0xd4?((al/radix)<<8)|(al%radix):(al+ah*radix)&255;
        s1_sr(ctx,0,16,0,v); s1_flog(ctx,v,8);
    } else if (op==0x27 || op==0x2f || op==0x37 || op==0x3f) {
        unsigned al=g[0]&255, adjust=(al&15)>9 || (f&S1_AF), sub=op&8;
        if (op&16) {
            v=g[0]+(adjust?(sub?-262:262):0);
            s1_sr(ctx,0,16,0,v&0xff0f);
            s1_sf(ctx,(f&~(S1_AF|S1_CF))|(adjust?S1_AF|S1_CF:0));
        } else {
            unsigned carry=al>0x99 || (f&S1_CF);
            v=al+(sub?-1:1)*((adjust?6:0)+(carry?96:0));
            s1_sr(ctx,0,8,0,v);
            s1_sf(ctx,s1_calc_flog(f,v&255,8)|(adjust?S1_AF:0)|((carry||(sub&&adjust&&al<6))?S1_CF:0));
        }
    } else return 2;
    *rip_io=(uint32_t)c.rip; return 0;
}
