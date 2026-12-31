//! x86 EFLAGS masks and ARM carry provenance inside a basic block.
use super::Action;
use super::{Alu, CfStyle, Op};
pub const CF: u32 = 1;
pub const PF: u32 = 1 << 2;
pub const AF: u32 = 1 << 4;
pub const ZF: u32 = 1 << 6;
pub const SF: u32 = 1 << 7;
pub const OF: u32 = 1 << 11;
pub const ALL: u32 = CF | PF | AF | ZF | SF | OF;

pub fn condition_mask(cc: u8) -> u32 {
    match cc >> 1 {
        0 => OF,
        1 => CF,
        2 => ZF,
        3 => CF | ZF,
        4 => SF,
        5 => PF,
        6 => SF | OF,
        _ => ZF | SF | OF,
    }
}

impl Op {
    /// Flags read and flags definitely overwritten. CL may mask to zero.
    pub fn flag_effect(self) -> (u32, u32) {
        use Alu::*;
        match self {
            Self::Vex(x) if x.undefined().is_some() => (0, ALL),
            Self::Extra(_) | Self::Sse(_) => (ALL, 0),
            Self::Binary {
                kind: Inc | Dec, ..
            } => (0, ALL & !CF),
            Self::Binary {
                kind: Adc | Sbb, ..
            } => (CF, ALL),
            Self::Binary { .. } => (0, ALL),
            Self::Shift {
                count: Some(1..), ..
            } => (0, ALL),
            Self::Jump { cc: Some(cc), .. } | Self::Set { cc, .. } | Self::Cmov { cc, .. } => {
                (condition_mask(cc), 0)
            }
            _ => (0, 0),
        }
    }
    pub fn cf_after(self, old: CfStyle) -> CfStyle {
        use Alu::*;
        match self {
            Self::Extra(_) | Self::Sse(_) | Self::Vex(_) | Self::Cpuid | Self::Xgetbv => {
                CfStyle::Dirty
            }
            Self::Binary {
                kind: Add | Adc, ..
            } => CfStyle::Add,
            Self::Binary {
                kind: Sub | Cmp | Sbb | Neg,
                ..
            } => CfStyle::Sub,
            Self::Binary {
                kind: Inc | Dec, ..
            } => CfStyle::Dirty,
            Self::Binary { .. } => CfStyle::Zero,
            Self::Shift { count: Some(0), .. } => old,
            Self::Shift { .. } => CfStyle::Dirty,
            _ => old,
        }
    }
    /// May-be-undefined summary. The live runner uses the precise dynamic mask.
    pub fn undefined_after(self, old: u32) -> u32 {
        match self {
            Self::Vex(x) => x.undefined().unwrap_or(old),
            Self::Sse(e) if matches!(e.kind, super::SseKind::Comi { .. }) => 0,
            Self::Extra(e) => match e.action {
                Action::Mul { .. } | Action::Imul(_) => ALL & !(CF | OF),
                Action::Div { .. } | Action::Call => ALL,
                Action::Alu(Alu::And | Alu::Or | Alu::Xor | Alu::Test)
                | Action::LockAlu(Alu::And | Alu::Or | Alu::Xor | Alu::Test) => AF,
                Action::Alu(Alu::Inc | Alu::Dec) | Action::LockAlu(Alu::Inc | Alu::Dec) => old & CF,
                Action::Alu(_) | Action::LockAlu(_) | Action::CmpXchg | Action::Xadd => 0,
                Action::Shift(_, Some(0)) => old,
                Action::Shift(_, Some(1)) => AF,
                Action::Shift(kind, count) => {
                    AF | OF
                        | if count.is_none() {
                            old | if e.bits < 32 && kind != super::Shift::Sar {
                                CF
                            } else {
                                0
                            }
                        } else if kind != super::Shift::Sar && count.is_some_and(|n| n >= e.bits) {
                            CF
                        } else {
                            0
                        }
                }
                _ => old,
            },
            Self::Binary {
                kind: Alu::Inc | Alu::Dec,
                ..
            } => old & CF,
            Self::Binary {
                kind: Alu::And | Alu::Or | Alu::Xor | Alu::Test,
                ..
            } => AF,
            Self::Binary { .. } => 0,
            Self::Shift { count: Some(0), .. } => old,
            Self::Shift { count: Some(1), .. } => AF,
            Self::Shift { count: None, .. } => old | AF | OF,
            Self::Shift { .. } => AF | OF,
            _ => old,
        }
    }
}

// Exercise the actual Stage 1 decoder and the JIT output, not a second Rust
// implementation of the same instructions. No ARM code runs on the host.
#[cfg(all(test, target_os = "linux", target_arch = "x86_64"))]
#[test]
fn w63b_stage1_legacy_lanes_product_and_flags() -> Result<(), Box<dyn std::error::Error>> {
    use std::io::Write;
    use std::process::{Command, Stdio};
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let out = root.join(format!("target/w63b/mre-{}", std::process::id()));
    if let Some(parent) = out.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let mut cc = Command::new("clang")
        .current_dir(root.join("crates/runtime-core/native"))
        .args([
            "-O1",
            "-ffunction-sections",
            "-Wl,--gc-sections",
            "w4_1_interp.c",
            "w4_1_jit.c",
            "-x",
            "c",
            "-",
            "-o",
        ])
        .arg(&out)
        .stdin(Stdio::piped())
        .spawn()?;
    if let Some(mut stdin) = cc.stdin.take() {
        stdin.write_all(br#"
#include "w4_1_stage1.h"
// The emitter writes to a non-executable buffer for inspection only.
int aotx_wx_write(struct aotx_wx_arena *a,size_t off,const void *p,size_t n){
    memcpy((char*)a->rw_base+off,p,n);return 0;
}
void aotx_icache_flush(const void *p,size_t n){}
int main(void){
    uint8_t bytes[]={0xf3,15,16,193, 0x48,0xf7,0xe1, 0x48,1,200, 0xf4};
    uint64_t pc=(uintptr_t)bytes;
    struct aotx_s1_engine e; aotx_s1_engine_init(&e,1,100);
    aotx_exec_frame_t f={0}; f.ext=aotx_ymm_init(); e.ymm_ext=&f.ext;
    aotx_thread_ctx_t *c=&f.ctx;
    if(aotx_s1_add_region(&e,pc,sizeof bytes,AOTX_S1_MEM_READ|AOTX_S1_MEM_EXEC))return 16;
    memset(c->spill_xmm[0],42,16); f.ext.ymm_hi[0][0]=99;
    int bad=aotx_s1_step_interp(&e,c,&pc)||c->spill_xmm[0][0]||c->spill_xmm[0][4]!=42||f.ext.ymm_hi[0][0]!=99;
    pc=(uintptr_t)bytes+4; c->spill_gpr[0]=UINT64_MAX; c->spill_gpr[1]=2;
    if(aotx_s1_step_interp(&e,c,&pc)||c->spill_gpr[0]!=UINT64_MAX-1||c->spill_gpr[2]!=1||
       (c->eflags_mat&0x801)!=0x801)bad|=2;
    uint8_t more[]={0xf2,0xa4,0x66,0xff,0x36,0x9f,0xd0,0xd0,0x48,0xc1,0xe8,1};
    uint8_t data[16]={1,2,3};pc=(uintptr_t)more;
    if(aotx_s1_add_region(&e,pc,sizeof more,5)||aotx_s1_add_region(&e,(uintptr_t)data,16,3))return 16;
    c->spill_gpr[1]=3;c->spill_gpr[6]=(uintptr_t)data;c->spill_gpr[7]=(uintptr_t)data+4;
    if(aotx_s1_step_interp(&e,c,&pc)||memcmp(data,data+4,3)||c->spill_gpr[1])bad|=16;
    c->spill_gpr[6]=(uintptr_t)data;c->spill_gpr[4]=(uintptr_t)data+16;
    if(aotx_s1_step_interp(&e,c,&pc)||c->spill_gpr[4]!=(uintptr_t)data+14||memcmp(data,data+14,2))bad|=32;
    c->eflags_mat=0x47;c->spill_gpr[0]=0x80;
    if(aotx_s1_step_interp(&e,c,&pc)||c->spill_gpr[0]!=0x4780)bad|=64;
    pc=(uintptr_t)more+6;
    if(aotx_s1_step_interp(&e,c,&pc)||(c->spill_gpr[0]&255)!=1||(c->eflags_mat&0x801)!=0x801)bad|=128;
    if(bad)return bad;
    uint8_t sample[]={0x9c,0x48,0x99,0x48,0xf7,0xf9,0xf2,15,0x38,0xf0,0xc1,0x6b,0xc1,0xfe};
    pc=(uintptr_t)sample;if(aotx_s1_add_region(&e,pc,sizeof sample,5))return 16;
    c->spill_gpr[4]=(uintptr_t)data+16;
    if(aotx_s1_step_interp(&e,c,&pc)||!(data[9]&2))bad|=1;
    c->spill_gpr[0]=-9;c->spill_gpr[2]=0;c->spill_gpr[1]=2;
    if(aotx_s1_step_interp(&e,c,&pc)||c->spill_gpr[2]!=UINT64_MAX)bad|=2;
    pc=(uintptr_t)sample+3;c->spill_gpr[2]=UINT64_MAX;
    if(aotx_s1_step_interp(&e,c,&pc)||c->spill_gpr[0]!=(uint64_t)-4||c->spill_gpr[2]!=UINT64_MAX)bad|=4;
    pc=(uintptr_t)sample+6;c->spill_gpr[0]=0;c->spill_gpr[1]=1;
    if(aotx_s1_step_interp(&e,c,&pc)||c->spill_gpr[0]!=0xf26b8303)bad|=8;
    pc=(uintptr_t)sample+11;
    if(aotx_s1_step_interp(&e,c,&pc)||c->spill_gpr[0]!=0xfffffffe)bad|=16;
    if(bad)return bad;
    uint32_t words[512]={0}; struct aotx_s1_jit_cache j={.enabled=1,.max_slots=1};
    j.arena.rw_base=words; j.arena.rx_base=words; j.arena.size=sizeof words;
    if(!aotx_s1_jit_compile_block(&j,&e,c,(uintptr_t)bytes+7))return 32;
    // ORR w19,w19,wN,LSL #2/#4 must insert PF and AF, and preserve DF from ctx->df_flag.
    int pf=0,af=0,df_ldr=0,df_orr=0;
    for(int i=0;i<512;i++){
        uint32_t op=words[i]&~(31u<<16);
        pf|=op==0x2a000a73; af|=op==0x2a001273;
        df_ldr|=words[i]==0xb9406790u; df_orr|=words[i]==0x2a102a73u;
    }
    if(!pf||!af||!df_ldr||!df_orr)return 64;
    // W6-3b regressions: DPPS pairwise sum, duplicate REX, PEXTRB->RSP, SHR OF, MXCSR trunc.
    uint8_t ext[]={
        0x66,0x0f,0x3a,0x40,0xc1,0xff,         // dpps xmm0, xmm1, 0xff
        0x44,0x48,0x01,0xc8,                   // dup REX: add rax, rcx (48 wins over 44)
        0x66,0x0f,0x3a,0x14,0xc4,0x00,         // pextrb rsp, xmm0, 0
        0x40,0xc0,0xee,0x0a                    // shr sil, 10
    };
    pc=(uintptr_t)ext; if(aotx_s1_add_region(&e,pc,sizeof ext,5))return 16;
    float da[4]={655.9708f,532.2244f,108.0451f,512.4019f};
    float db[4]={204.8474f,225.626f,564.973f,790.5175f};
    memcpy(c->spill_xmm[0],da,16); memcpy(c->spill_xmm[1],db,16);
    if(aotx_s1_step_interp(&e,c,&pc))return 65;
    uint32_t dp=0; memcpy(&dp,c->spill_xmm[0],4);
    if(dp!=0x492feb2eu)return 66;
    c->spill_gpr[0]=10; c->spill_gpr[1]=20; c->spill_gpr[8]=99;
    if(aotx_s1_step_interp(&e,c,&pc)||c->spill_gpr[0]!=30||c->spill_gpr[8]!=99)return 67;
    c->spill_gpr[4]=UINT64_MAX;
    if(aotx_s1_step_interp(&e,c,&pc)||c->spill_gpr[4]!=0x2eu)return 68;
    c->spill_gpr[6]=UINT64_MAX;
    if(aotx_s1_step_interp(&e,c,&pc)||(c->spill_gpr[6]&0xff)!=0||!(c->eflags_mat&0x800u))return 69;
    return bad;
}
"#)?;
    }
    assert!(cc.wait()?.success());
    let result = Command::new(&out).status()?;
    std::fs::remove_file(out)?;
    assert!(
        result.success(),
        "W6-3b Stage 1 regression failed: {result}"
    );
    Ok(())
}
