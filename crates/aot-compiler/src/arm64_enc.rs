//! Only data-register encodings are exposed. Encoding 31 below denotes ZR,
//! never a native stack destination. There is deliberately no x18 variant.
use super::{guest_ir::Width, CompileError};
#[repr(u32)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ArmReg {
    Rax,
    Rcx,
    Rdx,
    Rbx,
    Rsp,
    Rbp,
    Rsi,
    Rdi,
    R8,
    R9,
    R10,
    R11,
    R12,
    R13,
    R14,
    R15,
    Tmp = 16,
    Aux = 17,
    Flags = 19,
    Undefined = 20,
    Lhs = 21,
    Rhs = 22,
    ResultReg = 23,
    AddressReg = 24,
    Count = 25,
    Ctx = 28,
    Zr = 31,
}
use ArmReg::*;
pub fn guest(id: u8) -> Result<ArmReg, CompileError> {
    [
        Rax, Rcx, Rdx, Rbx, Rsp, Rbp, Rsi, Rdi, R8, R9, R10, R11, R12, R13, R14, R15,
    ]
    .get(id as usize)
    .copied()
    .ok_or(CompileError::InvalidRegister)
}
fn sf(w: Width) -> u32 {
    u32::from(w == Width::W64) << 31
}
fn dn(d: ArmReg, n: ArmReg) -> u32 {
    d as u32 | (n as u32) << 5
}

pub const ADD: u32 = 0x0b000000;
pub const ADDS: u32 = 0x2b000000;
pub const SUB: u32 = 0x4b000000;
pub const SUBS: u32 = 0x6b000000;
pub const ADCS: u32 = 0x3a000000;
pub const SBCS: u32 = 0x7a000000;
pub const AND: u32 = 0x0a000000;
pub const ORR: u32 = 0x2a000000;
pub const EOR: u32 = 0x4a000000;
pub const ANDS: u32 = 0x6a000000;
pub const LSLV: u32 = 0x1ac02000;
pub const LSRV: u32 = 0x1ac02400;
pub const ASRV: u32 = 0x1ac02800;

pub fn rr(op: u32, w: Width, d: ArmReg, n: ArmReg, m: ArmReg) -> u32 {
    sf(w) | op | dn(d, n) | ((m as u32) << 16)
}
pub fn mov(w: Width, d: ArmReg, s: ArmReg) -> u32 {
    rr(ORR, w, d, Zr, s)
}
pub fn mov_half(w: Width, d: ArmReg, value: u16, half: u32) -> u32 {
    let op = if half == 0 { 0x52800000 } else { 0x72800000 };
    sf(w) | op | (half << 21) | (u32::from(value) << 5) | d as u32
}
pub fn extract(w: Width, d: ArmReg, s: ArmReg, start: u8, len: u8, signed: bool) -> u32 {
    let op = if signed { 0x13000000 } else { 0x53000000 };
    let size = if w == Width::W64 { 0x80400000 } else { 0 };
    op | size | (u32::from(start) << 16) | (u32::from(start + len - 1) << 10) | dn(d, s)
}
pub fn insert(d: ArmReg, s: ArmReg, start: u8, bits: u8) -> u32 {
    0xb3400000 | (u32::from((64 - start) & 63) << 16) | (u32::from(bits - 1) << 10) | dn(d, s)
}
pub fn cset(d: ArmReg, cond: u8) -> u32 {
    0x1a9f07e0 | (u32::from(cond ^ 1) << 12) | d as u32
}
pub fn ctx_word(load: bool, reg: ArmReg, offset: usize) -> u32 {
    let op = if load { 0xb9400000 } else { 0xb9000000 };
    op | ((offset as u32 / 4) << 10) | dn(reg, Ctx)
}
pub fn ctx_xword(load: bool, reg: ArmReg, offset: usize) -> u32 {
    let op = if load { 0xf9400000 } else { 0xf9000000 };
    op | ((offset as u32 / 8) << 10) | dn(reg, Ctx)
}
pub fn cb(reg: ArmReg, nonzero: bool) -> u32 {
    0x34000000 | (u32::from(nonzero) << 24) | reg as u32
}
pub fn cb64(reg: ArmReg, nonzero: bool) -> u32 {
    0xb4000000 | (u32::from(nonzero) << 24) | reg as u32
}
pub fn cb_width(w: Width, reg: ArmReg, nonzero: bool) -> u32 {
    if w == Width::W64 {
        cb64(reg, nonzero)
    } else {
        cb(reg, nonzero)
    }
}

pub const DMB_ISHLD: u32 = 0xd50339bf;
#[cfg(test)]
pub const DMB_ISHST: u32 = 0xd5033abf;
pub const DMB_ISH: u32 = 0xd5033bbf;
pub const CLREX: u32 = 0xd5033f5f;
pub const MRS_FPCR_TMP: u32 = 0xd53b4410;
pub const MSR_FPCR_TMP: u32 = 0xd51b4410;
pub const MSR_FPCR_AUX: u32 = 0xd51b4411;
pub const ORR_FZ_TMP: u32 = 0xb2680210;
pub const ORR_FZ_AUX: u32 = 0xb2680231;
pub const STP_FPCR_SNIPPET: u32 = 0xa9bf7ff0;
pub const LDP_FPCR_SNIPPET: u32 = 0xa8c17ff0;
pub const ENTER_FPCR: u32 = 0xa9be7bf7;
pub const LEAVE_FPCR: u32 = 0xa8c27bf7;
pub const STR_FPCR_SLOT: u32 = 0xf9000bf0;
pub const LDR_FPCR_SLOT: u32 = 0xf9400bf1;

fn mem_size(bits: u8) -> u32 {
    debug_assert!(matches!(bits, 8 | 16 | 32 | 64));
    (bits.trailing_zeros() - 3) << 30
}

/// ARMv8.4-A FEAT_LRCPC2 unscaled load-acquire RCpc (`LDAPUR{B,H,,}`), `simm9 in -256..=255`.
pub fn ldapur(bits: u8, rt: ArmReg, rn: ArmReg, simm9: i16) -> u32 {
    debug_assert!((-256..=255).contains(&simm9));
    mem_size(bits) | 0x19400000 | (((simm9 as u32) & 0x1ff) << 12) | dn(rt, rn)
}
/// ARMv8.4-A FEAT_LRCPC2 unscaled store-release (`STLUR{B,H,,}`), `simm9 in -256..=255`.
pub fn stlur(bits: u8, rt: ArmReg, rn: ArmReg, simm9: i16) -> u32 {
    debug_assert!((-256..=255).contains(&simm9));
    mem_size(bits) | 0x19000000 | (((simm9 as u32) & 0x1ff) << 12) | dn(rt, rn)
}
/// ARMv8.3-A FEAT_LRCPC zero-offset load-acquire RCpc (`LDAPR{B,H,,}`).
pub fn ldapr(bits: u8, rt: ArmReg, rn: ArmReg) -> u32 {
    mem_size(bits) | 0x38bfc000 | dn(rt, rn)
}
/// ARMv8.0-A zero-offset store-release (`STLR{B,H,,}`).
pub fn stlr(bits: u8, rt: ArmReg, rn: ArmReg) -> u32 {
    mem_size(bits) | 0x089ffc00 | dn(rt, rn)
}
/// ARMv8.0-A exclusive acquire load (`LDAXR{B,H,,}`).
pub fn ldaxr(bits: u8, rt: ArmReg, rn: ArmReg) -> u32 {
    mem_size(bits) | 0x085ffc00 | dn(rt, rn)
}
/// ARMv8.0-A exclusive release store (`STLXR{B,H,,}`).
pub fn stlxr(bits: u8, rs: ArmReg, rt: ArmReg, rn: ArmReg) -> u32 {
    mem_size(bits) | 0x0800fc00 | ((rs as u32) << 16) | dn(rt, rn)
}

#[cfg(test)]
#[allow(dead_code)]
pub fn ldapurb(rt: ArmReg, rn: ArmReg, simm9: i16) -> u32 {
    ldapur(8, rt, rn, simm9)
}
#[cfg(test)]
#[allow(dead_code)]
pub fn ldapurh(rt: ArmReg, rn: ArmReg, simm9: i16) -> u32 {
    ldapur(16, rt, rn, simm9)
}
#[cfg(test)]
#[allow(dead_code)]
pub fn ldapurw(rt: ArmReg, rn: ArmReg, simm9: i16) -> u32 {
    ldapur(32, rt, rn, simm9)
}
#[cfg(test)]
#[allow(dead_code)]
pub fn ldapur64(rt: ArmReg, rn: ArmReg, simm9: i16) -> u32 {
    ldapur(64, rt, rn, simm9)
}
#[cfg(test)]
#[allow(dead_code)]
pub fn stlurb(rt: ArmReg, rn: ArmReg, simm9: i16) -> u32 {
    stlur(8, rt, rn, simm9)
}
#[cfg(test)]
#[allow(dead_code)]
pub fn stlurh(rt: ArmReg, rn: ArmReg, simm9: i16) -> u32 {
    stlur(16, rt, rn, simm9)
}
#[cfg(test)]
#[allow(dead_code)]
pub fn stlurw(rt: ArmReg, rn: ArmReg, simm9: i16) -> u32 {
    stlur(32, rt, rn, simm9)
}
#[cfg(test)]
#[allow(dead_code)]
pub fn stlur64(rt: ArmReg, rn: ArmReg, simm9: i16) -> u32 {
    stlur(64, rt, rn, simm9)
}

pub fn patch(code: &mut [u32], at: usize, target: usize) -> Result<(), CompileError> {
    let word = code.get_mut(at).ok_or(CompileError::BranchRange)?;
    let diff = target as i64 - at as i64;
    let (bits, shift) = if *word == 0x14000000 {
        (26, 0)
    } else {
        (19, 5)
    };
    let limit = 1i64 << (bits - 1);
    if !(-limit..limit).contains(&diff) {
        return Err(CompileError::BranchRange);
    }
    *word |= (diff as u32 & ((1 << bits) - 1)) << shift;
    Ok(())
}

#[cfg(test)]
mod lrcpc2_tests {
    use super::*;

    #[test]
    fn arm_v8_4_lrcpc2_and_barrier_machine_words() {
        assert_eq!(DMB_ISHLD, 0xd50339bf);
        assert_eq!(DMB_ISHST, 0xd5033abf);
        assert_eq!(DMB_ISH, 0xd5033bbf);
        assert_eq!(CLREX, 0xd5033f5f);

        // FEAT_LRCPC zero-offset LDAPR* and ARMv8.0 STLR*
        assert_eq!(ldapr(8, Rax, Rcx), 0x38bfc020);
        assert_eq!(ldapr(16, Rax, Rcx), 0x78bfc020);
        assert_eq!(ldapr(32, Rax, Rcx), 0xb8bfc020);
        assert_eq!(ldapr(64, Rax, Rcx), 0xf8bfc020);
        assert_eq!(stlr(8, Rax, Rcx), 0x089ffc20);
        assert_eq!(stlr(16, Rax, Rcx), 0x489ffc20);
        assert_eq!(stlr(32, Rax, Rcx), 0x889ffc20);
        assert_eq!(stlr(64, Rax, Rcx), 0xc89ffc20);

        // FEAT_LRCPC2 unscaled signed 9-bit immediate LDAPUR* / STLUR*
        assert_eq!(stlurb(Rax, Rcx, -8), 0x191f8020);
        assert_eq!(stlurh(Rax, Rcx, 16), 0x59010020);
        assert_eq!(stlurw(Rax, Rcx, 255), 0x990ff020);
        assert_eq!(stlur64(Rax, Rcx, -256), 0xd9100020);
        assert_eq!(ldapurb(Rax, Rcx, -1), 0x195ff020);
        assert_eq!(ldapurh(Rax, Rcx, 4), 0x59404020);
        assert_eq!(ldapurw(Rax, Rcx, 0), 0x99400020);
        assert_eq!(ldapur64(Rax, Rcx, 8), 0xd9408020);

        // Exclusive LL/SC helpers match existing encodings
        assert_eq!(ldaxr(64, Lhs, AddressReg), 0xc85fff15);
        assert_eq!(stlxr(64, Tmp, Rhs, AddressReg), 0xc810ff16);

        // INV-1: ArmReg has no x18/w18 encoding
        for reg in [
            Rax, Rcx, Rdx, Rbx, Rsp, Rbp, Rsi, Rdi, R8, R9, R10, R11, R12, R13, R14, R15, Tmp, Aux,
            Flags, Undefined, Lhs, Rhs, ResultReg, AddressReg, Count, Ctx, Zr,
        ] {
            assert_ne!(reg as u32, 18);
        }
    }
}
