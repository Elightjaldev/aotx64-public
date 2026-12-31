//! Legacy SSE: ABI registers are permanent homes. Compute in scratch until
//! the final faulting instruction has succeeded, then commit a lane or Q.
use crate::guest_ir::{Operand, Sse, SseKind as K, TrapKind};
use crate::{
    arm64_enc::{ArmReg::*, *},
    guest_ir::{
        flags::*,
        Node, Width,
        Width::{W32, W64},
    },
    lower::Emitter,
    CompileError, TsoMode,
};
use abi_defs::ThreadContext;
use core::mem::offset_of;
const MXCSR: usize = offset_of!(ThreadContext, mxcsr);
#[derive(Copy, Clone, PartialEq, Eq)]
struct ArmVReg(u32);
use ArmVReg as V;
impl V {
    fn xmm(index: u8) -> Result<Self, CompileError> {
        if index >= 16 {
            return Err(CompileError::InvalidRegister);
        }
        Ok(Self(index.into()))
    }
}
const A: V = V(16);
const B: V = V(17);
const OUT: V = V(19);
const WORK: V = V(20);
const MASK: V = V(21);
const ABS: V = V(22);
const SIGN: V = V(23);
const CLASS: V = V(24);
const NAN_A: V = V(25);
const NAN_B: V = V(26);
const DEN: V = V(27);
const MEM: V = V(28);
fn two(op: u32, d: V, n: V) -> u32 {
    op | (n.0 << 5) | d.0
}
fn three(op: u32, d: V, n: V, m: V) -> u32 {
    two(op, d, n) | (m.0 << 16)
}
fn lane(bits: u8, index: u8) -> u32 {
    (u32::from(bits / 8) * (2 * u32::from(index) + 1)) << 16
}
fn fp(bits: u8) -> u32 {
    if bits == 64 {
        1 << 22
    } else {
        0
    }
}
fn ins(d: V, i: u8, s: V, j: u8, bits: u8) -> u32 {
    two(
        0x6e000400 | lane(bits, i) | ((u32::from(j) * u32::from(bits / 8)) << 11),
        d,
        s,
    )
}
fn dup(d: V, s: V, i: u8, bits: u8) -> u32 {
    two(0x4e000400 | lane(bits, i), d, s)
}
fn umov(d: ArmReg, s: V, i: u8, bits: u8) -> u32 {
    (if bits == 64 { 0x4e003c00 } else { 0x0e003c00 }) | lane(bits, i) | (s.0 << 5) | d as u32
}
fn from_gpr(d: V, s: ArmReg, bits: u8) -> u32 {
    (if bits == 64 { 0x9e670000 } else { 0x1e270000 }) | ((s as u32) << 5) | d.0
}
const VOR: u32 = 0x4ea01c00;
const VAND: u32 = 0x4e201c00;
const VBIC: u32 = 0x4e601c00;
const VXOR: u32 = 0x6e201c00;
const BSL: u32 = 0x6e601c00;
const CMHI: u32 = 0x6ea03400;
const FGT: u32 = 0x6ea0e400;
const FGE: u32 = 0x6e20e400;
const FEQ: u32 = 0x4e20e400;
const NOT: u32 = 0x6e205800;
impl Emitter {
    fn copy_v(&mut self, d: V, s: V) {
        if d != s {
            self.push(three(VOR, d, s, s));
        }
    }
    fn finish_v(&mut self, d: V, s: V, scalar: bool, bits: u8) {
        if scalar {
            self.push(ins(d, 0, s, 0, bits));
        } else {
            self.copy_v(d, s);
        }
    }
    fn vector_access(&mut self, n: &Node, v: V, bits: u8, store: bool) {
        let base = match bits {
            32 => 0xbd000300,
            64 => 0xfd000300,
            _ => 0x3d800300,
        };
        let (kind, op) = if store {
            (TrapKind::Store, base)
        } else {
            (TrapKind::Load, base | 0x00400000)
        };
        if self.opts.tso_mode != TsoMode::Off && store {
            self.push(DMB_ISH);
        }
        self.site(n, kind, op | v.0);
        if self.opts.tso_mode != TsoMode::Off && !store {
            self.push(DMB_ISHLD);
        }
    }
    pub(super) fn sse(&mut self, n: &Node, e: Sse) -> Result<(), CompileError> {
        use K::*;
        let d = V::xmm(e.reg)?;
        let w = n.inst.width;
        let bits = e.bits;
        let src = match e.rm {
            Operand::Reg(id) => V::xmm(id)?,
            Operand::Mem(a) => {
                self.address(n, a, false)?;
                if e.aligned {
                    self.push(extract(W64, Tmp, AddressReg, 0, 4, false));
                    self.push(cb(Tmp, false) | (2 << 5));
                    self.trap(n, TrapKind::AlignFault);
                }
                if e.kind == Mxcsr {
                    if e.store {
                        self.push(ctx_word(true, Tmp, MXCSR));
                        if self.opts.tso_mode != TsoMode::Off {
                            self.store(n, TrapKind::Store, Tmp, 32);
                        } else {
                            self.site(n, TrapKind::Store, 0xb9000310);
                        }
                    } else {
                        if self.opts.tso_mode != TsoMode::Off {
                            self.load(n, TrapKind::Load, Tmp, 32);
                        } else {
                            self.site(n, TrapKind::Load, 0xb9400310);
                        }
                        self.push(extract(W32, Aux, Tmp, 16, 16, false));
                        self.push(cb(Aux, false) | (2 << 5));
                        self.trap(n, TrapKind::InvalidMxcsr);
                        self.push(ctx_word(false, Tmp, MXCSR));
                    }
                    return Ok(());
                }
                if e.store {
                    self.vector_access(n, d, e.mem_bits(w), true);
                    return Ok(());
                }
                self.vector_access(n, MEM, e.mem_bits(w), false);
                MEM
            }
            _ => return Err(CompileError::InvalidRegister),
        };
        let size = (bits.trailing_zeros() - 3) << 22;
        match e.kind {
            Move => {
                let (dest, from) = if e.store { (src, d) } else { (d, src) };
                self.finish_v(dest, from, e.scalar && src != MEM, bits);
            }
            MoveLow => {
                let (dest, from) = if e.store { (src, d) } else { (d, src) };
                self.push(two(0x5e080400, dest, from));
            }
            MoveInt => {
                if let Operand::Reg(id) = e.rm {
                    if e.store {
                        self.push(umov(guest(id)?, d, 0, bits));
                    } else {
                        self.push(from_gpr(d, guest(id)?, bits));
                    }
                } else {
                    self.copy_v(d, src);
                }
            }
            And | Or | Xor | AndNot | PackedAdd | PackedSub | Equal | Greater | Zip { .. } => {
                let op = match e.kind {
                    And => VAND,
                    Or => VOR,
                    Xor => VXOR,
                    AndNot => VBIC,
                    PackedAdd => 0x4e208400 | size,
                    PackedSub => 0x6e208400 | size,
                    Equal => 0x6e208c00 | size,
                    Greater => 0x4e203400 | size,
                    Zip { high } => 0x4e003800 | size | ((high as u32) << 14),
                    _ => return Err(CompileError::InvalidRegister),
                };
                let (a, b) = if e.kind == AndNot { (src, d) } else { (d, src) };
                self.push(three(op, d, a, b));
            }
            Shuffle(imm) | Permute(imm) => {
                let per = if bits == 32 { 2 } else { 1 };
                let lanes = 128 / bits;
                for i in 0..lanes {
                    let from = if matches!(e.kind, Shuffle(_)) && i < lanes / 2 {
                        d
                    } else {
                        src
                    };
                    self.push(ins(OUT, i, from, (imm >> (per * i)) & (lanes - 1), bits));
                }
                self.copy_v(d, OUT);
            }
            Shift {
                right,
                signed,
                count,
            } => {
                if count == 0 {
                    return Ok(());
                }
                if count >= bits && !signed {
                    self.push(three(VXOR, d, d, d));
                } else {
                    let (op, imm) = if right {
                        (
                            if signed { 0x4f000400 } else { 0x6f000400 },
                            2 * bits - count.min(bits),
                        )
                    } else {
                        (0x4f005400, bits + count)
                    };
                    self.push(two(op | (u32::from(imm) << 16), d, d));
                }
            }
            ByteShift { right, count } => {
                if count == 0 {
                    return Ok(());
                }
                if count >= 16 {
                    self.push(three(VXOR, d, d, d));
                } else {
                    self.push(three(VXOR, WORK, WORK, WORK));
                    let (n, m, imm) = if right {
                        (d, WORK, u32::from(count))
                    } else {
                        (WORK, d, u32::from(16 - count))
                    };
                    self.push(three(0x6e000000 | (imm << 11), d, n, m));
                }
            }
            Mask => {
                self.push(mov(W32, Aux, Zr));
                for i in 0..128 / bits {
                    self.push(umov(Tmp, src, i, bits));
                    self.push(extract(
                        if bits == 64 { W64 } else { W32 },
                        Tmp,
                        Tmp,
                        bits - 1,
                        1,
                        false,
                    ));
                    self.push(insert(Aux, Tmp, i, 1));
                }
                self.push(mov(W32, guest(e.reg)?, Aux));
            }
            Mxcsr => return Err(CompileError::InvalidRegister),
            _ => self.float(e, w, d, src)?,
        }
        Ok(())
    }
    // w25 is the guest MXCSR for the duration of one FP instruction. Use
    // gradual underflow in hardware: ARM FZ alone cannot encode DAZ != FTZ.
    fn fp_begin(&mut self) {
        self.push(ctx_word(true, Count, MXCSR));
        self.push(extract(W32, Tmp, Count, 13, 1, false));
        self.push(extract(W32, Aux, Count, 14, 1, false));
        self.push(rr(ORR, W32, Aux, Aux, Tmp) | (1 << 10));
        self.push(rr(ORR, W32, Tmp, Zr, Aux) | (22 << 10));
        if self.opts.fast_fp {
            self.push(ORR_FZ_TMP);
        }
        self.push(0xd51b4410); // MSR FPCR,x16
        self.push(0xd51b443f); // MSR FPSR,xzr
    }
    fn fp_status(&mut self) {
        self.push(0xd53b4430);
        // ARM IOC,DZC,OFC,UFC,IXC -> x86 IE,ZE,OE,UE,PE. DE is software.
        self.push(extract(W32, Aux, Tmp, 1, 4, false));
        self.push(extract(W32, Tmp, Tmp, 0, 1, false));
        self.push(rr(ORR, W32, Count, Count, Tmp));
        self.push(rr(ORR, W32, Count, Count, Aux) | (2 << 10));
    }
    fn vector_constant(&mut self, v: V, bits: u8, value: u64) {
        self.constant(if bits == 64 { W64 } else { W32 }, Tmp, value);
        self.push(0x4e000c00 | lane(bits, 0) | ((Tmp as u32) << 5) | v.0);
    }
    fn skip_zero(&mut self, reg: ArmReg) -> usize {
        let at = self.pos();
        self.push(cb(reg, false));
        at
    }
    fn status_if_any(&mut self, v: V, mask: u32) -> Result<(), CompileError> {
        self.push(two(0x6e30a800, WORK, v)); // UMAXV over bytes
        self.push(umov(Tmp, WORK, 0, 8));
        let skip = self.skip_zero(Tmp);
        self.constant(W32, Tmp, mask.into());
        self.push(rr(ORR, W32, Count, Count, Tmp));
        self.resolve(skip)
    }
    // MASK := 0 < abs(v) < min_normal; ABS and SIGN remain available.
    fn classify_denorm(&mut self, v: V, bits: u8) {
        self.vector_constant(SIGN, bits, 1 << (bits - 1));
        self.push(three(VBIC, ABS, v, SIGN));
        self.vector_constant(CLASS, bits, if bits == 32 { 1 << 23 } else { 1 << 52 });
        self.push(three(CMHI | fp(bits), MASK, CLASS, ABS));
        self.push(two(0x4ea09800 | fp(bits), WORK, ABS)); // CMEQ #0
        self.push(three(VBIC, MASK, MASK, WORK));
    }
    fn flush_lanes(&mut self, v: V) {
        self.push(three(VAND, WORK, ABS, MASK));
        self.push(three(VBIC, v, v, WORK));
    }
    fn prepare_input(&mut self, v: V, nan: V, bits: u8) -> Result<(), CompileError> {
        self.classify_denorm(v, bits);
        self.vector_constant(
            CLASS,
            bits,
            if bits == 32 {
                0x7f800000
            } else {
                0x7ff0000000000000
            },
        );
        self.push(three(CMHI | fp(bits), nan, ABS, CLASS));
        self.push(three(VOR, DEN, DEN, MASK));
        self.push(extract(W32, Tmp, Count, 6, 1, false));
        let keep = self.skip_zero(Tmp);
        self.flush_lanes(v);
        self.push(three(VXOR, DEN, DEN, DEN));
        self.resolve(keep)
    }
    fn ftz(&mut self, bits: u8) -> Result<(), CompileError> {
        self.push(extract(W32, Tmp, Count, 15, 1, false));
        let keep = self.skip_zero(Tmp);
        self.classify_denorm(OUT, bits);
        self.flush_lanes(OUT);
        self.status_if_any(MASK, 0x30)?;
        self.resolve(keep)
    }
    // Intel prefers the first input NaN, even if the second is signalling.
    // For invalid arithmetic with no NaN input ARM produces a positive default
    // QNaN; inject the x86 sign only in those lanes. Never canonicalize payloads.
    fn fix_nan(&mut self, bits: u8, unary: bool) {
        self.push(three(VBIC, ABS, OUT, SIGN));
        self.push(three(CMHI | fp(bits), MASK, ABS, CLASS));
        self.push(three(VAND, WORK, MASK, SIGN));
        self.push(three(VOR, OUT, OUT, WORK));
        self.vector_constant(CLASS, bits, if bits == 32 { 1 << 22 } else { 1 << 51 });
        for (src, nan) in [(B, NAN_B), (A, NAN_A)] {
            if unary && src == A {
                break;
            }
            self.push(three(VOR, WORK, src, CLASS));
            self.push(three(BSL, nan, WORK, OUT));
            self.copy_v(OUT, nan);
        }
    }
    fn comi(&mut self, quiet: bool, bits: u8) {
        self.push(three(
            0x1e202000 | fp(bits) | if quiet { 0 } else { 16 },
            V(0),
            A,
            B,
        ));
        // FCMP: unordered=VS. AXFLAG folds V into Z and inverted C.
        self.push(cset(Tmp, 6));
        if self.opts.use_flagm2 {
            self.push(0xd500405f);
        }
        self.push(cset(Lhs, 0));
        self.push(cset(Rhs, 3));
        if !self.opts.use_flagm2 {
            self.push(rr(ORR, W32, Lhs, Lhs, Tmp));
            self.push(rr(ORR, W32, Rhs, Rhs, Tmp));
        }
        self.constant(W32, Aux, ALL.into());
        self.push(rr(AND | 0x200000, W32, Flags, Flags, Aux));
        self.push(insert(Flags, Tmp, 2, 1));
        self.push(insert(Flags, Lhs, 6, 1));
        self.push(insert(Flags, Rhs, 0, 1));
        self.push(mov(W32, Undefined, Zr));
    }
    fn compare_lanes(&mut self, p: u8, bits: u8) {
        let ty = fp(bits);
        match p & 3 {
            0 => self.push(three(FEQ | ty, OUT, A, B)),
            1 => self.push(three(FGT | ty, OUT, B, A)),
            2 => self.push(three(FGE | ty, OUT, B, A)),
            _ => {
                self.push(three(FEQ | ty, OUT, A, A));
                self.push(three(FEQ | ty, WORK, B, B));
                self.push(three(VAND, OUT, OUT, WORK));
                self.push(two(NOT, OUT, OUT));
            }
        }
        if p & 4 != 0 {
            self.push(two(NOT, OUT, OUT));
        }
    }
    fn convert_integer(
        &mut self,
        e: Sse,
        w: Width,
        d: V,
        truncate: bool,
    ) -> Result<(), CompileError> {
        // Per-lane isolation is necessary: FPSR.IOC is cumulative across lanes.
        let packed = !e.scalar;
        let wide = !packed && w == W64;
        let ty = fp(e.bits);
        for i in 0..if packed { 4 } else { 1 } {
            self.push(0xd51b443f);
            self.push(dup(WORK, B, i, e.bits));
            if !truncate {
                self.push(two(0x1e274000 | ty, WORK, WORK));
            } // FRINTX
            self.push(
                0x1e380000 | ty | if wide { 1 << 31 } else { 0 } | (WORK.0 << 5) | ResultReg as u32,
            );
            self.push(0xd53b4430);
            self.push(extract(W32, Tmp, Tmp, 0, 1, false));
            let ok = self.skip_zero(Tmp);
            self.constant(
                if wide { W64 } else { W32 },
                ResultReg,
                if wide { 1 << 63 } else { 1 << 31 },
            );
            self.push(0xd51b4430); // invalid takes precedence over inexact
            self.resolve(ok)?;
            self.fp_status();
            if packed {
                self.push(0x4e001c00 | lane(32, i) | ((ResultReg as u32) << 5) | OUT.0);
            } else {
                self.push(mov(w, guest(e.reg)?, ResultReg));
            }
        }
        if packed {
            self.copy_v(d, OUT);
        }
        Ok(())
    }
    fn float_fast(&mut self, e: Sse, d: V, src: V) -> Result<(), CompileError> {
        use K::*;
        let bits = e.bits;
        let ty = fp(bits);
        if e.scalar {
            match e.kind {
                Add => self.push(three(0x1e202800 | ty, OUT, d, src)),
                Sub => self.push(three(0x1e203800 | ty, OUT, d, src)),
                Mul => self.push(three(0x1e200800 | ty, OUT, d, src)),
                Div => self.push(three(0x1e201800 | ty, OUT, d, src)),
                Sqrt => self.push(two(0x1e21c000 | ty, OUT, src)),
                Min => self.push(three(0x1e205800 | ty, OUT, d, src)),
                Max => self.push(three(0x1e204800 | ty, OUT, d, src)),
                Rcp => {
                    self.push(two(0x5ea1d800, OUT, src)); // frecpe s19, sSrc
                    self.push(three(0x5e20fc00, WORK, src, OUT)); // frecps s20, sSrc, s19
                    self.push(three(0x1e200800, OUT, OUT, WORK)); // fmul s19, s19, s20
                }
                Rsqrt => {
                    self.push(two(0x7ea1d800, OUT, src)); // frsqrte s19, sSrc
                    self.push(three(0x1e200800, WORK, OUT, OUT)); // fmul s20, s19, s19
                    self.push(three(0x5ea0fc00, WORK, src, WORK)); // frsqrts s20, sSrc, s20
                    self.push(three(0x1e200800, OUT, OUT, WORK)); // fmul s19, s19, s20
                }
                _ => return Err(CompileError::InvalidRegister),
            }
            self.push(ins(d, 0, OUT, 0, bits));
        } else {
            match e.kind {
                Add => self.push(three(0x4e20d400 | ty, d, d, src)),
                Sub => self.push(three(0x4ea0d400 | ty, d, d, src)),
                Mul => self.push(three(0x6e20dc00 | ty, d, d, src)),
                Div => self.push(three(0x6e20fc00 | ty, d, d, src)),
                Sqrt => self.push(two(0x6ea1f800 | ty, d, src)),
                Min => self.push(three(0x4ea0f400 | ty, d, d, src)),
                Max => self.push(three(0x4e20f400 | ty, d, d, src)),
                Rcp => {
                    self.push(two(0x4ea1d800, OUT, src)); // frecpe v19.4s, vSrc.4s
                    self.push(three(0x4e20fc00, WORK, src, OUT)); // frecps v20.4s, vSrc.4s, v19.4s
                    self.push(three(0x6e20dc00, d, OUT, WORK)); // fmul vD.4s, v19.4s, v20.4s
                }
                Rsqrt => {
                    self.push(two(0x6ea1d800, OUT, src)); // frsqrte v19.4s, vSrc.4s
                    self.push(three(0x6e20dc00, WORK, OUT, OUT)); // fmul v20.4s, v19.4s, v19.4s
                    self.push(three(0x4ea0fc00, WORK, src, WORK)); // frsqrts v20.4s, vSrc.4s, v20.4s
                    self.push(three(0x6e20dc00, d, OUT, WORK)); // fmul vD.4s, v19.4s, v20.4s
                }
                _ => return Err(CompileError::InvalidRegister),
            }
        }
        Ok(())
    }
    fn float(&mut self, e: Sse, w: Width, d: V, src: V) -> Result<(), CompileError> {
        use K::*;
        if self.opts.fast_fp
            && matches!(
                e.kind,
                Add | Sub | Mul | Div | Sqrt | Min | Max | Rcp | Rsqrt
            )
        {
            return self.float_fast(e, d, src);
        }
        let bits = e.bits;
        let ty = fp(bits);
        self.fp_begin();
        if e.kind == FromInt || e.kind == FromDq {
            if e.kind == FromDq {
                self.push(two(0x4e21d800, d, src));
            } else {
                let reg = if let Operand::Reg(id) = e.rm {
                    guest(id)?
                } else {
                    self.push(umov(Tmp, src, 0, w.bits()));
                    Tmp
                };
                self.push(
                    0x1e220000
                        | ty
                        | if w == W64 { 1 << 31 } else { 0 }
                        | ((reg as u32) << 5)
                        | OUT.0,
                );
                self.finish_v(d, OUT, true, bits);
            }
            self.fp_status();
            self.push(ctx_word(false, Count, MXCSR));
            return Ok(());
        }
        // Duplicate *only* the low lane of scalar inputs. Padding with zeros
        // would create three spurious 0/0 exceptions for DIVSS.
        if e.scalar {
            self.push(dup(B, src, 0, bits));
            self.push(dup(A, d, 0, bits));
        } else {
            self.copy_v(A, d);
            self.copy_v(B, src);
        }
        self.push(three(VXOR, DEN, DEN, DEN));
        self.prepare_input(B, NAN_B, bits)?;
        if let ToInt { truncate } | ToDq { truncate } = e.kind {
            self.convert_integer(e, w, d, truncate)?;
            self.push(ctx_word(false, Count, MXCSR));
            return Ok(());
        }
        if !matches!(e.kind, Sqrt | Rcp | Rsqrt | ChangePrecision) {
            self.prepare_input(A, NAN_A, bits)?;
            self.push(three(VOR, WORK, NAN_A, NAN_B));
            self.push(three(VBIC, DEN, DEN, WORK));
        }
        // #IA for sqrt(negative denormal) and #Z for denormal / ±0
        // take priority over #D within that lane, not across the whole Q.
        if matches!(e.kind, Sqrt | Rsqrt) {
            self.push(two(0x4ea0a800 | ty, WORK, B)); // CMLT #0 (sign)
            self.push(three(VBIC, DEN, DEN, WORK));
        } else if e.kind == Div {
            self.push(three(VBIC, WORK, B, SIGN));
            self.push(two(0x4ea09800 | ty, WORK, WORK)); // CMEQ #0
            self.push(three(VBIC, DEN, DEN, WORK));
        }
        self.status_if_any(DEN, 2)?;
        let mut dest_bits = bits;
        match e.kind {
            Comi { quiet } => self.comi(quiet, bits),
            Compare(p) => self.compare_lanes(p, bits),
            Min | Max => {
                let (l, r) = if e.kind == Min { (B, A) } else { (A, B) };
                self.push(three(FGT | ty, OUT, l, r));
                self.push(three(BSL, OUT, A, B));
            }
            ChangePrecision => {
                dest_bits = 96 - bits;
                self.push(two(
                    if bits == 32 { 0x1e22c000 } else { 0x1e624000 },
                    OUT,
                    B,
                ));
                self.ftz(dest_bits)?;
            }
            Rcp | Rsqrt => {
                if e.kind == Rcp {
                    self.push(0x4f03f600 | WORK.0); // fmov v20.4s, #1.0
                    self.push(three(0x6e20fc00, OUT, WORK, B)); // fdiv OUT, 1.0, B
                } else {
                    self.push(two(0x6ea1f800, WORK, B)); // fsqrt WORK, B
                    self.push(0x4f03f600 | A.0); // fmov v16.4s, #1.0
                    self.push(three(0x6e20fc00, OUT, A, WORK)); // fdiv OUT, 1.0, sqrt(B)
                }
                if !self.opts.native_nan {
                    self.fix_nan(bits, true);
                }
                self.ftz(bits)?;
            }
            _ => {
                let op = match e.kind {
                    Add => 0x4e20d400,
                    Sub => 0x4ea0d400,
                    Mul => 0x6e20dc00,
                    Div => 0x6e20fc00,
                    Sqrt => 0x6ea1f800,
                    _ => return Err(CompileError::InvalidRegister),
                };
                self.push(if e.kind == Sqrt {
                    two(op | ty, OUT, B)
                } else {
                    three(op | ty, OUT, A, B)
                });
                if !self.opts.native_nan {
                    self.fix_nan(bits, e.kind == Sqrt);
                }
                self.ftz(bits)?;
            }
        }
        if !matches!(e.kind, Comi { .. }) {
            self.finish_v(d, OUT, e.scalar, dest_bits);
        }
        self.fp_status();
        self.push(ctx_word(false, Count, MXCSR));
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{compile_snippet_x64_to_arm64, EmitOpts};

    fn compile_sse(bytes: &[u8]) -> Vec<u32> {
        let mut code = bytes.to_vec();
        code.push(0xc3);
        compile_snippet_x64_to_arm64(&code, EmitOpts::default())
            .expect("compile SSE2 snippet")
            .words
    }

    #[test]
    fn sse2_unpacks_lower_to_arm64_zip() {
        for (op, size, hi) in [
            (0x60u8, 0u32, 0u32),
            (0x61, 1, 0),
            (0x62, 2, 0),
            (0x6c, 3, 0),
            (0x68, 0, 1),
            (0x69, 1, 1),
            (0x6a, 2, 1),
            (0x6d, 3, 1),
        ] {
            let words = compile_sse(&[0x66, 0x0f, op, 0xc1]);
            let expected = three(0x4e003800 | (size << 22) | (hi << 14), V(0), V(0), V(1));
            assert!(words.contains(&expected), "op={op:#x} words={words:x?}");
        }
        // UNPCKLPD / UNPCKHPD (66 0F 14 / 15)
        assert!(compile_sse(&[0x66, 0x0f, 0x14, 0xc2]).contains(&three(
            0x4ec03800,
            V(0),
            V(0),
            V(2)
        )));
        assert!(compile_sse(&[0x66, 0x0f, 0x15, 0xc2]).contains(&three(
            0x4ec07800,
            V(0),
            V(0),
            V(2)
        )));
    }

    #[test]
    fn sse2_byte_and_element_shifts_lower_to_arm64() {
        // PSRLDQ xmm8, 8 -> zero WORK, EXT v8.16b, v8.16b, v20.16b, #8
        let r8 = compile_sse(&[0x66, 0x41, 0x0f, 0x73, 0xd8, 8]);
        assert!(r8.contains(&three(VXOR, WORK, WORK, WORK)));
        assert!(r8.contains(&three(0x6e000000 | (8 << 11), V(8), V(8), WORK)));
        // PSLLDQ xmm1, 3 -> zero WORK, EXT v1.16b, v20.16b, v1.16b, #13
        let l3 = compile_sse(&[0x66, 0x0f, 0x73, 0xf9, 3]);
        assert!(l3.contains(&three(0x6e000000 | (13 << 11), V(1), WORK, V(1))));
        // PSLLDQ xmm1, 16 -> zero v1 directly
        assert!(compile_sse(&[0x66, 0x0f, 0x73, 0xf9, 16]).contains(&three(
            VXOR,
            V(1),
            V(1),
            V(1)
        )));
        // PSRLW / PSRAW / PSLLW (66 0F 71 /2, /4, /6)
        assert!(compile_sse(&[0x66, 0x0f, 0x71, 0xd0, 5]).contains(&two(
            0x6f000400 | ((32 - 5) << 16),
            V(0),
            V(0)
        )));
        assert!(compile_sse(&[0x66, 0x0f, 0x71, 0xe0, 20]).contains(&two(
            0x4f000400 | (16 << 16),
            V(0),
            V(0)
        )));
        assert!(compile_sse(&[0x66, 0x0f, 0x71, 0xf0, 5]).contains(&two(
            0x4f005400 | ((16 + 5) << 16),
            V(0),
            V(0)
        )));
        assert!(compile_sse(&[0x66, 0x0f, 0x71, 0xf0, 16]).contains(&three(
            VXOR,
            V(0),
            V(0),
            V(0)
        )));
    }
}
