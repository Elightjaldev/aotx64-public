//! AVX register pairs: low halves have their normal ABI homes; upper halves
//! are always coherent in the v1 spill bank, including at a precise fault.
use crate::{
    arm64_enc::{ArmReg::*, *},
    lower::Emitter,
    CompileError, TsoMode,
};
use abi_defs::ThreadContext;
use core::mem::offset_of;
use guest_ir::{
    vex::{Kind::*, Vex},
    Node, Operand,
    TrapKind::*,
    Width::*,
};

const HI: usize = offset_of!(ThreadContext, spill_ymm_hi);
const _: () = assert!(HI == 0x240 && size_of::<ThreadContext>() == 0x340);
const XCR0: u64 = 7;
type Result<T = ()> = std::result::Result<T, CompileError>;

impl Emitter {
    pub(super) fn cpuid(&mut self) -> Result {
        let mut done = Vec::new();
        for (leaf, sub, values) in [
            (0, None, [13u32, 0x6c65746e, 0x49656e69, 0x756e6547]),
            (1, None, [0x806e9, 0x9c981201, 0x078bfbff, 0x10800]),
            (7, Some(0), [0, 0, 0, 0x128]),
            (13, Some(0), [7, 832, 0, 832]),
            (13, Some(2), [256, 0, 0, 576]),
            (0x80000000, None, [0x80000001, 0, 0, 0]),
            (0x80000001, None, [0, 0x121, 0x20100800, 0]),
        ] {
            self.constant(W32, Tmp, leaf);
            self.push(rr(EOR, W32, Tmp, Tmp, Rax));
            if let Some(sub) = sub {
                self.constant(W32, Aux, sub);
                self.push(rr(EOR, W32, Aux, Aux, Rcx));
                self.push(rr(ORR, W32, Tmp, Tmp, Aux));
            }
            let skip = self.pos();
            self.push(cb(Tmp, true));
            for (r, value) in [Rax, Rcx, Rdx, Rbx].into_iter().zip(values) {
                self.constant(W32, r, value.into());
            }
            done.push(self.pos());
            self.push(0x14000000);
            self.resolve(skip)?;
        }
        for r in [Rax, Rcx, Rdx, Rbx] {
            self.push(mov(W32, r, Zr));
        }
        for at in done {
            self.resolve(at)?;
        }
        Ok(())
    }
    pub(super) fn xgetbv(&mut self, n: &Node) {
        self.push(cb(Rcx, false) | (2 << 5));
        self.trap(n, BadTarget); // dynamic ECX is not a supported XCR selector
        self.constant(W32, Rax, XCR0);
        self.push(mov(W32, Rdx, Zr));
    }
    fn bmi(&mut self, n: &Node, x: Vex) -> Result {
        let w = n.inst.width;
        let bits = w.bits();
        let v = guest(x.v)?;
        let mut dst = guest(x.reg)?;
        self.read_op(n, x.rm, Rhs, bits, Load)?;
        self.push(mov(w, Lhs, v));
        let out = ResultReg;
        if x.undefined().is_some() {
            self.push(mov(W32, Count, Zr));
        }
        match x.kind {
            Andn => self.push(rr(AND | 0x200000, w, out, Rhs, Lhs)),
            Bls => {
                dst = v;
                self.push(rr(SUBS, w, Zr, Rhs, Zr));
                self.push(cset(Count, u8::from(x.reg == 3)));
                if x.reg == 3 {
                    self.push(rr(SUB, w, Tmp, Zr, Rhs));
                } else {
                    self.constant(w, Tmp, 1);
                    self.push(rr(SUB, w, Tmp, Rhs, Tmp));
                }
                self.push(rr(if x.reg == 2 { EOR } else { AND }, w, out, Rhs, Tmp));
            }
            Tzcnt => {
                self.push(rr(SUBS, w, Zr, Rhs, Zr));
                self.push(cset(Count, 0));
                let base = if x.w { 0xdac00000 } else { 0x5ac00000 };
                self.push(base | ((Rhs as u32) << 5) | out as u32);
                self.push(base | 0x1000 | ((out as u32) << 5) | out as u32);
            }
            Bextr | Bzhi => {
                self.push(extract(W32, Tmp, Lhs, 0, 8, false));
                self.constant(W32, Aux, bits.into());
                self.push(rr(SUBS, W32, Zr, Tmp, Aux));
                if x.kind == Bextr {
                    self.push(rr(LSRV, w, Rhs, Rhs, Tmp));
                    self.push(rr(0x1a800000 | (3 << 12), w, Rhs, Rhs, Zr)); // csel lo
                    self.push(extract(W32, Tmp, Lhs, 8, 8, false));
                    self.push(rr(SUBS, W32, Zr, Tmp, Aux));
                } else {
                    self.push(cset(Count, 2));
                }
                self.constant(w, Aux, u64::MAX);
                self.push(rr(LSLV, w, Aux, Aux, Tmp));
                self.push(rr(0x1a800000 | (3 << 12), w, Aux, Aux, Zr));
                self.push(rr(AND | 0x200000, w, out, Rhs, Aux));
            }
            Mulx => {
                self.push(rr(
                    if x.w { 0x9b007c00 } else { 0x9ba07c00 },
                    W64,
                    Tmp,
                    Rdx,
                    Rhs,
                ));
                if x.w {
                    self.push(rr(0x9bc07c00, W64, out, Rdx, Rhs));
                } else {
                    self.push(extract(W64, out, Tmp, 32, 32, false));
                }
                self.push(mov(w, v, Tmp));
            }
            Rorx | Sarx | Shlx | Shrx => {
                let op = match x.kind {
                    Rorx => {
                        self.constant(w, Lhs, x.imm.into());
                        0x1ac02c00
                    }
                    Sarx => ASRV,
                    Shlx => LSLV,
                    _ => LSRV,
                };
                self.push(rr(op, w, out, Rhs, Lhs));
            }
            Pext | Pdep => {
                self.push(mov(w, out, Zr));
                self.constant(w, Count, 1);
                let top = self.pos();
                self.push(cb64(Rhs, false));
                self.push(rr(SUB, w, Tmp, Zr, Rhs));
                self.push(rr(AND, w, Tmp, Rhs, Tmp));
                let (test, set) = if x.kind == Pdep {
                    (Count, Tmp)
                } else {
                    (Tmp, Count)
                };
                self.push(rr(AND, w, Aux, Lhs, test));
                self.push(cb64(Aux, false) | (2 << 5));
                self.push(rr(ORR, w, out, out, set));
                self.push(rr(EOR, w, Rhs, Rhs, Tmp));
                self.push(rr(ADD, w, Count, Count, Count));
                let back = self.pos();
                self.push(0x14000000);
                patch(&mut self.code.words, back, top)?;
                self.resolve(top)?;
            }
            _ => unreachable!(),
        }
        if let Some(undef) = x.undefined() {
            self.constant(W32, Tmp, guest_ir::flags::ALL.into());
            self.push(rr(AND | 0x200000, W32, Flags, Flags, Tmp));
            self.push(rr(ORR, W32, Flags, Flags, Count));
            self.push(rr(SUBS, w, Zr, out, Zr));
            self.push(cset(Tmp, 0));
            self.push(insert(Flags, Tmp, 6, 1));
            if x.kind != Bextr {
                self.push(cset(Tmp, 4));
                self.push(insert(Flags, Tmp, 7, 1));
            }
            self.constant(W32, Undefined, undef.into());
        }
        self.push(mov(w, dst, out));
        Ok(())
    }
}

// v16:v17 = vvvv, v19:v20 = r/m, v21:v22 = old destination, v23:v24 = result.
const A: u32 = 16;
const B: u32 = 19;
const D: u32 = 21;
const O: u32 = 23;
fn vec3(op: u32, d: u32, a: u32, b: u32) -> u32 {
    op | d | (a << 5) | (b << 16)
}
fn lane(u: u32, i: u32) -> u32 {
    (u * (2 * i + 1)) << 16
}
fn ins(d: u32, i: u32, s: u32, j: u32, u: u32) -> u32 {
    0x6e000400 | d | (s << 5) | lane(u, i) | ((j * u) << 11)
}
fn dup(d: u32, s: u32, j: u32, u: u32) -> u32 {
    0x4e000400 | d | (s << 5) | lane(u, j)
}
fn umov(d: ArmReg, s: u32, j: u32, u: u32) -> u32 {
    (if u == 8 { 0x4e003c00 } else { 0x0e003c00 }) | d as u32 | (s << 5) | lane(u, j)
}
fn put(d: u32, i: u32, s: ArmReg, u: u32) -> u32 {
    0x4e001c00 | d | ((s as u32) << 5) | lane(u, i)
}
fn hi(load: bool, q: u32, guest: u8) -> u32 {
    (if load { 0x3dc00000 } else { 0x3d800000 })
        | q
        | (28 << 5)
        | (((HI as u32 / 16) + u32::from(guest)) << 10)
}
fn access(store: bool, size: u8, q: u32) -> u32 {
    let op = match size {
        1 => 0x3d000000,
        2 => 0x7d000000,
        4 => 0xbd000000,
        8 => 0xfd000000,
        16 => 0x3d800000,
        32 => 0xad000000 | ((q + 1) << 10),
        _ => unreachable!(),
    };
    op | (u32::from(!store) << 22) | (24 << 5) | q
}
impl Emitter {
    fn copy_q(&mut self, d: u32, s: u32) {
        self.push(vec3(0x4ea01c00, d, s, s));
    }
    fn zero_q(&mut self, q: u32) {
        self.push(vec3(0x6e201c00, q, q, q));
    }
    fn pair(&mut self, temp: u32, reg: u8) {
        self.copy_q(temp, reg.into());
        self.push(hi(true, temp + 1, reg));
    }
    fn commit(&mut self, r: u8, len: u8) {
        self.copy_q(r.into(), O);
        if len == 16 {
            self.zero_q(O + 1);
        }
        self.push(hi(false, O + 1, r));
    }
    fn lanes_constant(&mut self, q: u32, u: u32, value: u64) {
        self.constant(W64, Tmp, value);
        self.push(0x4e000e00 | q | (u << 16));
    }
    pub(super) fn vex(&mut self, n: &Node, x: Vex) -> Result {
        if x.has('b') {
            return self.bmi(n, x);
        }
        if x.kind == Zero {
            self.zero_q(O);
            for r in 0..16 {
                if x.len == 32 {
                    self.zero_q(r.into());
                }
                self.push(hi(false, O, r));
            }
            return Ok(());
        }
        let store = x.has('s');
        let mem = matches!(x.rm, Operand::Mem(_));
        let mut dst = if x.has('n') { x.v } else { x.reg };
        self.pair(A, x.v);
        self.pair(D, x.reg);
        match x.rm {
            Operand::Reg(r) => {
                if store {
                    dst = r;
                }
                if x.has('h') {
                    self.push(
                        (if x.w { 0x9e670000 } else { 0x1e270000 }) | (u32::from(r) << 5) | B,
                    );
                } else {
                    self.pair(B, r);
                }
            }
            Operand::Mem(a) => {
                self.address(n, a, false)?;
                if store {
                    self.store_pages(n, x)?;
                }
                if matches!(x.kind, MaskMov | Gather) {
                    return self.masked(n, x, a.scale);
                }
                if x.has('a') {
                    self.push(extract(
                        W64,
                        Tmp,
                        AddressReg,
                        0,
                        x.len.trailing_zeros() as u8,
                        false,
                    ));
                    self.push(cb(Tmp, false) | (2 << 5));
                    self.trap(n, AlignFault);
                }
                if !store {
                    self.site(n, Load, access(false, x.mem_size(), B));
                    if self.opts.tso_mode != TsoMode::Off {
                        self.push(DMB_ISHLD);
                    }
                }
            }
            _ => return Err(CompileError::InvalidRegister),
        }
        let u = u32::from(x.unit);
        let imm = u32::from(x.imm);
        match x.kind {
            Move | Gmov | Qmov => {
                let src = if store { D } else { B };
                if x.kind == Gmov && store && !mem {
                    self.push(umov(guest(dst)?, D, 0, u));
                    return Ok(());
                }
                if u < 16 {
                    if x.has('c') && !mem {
                        self.copy_q(O, A);
                    } else {
                        self.zero_q(O);
                    }
                    self.push(ins(O, 0, src, 0, u));
                } else {
                    self.copy_q(O, src);
                    if x.len == 32 {
                        self.copy_q(O + 1, src + 1);
                    }
                }
            }
            Half => {
                self.copy_q(O, A);
                if store {
                    self.push(ins(O, 0, D, u32::from(x.opcode == 0x117), 8));
                } else {
                    self.push(ins(
                        O,
                        u32::from(x.opcode == 0x116),
                        B,
                        u32::from(!mem && x.opcode == 0x112),
                        8,
                    ));
                }
            }
            Mask => {
                self.push(mov(W32, Tmp, Zr));
                for i in 0..u32::from(x.len) / u {
                    self.push(umov(Aux, B + i * u / 16, i % (16 / u), u));
                    self.push(extract(W64, Aux, Aux, (u * 8 - 1) as u8, 1, false));
                    self.push(insert(Tmp, Aux, i as u8, 1));
                }
                self.push(mov(W32, guest(dst)?, Tmp));
                return Ok(());
            }
            Insert => {
                self.copy_q(O + (imm & 1), B);
                self.copy_q(O + 1 - (imm & 1), A + 1 - (imm & 1));
            }
            Extract => self.copy_q(O, D + (imm & 1)),
            Perm2 => {
                for h in 0..2 {
                    let sel = imm >> (4 * h);
                    if sel & 8 != 0 {
                        self.zero_q(O + h);
                    } else {
                        self.copy_q(O + h, [A, A + 1, B, B + 1][(sel & 3) as usize]);
                    }
                }
            }
            FromInt | ToInt | Fconv | DqFp | FpDq => {
                self.vconvert(x)?;
                if x.kind == ToInt {
                    return Ok(());
                }
            }
            _ => {
                if x.kind == BlendV {
                    self.pair(29, x.imm >> 4);
                }
                for h in 0..u32::from(x.len / 16) {
                    self.neon_half(x, h);
                }
                if x.has('c') {
                    let keep = if x.kind == Fma { D } else { A };
                    self.push(ins(keep, 0, O, 0, u));
                    self.copy_q(O, keep);
                }
            }
        }
        if store && mem {
            if self.opts.tso_mode != TsoMode::Off {
                self.push(DMB_ISH);
            }
            self.site(n, Store, access(true, x.mem_size(), O));
        } else {
            self.commit(dst, x.result_len());
        }
        Ok(())
    }
    // INV-3/7: multiple stores must not partially commit before a later
    // protection fault. The fast path covers a single guest 4K page. Only
    // when the span straddles a boundary, calculate the pages actually used
    // by enabled lanes (entirely in scratch, without probing guest memory).
    fn store_pages(&mut self, n: &Node, x: Vex) -> Result {
        let last = u32::from(x.mem_size() - 1);
        let address =
            |d: ArmReg, off: u32| 0x91000000 | (off << 10) | ((AddressReg as u32) << 5) | d as u32;
        self.push(address(Tmp, last));
        self.push(rr(EOR, W64, Tmp, Tmp, AddressReg));
        self.push(extract(W64, Tmp, Tmp, 12, 52, false));
        let same = self.pos();
        self.push(cb64(Tmp, false));
        if x.kind == MaskMov {
            // Bits in OR but not AND vary across the set of byte addresses.
            // Empty mask: OR=0, hence no retry, even for an invalid base.
            self.constant(W64, Lhs, 0);
            self.constant(W64, Rhs, u64::MAX);
            let u = u32::from(x.unit);
            for i in 0..u32::from(x.len) / u {
                self.push(umov(Tmp, A + i * u / 16, i % (16 / u), u));
                self.push(extract(W64, Tmp, Tmp, (8 * u - 1) as u8, 1, false));
                let skip = self.pos();
                self.push(cb(Tmp, false));
                for off in [i * u, (i + 1) * u - 1] {
                    self.push(address(Tmp, off));
                    self.push(rr(ORR, W64, Lhs, Lhs, Tmp));
                    self.push(rr(AND, W64, Rhs, Rhs, Tmp));
                }
                self.resolve(skip)?;
            }
            self.push(rr(AND | 0x200000, W64, Tmp, Lhs, Rhs));
            self.push(extract(W64, Tmp, Tmp, 12, 52, false));
            self.push(cb64(Tmp, false) | (2 << 5));
        }
        self.trap(n, BadTarget);
        self.resolve(same)
    }
    fn masked(&mut self, n: &Node, x: Vex, scale: u8) -> Result {
        let u = u32::from(x.unit);
        let iu = 4 << (x.opcode & 1);
        let count = u32::from(x.len) / if x.index.is_some() { u.max(iu) } else { u };
        if let Some(idx) = x.index {
            self.pair(B, idx);
        }
        self.zero_q(O);
        self.zero_q(O + 1);
        for i in 0..count {
            let (h, j) = (i * u / 16, i % (16 / u));
            if x.index.is_some() {
                self.push(ins(O + h, j, D + h, j, u));
            }
            self.push(umov(Tmp, A + h, j, u));
            self.push(extract(W64, Tmp, Tmp, (8 * u - 1) as u8, 1, false));
            let skip = self.pos();
            self.push(cb(Tmp, false));
            if x.index.is_some() {
                self.push(umov(Tmp, B + i * iu / 16, i % (16 / iu), iu));
                if iu == 4 {
                    self.push(extract(W64, Tmp, Tmp, 0, 32, true));
                }
            } else {
                self.constant(W64, Tmp, (i * u).into());
            }
            self.push(
                rr(ADD, W64, Lhs, AddressReg, Tmp)
                    | (if x.index.is_some() {
                        u32::from(scale) << 10
                    } else {
                        0
                    }),
            );
            let rw =
                (if u == 4 { 0xb9000000 } else { 0xf9000000 }) | ((Lhs as u32) << 5) | Aux as u32;
            if x.has('s') {
                self.push(umov(Aux, D + h, j, u));
                if self.opts.tso_mode != TsoMode::Off {
                    self.push(DMB_ISH);
                }
                self.site(n, Store, rw);
            } else {
                self.site(n, Load, rw | 0x400000);
                if self.opts.tso_mode != TsoMode::Off {
                    self.push(DMB_ISHLD);
                }
                self.push(put(O + h, j, Aux, u));
            }
            self.resolve(skip)?;
        }
        if !x.has('s') {
            self.commit(x.reg, x.result_len());
        }
        if x.index.is_some() {
            self.zero_q(O);
            self.commit(x.v, 16);
        }
        Ok(())
    }
    fn vconvert(&mut self, x: Vex) -> Result {
        let u = u32::from(x.unit);
        let scalar = x.has('c');
        let count = if scalar {
            1
        } else {
            u32::from(x.len) / if x.kind == Fconv { 8 } else { u }
        };
        let src = match x.kind {
            DqFp => 4,
            FromInt if x.w => 8,
            FromInt => 4,
            _ => u,
        };
        let dst = match x.kind {
            FpDq => 4,
            Fconv => 12 - u,
            _ => u,
        };
        let fp = if u == 8 { 1 << 22 } else { 0 };
        if scalar {
            self.copy_q(O, A);
        } else {
            self.zero_q(O);
            self.zero_q(O + 1);
        }
        for i in 0..count {
            let (b, j) = (B + i * src / 16, i % (16 / src));
            let (d, k) = (O + i * dst / 16, i % (16 / dst));
            if matches!(x.kind, FromInt | DqFp) {
                self.push(umov(Tmp, b, j, src));
                self.push(0x1e220219 | fp | (u32::from(src == 8) << 31)); // scvtf v25, x16
            } else {
                self.push(dup(25, b, j, u));
                if x.kind == Fconv {
                    self.push(if u == 4 { 0x1e22c339 } else { 0x1e624339 });
                } else {
                    let wide = x.kind == ToInt && x.w;
                    let trunc = if x.kind == ToInt {
                        x.opcode == 0x12c
                    } else {
                        if u == 4 {
                            x.pp == 2
                        } else {
                            x.pp == 1
                        }
                    };
                    // x86 returns integer indefinite on NaN or overflow; negative
                    // overflow already saturates to MIN on ARM. Round before testing.
                    self.push((if trunc { 0x1e25c000 } else { 0x1e244000 }) | fp | (25 << 5) | 25);
                    self.push(0x1e200330 | fp | (u32::from(wide) << 31)); // fcvtns
                    let limit = if wide { 0x8000000000000000 } else { 0x80000000 };
                    let threshold = if u == 4 {
                        u64::from((limit as f32).to_bits())
                    } else {
                        (limit as f64).to_bits()
                    };
                    self.constant(W64, Aux, threshold);
                    self.push(0x9e67023a); // fmov d26,x17
                    self.push(0x1e3a2320 | fp); // fcmp v25, v26
                    self.constant(W64, Aux, limit);
                    self.push(rr(0x1a804000, W64, Tmp, Tmp, Aux)); // csel mi (ordered less)
                    if x.kind == ToInt {
                        self.push(mov(W64, guest(x.reg)?, Tmp));
                    } else {
                        self.push(put(d, k, Tmp, 4));
                    }
                    continue;
                }
            }
            self.push(ins(d, k, 25, 0, dst));
        }
        Ok(())
    }
    fn neon_half(&mut self, x: Vex, h: u32) {
        let (a, b, d, o) = (A + h, B + h, D + h, O + h);
        let u = u32::from(x.unit);
        let size = u.trailing_zeros() << 22;
        let fp = if u == 8 { 1 << 22 } else { 0 };
        let imm = u32::from(x.imm);
        let lanes = 16 / u;
        if x.neon != 0 {
            self.push(match x.kind {
                Sqrt => vec3(x.neon, o, b, 0),
                AndnV => vec3(x.neon, o, b, a),
                _ => vec3(x.neon, o, a, b),
            });
            return;
        }
        match x.kind {
            Fma => {
                let (m, n, c) = match (x.opcode >> 4) & 15 {
                    9 => (d, b, a),
                    10 => (a, d, b),
                    _ => (a, b, d),
                };
                let variant = x.opcode & 15;
                self.copy_q(o, c);
                if variant < 8 {
                    self.push(vec3(0x6ea0f800 | fp, 25, c, 0));
                    for i in (u32::from(variant & 1)..lanes).step_by(2) {
                        self.push(ins(o, i, 25, i, u));
                    }
                } else if variant & 2 != 0 {
                    self.push(vec3(0x6ea0f800 | fp, o, c, 0));
                }
                let fused = match (x.has('c'), variant >= 12) {
                    (true, false) => 0x5f801000, // fmla s/d, s/d, v.s/d[0]
                    (true, true) => 0x5f805000,
                    (false, false) => 0x4e20cc00,
                    (false, true) => 0x4ea0cc00,
                };
                self.push(vec3(fused | fp, o, m, n));
            }
            Min | Max => {
                if self.opts.fast_fp {
                    self.push(vec3(
                        (if x.kind == Min {
                            0x4ea0f400
                        } else {
                            0x4e20f400
                        }) | fp,
                        o,
                        a,
                        b,
                    ));
                } else {
                    let (l, r) = if x.kind == Min { (b, a) } else { (a, b) };
                    self.push(vec3(0x6ea0e400 | fp, o, l, r));
                    self.push(vec3(0x6e601c00, o, a, b));
                }
            }
            Rcp => {
                if self.opts.fast_fp {
                    self.push(vec3(0x4ea1d800, o, b, 0)); // frecpe o.4s, b.4s
                    self.push(vec3(0x4e20fc00, 25, b, o)); // frecps v25.4s, b.4s, o.4s
                    self.push(vec3(0x6e20dc00, o, o, 25)); // fmul o.4s, o.4s, v25.4s
                } else {
                    self.push(0x4f03f619); // fmov v25.4s, #1.0
                    self.push(vec3(0x6e20fc00, o, 25, b)); // fdiv o.4s, v25.4s, b.4s
                }
            }
            Rsqrt => {
                if self.opts.fast_fp {
                    self.push(vec3(0x6ea1d800, o, b, 0)); // frsqrte o.4s, b.4s
                    self.push(vec3(0x6e20dc00, 25, o, o)); // fmul v25.4s, o.4s, o.4s
                    self.push(vec3(0x4ea0fc00, 25, b, 25)); // frsqrts v25.4s, b.4s, v25.4s
                    self.push(vec3(0x6e20dc00, o, o, 25)); // fmul o.4s, o.4s, v25.4s
                } else {
                    self.push(vec3(0x6ea1f800, 26, b, 0)); // fsqrt v26.4s, b.4s
                    self.push(0x4f03f619); // fmov v25.4s, #1.0
                    self.push(vec3(0x6e20fc00, o, 25, 26)); // fdiv o.4s, v25.4s, v26.4s
                }
            }
            Cmp => {
                // Form unordered from the two self comparisons. The high bit of
                // imm[3:0] selects alternate predicates, not a blanket inversion.
                let p = imm & 15;
                match p & 7 {
                    0 | 4 => self.push(vec3(0x4e20e400 | fp, o, a, b)),
                    1 | 5 => self.push(vec3(0x6ea0e400 | fp, o, b, a)),
                    2 | 6 => self.push(vec3(0x6e20e400 | fp, o, b, a)),
                    _ => self.zero_q(o),
                }
                if p >= 8 || p & 3 == 3 {
                    self.push(vec3(0x4e20e400 | fp, 25, a, a));
                    self.push(vec3(0x4e20e400 | fp, 26, b, b));
                    self.push(vec3(0x4e201c00, 25, 25, 26));
                    if p & 3 != 3 || p == 3 || p == 7 {
                        self.push(vec3(0x4ee01c00, o, o, 25));
                    } // orn
                }
                if p & 4 != 0 {
                    self.push(vec3(0x6e205800, o, o, 0));
                }
            }
            Hadd | Hsub => {
                self.push(vec3(0x4e001800 | size, 25, a, b));
                self.push(vec3(0x4e005800 | size, 26, a, b));
                self.push(vec3(
                    (if x.kind == Hadd {
                        0x4e20d400
                    } else {
                        0x4ea0d400
                    }) | fp,
                    o,
                    25,
                    26,
                ));
            }
            Broadcast => {
                if u == 16 {
                    self.copy_q(o, B);
                } else {
                    self.push(dup(o, B, 0, u));
                }
            }
            Dup => {
                for i in 0..lanes {
                    self.push(ins(o, i, b, (i & !1) + u32::from(x.opcode == 0x116), u));
                }
            }
            Umul | Smul => {
                for (tmp, s) in [(25, a), (26, b)] {
                    self.push(vec3(0x4e801800, tmp, s, s));
                }
                self.push(vec3(
                    if x.kind == Umul {
                        0x2ea0c000
                    } else {
                        0x0ea0c000
                    },
                    o,
                    25,
                    26,
                ));
            }
            PackS | PackU => {
                let op = (if x.kind == PackS {
                    0x0e214800
                } else {
                    0x2e212800
                }) | size;
                self.push(vec3(op, o, a, 0));
                self.push(vec3(op | 0x40000000, o, b, 0));
            }
            Sx | Zx => {
                let iu = u32::from(x.source_unit());
                for i in 0..lanes {
                    self.push(umov(Tmp, B, h * lanes + i, iu));
                    if x.kind == Sx {
                        self.push(extract(W64, Tmp, Tmp, 0, 8 * iu as u8, true));
                    }
                    self.push(put(o, i, Tmp, u));
                }
            }
            ShiftImm if matches!(x.reg, 3 | 7) => {
                self.zero_q(o);
                for i in 0..16u32.saturating_sub(imm) {
                    let (l, r) = if x.reg == 3 {
                        (i, i + imm)
                    } else {
                        (i + imm, i)
                    };
                    self.push(ins(o, l, b, r, 1));
                }
            }
            Sll | Srl | Sra | Sllv | Srlv | Srav | ShiftImm => {
                let left = matches!(x.kind, Sll | Sllv) || x.kind == ShiftImm && x.reg == 6;
                let signed = matches!(x.kind, Sra | Srav) || x.kind == ShiftImm && x.reg == 4;
                let src = if x.kind == ShiftImm { b } else { a };
                self.lanes_constant(25, u, (u * 8).into());
                if matches!(x.kind, Sllv | Srlv | Srav) {
                    self.push(vec3(0x6e203400 | size, 26, b, 25)); // cmhi
                    self.push(vec3(0x6e601c00, 26, 25, b));
                } else {
                    if x.kind == ShiftImm {
                        self.constant(W64, Tmp, imm.into());
                    } else {
                        self.push(umov(Tmp, B, 0, 8));
                    }
                    self.constant(W64, Aux, (u * 8).into());
                    self.push(rr(SUBS, W64, Zr, Tmp, Aux));
                    self.push(rr(0x1a803000, W64, Tmp, Tmp, Aux));
                    self.push(0x4e000e1a | (u << 16));
                }
                if !left {
                    self.push(vec3(0x6e20b800 | size, 26, 26, 0));
                }
                self.push(vec3(
                    (if signed { 0x4e204400 } else { 0x6e204400 }) | size,
                    o,
                    src,
                    26,
                ));
            }
            ShufB => {
                self.lanes_constant(25, 1, 0x8f);
                self.push(vec3(0x4e201c00, 25, 25, b));
                self.push(vec3(0x4e000000, o, a, 25));
            }
            BlendV => {
                self.push(vec3(0x4e20a800 | size, o, 29 + h, 0)); // cmlt zero
                self.push(vec3(0x6e601c00, o, b, a));
            }
            PermD | Permil if x.has('v') => {
                let cross = x.kind == PermD;
                let (table, idx) = if cross { (B, a) } else { (a, b) };
                for i in 0..lanes {
                    self.push(umov(Tmp, idx, i, u));
                    self.push(extract(
                        W32,
                        Tmp,
                        Tmp,
                        u8::from(u == 8),
                        if cross {
                            3
                        } else if u == 4 {
                            2
                        } else {
                            1
                        },
                        false,
                    ));
                    self.constant(
                        W64,
                        Aux,
                        if u == 4 {
                            0x04040404
                        } else {
                            0x0808080808080808
                        },
                    );
                    self.push(rr(0x9b007c00, W64, Tmp, Tmp, Aux));
                    self.constant(W64, Aux, 0x0706050403020100);
                    self.push(rr(ADD, W64, Tmp, Tmp, Aux));
                    self.push(put(25, i, Tmp, u));
                }
                self.push(vec3(
                    if cross { 0x4e002000 } else { 0x4e000000 },
                    o,
                    table,
                    25,
                ));
            }
            ShufI | Align | Blend | Shuf | Permil | PermQ => {
                self.zero_q(o);
                for i in 0..lanes {
                    let j = h * lanes + i;
                    let sel = if u == 4 {
                        (imm >> (2 * i)) & 3
                    } else {
                        (imm >> j) & 1
                    };
                    let (s, k) = match x.kind {
                        ShufI if x.pp == 1 || (x.pp == 2) == (i >= 4) => {
                            (b, (i & 4) + ((imm >> (2 * (i & 3))) & 3))
                        }
                        ShufI => (b, i),
                        Align if i + imm >= 32 => continue,
                        Align => (if i + imm < 16 { b } else { a }, (i + imm) & 15),
                        Blend => (if imm >> (j & 7) & 1 != 0 { b } else { a }, i),
                        PermQ => {
                            let q = imm >> (2 * j) & 3;
                            (B + q / 2, q & 1)
                        }
                        _ => (
                            if x.kind == Shuf && i < lanes / 2 {
                                a
                            } else {
                                b
                            },
                            sel,
                        ),
                    };
                    self.push(ins(o, i, s, k, u));
                }
            }
            _ => unreachable!("non-vector form"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{compile_snippet_x64_to_arm64, CompiledSnippet, EmitOpts};
    fn compile(ins: &[u8]) -> CompiledSnippet {
        let mut bytes = ins.to_vec();
        bytes.push(195);
        let once = compile_snippet_x64_to_arm64(&bytes, EmitOpts::default()).unwrap();
        let twice = compile_snippet_x64_to_arm64(&bytes, EmitOpts::default()).unwrap();
        assert_eq!(once, twice);
        once
    }
    #[test]
    fn fma_all_orders_fused_exactly_once_per_live_half() {
        for family in [9, 10, 11] {
            for variant in 6..16 {
                for w in 0..=1 {
                    let scalar = variant >= 9 && variant & 1 != 0;
                    for l in 0..=u8::from(!scalar) {
                        let code = compile(&[
                            196,
                            0xe2,
                            (w << 7) | (l << 2) | 0x71,
                            (family << 4) | variant,
                            0xc2,
                        ]);
                        let (mul, by) = match family {
                            9 => (D, B),
                            10 => (A, D),
                            _ => (A, B),
                        };
                        let op = match (scalar, variant >= 12) {
                            (true, false) => 0x5f801000,
                            (true, true) => 0x5f805000,
                            (false, false) => 0x4e20cc00,
                            (false, true) => 0x4ea0cc00,
                        } | (u32::from(w) << 22);
                        for h in 0..=u32::from(l) {
                            let fused = vec3(op, O + h, mul + h, by + h);
                            assert_eq!(code.words.iter().filter(|&&word| word == fused).count(), 1);
                        }
                    }
                }
            }
        }
    }
    #[test]
    fn vex128_zeros_one_bank_slot_legacy_sse_never_stores_it() {
        let legacy = compile(&[15, 16, 0xc1]);
        let short = compile(&[197, 248, 16, 0xc1]);
        let long = compile(&[197, 252, 16, 0xc1]);
        let clear = vec3(0x6e201c00, O + 1, O + 1, O + 1);
        assert!(short
            .words
            .windows(2)
            .any(|p| p == [clear, hi(false, O + 1, 0)]));
        assert!(!long.words.contains(&clear));
        assert!(!legacy.words.iter().any(|w| w & !31 == hi(false, 0, 0)));
        for ctl in [0xf8, 0xfc] {
            let code = compile(&[0xc5, ctl, 119]);
            for i in 0..16 {
                assert!(code.words.contains(&hi(false, O, i)));
            }
        }
    }
    #[test]
    fn gather_lane_sites_precede_both_commits() {
        for (opcode, ctl, sites) in [
            (0x90, 0x75, 8),
            (0x91, 0x75, 4),
            (0x92, 0xf5, 4),
            (0x93, 0xf1, 2),
        ] {
            let code = compile(&[196, 0xe2, ctl, opcode, 4, 0x20]);
            let loads: Vec<_> = code.trap_sites.iter().filter(|s| s.kind == Load).collect();
            assert_eq!(loads.len(), sites);
            let last = loads.last().unwrap().arm64_word_off;
            for r in [0, 1] {
                assert!(code.words[last + 1..].contains(&hi(false, O + 1, r)));
            }
        }
    }
    #[test]
    fn bmi_preservers_do_not_touch_w19() {
        for (map, pp, op) in [
            (2, 3, 0xf6),
            (2, 2, 0xf7),
            (2, 1, 0xf7),
            (2, 3, 0xf7),
            (2, 2, 0xf5),
            (2, 3, 0xf5),
            (3, 3, 0xf0),
        ] {
            for w in [0, 128] {
                let mut bytes = vec![196, 0xe0 | map, w | 0x78 | pp, op, 0xc2];
                if map == 3 {
                    bytes.push(57);
                }
                let code = compile(&bytes);
                // Exclude the prologue LDR and epilogue STR of flags.
                for &word in &code.words[2..code.words.len() - 2] {
                    if word >> 26 != 5 {
                        assert_ne!(word & 31, 19);
                    }
                }
            }
        }
    }
    #[test]
    fn control_register_traps_before_any_gpr_write() {
        let x = compile(&[15, 1, 208]);
        assert_eq!(x.trap_sites[0].kind, BadTarget);
        let site = x.trap_sites[0].arm64_word_off;
        assert_eq!(x.words[site - 1], cb(Rcx, false) | (2 << 5));
        assert_eq!(x.words[site + 1], mov_half(W32, Rax, 7, 0));
        assert!(compile(&[15, 162])
            .words
            .contains(&mov_half(W32, Rax, 13, 0)));
    }
}
