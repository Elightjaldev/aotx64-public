//! All potentially faulting words have a side-table entry. Until the last
//! faulting word, scratch values are formed with non-S operations only.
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
use crate::{
    guest_ir::{Action, Address, Extra, Operand, TrapKind, EXIT_ADDRESS, GUEST_SNIPPET_BASE},
    EmittedTrapSite,
};
use crate::{
    guest_ir::{Alu, CfStyle, Shift},
    lower::EFLAGS,
};
use abi_defs::ThreadContext;
use core::mem::offset_of;
use TrapKind::*;

const GS_BASE: usize = offset_of!(ThreadContext, gs_base);

fn size(bits: u8) -> u32 {
    (bits.trailing_zeros() - 3) << 30
}
fn width(bits: u8) -> Width {
    if bits == 64 {
        W64
    } else {
        W32
    }
}
fn lrcpc2_direct(a: Address, post_pop: bool) -> Option<(u8, i16)> {
    if a.index.is_some() || a.rip_relative || a.seg_gs {
        return None;
    }
    let base = a.base?;
    let disp = i64::from(a.disp) + if post_pop && base == 4 { 8 } else { 0 };
    (-256..=255).contains(&disp).then_some((base, disp as i16))
}

impl Emitter {
    pub(super) fn site(&mut self, n: &Node, kind: TrapKind, word: u32) {
        self.code.trap_sites.push(EmittedTrapSite {
            arm64_word_off: self.pos(),
            guest_rip: self.file_rip.unwrap_or_else(|| n.inst.guest_rip()),
            kind,
            cf_style: n.cf_before,
            is_commit_safe: true,
        });
        self.push(word);
    }
    pub(super) fn trap(&mut self, n: &Node, kind: TrapKind) {
        // Synchronous BRK, decoded by the probe's SIGTRAP handler via this PC.
        self.site(n, kind, 0xd4200000);
    }
    pub(super) fn resolve(&mut self, at: usize) -> Result<(), CompileError> {
        let end = self.pos();
        patch(&mut self.code.words, at, end)
    }
    pub(super) fn address(
        &mut self,
        n: &Node,
        a: Address,
        post_pop: bool,
    ) -> Result<(), CompileError> {
        let mut disp = a.disp as u64;
        if a.rip_relative {
            disp = disp.wrapping_add(self.file_rip.map_or_else(
                || n.inst.next_rip(),
                |rip| rip.wrapping_add(n.inst.len.into()),
            ));
        }
        if post_pop && a.base == Some(4) {
            disp = disp.wrapping_add(8);
        }
        self.constant(W64, AddressReg, disp);
        if let Some(r) = a.base {
            self.push(rr(ADD, W64, AddressReg, AddressReg, guest(r)?));
        }
        if let Some(r) = a.index {
            self.push(rr(ADD, W64, AddressReg, AddressReg, guest(r)?) | ((a.scale as u32) << 10));
        }
        if a.seg_gs {
            self.push(ctx_xword(true, Tmp, GS_BASE)); // ldr x16,[x28,#0x10]
            self.push(cb64(Tmp, true) | (2 << 5)); // cbnz x16,+8
            self.trap(n, GsBaseNull);
            self.push(rr(ADD, W64, AddressReg, AddressReg, Tmp));
        }
        Ok(())
    }
    pub(super) fn load(&mut self, n: &Node, kind: TrapKind, d: ArmReg, bits: u8) {
        match self.opts.tso_mode {
            TsoMode::Off => self.site(
                n,
                kind,
                size(bits) | 0x39400000 | ((AddressReg as u32) << 5) | d as u32,
            ),
            TsoMode::Barrier => {
                self.site(
                    n,
                    kind,
                    size(bits) | 0x39400000 | ((AddressReg as u32) << 5) | d as u32,
                );
                self.push(DMB_ISHLD);
            }
            TsoMode::Lrcpc2 => self.site(n, kind, ldapr(bits, d, AddressReg)),
        }
    }
    pub(super) fn store(&mut self, n: &Node, kind: TrapKind, r: ArmReg, bits: u8) {
        match self.opts.tso_mode {
            TsoMode::Off => self.site(
                n,
                kind,
                size(bits) | 0x39000000 | ((AddressReg as u32) << 5) | r as u32,
            ),
            TsoMode::Barrier => {
                self.push(DMB_ISH);
                self.site(
                    n,
                    kind,
                    size(bits) | 0x39000000 | ((AddressReg as u32) << 5) | r as u32,
                );
            }
            TsoMode::Lrcpc2 => self.site(n, kind, stlr(bits, r, AddressReg)),
        }
    }
    pub(super) fn read_op(
        &mut self,
        n: &Node,
        src: Operand,
        d: ArmReg,
        bits: u8,
        kind: TrapKind,
    ) -> Result<(), CompileError> {
        match src {
            Operand::Imm(v) => self.constant(width(bits), d, v),
            Operand::Reg(r) => self.push(mov(width(bits), d, guest(r)?)),
            Operand::High(r) => self.push(extract(W32, d, guest(r)?, 8, 8, false)),
            Operand::Mem(a) => {
                if self.opts.tso_mode == TsoMode::Lrcpc2 {
                    if let Some((base, simm9)) = lrcpc2_direct(a, false) {
                        self.site(n, kind, ldapur(bits, d, guest(base)?, simm9));
                    } else {
                        self.address(n, a, false)?;
                        self.load(n, kind, d, bits);
                    }
                } else {
                    self.address(n, a, false)?;
                    self.load(n, kind, d, bits);
                }
            }
        }
        if bits < 32 {
            self.push(extract(W32, d, d, 0, bits, false));
        }
        Ok(())
    }
    fn write_op(
        &mut self,
        n: &Node,
        dst: Operand,
        r: ArmReg,
        bits: u8,
        kind: TrapKind,
    ) -> Result<(), CompileError> {
        self.write_op_at(n, dst, r, bits, kind, false)
    }
    fn write_op_at(
        &mut self,
        n: &Node,
        dst: Operand,
        r: ArmReg,
        bits: u8,
        kind: TrapKind,
        post_pop: bool,
    ) -> Result<(), CompileError> {
        match dst {
            Operand::Reg(id) if bits >= 32 => self.push(mov(width(bits), guest(id)?, r)),
            Operand::Reg(id) => self.push(insert(guest(id)?, r, 0, bits)),
            Operand::High(id) => self.push(insert(guest(id)?, r, 8, 8)),
            Operand::Mem(a) => {
                if self.opts.tso_mode == TsoMode::Lrcpc2 {
                    if let Some((base, simm9)) = lrcpc2_direct(a, post_pop) {
                        self.site(n, kind, stlur(bits, r, guest(base)?, simm9));
                        return Ok(());
                    }
                }
                self.store(n, kind, r, bits);
            }
            _ => return Err(CompileError::InvalidRegister),
        }
        Ok(())
    }
    pub(super) fn stack_push(&mut self, n: &Node, r: ArmReg) {
        match self.opts.tso_mode {
            TsoMode::Off => self.site(n, StackWrite, 0xf81f8080 | r as u32), // stur xN,[x4,#-8]
            TsoMode::Barrier => {
                self.push(DMB_ISH);
                self.site(n, StackWrite, 0xf81f8080 | r as u32);
            }
            TsoMode::Lrcpc2 => self.site(n, StackWrite, stlur(64, r, Rsp, -8)),
        }
        self.push(0xd1002084); // sub x4,x4,#8
    }
    pub(super) fn stack_read(&mut self, n: &Node, dst: ArmReg) {
        match self.opts.tso_mode {
            TsoMode::Off => self.site(n, StackRead, 0xf9400080 | dst as u32),
            TsoMode::Barrier => {
                self.site(n, StackRead, 0xf9400080 | dst as u32);
                self.push(DMB_ISHLD);
            }
            TsoMode::Lrcpc2 => self.site(n, StackRead, ldapur(64, dst, Rsp, 0)),
        }
    }
    fn edge(&mut self, offset: usize) {
        self.branches.push((self.pos(), offset));
        self.push(0x14000000);
    }
    fn dispatch(&mut self, n: &Node, call: bool, adjust: u16) -> Result<(), CompileError> {
        // Lhs contains an x86 address, never an ARM PC. Compare without NZCV.
        let candidates = if call {
            self.offsets.clone()
        } else {
            self.returns.clone()
        };
        if candidates.len() > 1024 {
            return Err(CompileError::BranchRange);
        }
        for offset in candidates
            .into_iter()
            .map(Some)
            .chain((!call).then_some(None))
        {
            let target = offset.map_or(EXIT_ADDRESS, |i| GUEST_SNIPPET_BASE + i as u64);
            self.constant(W64, Tmp, target);
            self.push(rr(EOR, W64, Tmp, Tmp, Lhs));
            let skip = self.pos();
            self.push(cb(Tmp, true) | 0x80000000);
            if call {
                self.constant(W64, Rhs, n.inst.next_rip());
                self.stack_push(n, Rhs);
            } else {
                self.constant(W64, Rhs, u64::from(adjust) + 8);
                self.push(rr(ADD, W64, Rsp, Rsp, Rhs));
            }
            if let Some(at) = offset {
                self.edge(at);
            } else {
                if self.opts.fast_fp {
                    self.push(LDP_FPCR_SNIPPET);
                    self.push(MSR_FPCR_TMP);
                }
                self.push(ctx_word(false, Flags, EFLAGS));
                self.push(0xd65f03c0);
            }
            self.resolve(skip)?;
        }
        self.trap(n, BadTarget);
        Ok(())
    }
    pub(super) fn guest_ret(&mut self, n: &Node, adjust: u16) -> Result<(), CompileError> {
        self.stack_read(n, Lhs);
        self.dispatch(n, false, adjust)
    }
    fn align_guard(&mut self, n: &Node, bits: u8) {
        if bits > 8 {
            // ARM64 LDAXR/STLXR traps with SIGBUS on unaligned addresses;
            // guard and retry unaligned atomics in Stage 1 (INV-3).
            self.push(extract(
                W32,
                Tmp,
                AddressReg,
                0,
                bits.trailing_zeros() as u8 - 3,
                false,
            ));
            self.push(cb(Tmp, false) | (2 << 5));
            self.trap(n, BadTarget);
        }
    }
    fn exchange(&mut self, n: &Node, e: Extra) -> Result<(), CompileError> {
        let Operand::Mem(a) = e.dst else {
            return Err(CompileError::InvalidRegister);
        };
        self.address(n, a, false)?;
        self.align_guard(n, e.bits);
        self.read_op(n, e.src, Rhs, e.bits, Load)?;
        // Atomic on normal memory. Misalignment support is CPU-dependent; faults are
        // explicit trap sites; never emulate a locked exchange as LDR + STR.
        self.push(DMB_ISH);
        let retry = self.pos();
        self.site(n, Load, ldaxr(e.bits, Lhs, AddressReg));
        self.site(n, Rmw, stlxr(e.bits, Tmp, Rhs, AddressReg));
        let branch = self.pos();
        self.push(cb(Tmp, true));
        patch(&mut self.code.words, branch, retry)?;
        self.push(DMB_ISH);
        self.write_op(n, e.src, Lhs, e.bits, Store)
    }
    fn cmpxchg(&mut self, n: &Node, e: Extra) -> Result<(), CompileError> {
        let bits = e.bits;
        let w = width(bits);
        match e.dst {
            Operand::Mem(a) => {
                self.address(n, a, false)?;
                self.align_guard(n, bits);
                self.read_op(n, e.src, Rhs, bits, Load)?;
                self.push(mov(w, Count, Rax));
                if bits < 32 {
                    self.push(extract(W32, Count, Count, 0, bits, false));
                }
                self.push(DMB_ISH);
                let retry = self.pos();
                self.site(n, Load, ldaxr(bits, Lhs, AddressReg));
                self.push(rr(EOR, w, Tmp, Count, Lhs));
                let mismatch = self.pos();
                self.push(cb_width(w, Tmp, true));
                self.site(n, Rmw, stlxr(bits, Tmp, Rhs, AddressReg));
                let branch = self.pos();
                self.push(cb(Tmp, true));
                patch(&mut self.code.words, branch, retry)?;
                let done = self.pos();
                self.push(0x14000000);
                self.resolve(mismatch)?;
                self.push(CLREX);
                self.resolve(done)?;
                self.push(DMB_ISH);
            }
            _ => {
                self.read_op(n, e.dst, Lhs, bits, Load)?;
                self.read_op(n, e.src, Rhs, bits, Load)?;
                self.push(mov(w, Count, Rax));
                if bits < 32 {
                    self.push(extract(W32, Count, Count, 0, bits, false));
                }
                self.push(rr(EOR, w, Tmp, Count, Lhs));
                let skip = self.pos();
                self.push(cb_width(w, Tmp, true));
                self.write_op(n, e.dst, Rhs, bits, Store)?;
                self.resolve(skip)?;
            }
        }
        self.push(rr(EOR, w, Tmp, Count, Lhs));
        let eq_skip = self.pos();
        self.push(cb_width(w, Tmp, false));
        self.write_op(n, Operand::Reg(0), Lhs, bits, Store)?;
        self.resolve(eq_skip)?;
        self.push(mov(w, Rhs, Lhs));
        self.push(mov(w, Lhs, Count));
        self.push(rr(SUB, w, ResultReg, Lhs, Rhs));
        self.emit_alu_flags(Alu::Cmp, bits);
        Ok(())
    }
    fn xadd(&mut self, n: &Node, e: Extra) -> Result<(), CompileError> {
        let bits = e.bits;
        let w = width(bits);
        match e.dst {
            Operand::Mem(a) => {
                self.address(n, a, false)?;
                self.align_guard(n, bits);
                self.read_op(n, e.src, Rhs, bits, Load)?;
                self.push(DMB_ISH);
                let retry = self.pos();
                self.site(n, Load, ldaxr(bits, Lhs, AddressReg));
                self.push(rr(ADD, w, ResultReg, Lhs, Rhs));
                self.site(n, Rmw, stlxr(bits, Tmp, ResultReg, AddressReg));
                let branch = self.pos();
                self.push(cb(Tmp, true));
                patch(&mut self.code.words, branch, retry)?;
                self.push(DMB_ISH);
                self.write_op(n, e.src, Lhs, bits, Store)?;
            }
            _ => {
                self.read_op(n, e.dst, Lhs, bits, Load)?;
                self.read_op(n, e.src, Rhs, bits, Load)?;
                self.push(rr(ADD, w, ResultReg, Lhs, Rhs));
                self.write_op(n, e.src, Lhs, bits, Store)?;
                self.write_op(n, e.dst, ResultReg, bits, Store)?;
            }
        }
        self.emit_alu_flags(Alu::Add, bits);
        Ok(())
    }
    fn lock_rmw(&mut self, n: &Node, e: Extra, alu: Option<Alu>) -> Result<(), CompileError> {
        let Operand::Mem(a) = e.dst else {
            return Err(CompileError::InvalidRegister);
        };
        let bits = e.bits;
        let w = width(bits);
        self.address(n, a, false)?;
        self.align_guard(n, bits);
        if let Some(kind) = alu {
            if kind != Alu::Neg {
                self.read_op(n, e.src, Rhs, bits, Load)?;
            }
        }
        self.push(DMB_ISH);
        let retry = self.pos();
        self.site(n, Load, ldaxr(bits, Lhs, AddressReg));
        if let Some(kind) = alu {
            use Alu::*;
            let sub = matches!(kind, Sub | Sbb | Neg | Dec);
            let carry = matches!(kind, Adc | Sbb);
            let op = match kind {
                Or => ORR,
                And => AND,
                Xor => EOR,
                _ if sub => SUB,
                _ => ADD,
            };
            if kind == Neg {
                self.push(rr(SUB, w, ResultReg, Zr, Lhs));
            } else {
                self.push(rr(op, w, ResultReg, Lhs, Rhs));
                if carry {
                    self.push(extract(W32, Tmp, Flags, 0, 1, false));
                    self.push(rr(op, w, ResultReg, ResultReg, Tmp));
                }
            }
        } else {
            self.push(rr(0x2a200000, w, ResultReg, Zr, Lhs));
        }
        self.site(n, Rmw, stlxr(bits, Tmp, ResultReg, AddressReg));
        let branch = self.pos();
        self.push(cb(Tmp, true));
        patch(&mut self.code.words, branch, retry)?;
        self.push(DMB_ISH);
        if let Some(kind) = alu {
            if kind == Alu::Neg {
                self.push(mov(w, Rhs, Lhs));
                self.push(mov(w, Lhs, Zr));
            }
            self.emit_alu_flags(kind, bits);
        }
        Ok(())
    }
    pub(super) fn extra(&mut self, n: &Node, e: Extra) -> Result<(), CompileError> {
        use Action as A;
        let bits = e.bits;
        let w = n.inst.width;
        match e.action {
            A::Push => {
                self.read_op(n, e.src, Lhs, 64, Load)?;
                self.stack_push(n, Lhs);
            }
            A::Pop => {
                self.stack_read(n, Lhs);
                if let Operand::Mem(a) = e.dst {
                    if !(self.opts.tso_mode == TsoMode::Lrcpc2 && lrcpc2_direct(a, true).is_some())
                    {
                        self.address(n, a, true)?;
                    }
                }
                self.write_op_at(n, e.dst, Lhs, 64, Store, true)?;
                if e.dst != Operand::Reg(4) {
                    self.push(0x91002084);
                }
            }
            A::Call => {
                if let Operand::Imm(target) = e.src {
                    self.constant(W64, Rhs, n.inst.next_rip());
                    self.stack_push(n, Rhs);
                    self.edge((target - GUEST_SNIPPET_BASE) as usize);
                } else {
                    self.read_op(n, e.src, Lhs, 64, CallTarget)?;
                    self.dispatch(n, true, 0)?;
                }
            }
            A::Return(amount) => self.guest_ret(n, amount)?,
            A::Lea => {
                if let Operand::Mem(a) = e.src {
                    self.address(n, a, false)?;
                }
                self.write_op(n, e.dst, AddressReg, bits, Store)?;
            }
            A::Move | A::Extend { .. } | A::Cmov(_) | A::Set(_) => {
                if let Operand::Mem(a) = e.dst {
                    if !(self.opts.tso_mode == TsoMode::Lrcpc2 && lrcpc2_direct(a, false).is_some())
                    {
                        self.address(n, a, false)?;
                    }
                }
                if let A::Set(cc) = e.action {
                    self.predicate(cc);
                    self.write_op_at(n, e.dst, Tmp, 8, Store, false)?;
                    return Ok(());
                }
                self.read_op(n, e.src, Lhs, bits, Load)?;
                let mut out = bits;
                if let A::Extend { signed, dest_bits } = e.action {
                    out = dest_bits;
                    self.push(extract(w, Lhs, Lhs, 0, bits, signed));
                }
                if let A::Cmov(cc) = e.action {
                    self.predicate(cc);
                    if let Operand::Reg(id) = e.dst {
                        if bits == 32 {
                            self.push(mov(W32, guest(id)?, guest(id)?));
                        }
                    }
                    self.push(cb(Tmp, false) | (2 << 5));
                }
                self.write_op(n, e.dst, Lhs, out, Store)?;
            }
            A::Swap => self.exchange(n, e)?,
            A::CmpXchg => self.cmpxchg(n, e)?,
            A::Xadd => self.xadd(n, e)?,
            A::LockAlu(kind) => self.lock_rmw(n, e, Some(kind))?,
            A::LockNot => self.lock_rmw(n, e, None)?,
            A::SignAx | A::SignPair => {
                let len = if e.action == A::SignAx { bits / 2 } else { 1 };
                let start = if len == 1 { bits - 1 } else { 0 };
                let dst = if len == 1 { Rdx } else { Rax };
                self.push(extract(w, dst, Rax, start, len, true));
            }
            A::Mul { .. } | A::Div { .. } | A::Imul(_) => {
                self.read_op(n, e.src, Rhs, bits, Load)?;
                self.product(n, e)?;
            }
            A::Not | A::Shift(..) | A::Alu(_) => {
                self.read_op(n, e.dst, Lhs, bits, Load)?;
                match e.action {
                    A::Not => {
                        self.push(rr(0x2a200000, width(bits), ResultReg, Zr, Lhs));
                        self.write_op(n, e.dst, ResultReg, bits, Rmw)?;
                    }
                    A::Shift(kind, count) => self.memory_shift(n, e, kind, count)?,
                    A::Alu(kind) => {
                        self.read_op(n, e.src, Rhs, bits, Load)?;
                        self.memory_alu(n, e, kind)?;
                    }
                    _ => return Err(CompileError::InvalidRegister),
                }
            }
        }
        Ok(())
    }

    fn memory_alu(&mut self, n: &Node, e: Extra, kind: Alu) -> Result<(), CompileError> {
        use Alu::*;
        let bits = e.bits;
        let w = width(bits);
        let sub = matches!(kind, Sub | Sbb | Neg | Cmp | Dec);
        let carry = matches!(kind, Adc | Sbb);
        if kind == Neg {
            self.push(mov(w, Rhs, Lhs));
            self.push(mov(w, Lhs, Zr));
        }
        let op = match kind {
            Or => ORR,
            And | Test => AND,
            Xor => EOR,
            _ if sub => 0x4b000000,
            _ => ADD,
        };
        self.push(rr(op, w, ResultReg, Lhs, Rhs));
        if carry {
            self.push(extract(W32, Tmp, Flags, 0, 1, false));
            self.push(rr(op, w, ResultReg, ResultReg, Tmp));
        }
        if !matches!(kind, Cmp | Test) {
            self.write_op(n, e.dst, ResultReg, bits, Rmw)?;
        }
        self.emit_alu_flags(kind, bits);
        Ok(())
    }
    fn emit_alu_flags(&mut self, kind: Alu, bits: u8) {
        use Alu::*;
        let w = width(bits);
        let sub = matches!(kind, Sub | Sbb | Neg | Cmp | Dec);
        let logic = matches!(kind, Or | And | Xor | Test);
        let carry = matches!(kind, Adc | Sbb);
        // Last fault is behind us. Recompute native NZCV for full-width ALU;
        // narrow operations use bit N of the untruncated result as carry/borrow.
        if logic {
            self.constant(W32, Undefined, AF.into());
            self.push(insert(Flags, Zr, 0, 1));
            self.push(insert(Flags, Zr, 11, 1));
        } else {
            let keep = matches!(kind, Inc | Dec);
            if keep {
                self.push(extract(W32, Undefined, Undefined, 0, 1, false));
            } else {
                self.push(mov(W32, Undefined, Zr));
            }
            if bits >= 32 {
                if carry {
                    self.carry_in(CfStyle::Dirty, sub);
                }
                let set = match (sub, carry) {
                    (true, true) => SBCS,
                    (true, false) => SUBS,
                    (false, true) => ADCS,
                    _ => ADDS,
                };
                self.push(rr(set, w, Zr, Lhs, Rhs));
                if !keep {
                    self.save_nzcv_bit(ALL, CF, if sub { 3 } else { 2 });
                }
                self.save_nzcv_bit(ALL, OF, 6);
            } else {
                if !keep {
                    self.push(extract(W32, Tmp, ResultReg, bits, 1, false));
                    self.put_flag(CF);
                }
                self.push(rr(
                    if sub { EOR } else { EOR | 0x200000 },
                    W32,
                    Tmp,
                    Lhs,
                    Rhs,
                ));
                self.push(rr(EOR, W32, Aux, Lhs, ResultReg));
                self.push(rr(AND, W32, Tmp, Tmp, Aux));
                self.push(extract(W32, Tmp, Tmp, bits - 1, 1, false));
                self.put_flag(OF);
            }
            self.push(rr(EOR, W32, Tmp, Lhs, Rhs));
            self.push(rr(EOR, W32, Tmp, Tmp, ResultReg));
            self.push(extract(W32, Tmp, Tmp, 4, 1, false));
            self.put_flag(AF);
        }
        self.memory_szp(bits);
    }
    fn memory_szp(&mut self, bits: u8) {
        if bits < 32 {
            self.push(extract(W32, ResultReg, ResultReg, 0, bits, true));
        }
        self.push(rr(ANDS, width(bits), Zr, ResultReg, ResultReg));
        self.szp(ALL);
    }
    fn memory_shift(
        &mut self,
        n: &Node,
        e: Extra,
        kind: Shift,
        count: Option<u8>,
    ) -> Result<(), CompileError> {
        let bits = e.bits;
        let w = width(bits);
        if let Some(k) = count {
            self.constant(W32, Rhs, k.into());
        } else {
            self.push(extract(
                W32,
                Rhs,
                Rcx,
                0,
                if bits == 64 { 6 } else { 5 },
                false,
            ));
        }
        if kind == Shift::Sar && bits < 32 {
            self.push(extract(W32, Lhs, Lhs, 0, bits, true));
        }
        let op = match kind {
            Shift::Shl => LSLV,
            Shift::Shr => LSRV,
            Shift::Sar => ASRV,
        };
        self.push(rr(op, w, ResultReg, Lhs, Rhs));
        self.write_op(n, e.dst, ResultReg, bits, Rmw)?;
        let skip = self.pos();
        self.push(cb(Rhs, false));
        self.push(0x510006d1); // sub w17,w22,#1
        self.constant(W32, Undefined, (AF | OF).into());
        self.push(cb(Aux, true) | (2 << 5));
        self.constant(W32, Undefined, AF.into());
        if bits < 32 && kind != Shift::Sar {
            self.push(extract(
                W32,
                Tmp,
                Rhs,
                bits.trailing_zeros() as u8,
                2,
                false,
            ));
            self.push(cb(Tmp, false) | (2 << 5));
            self.constant(W32, Undefined, (CF | AF | OF).into());
        }
        self.push(rr(op, w, Tmp, Lhs, Aux));
        self.push(extract(
            w,
            Tmp,
            Tmp,
            if kind == Shift::Shl { bits - 1 } else { 0 },
            1,
            false,
        ));
        self.put_flag(CF);
        match kind {
            Shift::Shl => {
                self.push(extract(w, Aux, ResultReg, bits - 1, 1, false));
                self.push(rr(EOR, W32, Tmp, Tmp, Aux));
            }
            Shift::Shr => self.push(extract(w, Tmp, Lhs, bits - 1, 1, false)),
            Shift::Sar => self.push(mov(W32, Tmp, Zr)),
        }
        self.put_flag(OF);
        self.memory_szp(bits);
        self.resolve(skip)
    }
}

#[cfg(test)]
mod w63b_tests {
    use crate::{compile_snippet_x64_to_arm64, CompileError, EmitOpts};
    use guest_ir::{TrapKind, GUEST_SNIPPET_BASE};

    #[test]
    fn unaligned_atomic_xchg_emits_alignment_guard_and_deopt_site() -> Result<(), CompileError> {
        // xchg [r15+1], eax (41 87 47 01) + ret (c3)
        let code32 =
            compile_snippet_x64_to_arm64(&[0x41, 0x87, 0x47, 0x01, 0xc3], EmitOpts::default())?;
        assert!(
            code32
                .trap_sites
                .iter()
                .any(|s| s.guest_rip == GUEST_SNIPPET_BASE && s.kind == TrapKind::BadTarget),
            "32-bit xchg [mem] must guard alignment with BadTarget fallback"
        );
        // xchg [r15+1], al (41 86 47 01) + ret (c3): 8-bit is always aligned.
        let code8 =
            compile_snippet_x64_to_arm64(&[0x41, 0x86, 0x47, 0x01, 0xc3], EmitOpts::default())?;
        assert!(
            !code8
                .trap_sites
                .iter()
                .any(|s| s.guest_rip == GUEST_SNIPPET_BASE && s.kind == TrapKind::BadTarget),
            "8-bit xchg [mem] needs no alignment guard"
        );
        Ok(())
    }
}
