//! Double-width integer arithmetic. The divide path uses only non-S operations,
//! CBZ/CBNZ and B until quotient and remainder have both passed all checks.
use crate::guest_ir::{Action, Extra, Operand, TrapKind};
use crate::{
    arm64_enc::{ArmReg::*, *},
    guest_ir::{
        flags::*,
        Node, Width,
        Width::{W32, W64},
    },
    lower::Emitter,
    CompileError,
};
const SUB: u32 = 0x4b000000;

impl Emitter {
    pub(super) fn product(&mut self, n: &Node, e: Extra) -> Result<(), CompileError> {
        let w = n.inst.width;
        let bits = e.bits;
        let (signed, dest, pair) = match e.action {
            Action::Div { signed } => return self.divide(n, signed),
            Action::Mul { signed } => {
                self.push(mov(w, Lhs, Rax));
                (signed, Rax, true)
            }
            Action::Imul(imm) => {
                let Operand::Reg(id) = e.dst else {
                    return Err(CompileError::InvalidRegister);
                };
                let reg = guest(id)?;
                if let Some(v) = imm {
                    self.constant(w, Lhs, v as u64);
                } else {
                    self.push(mov(w, Lhs, reg));
                }
                (true, reg, false)
            }
            _ => return Err(CompileError::InvalidRegister),
        };
        if w == W64 {
            self.push(rr(0x1b007c00, w, ResultReg, Lhs, Rhs));
            self.push(rr(
                if signed { 0x1b407c00 } else { 0x1bc07c00 },
                w,
                Aux,
                Lhs,
                Rhs,
            ));
        } else {
            self.push(rr(
                if signed { 0x1b207c00 } else { 0x1ba07c00 },
                W64,
                ResultReg,
                Lhs,
                Rhs,
            ));
            self.push(extract(W64, Aux, ResultReg, 32, 32, false));
        }
        if signed {
            self.push(extract(w, Tmp, ResultReg, bits - 1, 1, true));
        }
        self.push(rr(SUBS, w, Zr, Aux, if signed { Tmp } else { Zr }));
        self.push(cset(Tmp, 1));
        self.put_flag(CF);
        self.put_flag(OF);
        self.constant(W32, Undefined, (ALL & !(CF | OF)).into());
        self.push(mov(w, dest, ResultReg));
        if pair {
            self.push(mov(w, Rdx, Aux));
        }
        Ok(())
    }
    fn branch_if(&mut self, w: Width, reg: ArmReg, nonzero: bool) -> usize {
        let pos = self.pos();
        self.push(cb(reg, nonzero) | if w == W64 { 1 << 31 } else { 0 });
        pos
    }
    fn if_positive_sign(&mut self, w: Width, reg: ArmReg) -> usize {
        self.push(extract(w, Tmp, reg, w.bits() - 1, 1, false));
        self.branch_if(W32, Tmp, false)
    }
    // Unsigned comparison without changing NZCV: sign(a-b) when MSBs agree,
    // otherwise sign(b). Returns an unresolved branch to the a < b path.
    fn smaller(&mut self, w: Width) -> Result<usize, CompileError> {
        self.push(rr(EOR, w, Tmp, Lhs, Rhs));
        let same = self.if_positive_sign(w, Tmp);
        self.push(mov(w, Tmp, Rhs));
        self.push(0x14000002);
        self.resolve(same)?;
        self.push(rr(SUB, w, Tmp, Lhs, Rhs));
        self.push(extract(w, Tmp, Tmp, w.bits() - 1, 1, false));
        Ok(self.branch_if(W32, Tmp, true))
    }
    fn divide(&mut self, n: &Node, signed: bool) -> Result<(), CompileError> {
        let w = n.inst.width;
        let bits = w.bits();
        let ok = self.branch_if(w, Rhs, true);
        self.trap(n, TrapKind::DivZero);
        self.resolve(ok)?;
        // Scratch pair Lhs:ResultReg = abs(RDX:RAX). AddressReg retains the
        // original divisor sign even when the operand aliases RAX or RDX.
        self.push(mov(w, Lhs, Rdx));
        self.push(mov(w, ResultReg, Rax));
        if signed {
            self.push(mov(w, AddressReg, Rhs));
            let positive = self.if_positive_sign(w, Rhs);
            self.push(rr(SUB, w, Rhs, Zr, Rhs));
            self.resolve(positive)?;
            let positive = self.if_positive_sign(w, Lhs);
            self.push(rr(SUB, w, Lhs, Zr, Lhs));
            self.push(rr(SUB, w, ResultReg, Zr, ResultReg));
            let no_borrow = self.branch_if(w, ResultReg, false);
            self.constant(w, Tmp, 1);
            self.push(rr(SUB, w, Lhs, Lhs, Tmp));
            self.resolve(no_borrow)?;
            self.resolve(positive)?;
        }
        let slow = self.branch_if(w, Lhs, true);
        self.push(mov(w, Lhs, ResultReg));
        self.push(rr(0x1ac00800, w, ResultReg, Lhs, Rhs)); // UDIV
        self.push(rr(
            0x1b008000 | ((Lhs as u32) << 10),
            w,
            Lhs,
            ResultReg,
            Rhs,
        )); // MSUB
        let done = self.pos();
        self.push(0x14000000);
        self.resolve(slow)?;
        let fits = self.smaller(w)?;
        self.trap(n, TrapKind::DivOverflow);
        self.resolve(fits)?;
        self.constant(W32, Count, bits.into());
        let loop_start = self.pos();
        // Restoring long division. Keep the 65th remainder bit separately:
        // if it was set, subtract regardless of the low limb's comparison.
        self.push(extract(w, Aux, Lhs, bits - 1, 1, false));
        self.push(extract(w, Tmp, ResultReg, bits - 1, 1, false));
        self.push(rr(ADD, w, Lhs, Lhs, Lhs));
        self.push(rr(ORR, w, Lhs, Lhs, Tmp));
        self.push(rr(ADD, w, ResultReg, ResultReg, ResultReg));
        let carry = self.branch_if(W32, Aux, true);
        let skip = self.smaller(w)?;
        self.resolve(carry)?;
        self.push(rr(SUB, w, Lhs, Lhs, Rhs));
        self.constant(w, Tmp, 1);
        self.push(rr(ORR, w, ResultReg, ResultReg, Tmp));
        self.resolve(skip)?;
        self.push(0x51000739); // sub w25,w25,#1
        let back = self.branch_if(W32, Count, true);
        patch(&mut self.code.words, back, loop_start)?;
        self.resolve(done)?;
        if signed {
            self.push(rr(EOR, w, Aux, Rdx, AddressReg));
            let small = self.if_positive_sign(w, ResultReg);
            // A magnitude with its MSB set fits iff exactly MIN and negative.
            let negative = self.if_positive_sign(w, Aux);
            self.push(rr(ADD, w, Tmp, ResultReg, ResultReg));
            let exact_min = self.branch_if(w, Tmp, false);
            self.resolve(negative)?;
            self.trap(n, TrapKind::DivOverflow);
            self.resolve(exact_min)?;
            self.resolve(small)?;
            let positive = self.if_positive_sign(w, Aux);
            self.push(rr(SUB, w, ResultReg, Zr, ResultReg));
            self.resolve(positive)?;
            let positive = self.if_positive_sign(w, Rdx);
            self.push(rr(SUB, w, Lhs, Zr, Lhs));
            self.resolve(positive)?;
        }
        self.push(mov(w, Rax, ResultReg));
        self.push(mov(w, Rdx, Lhs));
        self.constant(W32, Undefined, ALL.into());
        Ok(())
    }
}
