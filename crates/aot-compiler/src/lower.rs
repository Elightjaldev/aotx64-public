use super::{
    arm64_enc::*,
    guest_ir::{flags::*, Alu, Arg, CfStyle, Graph, Node, Op, Shift, Width},
    CompileError, CompiledSnippet, EmitOpts,
};
use abi_defs::ThreadContext;
use core::mem::offset_of;
use ArmReg::*;
use Width::{W32, W64};

pub(super) struct Emitter {
    pub(super) full: bool,
    pub(super) file_rip: Option<u64>,
    pub(super) offsets: Vec<usize>,
    pub(super) returns: Vec<usize>,
    pub(super) opts: EmitOpts,
    pub(super) code: CompiledSnippet,
    pub(super) branches: Vec<(usize, usize)>,
}
pub(super) const EFLAGS: usize = offset_of!(ThreadContext, eflags_mat);

impl Emitter {
    pub(super) fn push(&mut self, word: u32) {
        self.code.words.push(word);
    }
    pub(super) fn pos(&self) -> usize {
        self.code.words.len()
    }
    pub(super) fn constant(&mut self, w: Width, d: ArmReg, value: u64) {
        for half in 0..u32::from(w.bits() / 16) {
            let part = (value >> (half * 16)) as u16;
            if half == 0 || part != 0 {
                self.push(mov_half(w, d, part, half));
            }
        }
    }
    fn operand(&mut self, w: Width, d: ArmReg, arg: Arg) -> Result<(), CompileError> {
        match arg {
            Arg::Reg(r) => self.push(mov(w, d, guest(r)?)),
            Arg::Imm(x) => self.constant(w, d, x),
        }
        Ok(())
    }
    fn invert(&mut self) {
        self.code.cf_inv_count += 1;
        if self.opts.use_flagm {
            self.push(0xd500401f);
        }
        // CFINV
        else {
            self.push(0xd53b4210); // mrs x16,nzcv
            self.push(0xd2630210); // eor x16,x16,#0x20000000
            self.push(0xd51b4210); // msr nzcv,x16
        }
    }
    // Add carries are direct, subtraction carries mean !borrow. Instructions
    // between producer and consumer must preserve NZCV or mark it Dirty.
    pub(super) fn carry_in(&mut self, style: CfStyle, sub: bool) {
        match style {
            CfStyle::Sub if !sub => self.invert(),
            CfStyle::Add if sub => self.invert(),
            CfStyle::Dirty => {
                self.push(extract(W32, Tmp, Flags, 0, 1, false));
                if sub {
                    self.push(rr(SUBS, W32, Zr, Zr, Tmp));
                }
                // C = 0 >= CF
                else {
                    self.push(0x7100061f);
                } // cmp w16,#1
            }
            _ => {}
        }
    }
    pub(super) fn put_flag(&mut self, bit: u32) {
        self.push(insert(Flags, Tmp, bit.trailing_zeros() as u8, 1));
    }
    pub(super) fn save_nzcv_bit(&mut self, live: u32, bit: u32, condition: u8) {
        if live & bit != 0 {
            self.push(cset(Tmp, condition));
            self.put_flag(bit);
        }
    }
    pub(super) fn szp(&mut self, live: u32) {
        self.szp_from(live, ResultReg);
    }
    fn szp_from(&mut self, live: u32, result: ArmReg) {
        self.save_nzcv_bit(live, SF, 4); // MI
        self.save_nzcv_bit(live, ZF, 0); // EQ
        if live & PF != 0 {
            // Fold exactly the low byte. Higher bits cannot reach bit zero.
            self.push(mov(W32, Tmp, result));
            for shift in [4, 2, 1] {
                self.push(rr(EOR, W32, Tmp, Tmp, Tmp) | (1 << 22) | (shift << 10));
            }
            self.push(0x52000210); // eor w16,w16,#1
            self.put_flag(PF);
        }
    }
    pub(super) fn binary(
        &mut self,
        node: &Node,
        kind: Alu,
        dst: ArmReg,
        src: Arg,
        result: ArmReg,
    ) -> Result<(), CompileError> {
        use Alu::*;
        let w = node.inst.width;
        let live = node.live_after;
        let sub = matches!(kind, Sub | Sbb | Cmp | Neg | Dec);
        let logic = matches!(kind, And | Or | Xor | Test);
        let carry = matches!(kind, Adc | Sbb) && node.cf_before != CfStyle::Zero;
        if matches!(kind, Sub | Sbb | Cmp) {
            self.code.naive_cf_inv_count += 1;
        }
        if kind == Neg {
            self.push(mov(w, Lhs, Zr));
            self.push(mov(w, Rhs, dst));
        } else {
            self.push(mov(w, Lhs, dst));
            self.operand(w, Rhs, src)?;
        }
        if carry {
            self.carry_in(node.cf_before, sub);
        }
        let op = match kind {
            And | Test => AND,
            Or => ORR,
            Xor => EOR,
            _ if sub && carry => SBCS,
            _ if sub => SUBS,
            _ if carry => ADCS,
            _ => ADDS,
        };
        self.push(rr(op, w, result, Lhs, Rhs));
        if dst != result && !matches!(kind, Test | Cmp) {
            self.push(mov(w, dst, result));
        }
        if logic {
            self.constant(W32, Undefined, AF.into());
            self.push(insert(Flags, Zr, 0, 1));
            self.push(insert(Flags, Zr, 11, 1));
            if live & (SF | ZF) != 0 {
                self.push(rr(ANDS, w, Zr, result, result));
            }
        } else {
            if self.full && matches!(kind, Inc | Dec) {
                self.push(extract(W32, Undefined, Undefined, 0, 1, false));
            } else {
                self.push(mov(W32, Undefined, Zr));
            }
            if !matches!(kind, Inc | Dec) {
                self.save_nzcv_bit(live, CF, if sub { 3 } else { 2 });
            }
            self.save_nzcv_bit(live, OF, 6);
            if live & AF != 0 {
                self.push(rr(EOR, W32, Tmp, Lhs, Rhs));
                self.push(rr(EOR, W32, Tmp, Tmp, result));
                self.push(extract(W32, Tmp, Tmp, 4, 1, false));
                self.put_flag(AF);
            }
        }
        self.szp_from(live, result);
        Ok(())
    }
    fn shift(
        &mut self,
        node: &Node,
        kind: Shift,
        dst: ArmReg,
        count: Option<u8>,
    ) -> Result<(), CompileError> {
        let w = node.inst.width;
        let live = node.live_after;
        // CL must be captured before a possible write to ECX. A masked zero
        // still zero-extends the destination of a 32-bit instruction.
        if let Some(n) = count {
            self.constant(W32, Rhs, n.into());
        } else {
            self.push(extract(
                W32,
                Rhs,
                Rcx,
                0,
                if w == W64 { 6 } else { 5 },
                false,
            ));
        }
        self.push(mov(w, dst, dst));
        if count == Some(0) {
            return Ok(());
        }
        let skip = self.pos();
        if count.is_none() {
            self.push(cb(Rhs, false));
        }
        self.push(mov(w, Lhs, dst));
        let op = match kind {
            Shift::Shl => LSLV,
            Shift::Shr => LSRV,
            Shift::Sar => ASRV,
        };
        self.push(rr(op, w, ResultReg, Lhs, Rhs));
        self.push(mov(w, dst, ResultReg));
        self.push(0x510006d1); // sub w17,w22,#1
        self.constant(W32, Undefined, (AF | OF).into());
        self.push(cb(Aux, true) | (2 << 5));
        self.constant(W32, Undefined, AF.into());
        if live & (CF | OF) != 0 {
            let bit = if kind == Shift::Shl { w.bits() - 1 } else { 0 };
            self.push(rr(op, w, Tmp, Lhs, Aux));
            self.push(extract(w, Tmp, Tmp, bit, 1, false));
            self.put_flag(CF);
            if live & OF != 0 {
                match kind {
                    Shift::Shl => {
                        self.push(extract(w, Aux, ResultReg, bit, 1, false));
                        self.push(rr(EOR, W32, Tmp, Tmp, Aux));
                    }
                    Shift::Shr => self.push(extract(w, Tmp, Lhs, w.bits() - 1, 1, false)),
                    Shift::Sar => self.push(mov(W32, Tmp, Zr)),
                }
                self.put_flag(OF);
            }
        }
        if live & (SF | ZF) != 0 {
            self.push(rr(ANDS, w, Zr, ResultReg, ResultReg));
        }
        self.szp(live);
        if count.is_none() {
            let end = self.pos();
            patch(&mut self.code.words, skip, end)?;
        }
        Ok(())
    }
    // Produce a boolean without clobbering the native C cache.
    pub(super) fn predicate(&mut self, cc: u8) {
        let bit = match cc >> 1 {
            0 => 11,
            1 | 3 => 0,
            2 => 6,
            4 | 6 | 7 => 7,
            _ => 2,
        };
        self.push(extract(W32, Tmp, Flags, bit, 1, false));
        if cc >> 1 >= 6 {
            self.push(extract(W32, Aux, Flags, 11, 1, false));
            self.push(rr(EOR, W32, Tmp, Tmp, Aux));
        }
        if matches!(cc >> 1, 3 | 7) {
            self.push(extract(W32, Aux, Flags, 6, 1, false));
            self.push(rr(ORR, W32, Tmp, Tmp, Aux));
        }
        if cc & 1 != 0 {
            self.push(0x52000210);
        }
    }
    pub(super) fn lower(&mut self, node: &Node) -> Result<(), CompileError> {
        let w = node.inst.width;
        match node.inst.op {
            Op::Vex(x) => self.vex(node, x)?,
            Op::Cpuid => self.cpuid()?,
            Op::Xgetbv => self.xgetbv(node),
            Op::Fence(_) => self.push(DMB_ISH),
            Op::Sse(e) => self.sse(node, e)?,
            Op::Extra(e) => self.extra(node, e)?,
            Op::Ret if self.full => self.guest_ret(node, 0)?,
            Op::Nop => self.push(0xd503201f),
            Op::Ret => {
                if self.opts.fast_fp {
                    self.push(LDP_FPCR_SNIPPET);
                    self.push(MSR_FPCR_TMP);
                }
                self.push(ctx_word(false, Flags, EFLAGS));
                self.push(0xd65f03c0);
            }
            Op::Mov { dst, src } => self.operand(w, guest(dst)?, src)?,
            Op::Not(r) => self.push(rr(0x2a200000, w, guest(r)?, Zr, guest(r)?)),
            Op::Xchg(a, b) => {
                let (a, b) = (guest(a)?, guest(b)?);
                self.push(mov(w, Tmp, a));
                self.push(mov(w, a, b));
                self.push(mov(w, b, Tmp));
            }
            Op::Extend {
                dst,
                src,
                bits,
                high,
                signed,
            } => self.push(extract(
                w,
                guest(dst)?,
                guest(src)?,
                if high { 8 } else { 0 },
                bits,
                signed,
            )),
            Op::Lea {
                dst,
                base,
                index,
                scale,
                disp,
            } => {
                self.constant(w, Tmp, disp as u64);
                if let Some(r) = base {
                    self.push(rr(ADD, w, Tmp, Tmp, guest(r)?));
                }
                if let Some(r) = index {
                    self.push(rr(ADD, w, Tmp, Tmp, guest(r)?) | ((scale as u32) << 10));
                }
                self.push(mov(w, guest(dst)?, Tmp));
            }
            Op::Cmov { dst, src, cc } => {
                self.predicate(cc);
                let dst = guest(dst)?;
                if w == W32 {
                    self.push(mov(W32, dst, dst));
                }
                self.push(cb(Tmp, false) | (2 << 5));
                self.push(mov(w, dst, guest(src)?));
            }
            Op::Set { dst, cc, high } => {
                self.predicate(cc);
                self.push(insert(guest(dst)?, Tmp, if high { 8 } else { 0 }, 8));
            }
            Op::Binary { kind, dst, src } => {
                self.binary(node, kind, guest(dst)?, src, ResultReg)?
            }
            Op::Shift { kind, dst, count } => self.shift(node, kind, guest(dst)?, count)?,
            Op::Jump { target, cc } => {
                let word = match cc {
                    None => 0x14000000,
                    Some(2 | 3 | 6 | 7) if node.cf_before == CfStyle::Sub => {
                        // B.LO / B.HS / B.LS / B.HI consume SUBS directly.
                        0x54000000
                            | match cc {
                                Some(2) => 3,
                                Some(3) => 2,
                                Some(6) => 9,
                                _ => 8,
                            }
                    }
                    Some(cc) => {
                        self.predicate(cc);
                        cb(Tmp, true)
                    }
                };
                self.branches.push((self.pos(), target));
                self.push(word);
            }
        }
        Ok(())
    }
}

pub fn emit(graph: &Graph, opts: EmitOpts) -> Result<CompiledSnippet, CompileError> {
    let full = graph
        .blocks
        .iter()
        .flat_map(|b| &b.nodes)
        .any(|n| matches!(n.inst.op, Op::Extra(_) | Op::Sse(_)));
    emit_full(graph, opts, full)
}
pub fn emit_full(
    graph: &Graph,
    opts: EmitOpts,
    full: bool,
) -> Result<CompiledSnippet, CompileError> {
    let nodes = graph.blocks.iter().flat_map(|b| &b.nodes);
    let offsets = nodes.clone().map(|n| n.inst.offset).collect();
    let returns = nodes
        .filter(|n| matches!(n.inst.op,Op::Extra(e) if e.action==super::guest_ir::Action::Call))
        .map(|n| n.inst.offset + n.inst.len as usize)
        .collect();
    let mut emitter = Emitter {
        full,
        file_rip: None,
        offsets,
        returns,
        opts,
        code: CompiledSnippet {
            eflags_undefined_mask: graph.undefined_mask,
            ..Default::default()
        },
        branches: Vec::new(),
    };
    emitter.push(ctx_word(true, Flags, EFLAGS));
    emitter.push(mov(W32, Undefined, Zr));
    if opts.fast_fp {
        emitter.push(MRS_FPCR_TMP);
        emitter.push(STP_FPCR_SNIPPET);
        emitter.push(ORR_FZ_TMP);
        emitter.push(MSR_FPCR_TMP);
    }
    let mut labels = std::collections::BTreeMap::new();
    for block in &graph.blocks {
        labels.insert(block.offset, emitter.pos());
        for node in &block.nodes {
            labels.insert(node.inst.offset, emitter.pos());
            emitter.lower(node)?;
        }
    }
    for (at, target) in emitter.branches {
        let dest = labels.get(&target).ok_or(CompileError::BranchRange)?;
        patch(&mut emitter.code.words, at, *dest)?;
    }
    Ok(emitter.code)
}
