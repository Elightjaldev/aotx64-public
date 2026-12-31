//! Block-argument SSA. The physical home of each version is fixed by ABI v1.
//! Each edge passes its predecessor's outgoing values to the successor's params.
use super::{decode_avx, Alu, Arg, CfStyle, DecodeError, Inst, Op};
use std::collections::{BTreeMap, BTreeSet, VecDeque};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Slot {
    Gpr(u8),
    Flags,
    Xmm(u8),
    Mxcsr,
    YmmHi(u8),
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Value {
    pub id: usize,
    pub slot: Slot,
}
const FLAGS: usize = 16;
const XMM: usize = 17;
const MX: usize = 33;
const HI: usize = 34;
type Environment = [Value; 50];
fn slot(i: usize) -> Slot {
    match i {
        FLAGS => Slot::Flags,
        MX => Slot::Mxcsr,
        HI.. => Slot::YmmHi((i - HI) as u8),
        XMM..MX => Slot::Xmm((i - XMM) as u8),
        _ => Slot::Gpr(i as u8),
    }
}

#[derive(Debug)]
pub struct Node {
    pub inst: Inst,
    pub may_trap: bool,
    pub trap_sites: Vec<TrapSite>,
    pub inputs: Vec<Value>,
    pub outputs: Vec<Value>,
    pub cf_before: CfStyle,
    pub live_after: u32,
}
#[derive(Debug)]
pub struct Block {
    pub offset: usize,
    pub params: Environment,
    pub outgoing: Environment,
    pub nodes: Vec<Node>,
    pub successors: Vec<usize>,
    pub live_in: u32,
}
#[derive(Debug)]
pub struct Graph {
    pub blocks: Vec<Block>,
    pub undefined_mask: u32,
}

fn version(next: &mut usize, slot: Slot) -> Value {
    let id = *next;
    *next += 1;
    Value { id, slot }
}

impl Block {
    fn new(offset: usize, next: &mut usize) -> Self {
        let params = std::array::from_fn(|i| version(next, slot(i)));
        Self {
            offset,
            params,
            outgoing: params,
            nodes: Vec::new(),
            successors: Vec::new(),
            live_in: 0,
        }
    }
    fn push(&mut self, inst: Inst, next: &mut usize, cf_before: CfStyle) {
        use Op::*;
        let mut inputs = Vec::new();
        let mut writes = Vec::new();
        let mut read = |r: u8| inputs.push(self.outgoing[r as usize]);
        match inst.op {
            Mov { dst, src } | Binary { dst, src, .. } => {
                if matches!(inst.op, Binary { .. }) {
                    read(dst);
                }
                if let Arg::Reg(r) = src {
                    read(r);
                }
                if !matches!(
                    inst.op,
                    Binary {
                        kind: Alu::Cmp | Alu::Test,
                        ..
                    }
                ) {
                    writes.push(dst);
                }
            }
            Xchg(a, b) => {
                read(a);
                read(b);
                writes.push(a);
                if a != b {
                    writes.push(b);
                }
            }
            Extend { dst, src, .. } => {
                read(src);
                writes.push(dst);
            }
            Cmov { dst, src, .. } => {
                read(dst);
                read(src);
                writes.push(dst);
            }
            Set { dst, .. } | Not(dst) => {
                read(dst);
                writes.push(dst);
            }
            Lea {
                dst, base, index, ..
            } => {
                for r in base.into_iter().chain(index) {
                    read(r);
                }
                writes.push(dst);
            }
            Shift { dst, count, .. } => {
                read(dst);
                if count.is_none() {
                    read(1);
                }
                writes.push(dst);
            }
            Cpuid => {
                read(0);
                read(1);
                writes.extend(0..4);
            }
            Xgetbv => {
                read(1);
                writes.extend([0, 2]);
            }
            Vex(x) => {
                use crate::vex::Kind::*;
                if let Operand::Mem(a) = x.rm {
                    for r in a.base.into_iter().chain(a.index) {
                        read(r);
                    }
                }
                if x.has('b') {
                    if let Operand::Reg(r) = x.rm {
                        read(r);
                    }
                    if x.has('v') && x.kind != Mulx {
                        read(x.v);
                    }
                    if x.kind == Mulx {
                        read(2);
                    }
                    if x.has('n') {
                        writes.push(x.v);
                    }
                    if x.kind != Bls && !(x.kind == Mulx && x.reg == x.v) {
                        writes.push(x.reg);
                    }
                } else if x.kind == Zero {
                    for i in 0..16 {
                        if x.len == 32 {
                            writes.push(XMM as u8 + i);
                        }
                        writes.push(HI as u8 + i);
                    }
                } else {
                    let mut vector = |r: u8, out: bool| {
                        if out {
                            writes.extend([XMM as u8 + r, HI as u8 + r]);
                        } else {
                            read(XMM as u8 + r);
                            if x.len == 32 {
                                read(HI as u8 + r);
                            }
                        }
                    };
                    if x.has('v') && !(x.kind == Move && matches!(x.rm, Operand::Mem(_))) {
                        vector(x.v, false);
                    }
                    if let Some(idx) = x.index {
                        vector(idx, false);
                        vector(x.v, true);
                    }
                    if x.kind == BlendV {
                        vector(x.imm >> 4, false);
                    }
                    if x.has('s') || matches!(x.kind, Fma | Gather) {
                        vector(x.reg, false);
                    }
                    if !x.has('s') && !x.has('g') {
                        vector(if x.has('n') { x.v } else { x.reg }, true);
                    }
                    if let Operand::Reg(r) = x.rm {
                        if !x.has('h') {
                            vector(r, x.has('s'));
                        } else if x.has('s') {
                            writes.push(r);
                        } else {
                            read(r);
                        }
                    }
                    if x.has('g') {
                        writes.push(x.reg);
                    }
                }
            }
            Sse(e) => {
                use super::SseKind as K;
                let vr = |r: u8| XMM as u8 + r;
                if let Operand::Mem(a) = e.rm {
                    for r in a.base.into_iter().chain(a.index) {
                        read(r);
                    }
                }
                if e.fp() || e.kind == K::Mxcsr {
                    read(MX as u8);
                    if !e.store {
                        writes.push(MX as u8);
                    }
                }
                if e.kind != K::Mxcsr {
                    let gpr = matches!(e.kind, K::MoveInt | K::FromInt);
                    if e.store {
                        read(vr(e.reg));
                        if let Operand::Reg(r) = e.rm {
                            if e.kind == K::Move && e.scalar {
                                read(vr(r));
                            }
                            writes.push(if gpr { r } else { vr(r) });
                        }
                    } else {
                        if let Operand::Reg(r) = e.rm {
                            read(if gpr { r } else { vr(r) });
                        }
                        match e.kind {
                            K::Mask | K::ToInt { .. } => writes.push(e.reg),
                            K::Comi { .. } => read(vr(e.reg)),
                            _ => {
                                read(vr(e.reg));
                                writes.push(vr(e.reg));
                            }
                        }
                    }
                }
            }
            Extra(e) => {
                let (r, w) = e.operands();
                for reg in r {
                    read(reg);
                }
                writes.extend(w);
            }
            Ret => {
                read(4);
                writes.push(4);
            }
            Jump { .. } | Nop | Fence(_) => {}
        }
        let (reads, kills) = inst.op.flag_effect();
        let updates_flags = matches!(inst.op,Sse(e) if matches!(e.kind,super::SseKind::Comi{..}))
            || matches!(inst.op,Extra(e) if e.writes_flags())
            || kills != 0
            || matches!(inst.op, Shift { count: None, .. });
        if reads != 0 || updates_flags || inst.op == Ret {
            inputs.push(self.outgoing[FLAGS]);
        }
        let mut outputs = Vec::new();
        for r in writes {
            let value = version(next, slot(r as usize));
            self.outgoing[r as usize] = value;
            outputs.push(value);
        }
        if updates_flags {
            let value = version(next, Slot::Flags);
            self.outgoing[FLAGS] = value;
            outputs.push(value);
        }
        let trap_sites = inst.traps();
        self.nodes.push(Node {
            may_trap: !trap_sites.is_empty(),
            trap_sites,
            inst,
            inputs,
            outputs,
            cf_before,
            live_after: 0,
        });
    }
}

fn analyze(blocks: &mut [Block], exit: u32) -> u32 {
    // Fixed point, including backward branches. Only flags required by a
    // successor or an actual consumer survive into code generation.
    loop {
        let mut changed = false;
        for i in (0..blocks.len()).rev() {
            let mut live = blocks[i]
                .successors
                .iter()
                .fold(0, |bits, &s| bits | blocks[s].live_in);
            let block = &mut blocks[i];
            for node in block.nodes.iter_mut().rev() {
                if node.inst.op.is_return() {
                    live = exit;
                }
                node.live_after = live;
                let (reads, kills) = node.inst.op.flag_effect();
                live = (live & !kills) | reads;
            }
            changed |= live != block.live_in;
            block.live_in = live;
        }
        if !changed {
            break;
        }
    }
    let mut incoming = vec![None; blocks.len()];
    let mut queue = VecDeque::from([(0usize, 0u32)]);
    let mut result = 0;
    while let Some((id, mut bits)) = queue.pop_front() {
        if let Some(old) = incoming[id] {
            bits |= old;
            if bits == old {
                continue;
            }
        }
        incoming[id] = Some(bits);
        for node in &blocks[id].nodes {
            bits = node.inst.op.undefined_after(bits);
            if node.inst.op.is_return() {
                result |= bits;
            }
        }
        for &s in &blocks[id].successors {
            queue.push_back((s, bits));
        }
    }
    result
}

pub fn lift(bytes: &[u8], exit_live_flags: u32) -> Result<Graph, DecodeError> {
    let instructions = decode_avx(bytes)?;
    if !matches!(
        instructions.last().map(|i| i.op),
        Some(
            Op::Ret
                | Op::Extra(Extra {
                    action: Action::Return(_),
                    ..
                })
                | Op::Jump { cc: None, .. }
        )
    ) || !instructions.iter().any(|i| i.op.is_return())
    {
        return Err(DecodeError::MissingReturn);
    }
    // An indirect CALL may enter at any instruction boundary, never assume
    // that the preceding linear instruction's physical NZCV is valid there.
    let indirect = instructions.iter().any(|i| {
        matches!(
            i.op,
            Op::Extra(Extra {
                action: Action::Call,
                src: Operand::Reg(_) | Operand::Mem(_),
                ..
            })
        )
    });
    let mut starts = BTreeSet::from([0]);
    for i in &instructions {
        if indirect {
            starts.insert(i.offset);
        }
        if let Op::Jump { target, .. } = i.op {
            if instructions
                .binary_search_by_key(&target, |x| x.offset)
                .is_err()
            {
                return Err(DecodeError::InvalidTarget { offset: i.offset });
            }
            starts.insert(target);
        }
        if let Op::Extra(Extra {
            action: Action::Call,
            src: Operand::Imm(t),
            ..
        }) = i.op
        {
            let target = t
                .checked_sub(GUEST_SNIPPET_BASE)
                .ok_or(DecodeError::InvalidTarget { offset: i.offset })?
                as usize;
            if instructions
                .binary_search_by_key(&target, |x| x.offset)
                .is_err()
            {
                return Err(DecodeError::InvalidTarget { offset: i.offset });
            }
            starts.insert(target);
        }
        if i.op.is_return()
            || matches!(
                i.op,
                Op::Jump { .. }
                    | Op::Extra(Extra {
                        action: Action::Call,
                        ..
                    })
            )
        {
            let end = i
                .offset
                .checked_add(i.len as usize)
                .ok_or(DecodeError::TooLong)?;
            if end < bytes.len() {
                starts.insert(end);
            }
        }
    }
    let mut next = 0;
    let mut blocks = Vec::new();
    let mut ids = BTreeMap::new();
    let mut style = CfStyle::Dirty;
    for inst in instructions {
        if starts.contains(&inst.offset) {
            ids.insert(inst.offset, blocks.len());
            blocks.push(Block::new(inst.offset, &mut next));
            style = CfStyle::Dirty;
        }
        let block = blocks.last_mut().ok_or(DecodeError::MissingReturn)?;
        block.push(inst, &mut next, style);
        style = inst.op.cf_after(style);
    }
    for (id, block) in blocks.iter_mut().enumerate() {
        let last = block.nodes.last().ok_or(DecodeError::MissingReturn)?.inst;
        if let Op::Jump { target, .. } = last.op {
            block
                .successors
                .push(*ids.get(&target).ok_or(DecodeError::InvalidTarget {
                    offset: last.offset,
                })?);
        }
        if let Op::Extra(Extra {
            action: Action::Call,
            src: Operand::Imm(t),
            ..
        }) = last.op
        {
            let idx = (t - GUEST_SNIPPET_BASE) as usize;
            block
                .successors
                .push(*ids.get(&idx).ok_or(DecodeError::InvalidTarget {
                    offset: last.offset,
                })?);
        }
        if !last.op.is_return() && !matches!(last.op, Op::Jump { cc: None, .. }) {
            block.successors.push(id + 1);
        }
    }
    let undefined_mask = analyze(&mut blocks, exit_live_flags);
    Ok(Graph {
        blocks,
        undefined_mask,
    })
}

use super::{Action, Extra, Operand, GUEST_SNIPPET_BASE};
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrapKind {
    Load,
    Store,
    Rmw,
    StackRead,
    StackWrite,
    CallTarget,
    DivCheck,
    DivZero,
    DivOverflow,
    BadTarget,
    AlignFault,
    InvalidMxcsr,
    GsBaseNull,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TrapSite {
    pub guest_rip: u64,
    pub kind: TrapKind,
}
impl Inst {
    pub fn guest_rip(self) -> u64 {
        GUEST_SNIPPET_BASE + self.offset as u64
    }
    pub fn next_rip(self) -> u64 {
        self.guest_rip() + u64::from(self.len)
    }
    pub fn traps(self) -> Vec<TrapSite> {
        use TrapKind::*;
        let mut sites = Vec::new();
        let mut add = |kind| {
            sites.push(TrapSite {
                guest_rip: self.guest_rip(),
                kind,
            })
        };
        if self.op == Op::Xgetbv {
            add(BadTarget);
        }
        if let Op::Vex(x) = self.op {
            if let Operand::Mem(a) = x.rm {
                if a.seg_gs {
                    add(GsBaseNull);
                }
                if x.has('a') {
                    add(AlignFault);
                }
                if x.has('s') {
                    add(BadTarget);
                    add(Store);
                } else {
                    add(Load);
                }
            }
        }
        if let Op::Sse(e) = self.op {
            if let Operand::Mem(a) = e.rm {
                if a.seg_gs {
                    add(GsBaseNull);
                }
                if e.aligned {
                    add(AlignFault);
                }
                add(if e.store { Store } else { Load });
                if !e.store && e.kind == super::SseKind::Mxcsr {
                    add(InvalidMxcsr);
                }
            }
        }
        if self.op == Op::Ret {
            add(StackRead);
        }
        if let Op::Extra(e) = self.op {
            let gs_mem = e.action != Action::Lea
                && (matches!(e.src, Operand::Mem(a) if a.seg_gs)
                    || matches!(e.dst, Operand::Mem(a) if a.seg_gs));
            if gs_mem {
                add(GsBaseNull);
            }
            if matches!(e.src, Operand::Mem(_)) && e.action != Action::Lea {
                add(if e.action == Action::Call {
                    CallTarget
                } else {
                    Load
                });
            }
            match e.action {
                Action::Push | Action::Call => add(StackWrite),
                Action::Pop | Action::Return(_) => add(StackRead),
                Action::Div { .. } => add(DivCheck),
                _ => {}
            }
            if matches!(e.dst, Operand::Mem(_)) {
                add(match e.action {
                    Action::Move | Action::Pop | Action::Set(_) => Store,
                    Action::Alu(Alu::Cmp | Alu::Test) => Load,
                    _ => Rmw,
                });
            }
        }
        sites
    }
}

impl Op {
    pub fn is_return(self) -> bool {
        matches!(
            self,
            Self::Ret
                | Self::Extra(Extra {
                    action: Action::Return(_),
                    ..
                })
        )
    }
}

/// Conservative SSA boundary for a decoded file instruction. Any successor
/// may exit the image, so no architectural flags can be dropped here.
pub fn file_node(inst: Inst) -> Result<Node, DecodeError> {
    let mut next = 0;
    let mut block = Block::new(0, &mut next);
    block.push(inst, &mut next, CfStyle::Dirty);
    let mut node = block.nodes.pop().ok_or(DecodeError::TooLong)?;
    node.live_after = super::flags::ALL;
    Ok(node)
}
