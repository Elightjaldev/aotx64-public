//! File lowering. Keep guest VAs, RVAs, and ARM word indices distinct. Internal
//! branches never enter a second prologue; calls/tail transfers always do.
use crate::{
    aot_format::{
        default_homes, FlagDesc, PoolMetrics, Pools, Result, SafepointInput,
        ENTRY_FLAG_HAS_GUEST_PDATA, ENTRY_FLAG_REV_THUNK_ENTRY,
    },
    arm64_enc::{ArmReg::*, *},
    lower::{Emitter, EFLAGS},
    CompiledSnippet, EmitOpts, FnDirEntryV1, TsoMode,
};
use abi_defs::{CfStyle, FEAT_FLAGM, FEAT_LRCPC, PRESERVE_FLAGS_AT_TRAPS};
use guest_ir::{
    decode::{file_instruction, unlifted_x64_len, FileOp},
    flags::{condition_mask, AF, PF},
    ir::file_node,
    Action, Extra, Inst, Op, Operand, TrapKind,
    Width::{W32, W64},
};
use pe_parser::PeImage;
use std::collections::{BTreeMap, BTreeSet};
use thunk_abi::{IatEntryKind, ImportSymbol, SplitIat, ThunkRegistry};

// Loader-private reason numbers. Not fields in the frozen ABI tables.
const UNSUPPORTED_OPCODE: u16 = 1;
const INDIRECT_MISS: u16 = 2;
const IAT_STUB: u16 = 3;
const ALIGN_FAULT: u16 = 4;
const DIV_ZERO: u16 = 5;
const DIV_OVERFLOW: u16 = 6;
const GS_BASE_NULL: u16 = 7;
const ENTER: u32 = 0xa9bf7bf7; // stp x23,lr,[sp,#-16]!
const LEAVE: u32 = 0xa8c17bf7; // ldp x23,lr,[sp],#16
const B: u32 = 0x14000000;
// x26 is the per-thread dispatch table base, pinned by enter_aot. x16 is
// the captured target (including the pre-push value for CALL RSP/[RSP]).
// SUB + CBNZ keeps ARM64 NZCV untouched across warm L1 hits (still 6 words).
pub const LOOKUP: [u32; 5] = [
    0x92402611, // and x17,x16,#1023
    0x8b111351, // add x17,x26,x17,lsl #4
    0xa9405a35, // ldp x21,x22,[x17]
    0xcb150211, // sub x17,x16,x21
    0xb5000011, // cbnz x17,cold
];
pub const L1_HIT_WORDS: usize = LOOKUP.len() + 1;

pub struct Compilation {
    pub bytes: Vec<u8>,
    pub lifted: usize,
    pub deopt: usize,
    pub lookups: usize,
    pub bound_iat_sites: usize,
    pub compact_map: bool,
    pub metrics: PoolMetrics,
}

impl Compilation {
    pub fn json(&self) -> String {
        let variant = if self.compact_map { "v1.1" } else { "v1.0" };
        format!(
            r#"{{"lifted":{},"deopt":{},"l1_sites":{},"l1_hit_words":{},"bytes":{},"bound_iat_sites":{},"format_variant":"{}","fn_dir_bytes":{},"safepoint_pool_size":{},"loc_pool_size":{},"flags_pool_size":{},"unwind_pool_size":{},"metadata_bytes":{},"code_bytes_unpadded":{},"entry_flags_counts":{{"has_guest_pdata":{},"rev_thunk_entry":{}}}}}"#,
            self.lifted,
            self.deopt,
            self.lookups,
            L1_HIT_WORDS,
            self.bytes.len(),
            self.bound_iat_sites,
            variant,
            self.metrics.fn_dir_bytes,
            self.metrics.safepoint_pool_size,
            self.metrics.loc_pool_size,
            self.metrics.flags_pool_size,
            self.metrics.unwind_pool_size,
            self.metrics.metadata_bytes(),
            self.metrics.code_bytes_unpadded,
            self.metrics.entry_pdata_count,
            self.metrics.entry_rev_count
        )
    }
}

fn extent(image: &PeImage, rva: u32) -> Option<u32> {
    image.sections.iter().find_map(|s| {
        let end = s
            .virtual_address
            .checked_add(s.virtual_size)?
            .min(image.headers.size_of_image);
        (s.characteristics & 0x20000000 != 0 && (s.virtual_address..end).contains(&rva))
            .then_some(end)
    })
}

fn sources(image: &PeImage) -> (BTreeMap<u32, u32>, BTreeSet<u32>, BTreeSet<u32>) {
    let mut starts = BTreeMap::new();
    let mut pdata_starts = BTreeSet::new();
    let mut rev_entries = BTreeSet::new();
    let mut insert = |rva: u32, end: u32| -> bool {
        if let Some(limit) = extent(image, rva) {
            let bound = limit.min(end);
            if bound > rva {
                starts
                    .entry(rva)
                    .and_modify(|v: &mut u32| *v = (*v).min(bound))
                    .or_insert(bound);
                return true;
            }
        }
        false
    };
    for f in &image.pdata {
        if insert(f.begin_rva, f.end_rva) {
            pdata_starts.insert(f.begin_rva);
        }
    }
    insert(image.headers.entry_point_rva, u32::MAX);
    if let Some(exports) = &image.exports {
        for f in &exports.entries {
            if f.forwarder.is_none() && insert(f.rva, u32::MAX) {
                rev_entries.insert(f.rva);
            }
        }
    }
    if let Some(tls) = &image.tls {
        for &rva in &tls.callback_rvas {
            if insert(rva, u32::MAX) {
                rev_entries.insert(rva);
            }
        }
    }
    for f in &image.pdata {
        let mut cur = Some(f);
        while let Some(rf) = cur {
            if let Some(handler_rva) = rf.unwind.handler_rva {
                if starts.contains_key(&handler_rva) {
                    rev_entries.insert(handler_rva);
                }
            }
            cur = rf.unwind.chained.as_deref();
        }
    }
    (starts, pdata_starts, rev_entries)
}

fn ends_block(op: FileOp) -> bool {
    matches!(
        op,
        FileOp::Indirect { call: false, .. }
            | FileOp::Branch {
                call: false,
                cc: None,
                ..
            }
            | FileOp::Normal(Inst {
                op: Op::Ret
                    | Op::Extra(Extra {
                        action: Action::Return(_),
                        ..
                    }),
                ..
            })
    )
}

type Body = BTreeMap<u32, Option<(FileOp, u8)>>;
fn body(image: &PeImage, bytes: &[u8], start: u32, end: u32) -> Body {
    let mut todo = BTreeSet::from([start]);
    let mut seen = BTreeMap::new();
    while let Some(pc) = todo.pop_first() {
        if seen.contains_key(&pc) {
            continue;
        }
        let available = (end - pc).min(15) as usize;
        let decoded = (1..=available)
            .rev()
            .find_map(|len| {
                let off = image.rva_to_offset(pc, len)?;
                bytes.get(off..off.checked_add(len)?)
            })
            .and_then(|b| file_instruction(b).ok());
        let decoded = decoded.filter(|_| seen.len() < 4096);
        seen.insert(pc, decoded);
        if let Some((op, len)) = decoded {
            let next = pc + u32::from(len);
            if !ends_block(op) && next < end {
                todo.insert(next);
            }
            if let FileOp::Branch {
                call: false, delta, ..
            } = op
            {
                if let Some(target) = next
                    .checked_add_signed(delta)
                    .filter(|p| (start..end).contains(p))
                {
                    todo.insert(target);
                }
            }
        }
    }
    seen
}

/// Conservative local lookahead inside a straight-line basic block: returns
/// `true` iff both `PF` and `AF` are unconditionally overwritten before any read.
fn pf_af_dead_after(body: &Body, mut pc: u32, end: u32, targets: &BTreeSet<u32>) -> bool {
    for _ in 0..8 {
        if pc >= end || targets.contains(&pc) {
            return false;
        }
        let Some(Some((op, len))) = body.get(&pc) else {
            return false;
        };
        match *op {
            FileOp::Normal(inst) => {
                if inst.op.is_return() {
                    return false;
                }
                let (reads, kills) = inst.op.flag_effect();
                if reads & (PF | AF) != 0 {
                    return false;
                }
                if kills & (PF | AF) == (PF | AF) {
                    return true;
                }
                pc = pc.saturating_add(u32::from(*len));
            }
            FileOp::Branch {
                cc: Some(cc),
                call: false,
                ..
            } => {
                if condition_mask(cc) & (PF | AF) != 0 {
                    return false;
                }
                return false;
            }
            _ => return false,
        }
    }
    false
}

/// No joins, hidden stack aliases, traps between an uncommitted write and
/// its use, or escaping addresses. Stores remain write-through for guest
/// stack faults and SEH observers; redundant reloads use AOT scratch x24/25.
#[derive(Default)]
struct Leaf {
    ops: BTreeMap<u32, Slot>,
}
struct Slot {
    reg: ArmReg,
    guest: ArmReg,
    disp: u32,
    store: bool,
}
impl Leaf {
    fn analyze(image: &PeImage, start: u32, end: u32, body: &Body) -> Option<Self> {
        use guest_ir::decode::{Alu, Arg};
        let i = image
            .pdata
            .binary_search_by_key(&start, |f| f.begin_rva)
            .ok()?;
        let f = &image.pdata[i];
        if f.end_rva != end
            || (i > 0 && image.pdata[i - 1].end_rva > start)
            || image.pdata.get(i + 1).is_some_and(|g| g.begin_rva < end)
        {
            return None;
        }
        let frame = image.simple_stack_size(f)?;
        let mut plan = Leaf::default();
        let mut slots = BTreeMap::new();
        let mut pc = start;
        let mut freed = frame == 0;
        for (&at, &decoded) in body {
            let (FileOp::Normal(inst), len) = decoded? else {
                return None;
            };
            if at != pc {
                return None;
            }
            pc = pc.checked_add(u32::from(len))?;
            if frame != 0 && at == start {
                if inst.width != W64
                    || len != f.unwind.size_of_prolog
                    || inst.op
                        != (Op::Binary {
                            kind: Alu::Sub,
                            dst: 4,
                            src: Arg::Imm(frame.into()),
                        })
                {
                    return None;
                }
                continue;
            }
            if inst.op == Op::Ret && freed && at == *body.last_key_value()?.0 {
                return Some(plan);
            }
            if freed && frame != 0 {
                return None;
            }
            match inst.op {
                Op::Binary {
                    kind: Alu::Add,
                    dst: 4,
                    src: Arg::Imm(n),
                } if frame != 0 && inst.width == W64 && n == u64::from(frame) => freed = true,
                Op::Nop => (),
                Op::Mov { dst, src } if dst != 4 && src != Arg::Reg(4) => (),
                Op::Extra(Extra {
                    action: Action::Move,
                    dst,
                    src,
                    bits: 64,
                }) => {
                    let (addr, r, store) = match (dst, src) {
                        (Operand::Mem(a), Operand::Reg(r)) => (a, r, true),
                        (Operand::Reg(r), Operand::Mem(a)) => (a, r, false),
                        _ => return None,
                    };
                    let disp = u32::try_from(addr.disp).ok()?;
                    if addr.base != Some(4)
                        || addr.seg_gs
                        || addr.rip_relative
                        || addr.index.is_some()
                        || r == 4
                        || !disp.is_multiple_of(8)
                        || disp.checked_add(8)? > frame
                    {
                        return None;
                    }
                    if store && !slots.contains_key(&disp) {
                        slots.insert(disp, *[AddressReg, Count].get(slots.len())?);
                    }
                    plan.ops.insert(
                        at,
                        Slot {
                            reg: *slots.get(&disp)?,
                            guest: guest(r).ok()?,
                            disp,
                            store,
                        },
                    );
                }
                _ => return None,
            }
        }
        None
    }
}

enum Destination {
    Entry(u32),
    Local(u32),
    Stub,
}
struct Fixup {
    at: usize,
    target: Destination,
    link: bool,
}
struct Builder {
    continuations: BTreeSet<u32>,
    e: Emitter,
    base: u64,
    entries: BTreeMap<u32, usize>,
    pdata_starts: BTreeSet<u32>,
    rev_entries: BTreeSet<u32>,
    split_iat: SplitIat,
    iat_raw: BTreeMap<u64, u64>,
    relocs: Vec<Fixup>,
    pools: Pools,
    lookups: usize,
    bound_iat_sites: usize,
    deopt: usize,
}

fn patch_to(e: &mut Emitter, at: usize, target: usize) -> Result<()> {
    patch(&mut e.code.words, at, target).map_err(|_| "ARM branch out of range")
}

impl Builder {
    fn branch(&mut self, target: Destination, link: bool) {
        self.relocs.push(Fixup {
            at: self.e.pos(),
            target,
            link,
        });
        self.e.push(B);
    }
    fn restore_fpcr(&mut self, fpcr_frame: bool) {
        if fpcr_frame {
            self.e.push(LDR_FPCR_SLOT);
            self.e.push(MSR_FPCR_AUX);
        }
    }
    fn enable_fpcr_fz(&mut self, fpcr_frame: bool) {
        if fpcr_frame {
            self.e.push(LDR_FPCR_SLOT);
            self.e.push(ORR_FZ_AUX);
            self.e.push(MSR_FPCR_AUX);
        }
    }
    fn leave_frame(&mut self, fpcr_frame: bool, leaf: bool) {
        if fpcr_frame {
            self.restore_fpcr(true);
            self.e.push(LEAVE_FPCR);
        } else if !leaf {
            self.e.push(LEAVE);
        }
    }
    fn exit(&mut self, rip: u64, reason: u16, fpcr_frame: bool) {
        self.restore_fpcr(fpcr_frame);
        self.e.constant(W64, Tmp, rip);
        self.e.constant(W32, Aux, reason.into());
        self.branch(Destination::Stub, false);
    }
    fn indirect(
        &mut self,
        call: bool,
        cold: &mut Vec<(usize, bool)>,
        fpcr_frame: bool,
        leaf: bool,
    ) {
        if !call {
            self.leave_frame(fpcr_frame, leaf);
        } else {
            self.restore_fpcr(fpcr_frame);
        }
        self.e.code.words.extend(LOOKUP);
        cold.push((self.e.pos() - 1, call));
        self.e.push(if call { 0xd63f02c0 } else { 0xd61f02c0 }); // blr/br x22
        if call {
            self.enable_fpcr_fz(fpcr_frame);
        }
        self.lookups += 1;
    }

    fn function(&mut self, start: u32, end: u32, body: Body, leaf: Option<Leaf>) -> Result<()> {
        let begin = self.e.pos();
        let compact = self.e.opts.compact_map;
        let fpcr_frame = self.e.opts.fast_fp && leaf.is_none();
        let homes = default_homes();
        self.entries.insert(start, begin);
        let mut locals = BTreeMap::new();
        let mut cold = Vec::new();
        let mut unbound: Vec<(Vec<usize>, u64)> = Vec::new();
        let mut points: Vec<SafepointInput> = Vec::new();
        let mut fallback = false;
        let first_reloc = self.relocs.len();
        if fpcr_frame {
            self.e.push(ENTER_FPCR);
            self.e.push(MRS_FPCR_TMP);
            self.e.push(STR_FPCR_SLOT);
            self.e.push(ORR_FZ_TMP);
            self.e.push(MSR_FPCR_TMP);
        } else if leaf.is_none() {
            self.e.push(ENTER);
        }

        let mut branch_targets = BTreeSet::from([start]);
        for (&pc, &decoded) in &body {
            if let Some((
                FileOp::Branch {
                    call: false, delta, ..
                },
                len,
            )) = decoded
            {
                if let Some(target) = (pc + u32::from(len))
                    .checked_add_signed(delta)
                    .filter(|p| (start..end).contains(p))
                {
                    branch_targets.insert(target);
                }
            }
        }

        let mut cur_cf = CfStyle::Dirty;
        let mut cur_undef = 0u32;
        let mut site_flags: Vec<FlagDesc> = Vec::new();

        for (&pc, &decoded) in &body {
            let rip = self.base + u64::from(pc);
            locals.insert(pc, self.e.pos());
            self.e.file_rip = Some(rip);
            if branch_targets.contains(&pc) {
                cur_cf = CfStyle::Dirty;
                cur_undef = 0;
            }
            let Some((op, len)) = decoded else {
                fallback = true;
                self.e.push(ctx_word(false, Flags, EFLAGS));
                points.push(SafepointInput {
                    word: self.e.pos(),
                    rip,
                    kind_and_flags: 12,
                    flags: FlagDesc::Materialized,
                    state: homes,
                });
                self.exit(rip, UNSUPPORTED_OPCODE, fpcr_frame);
                cur_cf = CfStyle::Dirty;
                cur_undef = 0;
                continue;
            };
            let next = pc + u32::from(len);
            let next_va = self.base + u64::from(next);
            let inst = match op {
                FileOp::Normal(inst) => inst,
                _ => Inst {
                    offset: 0,
                    len,
                    width: W64,
                    op: Op::Nop,
                },
            };
            let node = file_node(inst).map_err(|_| "SSA lift")?;

            // Choose precise FlagDesc for this instruction's trap sites.
            let is_ret = matches!(
                op,
                FileOp::Normal(Inst {
                    op: Op::Ret
                        | Op::Extra(Extra {
                            action: Action::Return(_),
                            ..
                        }),
                    ..
                })
            );
            let trap_flag_desc = if compact && matches!(op, FileOp::Normal(_)) && !is_ret {
                if cur_cf != CfStyle::Dirty && pf_af_dead_after(&body, next, end, &branch_targets) {
                    FlagDesc::NzcvWithMask(cur_cf, cur_undef)
                } else {
                    FlagDesc::MaterializedReg(19, cur_undef)
                }
            } else {
                FlagDesc::Materialized
            };

            // In v1.0, always materialize w19 to ctx+0x68 before any trapping or control op.
            // In v1.1 compact mode, skip the redundant store when traps use MATERIALIZED_REG(19)
            // or NZCV_WITH_MASK, keeping ctx+0x68 synced at calls, returns, and deopts.
            let need_ctx_eflags_store = !compact || !matches!(op, FileOp::Normal(_)) || is_ret;
            if (node.may_trap && need_ctx_eflags_store) || !matches!(op, FileOp::Normal(_)) {
                self.e.push(ctx_word(false, Flags, EFLAGS));
            }

            let sites_before = self.e.code.trap_sites.len();
            match op {
                FileOp::Normal(Inst {
                    op:
                        Op::Ret
                        | Op::Extra(Extra {
                            action: Action::Return(_),
                            ..
                        }),
                    ..
                }) => {
                    let extra = if let Op::Extra(Extra {
                        action: Action::Return(n),
                        ..
                    }) = inst.op
                    {
                        n
                    } else {
                        0
                    };
                    self.e.stack_read(&node, Tmp);
                    self.e.constant(W64, Aux, 8 + u64::from(extra));
                    self.e.push(rr(ADD, W64, Rsp, Rsp, Aux));
                    self.leave_frame(fpcr_frame, leaf.is_some());
                    self.e.push(0xcb170211); // sub x17,x16,x23 (NZCV-safe return VA check)
                    self.e.push(0xb5000051); // cbnz x17,+8
                    self.e.push(0xd65f03c0);
                    self.e.constant(W32, Aux, INDIRECT_MISS.into());
                    self.branch(Destination::Stub, false);
                    cur_cf = CfStyle::Dirty;
                    cur_undef = 0;
                }
                FileOp::Normal(Inst {
                    op: Op::Binary { kind, src, .. },
                    ..
                }) if leaf.is_some() => {
                    // Write the stack adjustment directly to guest RSP. x23 is
                    // the caller's return VA and must stay live until RET.
                    self.e
                        .binary(&node, kind, Rsp, src, Rsp)
                        .map_err(|_| "leaf arithmetic")?;
                    cur_cf = inst.op.cf_after(cur_cf);
                    cur_undef = inst.op.undefined_after(cur_undef);
                }
                FileOp::Normal(Inst {
                    op: Op::Extra(_), ..
                }) if leaf.is_some() => {
                    let slot = leaf
                        .as_ref()
                        .and_then(|l| l.ops.get(&pc))
                        .ok_or("leaf slot")?;
                    if slot.store {
                        match self.e.opts.tso_mode {
                            TsoMode::Off => self.e.site(
                                &node,
                                TrapKind::StackWrite,
                                0xf9000080 | ((slot.disp / 8) << 10) | slot.guest as u32,
                            ),
                            TsoMode::Barrier => {
                                self.e.push(DMB_ISH);
                                self.e.site(
                                    &node,
                                    TrapKind::StackWrite,
                                    0xf9000080 | ((slot.disp / 8) << 10) | slot.guest as u32,
                                );
                            }
                            TsoMode::Lrcpc2 => self.e.site(
                                &node,
                                TrapKind::StackWrite,
                                stlur(64, slot.guest, Rsp, slot.disp as i16),
                            ),
                        }
                        self.e.push(mov(W64, slot.reg, slot.guest));
                    } else {
                        self.e.push(mov(W64, slot.guest, slot.reg));
                    }
                }
                FileOp::Normal(_) => {
                    let pos = self.e.pos();
                    if self.e.lower(&node).is_err() {
                        self.e.code.words.truncate(pos);
                        self.e.code.trap_sites.truncate(sites_before);
                        fallback = true;
                        self.e.push(ctx_word(false, Flags, EFLAGS));
                        points.push(SafepointInput {
                            word: self.e.pos(),
                            rip,
                            kind_and_flags: 12,
                            flags: FlagDesc::Materialized,
                            state: homes,
                        });
                        self.exit(rip, UNSUPPORTED_OPCODE, fpcr_frame);
                        cur_cf = CfStyle::Dirty;
                        cur_undef = 0;
                        continue;
                    }
                    cur_cf = inst.op.cf_after(cur_cf);
                    cur_undef = inst.op.undefined_after(cur_undef);
                }
                FileOp::Branch { delta, cc, call } => {
                    let target = next.checked_add_signed(delta);
                    let skip = cc.map(|cond| {
                        self.e.predicate(cond);
                        let at = self.e.pos();
                        self.e.push(cb(Tmp, false));
                        at
                    });
                    if let Some(t) = target.filter(|t| !call && body.contains_key(t)) {
                        self.branch(Destination::Local(t), false);
                    } else if let Some(t) = target.filter(|t| self.entries.contains_key(t)) {
                        if call {
                            self.e.constant(W64, ResultReg, next_va);
                            self.e.stack_push(&node, ResultReg);
                            self.restore_fpcr(fpcr_frame);
                        } else {
                            self.leave_frame(fpcr_frame, leaf.is_some());
                        }
                        self.branch(Destination::Entry(t), call);
                        if call {
                            self.enable_fpcr_fz(fpcr_frame);
                        }
                    } else {
                        fallback = true;
                        points.push(SafepointInput {
                            word: self.e.pos(),
                            rip,
                            kind_and_flags: 13,
                            flags: FlagDesc::Materialized,
                            state: homes,
                        });
                        self.exit(
                            next_va.wrapping_add_signed(i64::from(delta)),
                            INDIRECT_MISS,
                            fpcr_frame,
                        );
                    }
                    if let Some(at) = skip {
                        self.e.resolve(at).map_err(|_| "conditional skip")?;
                    }
                    if call || cc.is_none() {
                        cur_cf = CfStyle::Dirty;
                        cur_undef = 0;
                    }
                }
                FileOp::Indirect { src, call } => {
                    let iat_slot = match src {
                        Operand::Mem(a) if a.rip_relative => {
                            let va = next_va.wrapping_add_signed(i64::from(a.disp));
                            self.split_iat.get_by_va(va).map(|entry| (va, entry.kind))
                        }
                        _ => None,
                    };
                    if let Some((slot_va, kind)) = iat_slot {
                        if self.e.opts.no_thunk
                            || (matches!(kind, IatEntryKind::UnresolvedStub)
                                && !self.continuations.contains(&next))
                        {
                            fallback = true;
                            points.push(SafepointInput {
                                word: self.e.pos(),
                                rip,
                                kind_and_flags: 14,
                                flags: FlagDesc::Materialized,
                                state: homes,
                            });
                            self.exit(rip, IAT_STUB, fpcr_frame);
                            cur_cf = CfStyle::Dirty;
                            cur_undef = 0;
                            continue;
                        }
                        self.e
                            .read_op(&node, src, Tmp, 64, TrapKind::CallTarget)
                            .map_err(|_| "indirect iat target")?;
                        let mut branches = Vec::new();
                        branches.push(self.e.pos());
                        self.e.push(cb64(Tmp, false));
                        if let Some(&raw) = self.iat_raw.get(&slot_va).filter(|&&v| v != 0) {
                            self.e.constant(W64, Aux, raw);
                            self.e.push(rr(SUB, W64, Aux, Tmp, Aux));
                            branches.push(self.e.pos());
                            self.e.push(cb64(Aux, false));
                        }
                        unbound.push((branches, rip));
                        self.bound_iat_sites += 1;
                    } else {
                        self.e
                            .read_op(&node, src, Tmp, 64, TrapKind::CallTarget)
                            .map_err(|_| "indirect target")?;
                    }
                    if call {
                        self.e.constant(W64, ResultReg, next_va);
                        self.e.stack_push(&node, ResultReg);
                    }
                    if call && self.continuations.contains(&next) {
                        // Wine resolves the actual EC/COM destination (x16). Return
                        // via the pushed guest VA, never a speculative host address.
                        // The normal deopt trampoline spills all GPR/XMM and flags;
                        // dispatch on return enters the new directory entry.
                        self.restore_fpcr(fpcr_frame);
                        self.e.constant(W32, Aux, INDIRECT_MISS.into());
                        self.branch(Destination::Stub, false);
                    } else {
                        self.indirect(call, &mut cold, fpcr_frame, leaf.is_some());
                    }
                    cur_cf = CfStyle::Dirty;
                    cur_undef = 0;
                }
            }
            for _ in sites_before..self.e.code.trap_sites.len() {
                site_flags.push(trap_flag_desc);
            }
            if !ends_block(op) {
                if next == end {
                    if self.entries.contains_key(&end) {
                        self.leave_frame(fpcr_frame, leaf.is_some());
                        self.branch(Destination::Entry(end), false);
                    } else {
                        fallback = true;
                        self.exit(next_va, UNSUPPORTED_OPCODE, fpcr_frame);
                    }
                } else if body.range((pc + 1)..).next().map(|(&key, _)| key) != Some(next) {
                    self.branch(Destination::Local(next), false);
                }
            }
        }
        for (at, call) in cold {
            self.e.resolve(at).map_err(|_| "L1 cold range")?;
            self.e.push(0xf9401791); // ldr x17,[x28,#dispatch_slow_fn]
            if call {
                self.e.push(0xd63f0220); // blr x17, slow trampoline tail-enters target
                let back = self.e.pos();
                self.e.push(B);
                patch_to(&mut self.e, back, at + 2)?;
            } else {
                self.e.push(0xd61f0220);
            }
        }
        for (branches, rip) in unbound {
            for at in branches {
                self.e.resolve(at).map_err(|_| "unbound IAT range")?;
            }
            self.exit(rip, IAT_STUB, fpcr_frame);
        }
        for (idx, site) in std::mem::take(&mut self.e.code.trap_sites)
            .into_iter()
            .enumerate()
        {
            use TrapKind::*;
            // A rejected dynamic operand is a snippet BadTarget. In a PE,
            // retry this instruction in Stage 1 through the v1 opcode exit.
            let kind_code = match site.kind {
                GsBaseNull => 15,
                BadTarget => 12,
                _ => site.kind as u8,
            };
            let flags = site_flags
                .get(idx)
                .copied()
                .unwrap_or(FlagDesc::Materialized);
            points.push(SafepointInput {
                word: site.arm64_word_off,
                rip: site.guest_rip,
                kind_and_flags: kind_code,
                flags,
                state: homes,
            });
            let reason = match site.kind {
                AlignFault => ALIGN_FAULT,
                DivZero => DIV_ZERO,
                DivOverflow => DIV_OVERFLOW,
                InvalidMxcsr | BadTarget => UNSUPPORTED_OPCODE,
                GsBaseNull => GS_BASE_NULL,
                _ => continue,
            };
            *self
                .e
                .code
                .words
                .get_mut(site.arm64_word_off)
                .ok_or("trap PC")? = B;
            self.e
                .resolve(site.arm64_word_off)
                .map_err(|_| "trap branch")?;
            self.exit(site.guest_rip, reason, fpcr_frame);
        }
        for fix in self.relocs.iter().skip(first_reloc) {
            if let Destination::Local(pc) = fix.target {
                patch_to(&mut self.e, fix.at, *locals.get(&pc).ok_or("local label")?)?;
            }
        }
        points.sort_unstable_by_key(|p| (p.word, p.rip, p.kind_and_flags));
        self.deopt += usize::from(fallback);
        let entry_flags = if compact {
            (u16::from(self.pdata_starts.contains(&start)) * ENTRY_FLAG_HAS_GUEST_PDATA)
                | (u16::from(self.rev_entries.contains(&start)) * ENTRY_FLAG_REV_THUNK_ENTRY)
        } else {
            0
        };
        let entry = FnDirEntryV1 {
            arm64_start_off: (begin * 4).try_into().map_err(|_| "function offset")?,
            code_size: ((self.e.pos() - begin) * 4)
                .try_into()
                .map_err(|_| "function size")?,
            guest_start_rva: start,
            guest_size: end - start,
            safepoint_off: 0,
            safepoint_count: 0,
            entry_flags,
            unwind_id: if leaf.is_some() {
                1
            } else if fpcr_frame {
                2
            } else {
                0
            },
            reserved: 0,
        };
        self.pools.add_detailed(entry, &points, self.base)
    }

    fn link(&mut self) -> Result<()> {
        let stub = self.e.pos();
        self.e.code.words.extend([0xf94003b5, 0xd61f02a0]); // ldr x21,[fp]; br x21
        for fix in &self.relocs {
            let dest = match fix.target {
                Destination::Entry(t) => *self.entries.get(&t).ok_or("function target")?,
                Destination::Stub => stub,
                Destination::Local(_) => continue,
            };
            patch_to(&mut self.e, fix.at, dest)?;
            if fix.link {
                *self.e.code.words.get_mut(fix.at).ok_or("BL")? |= 1 << 31;
            }
        }
        Ok(())
    }
}

pub fn compile_pe(
    input: &[u8],
    opts: EmitOpts,
    preserve: bool,
) -> std::result::Result<Compilation, String> {
    compile_pe_optimized(input, opts, preserve, None, false)
}

/// W6-4-N2: Exact forward instruction decoding from reliable function starts
/// (`.pdata`, entry point, exports, TLS, and reachable direct branches/calls).
/// Returns the set of RVAs that immediately follow a genuine direct or indirect CALL.
fn forward_call_continuations(
    image: &PeImage,
    input: &[u8],
    initial_starts: &BTreeMap<u32, u32>,
) -> BTreeSet<u32> {
    let mut starts = initial_starts.clone();
    let mut pending: BTreeSet<u32> = starts.keys().copied().collect();
    let mut continuations = BTreeSet::new();
    while let Some(start) = pending.pop_first() {
        let Ok(end) = limit(&starts, start) else {
            continue;
        };
        let mut todo = BTreeSet::from([start]);
        let mut visited = BTreeSet::new();
        while let Some(pc) = todo.pop_first() {
            if !visited.insert(pc) || visited.len() > 8192 {
                continue;
            }
            let available = (end - pc).min(15) as usize;
            let Some(slice) = (1..=available).rev().find_map(|len| {
                let off = image.rva_to_offset(pc, len)?;
                input.get(off..off.checked_add(len)?)
            }) else {
                continue;
            };
            match file_instruction(slice) {
                Ok((op, len)) => {
                    let Some(next) = pc.checked_add(u32::from(len)) else {
                        continue;
                    };
                    if !ends_block(op) && next < end {
                        todo.insert(next);
                    }
                    match op {
                        FileOp::Indirect { call: true, .. } => {
                            continuations.insert(next);
                        }
                        FileOp::Branch { call, delta, .. } => {
                            if call {
                                continuations.insert(next);
                            }
                            if let Some(target) = next.checked_add_signed(delta) {
                                if !call && (start..end).contains(&target) {
                                    todo.insert(target);
                                } else if let (
                                    Some(stop),
                                    std::collections::btree_map::Entry::Vacant(slot),
                                ) = (extent(image, target), starts.entry(target))
                                {
                                    slot.insert(stop);
                                    pending.insert(target);
                                }
                            }
                        }
                        _ => {}
                    }
                }
                Err(_) => {
                    if let Some(len) = unlifted_x64_len(slice) {
                        if let Some(next) = pc.checked_add(u32::from(len)) {
                            if next < end {
                                todo.insert(next);
                            }
                        }
                    }
                }
            }
        }
    }
    continuations
}

/// Canonical wire form: three LF-terminated header lines and 1..8192
/// strictly increasing rows of decimal RVA, positive count, reason (0..7).
fn hot_entries_with_starts(
    image: &PeImage,
    input: &[u8],
    data: &[u8],
    starts: &BTreeMap<u32, u32>,
) -> Result<BTreeSet<u32>> {
    const BAD: &str = "invalid AOTX_PGO_V1 profile";
    fn decimal(s: &str) -> Option<u64> {
        if !s.as_bytes().iter().all(u8::is_ascii_digit) || (s.len() > 1 && s.starts_with('0')) {
            return None;
        }
        s.parse().ok()
    }
    if data.len() > 512 * 1024 {
        return Err(BAD);
    }
    let mut lines = std::str::from_utf8(data)
        .map_err(|_| BAD)?
        .strip_suffix('\n')
        .ok_or(BAD)?
        .split('\n');
    let digest: String = image.sha256.iter().map(|b| format!("{b:02x}")).collect();
    if lines.next() != Some("AOTX_PGO_V1")
        || lines.next() != Some(&*format!("module_sha256={digest}"))
        || lines.next() != Some(&*format!("image_base={}", image.headers.image_base))
    {
        return Err("invalid PGO header or module identity");
    }
    let confirmed_calls = forward_call_continuations(image, input, starts);
    let mut hot = BTreeSet::new();
    let mut prev = None;
    for (i, row) in lines.enumerate() {
        let mut fields = row.split(' ');
        let mut number = || fields.next().and_then(decimal).ok_or(BAD);
        let pc = u32::try_from(number()?).map_err(|_| BAD)?;
        let count = number()?;
        let reason = number()?;
        if fields.next().is_some()
            || i >= 8192
            || count == 0
            || reason > 7
            || prev.is_some_and(|last| pc <= last)
            || extent(image, pc).is_none()
            || image.rva_to_offset(pc, 1).is_none()
        {
            return Err(BAD);
        }
        prev = Some(pc);
        // W6-4-N2: accept a candidate PGO continuation RVA only if exact forward
        // decoding from function starts proves a genuine CALL ends at `pc`.
        if count < 8 || reason != 0 {
            continue;
        }
        if confirmed_calls.contains(&pc) {
            hot.insert(pc);
        }
    }
    prev.ok_or(BAD)?;
    Ok(hot)
}

#[cfg(test)]
fn hot_entries(image: &PeImage, input: &[u8], data: &[u8]) -> Result<BTreeSet<u32>> {
    let (starts, _, _) = sources(image);
    hot_entries_with_starts(image, input, data, &starts)
}

pub fn compile_pe_optimized(
    input: &[u8],
    mut opts: EmitOpts,
    preserve: bool,
    profile: Option<&[u8]>,
    pdata_stack_opt: bool,
) -> std::result::Result<Compilation, String> {
    let image = pe_parser::parse_pe(input).map_err(|e| e.to_string())?;
    let base = image.headers.image_base;
    base.checked_add(image.headers.size_of_image.into())
        .ok_or("guest VA overflow")?;
    let (mut starts, pdata_starts, rev_entries) = sources(&image);
    let continuations = if let Some(data) = profile {
        opts.compact_map = true;
        let hot = hot_entries_with_starts(&image, input, data, &starts)?;
        for &pc in &hot {
            let end = extent(&image, pc).ok_or("non-executable continuation")?;
            let bound = starts
                .range(..pc)
                .next_back()
                .map(|(_, &limit)| limit)
                .filter(|&v| v > pc)
                .unwrap_or(end);
            starts.entry(pc).or_insert(bound.min(end));
        }
        hot
    } else {
        BTreeSet::new()
    };
    let mut pending: BTreeSet<_> = starts.keys().copied().collect();
    while let Some(start) = pending.pop_first() {
        let end = limit(&starts, start)?;
        for (pc, op) in body(&image, input, start, end) {
            if let Some((FileOp::Branch { call, delta, .. }, len)) = op {
                if let Some(target) = (pc + u32::from(len)).checked_add_signed(delta) {
                    if call || !(start..end).contains(&target) {
                        if let (Some(stop), std::collections::btree_map::Entry::Vacant(slot)) =
                            (extent(&image, target), starts.entry(target))
                        {
                            slot.insert(stop);
                            pending.insert(target);
                        }
                    }
                }
            }
        }
    }
    let registry = ThunkRegistry::standard_winapi();
    let mut split_iat = SplitIat::new();
    let mut iat_raw = BTreeMap::new();
    for dll in &image.imports {
        for sym in &dll.symbols {
            let symbol = if let Some(name) = &sym.name {
                ImportSymbol::Name(name.clone())
            } else {
                ImportSymbol::Ordinal(sym.ordinal.unwrap_or(0))
            };
            split_iat.push_import(base, &dll.dll_name, symbol, sym.iat_rva, &registry, &[]);
            let va = base.wrapping_add(u64::from(sym.iat_rva));
            let raw = image
                .rva_to_offset(sym.iat_rva, 8)
                .and_then(|off| input.get(off..off + 8))
                .and_then(|s| s.try_into().ok())
                .map(u64::from_le_bytes)
                .unwrap_or(0);
            iat_raw.insert(va, raw);
        }
    }
    let mut builder = Builder {
        continuations,
        e: Emitter {
            full: true,
            file_rip: None,
            offsets: Vec::new(),
            returns: Vec::new(),
            opts,
            code: CompiledSnippet::default(),
            branches: Vec::new(),
        },
        base,
        entries: starts.keys().map(|&pc| (pc, 0)).collect(),
        pdata_starts,
        rev_entries,
        split_iat,
        iat_raw,
        relocs: Vec::new(),
        pools: Pools::new(opts.compact_map),
        lookups: 0,
        bound_iat_sites: 0,
        deopt: 0,
    };
    for &start in starts.keys() {
        let end = limit(&starts, start)?;
        let decoded = body(&image, input, start, end);
        let leaf = if pdata_stack_opt {
            Leaf::analyze(&image, start, end, &decoded)
        } else {
            None
        };
        builder.function(start, end, decoded, leaf)?;
        if builder.e.pos() >= 1 << 25 {
            return Err("ARM64 direct branch image limit".into());
        }
    }
    builder.link()?;
    let features = (u32::from(preserve) * PRESERVE_FLAGS_AT_TRAPS)
        | (u32::from(opts.use_flagm || opts.use_flagm2) * FEAT_FLAGM)
        | (u32::from(opts.tso_mode == TsoMode::Lrcpc2) * FEAT_LRCPC);
    let (bytes, metrics) = builder.pools.pack(&image, features, builder.e.code.words)?;
    crate::verify_map::verify_map(&bytes)?;
    Ok(Compilation {
        bytes,
        lifted: starts.len() - builder.deopt,
        deopt: builder.deopt,
        lookups: builder.lookups,
        bound_iat_sites: builder.bound_iat_sites,
        compact_map: opts.compact_map,
        metrics,
    })
}

fn limit(starts: &BTreeMap<u32, u32>, start: u32) -> Result<u32> {
    let end = *starts.get(&start).ok_or("function bound")?;
    Ok(starts
        .range(start + 1..)
        .next()
        .map_or(end, |(&next, _)| end.min(next)))
}

#[cfg(test)]
mod w64_tests {
    use super::*;
    use crate::aot_format::{decode_entry, decode_header, ENTRY};
    const PE: &[u8] = include_bytes!("../../../tests/fixtures/pe/synthetic_minimal_x64.exe");
    const LOCAL: &[u8] = &[0x48, 0x89, 0x4c, 0x24, 8, 0x48, 0x8b, 0x44, 0x24, 8];

    fn fixture(inner: &[u8], unwind: [u8; 6]) -> Vec<u8> {
        let pe = pe_parser::parse_pe(PE).unwrap();
        let mut b = PE.to_vec();
        let off = pe.rva_to_offset(0x1000, 32).unwrap();
        let code = [
            &[0x48, 0x83, 0xec, 0x28][..],
            inner,
            &[0x48, 0x83, 0xc4, 0x28, 0xc3],
        ]
        .concat();
        b[off..off + code.len()].copy_from_slice(&code);
        let u = pe.rva_to_offset(0x3000, 6).unwrap();
        b[u..u + 6].copy_from_slice(&unwind);
        b
    }
    fn compile(b: &[u8], opt: bool) -> Compilation {
        compile_pe_optimized(
            b,
            EmitOpts {
                compact_map: true,
                ..Default::default()
            },
            true,
            None,
            opt,
        )
        .unwrap()
    }
    fn first(a: &[u8]) -> (FnDirEntryV1, Vec<u32>) {
        let h = decode_header(a).unwrap();
        let off = h.fn_dir_off as usize;
        let f = decode_entry(&a[off..off + ENTRY]).unwrap();
        assert_eq!(f.guest_start_rva, 4096);
        let start = (h.aot_code_off + u64::from(f.arm64_start_off)) as usize;
        let words = a[start..start + f.code_size as usize]
            .as_chunks::<4>()
            .0
            .iter()
            .map(|w| u32::from_le_bytes(*w))
            .collect();
        (f, words)
    }
    #[test]
    fn leaf_slots_and_exception_unwind() {
        let b = fixture(LOCAL, [1, 4, 1, 0, 4, 0x42]);
        let normal = compile(&b, false);
        let leaf = compile(&b, true);
        let (f, old) = first(&normal.bytes);
        let (g, new) = first(&leaf.bytes);
        assert_eq!(old[0], ENTER);
        assert!(!new.contains(&ENTER) && !new.contains(&LEAVE));
        assert!(
            new.contains(&mov(W64, AddressReg, Rcx)) && new.contains(&mov(W64, Rax, AddressReg))
        );
        assert!(new.len() < old.len());
        // At the faulting write x4 still describes the allocated Win64
        // frame. Native unwind uses live LR and must not pop the caller.
        assert_eq!(g.safepoint_count + 1, f.safepoint_count);
        assert_eq!((f.unwind_id, g.unwind_id), (0, 1));
        let h = decode_header(&leaf.bytes).unwrap();
        let end = (h.unwind_pool_off + h.unwind_pool_size) as usize;
        assert_eq!(&leaf.bytes[end - 3..end], &[0, 0, 0]);
        let image = pe_parser::parse_pe(&b).unwrap();
        assert_eq!(image.simple_stack_size(&image.pdata[0]), Some(40));
        // The unwind pool is shared by the legacy and compact encodings.
        let v1 = compile_pe_optimized(&b, EmitOpts::default(), true, None, true).unwrap();
        assert_eq!(first(&v1.bytes).0.unwind_id, 1);
        let mut corrupt = leaf.bytes.clone();
        corrupt[end - 1] = 1; // impossible saved register with frame size zero
        assert!(crate::verify_map::verify_map(&corrupt).is_err());
        eprintln!(
            "W64 leaf: {} -> {} bytes; {} -> {} safepoints; whole code {} -> {}",
            f.code_size,
            g.code_size,
            f.safepoint_count,
            g.safepoint_count,
            normal.metrics.code_bytes_unpadded,
            leaf.metrics.code_bytes_unpadded
        );
    }
    #[test]
    fn keep_full_frame_on_escape_calls_seh_or_uncertain_unwind() {
        let simple = [1, 4, 1, 0, 4, 0x42];
        for (middle, unwind) in [
            (&[0x48, 0x8d, 0x44, 0x24, 8][..], simple), // lea
            (&[0xff, 0xd0], simple),                    // indirect call
            (&[0x48, 0x29, 0xc4], simple),              // dynamic allocation
            (&LOCAL[5..], simple),                      // read before store
            (LOCAL, [9, 4, 1, 0, 4, 0x42]),             // handler
            (LOCAL, [1, 4, 1, 0, 4, 0x32]),             // wrong size
            (LOCAL, [1, 4, 1, 0, 3, 0x42]),             // wrong instruction boundary
            (LOCAL, [1, 4, 1, 0, 4, 0x40]),             // push nonvolatile
        ] {
            let b = fixture(middle, unwind);
            assert_eq!(compile(&b, false).bytes, compile(&b, true).bytes);
        }
        assert_eq!(compile(PE, true).bytes, compile(PE, false).bytes);
    }
    #[test]
    fn profile_canonical_module_identity_and_continuation() {
        let b = fixture(&[0xff, 0xd0], [1, 4, 1, 0, 4, 0x42]);
        let image = pe_parser::parse_pe(&b).unwrap();
        let hash: String = image.sha256.iter().map(|b| format!("{b:02x}")).collect();
        let header = format!(
            "AOTX_PGO_V1\nmodule_sha256={hash}\nimage_base={}\n",
            image.headers.image_base
        );
        let parse = |rows: &str| hot_entries(&image, &b, format!("{header}{rows}").as_bytes());
        for bad in [
            "",
            "4102 8 0",
            "4102 8 0\r\n",
            "4102 8 0\n\n",
            "4102 8 0\n4102 8 0\n",
            "4102 8 0\n4101 8 0\n",
            "4102  8 0\n",
            "4102 -1 0\n",
            "4102 8 8\n",
            "4102 0 0\n",
            "4102 8 0 extra\n",
            "04102 8 0\n",
            "4102 18446744073709551616 0\n",
            "12288 1 0\n",
        ] {
            assert!(parse(bad).is_err(), "{bad:?}");
        }
        assert!(parse("4102 7 0\n").unwrap().is_empty());
        assert_eq!(parse("4102 8 0\n").unwrap(), BTreeSet::from([4102]));
        let data = format!("{header}4102 8 0\n");
        let run = |p: &[u8]| compile_pe_optimized(&b, EmitOpts::default(), true, Some(p), false);
        assert!(run(data.replace(&hash, &"0".repeat(64)).as_bytes()).is_err());
        assert!(run(data.replace("image_base=", "image_base=1").as_bytes()).is_err());
        assert!(run(&[255]).is_err());
        let result = run(data.as_bytes()).unwrap();
        assert!(result.compact_map);
        assert_eq!(first(&result.bytes).0.guest_size, 6);
        assert_eq!(result.bytes, run(data.as_bytes()).unwrap().bytes);
    }
}

#[cfg(test)]
mod w71_tests {
    use super::*;
    use crate::{
        aot_format::{decode_entry, decode_header, ENTRY},
        compile_snippet_x64_to_arm64,
    };

    const PE: &[u8] = include_bytes!("../../../tests/fixtures/pe/synthetic_minimal_x64.exe");

    fn patch_pe(fn0: &[u8], fn1: &[u8]) -> Vec<u8> {
        let pe = pe_parser::parse_pe(PE).unwrap();
        let mut b = PE.to_vec();
        let o0 = pe.rva_to_offset(0x1000, fn0.len()).unwrap();
        b[o0..o0 + fn0.len()].copy_from_slice(fn0);
        let o1 = pe.rva_to_offset(0x1040, fn1.len()).unwrap();
        b[o1..o1 + fn1.len()].copy_from_slice(fn1);
        // Update matching RUNTIME_FUNCTION end_rva entries in .pdata by begin_rva.
        let pdata_off = pe.rva_to_offset(0x2000, 24).unwrap();
        for row in 0..2 {
            let at = pdata_off + row * 12;
            let begin = u32::from_le_bytes(b[at..at + 4].try_into().unwrap());
            if begin == 0x1000 && fn0.len() > 32 {
                assert!(fn0.len() <= 64);
                b[at + 4..at + 8].copy_from_slice(&(0x1000u32 + fn0.len() as u32).to_le_bytes());
            } else if begin == 0x1040 && fn1.len() > 32 {
                assert!(fn1.len() <= 128);
                b[at + 4..at + 8].copy_from_slice(&(0x1040u32 + fn1.len() as u32).to_le_bytes());
            }
        }
        b
    }

    fn fn_words(aot: &[u8], idx: usize) -> (FnDirEntryV1, Vec<u32>) {
        let h = decode_header(aot).unwrap();
        let off = h.fn_dir_off as usize + idx * ENTRY;
        let f = decode_entry(&aot[off..off + ENTRY]).unwrap();
        let start = (h.aot_code_off + u64::from(f.arm64_start_off)) as usize;
        let words = aot[start..start + f.code_size as usize]
            .as_chunks::<4>()
            .0
            .iter()
            .map(|w| u32::from_le_bytes(*w))
            .collect();
        (f, words)
    }

    #[test]
    fn w64_n2_rejects_fake_call_bytes_inside_mov_imm64_accepts_real_calls() {
        // 0x1000..0x100a: mov rax, 0xd0ff000000000000 (hides fake `ff d0` right before 0x100a)
        // 0x100a..0x1014: mov rax, 0x0000000015ff0000 (hides fake `ff 15 00 00 00 00` before 0x1014)
        // 0x1014..0x1016: real indirect `call rax` -> continuation 0x1016 (4118)
        // 0x1016..0x101b: real direct `call 0x1040` (rel32 = 0x25) -> continuation 0x101b (4123)
        // 0x101b: ret
        let fn0: &[u8] = &[
            0x48, 0xb8, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xff, 0xd0, // fake FF D0
            0x48, 0xb8, 0x00, 0x00, 0xff, 0x15, 0x00, 0x00, 0x00, 0x00, // fake FF 15 ...
            0xff, 0xd0, // real indirect call rax
            0xe8, 0x25, 0x00, 0x00, 0x00, // real direct call 0x1040
            0xc3, // ret
        ];
        let b = patch_pe(fn0, &[0xc3]);
        let image = pe_parser::parse_pe(&b).unwrap();
        let hash: String = image.sha256.iter().map(|x| format!("{x:02x}")).collect();
        let profile = format!(
            "AOTX_PGO_V1\nmodule_sha256={hash}\nimage_base={}\n\
             4106 32 0\n\
             4116 32 0\n\
             4118 32 0\n\
             4123 32 0\n",
            image.headers.image_base
        );
        let accepted = hot_entries(&image, &b, profile.as_bytes()).unwrap();
        assert!(
            !accepted.contains(&4106),
            "fake FF D0 in mov imm64 accepted"
        );
        assert!(
            !accepted.contains(&4116),
            "fake FF 15 in mov imm64 accepted"
        );
        assert_eq!(accepted, BTreeSet::from([4118, 4123]));
    }

    #[test]
    fn w71_tso_modes_fences_and_locked_atomics() {
        let fn0: &[u8] = &[
            0x48, 0x89, 0x41, 0x08, // mov [rcx+8], rax (simm9 -> stlur)
            0x48, 0x8b, 0x51, 0x10, // mov rdx, [rcx+16] (simm9 -> ldapur)
            0x48, 0x89, 0x81, 0x00, 0x02, 0x00, 0x00, // mov [rcx+0x200], rax (>simm9 -> stlr)
            0x4c, 0x8b, 0x81, 0x00, 0x02, 0x00, 0x00, // mov r8, [rcx+0x200] (>simm9 -> ldapr)
            0x0f, 0xae, 0xf0, // mfence
            0x0f, 0xae, 0xe8, // lfence
            0x0f, 0xae, 0xf8, // sfence
            0x0f, 0x10, 0x01, // movups xmm0, [rcx]
            0x0f, 0x11, 0x01, // movups [rcx], xmm0
            0xc3, // ret
        ];
        let fn1: &[u8] = &[
            0xf0, 0x87, 0x01, // lock xchg [rcx], eax
            0xf0, 0x0f, 0xb1, 0x11, // lock cmpxchg [rcx], edx
            0xf0, 0x0f, 0xc1, 0x11, // lock xadd [rcx], edx
            0xf0, 0x83, 0x4c, 0x24, 0xfc, 0x00, // lock or dword ptr [rsp-4], 0
            0xf3, 0x90, // pause
            0xc3, // ret
        ];
        let b = patch_pe(fn0, fn1);

        let off_default = compile_pe(&b, EmitOpts::default(), true).unwrap();
        let off_explicit = compile_pe(
            &b,
            EmitOpts {
                tso_mode: TsoMode::Off,
                ..Default::default()
            },
            true,
        )
        .unwrap();
        assert_eq!(off_default.bytes, off_explicit.bytes);
        assert_eq!(off_default.deopt, 0);

        let barrier_opts = EmitOpts {
            compact_map: true,
            tso_mode: TsoMode::Barrier,
            ..Default::default()
        };
        let barrier_a = compile_pe(&b, barrier_opts, true).unwrap();
        let barrier_b = compile_pe(&b, barrier_opts, true).unwrap();
        assert_eq!(barrier_a.bytes, barrier_b.bytes);
        assert_eq!(barrier_a.deopt, 0);
        let bh = decode_header(&barrier_a.bytes).unwrap();
        assert_eq!(bh.feature_flags & FEAT_LRCPC, 0);
        let (_, bw0) = fn_words(&barrier_a.bytes, 0);
        assert!(bw0.contains(&DMB_ISH));
        assert!(bw0.contains(&DMB_ISHLD));

        let lrcpc_opts = EmitOpts {
            compact_map: true,
            tso_mode: TsoMode::Lrcpc2,
            ..Default::default()
        };
        let lrcpc_a = compile_pe(&b, lrcpc_opts, true).unwrap();
        let lrcpc_b = compile_pe(&b, lrcpc_opts, true).unwrap();
        assert_eq!(lrcpc_a.bytes, lrcpc_b.bytes);
        assert_eq!(lrcpc_a.deopt, 0);
        let lh = decode_header(&lrcpc_a.bytes).unwrap();
        assert_ne!(lh.feature_flags & FEAT_LRCPC, 0);
        let (_, lw0) = fn_words(&lrcpc_a.bytes, 0);
        let (_, lw1) = fn_words(&lrcpc_a.bytes, 1);
        assert!(lw0.contains(&stlur(64, Lhs, Rcx, 8)));
        assert!(lw0.contains(&ldapur(64, Lhs, Rcx, 16)));
        assert!(lw0.contains(&stlr(64, Lhs, AddressReg)));
        assert!(lw0.contains(&ldapr(64, Lhs, AddressReg)));
        assert!(lw0.contains(&DMB_ISH));
        assert!(lw0.contains(&DMB_ISHLD));
        assert!(lw1.contains(&CLREX));
        assert!(lw1.contains(&DMB_ISH));

        // Invalid LOCK encodings must be rejected by guest_ir.
        assert!(guest_ir::decode_avx(&[0xf0, 0x89, 0x01]).is_err()); // lock mov [rcx], eax
        assert!(guest_ir::decode_avx(&[0xf0, 0x87, 0xc3]).is_err()); // lock xchg ebx, eax (reg)
        assert!(guest_ir::decode_avx(&[0xf0, 0x39, 0x01]).is_err()); // lock cmp [rcx], eax
    }

    #[test]
    fn w71_fast_fp_codegen_fpcr_save_restore_and_game_patterns() {
        // Common game FP patterns: mat4/skinning (mulps/addps/unpcklps/vfmadd231ps),
        // normalization (rsqrtss/rsqrtps/rcpss/rcpps/vrsqrtps/vrcpps), AABB (min/max).
        let fp_kernel: &[u8] = &[
            0x0f, 0x59, 0xc1, // mulps xmm0, xmm1
            0x0f, 0x58, 0xc2, // addps xmm0, xmm2
            0x0f, 0x14, 0xc1, // unpcklps xmm0, xmm1
            0x0f, 0x5d, 0xc1, // minps xmm0, xmm1
            0x0f, 0x5f, 0xc2, // maxps xmm0, xmm2
            0xf3, 0x0f, 0x5d, 0xc1, // minss xmm0, xmm1
            0xf3, 0x0f, 0x5f, 0xc2, // maxss xmm0, xmm2
            0x0f, 0x52, 0xc8, // rsqrtps xmm1, xmm0
            0xf3, 0x0f, 0x52, 0xd0, // rsqrtss xmm2, xmm0
            0x0f, 0x53, 0xd8, // rcpps xmm3, xmm0
            0xf3, 0x0f, 0x53, 0xe0, // rcpss xmm4, xmm0
            0xc4, 0xe2, 0x71, 0xb8, 0xc2, // vfmadd231ps xmm0, xmm1, xmm2
            0xc5, 0xf0, 0x5d, 0xc2, // vminps xmm0, xmm1, xmm2
            0xc5, 0xf0, 0x5f, 0xc2, // vmaxps xmm0, xmm1, xmm2
            0xc5, 0xf8, 0x52, 0xc8, // vrsqrtps xmm1, xmm0
            0xc5, 0xf8, 0x53, 0xd0, // vrcpps xmm2, xmm0
            0xc3, // ret
        ];
        // Also test a function with a direct call into fn1 to check call-boundary FPCR save/restore.
        let caller: &[u8] = &[
            0xe8, 0x3b, 0x00, 0x00, 0x00, // call 0x1040 (next=0x1005, +0x3b = 0x1040)
            0xc3, // ret
        ];
        let b = patch_pe(caller, fp_kernel);

        let strict_opts = EmitOpts {
            compact_map: true,
            ..Default::default()
        };
        let fast_opts = EmitOpts {
            compact_map: true,
            fast_fp: true,
            ..Default::default()
        };
        let strict = compile_pe(&b, strict_opts, true).unwrap();
        let fast_a = compile_pe(&b, fast_opts, true).unwrap();
        let fast_b = compile_pe(&b, fast_opts, true).unwrap();
        assert_eq!(strict.deopt, 0);
        assert_eq!(fast_a.deopt, 0);
        assert_eq!(fast_a.bytes, fast_b.bytes);
        crate::verify_map::verify_map(&fast_a.bytes).unwrap();

        let (sc, _) = fn_words(&strict.bytes, 1);
        let (fc0, fw0) = fn_words(&fast_a.bytes, 0);
        let (fc1, fw1) = fn_words(&fast_a.bytes, 1);
        assert!(
            fc1.code_size < sc.code_size,
            "fast-fp code ({}) should be smaller than strict ({})",
            fc1.code_size,
            sc.code_size
        );
        // Unwind ID 2: 5-word FPCR.FZ prologue, 32-byte aligned frame.
        assert_eq!(fc0.unwind_id, 2);
        assert_eq!(fc1.unwind_id, 2);
        assert_eq!(
            &fw1[..5],
            &[
                ENTER_FPCR,
                MRS_FPCR_TMP,
                STR_FPCR_SLOT,
                ORR_FZ_TMP,
                MSR_FPCR_TMP
            ]
        );
        // Caller restores FPCR before `bl`, re-enables FZ after `bl`, and restores on `ret`.
        assert!(fw0.contains(&LDR_FPCR_SLOT));
        assert!(fw0.contains(&MSR_FPCR_AUX));
        assert!(fw0.contains(&ORR_FZ_AUX));
        assert!(fw0.contains(&LEAVE_FPCR));
        // Direct hardware fmin/fmax/frecpe/frsqrte emitted in fast-fp mode.
        assert!(fw1.contains(&(0x4ea0f400 | (1 << 16)))); // fmin v0.4s, v0.4s, v1.4s
        assert!(fw1.contains(&(0x4e20f400 | (2 << 16)))); // fmax v0.4s, v0.4s, v2.4s
        assert!(fw1.contains(&(0x6ea1d800 | 19))); // frsqrte v19.4s, v0.4s
        assert!(fw1.contains(&(0x4ea1d800 | 19))); // frecpe v19.4s, v0.4s

        // Snippet mode also saves/restores FPCR and shrinks code size.
        let snip_strict = compile_snippet_x64_to_arm64(fp_kernel, EmitOpts::default()).unwrap();
        let snip_fast = compile_snippet_x64_to_arm64(fp_kernel, fast_opts).unwrap();
        assert!(snip_fast.words.len() < snip_strict.words.len());
        assert!(snip_fast.words.contains(&MRS_FPCR_TMP));
        assert!(snip_fast.words.contains(&STP_FPCR_SNIPPET));
        assert!(snip_fast.words.contains(&LDP_FPCR_SNIPPET));
        assert!(snip_fast.words.contains(&MSR_FPCR_TMP));
    }
}
