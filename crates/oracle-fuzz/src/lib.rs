//! Deterministic reference state and register-only x86-64 semantics for W0.
//! No decoder, host CPU flags, random seeds or native runtime dependencies.

pub const CF: u32 = 1 << 0;
pub const PF: u32 = 1 << 2;
pub const AF: u32 = 1 << 4;
pub const ZF: u32 = 1 << 6;
pub const SF: u32 = 1 << 7;
pub const DF: u32 = 1 << 10;
pub const OF: u32 = 1 << 11;
pub const ARITH_FLAGS: u32 = CF | PF | AF | ZF | SF | OF;
pub const TRACKED_FLAGS: u32 = ARITH_FLAGS | DF;

#[derive(Default, Debug, Clone, PartialEq, Eq)]
pub struct GuestState {
    pub rip: u64,
    pub gpr: [u64; 16],
    pub xmm: [[u8; 16]; 16],
    pub eflags: u32,
    pub mxcsr: u32,
    pub mem_digest: [u8; 32],
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Mismatch {
    pub field: String,
    pub expected: u64,
    pub actual: u64,
}

#[derive(Default, Debug, Clone, PartialEq, Eq)]
pub struct StateDiff {
    pub mismatches: Vec<Mismatch>,
}

impl StateDiff {
    pub fn is_empty(&self) -> bool {
        self.mismatches.is_empty()
    }

    fn check(&mut self, field: impl FnOnce() -> String, expected: u64, actual: u64) {
        if expected != actual {
            self.mismatches.push(Mismatch {
                field: field(),
                expected,
                actual,
            });
        }
    }
}

/// `mask` selects defined EFLAGS bits. All other fields are always compared.
/// Stable order: RIP, GPRs, XMM bytes, ascending flag bits, MXCSR, digest bytes.
pub fn diff_guest_states(expected: &GuestState, actual: &GuestState, mask: u32) -> StateDiff {
    let mut diff = StateDiff::default();
    diff.check(|| "RIP".into(), expected.rip, actual.rip);
    for (i, (&left, &right)) in expected.gpr.iter().zip(&actual.gpr).enumerate() {
        diff.check(|| format!("GPR[{i}]"), left, right);
    }
    for (i, (left, right)) in expected.xmm.iter().zip(&actual.xmm).enumerate() {
        for (j, (&a, &b)) in left.iter().zip(right).enumerate() {
            diff.check(|| format!("XMM[{i}][{j}]"), a.into(), b.into());
        }
    }
    let mut changed = (expected.eflags ^ actual.eflags) & mask;
    while changed != 0 {
        let index = changed.trailing_zeros();
        let bit = 1u32 << index;
        let label = match bit {
            CF => "CF",
            PF => "PF",
            AF => "AF",
            ZF => "ZF",
            SF => "SF",
            DF => "DF",
            OF => "OF",
            _ => &format!("EFLAGS[{index}]"),
        };
        diff.check(
            || label.into(),
            u64::from(expected.eflags & bit != 0),
            u64::from(actual.eflags & bit != 0),
        );
        changed &= !bit;
    }
    diff.check(
        || "MXCSR".into(),
        expected.mxcsr.into(),
        actual.mxcsr.into(),
    );
    for (i, (&left, &right)) in expected
        .mem_digest
        .iter()
        .zip(&actual.mem_digest)
        .enumerate()
    {
        diff.check(|| format!("mem_digest[{i}]"), left.into(), right.into());
    }
    diff
}

/// RHS is the already decoded 64-bit value, not an instruction encoding.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Op {
    MovImm64(u64),
    Add(u64),
    Sub(u64),
    Cmp(u64),
    Xor(u64),
    And(u64),
    Or(u64),
    Inc,
    Dec,
}

impl Op {
    /// Logic operations leave AF architecturally undefined. The oracle computes
    /// a deterministic zero but callers should exclude it from comparison.
    pub fn flag_mask(self) -> u32 {
        match self {
            Self::Xor(_) | Self::And(_) | Self::Or(_) => TRACKED_FLAGS & !AF,
            _ => TRACKED_FLAGS,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StepError {
    InvalidLength,
    InvalidRegister,
}

fn szp(result: u64) -> u32 {
    let mut bits = 0;
    if result == 0 {
        bits |= ZF;
    }
    if result >> 63 != 0 {
        bits |= SF;
    }
    if (result as u8).count_ones() & 1 == 0 {
        bits |= PF;
    }
    bits
}

fn arithmetic(lhs: u64, rhs: u64, subtract: bool) -> (u64, u32) {
    let (result, carry) = if subtract {
        lhs.overflowing_sub(rhs)
    } else {
        lhs.overflowing_add(rhs)
    };
    let mut flags = szp(result);
    if carry {
        flags |= CF;
    }
    if (lhs ^ rhs ^ result) & 0x10 != 0 {
        flags |= AF;
    }
    let sign_inputs = if subtract { lhs ^ rhs } else { !(lhs ^ rhs) };
    if (sign_inputs & (lhs ^ result)) >> 63 != 0 {
        flags |= OF;
    }
    (result, flags)
}

/// Commit one decoded instruction. Reject invalid operands before changing state.
pub fn step(
    state: &mut GuestState,
    dst: usize,
    op: Op,
    instruction_len: u8,
) -> Result<(), StepError> {
    if !(1..=15).contains(&instruction_len) {
        return Err(StepError::InvalidLength);
    }
    let slot = state.gpr.get_mut(dst).ok_or(StepError::InvalidRegister)?;
    let lhs = *slot;
    let logic = |result| (result, szp(result));
    let (result, flags) = match op {
        Op::MovImm64(value) => (value, state.eflags & ARITH_FLAGS),
        Op::Add(rhs) => arithmetic(lhs, rhs, false),
        Op::Sub(rhs) | Op::Cmp(rhs) => arithmetic(lhs, rhs, true),
        Op::Inc | Op::Dec => {
            let (result, bits) = arithmetic(lhs, 1, op == Op::Dec);
            (result, (bits & !CF) | (state.eflags & CF))
        }
        Op::Xor(rhs) => logic(lhs ^ rhs),
        Op::And(rhs) => logic(lhs & rhs),
        Op::Or(rhs) => logic(lhs | rhs),
    };
    if !matches!(op, Op::Cmp(_)) {
        *slot = result;
    }
    state.eflags = (state.eflags & !ARITH_FLAGS) | flags;
    state.rip = state.rip.wrapping_add(instruction_len.into());
    Ok(())
}

pub mod w1_cases;

pub mod w1_2_cases;

pub mod w1_3_cases;
