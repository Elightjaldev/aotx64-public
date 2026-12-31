pub use crate::{memory::*, sse::*};
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DecodeError {
    Truncated { offset: usize },
    UnsupportedOpcode { offset: usize, bytes: Vec<u8> },
    InvalidTarget { offset: usize },
    MissingReturn,
    TooLong,
}
use DecodeError::*;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Width {
    W32,
    W64,
}
impl Width {
    pub fn bits(self) -> u8 {
        if self == Self::W64 {
            64
        } else {
            32
        }
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Arg {
    Reg(u8),
    Imm(u64),
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Alu {
    Add,
    Or,
    Adc,
    Sbb,
    And,
    Sub,
    Xor,
    Cmp,
    Test,
    Neg,
    Inc,
    Dec,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Shift {
    Shl,
    Shr,
    Sar,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FenceKind {
    MFence,
    LFence,
    SFence,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Op {
    Cpuid,
    Xgetbv,
    Fence(FenceKind),
    Vex(crate::vex::Vex),
    Sse(Sse),
    Extra(Extra),
    Mov {
        dst: u8,
        src: Arg,
    },
    Xchg(u8, u8),
    Extend {
        dst: u8,
        src: u8,
        bits: u8,
        high: bool,
        signed: bool,
    },
    Cmov {
        cc: u8,
        dst: u8,
        src: u8,
    },
    Set {
        cc: u8,
        dst: u8,
        high: bool,
    },
    Lea {
        dst: u8,
        base: Option<u8>,
        index: Option<u8>,
        scale: u8,
        disp: i32,
    },
    Binary {
        kind: Alu,
        dst: u8,
        src: Arg,
    },
    Not(u8),
    Shift {
        kind: Shift,
        dst: u8,
        count: Option<u8>,
    },
    Jump {
        cc: Option<u8>,
        target: usize,
    },
    Nop,
    Ret,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Inst {
    pub offset: usize,
    pub len: u8,
    pub width: Width,
    pub op: Op,
}

pub(super) struct Reader<'a> {
    pub(super) bytes: &'a [u8],
    pub(super) pos: usize,
    pub(super) start: usize,
    pub(super) rex: u8,
    pub(super) seg_gs: bool,
    pub(super) lock: bool,
}
impl Reader<'_> {
    pub(super) fn error(&self) -> DecodeError {
        let bytes = self
            .bytes
            .iter()
            .skip(self.start)
            .take(15)
            .copied()
            .collect();
        UnsupportedOpcode {
            offset: self.start,
            bytes,
        }
    }
    pub(super) fn read<const N: usize>(&mut self) -> Result<[u8; N], DecodeError> {
        let end = self.pos.checked_add(N).ok_or(TooLong)?;
        let err = Truncated { offset: self.start };
        let part = self.bytes.get(self.pos..end).ok_or(err)?;
        if end.checked_sub(self.start).ok_or(TooLong)? > 15 {
            return Err(self.error());
        }
        self.pos = end;
        part.try_into().map_err(|_| TooLong)
    }
    pub(super) fn byte(&mut self) -> Result<u8, DecodeError> {
        Ok(u8::from_le_bytes(self.read()?))
    }
    pub(super) fn i32(&mut self) -> Result<i32, DecodeError> {
        Ok(i32::from_le_bytes(self.read()?))
    }
    pub(super) fn rm(&self, b: u8) -> u8 {
        (b & 7) | ((self.rex & 1) << 3)
    }
    pub(super) fn reg(&self, b: u8) -> u8 {
        ((b >> 3) & 7) | ((self.rex & 4) << 1)
    }
    fn byte_reg(&self, r: u8) -> (u8, bool) {
        if self.rex == 0 && r >= 4 {
            (r & 3, true)
        } else {
            (r, false)
        }
    }
    fn pair(&mut self) -> Result<(u8, u8), DecodeError> {
        let b = self.byte()?;
        if b >> 6 != 3 {
            return Err(self.error());
        }
        Ok((self.rm(b), self.reg(b)))
    }
    fn branch(&mut self, cc: Option<u8>, short: bool) -> Result<Op, DecodeError> {
        let delta = if short {
            self.byte()? as i8 as isize
        } else {
            self.i32()? as isize
        };
        let target = self
            .pos
            .checked_add_signed(delta)
            .filter(|&p| p < self.bytes.len())
            .ok_or(InvalidTarget { offset: self.start })?;
        Ok(Op::Jump { cc, target })
    }
    fn address(&mut self, nop: bool) -> Result<Op, DecodeError> {
        let m = self.byte()?;
        let mode = m >> 6;
        if nop && (m >> 3) & 7 != 0 {
            return Err(self.error());
        }
        if mode == 3 {
            return if nop { Ok(Op::Nop) } else { Err(self.error()) };
        }
        let a = self.ea(m)?;
        if nop {
            return Ok(Op::Nop);
        }
        Ok(Op::Lea {
            dst: self.reg(m),
            base: a.base,
            index: a.index,
            scale: a.scale,
            disp: a.disp,
        })
    }
    fn extended(&mut self, b: u8) -> Result<Op, DecodeError> {
        match b {
            0x1f => self.address(true),
            0x40..=0x4f => {
                let (src, dst) = self.pair()?;
                Ok(Op::Cmov {
                    cc: b & 15,
                    dst,
                    src,
                })
            }
            0x80..=0x8f => self.branch(Some(b & 15), false),
            0x90..=0x9f => {
                let (rm, _) = self.pair()?;
                let (dst, high) = self.byte_reg(rm);
                Ok(Op::Set {
                    cc: b & 15,
                    dst,
                    high,
                })
            }
            0xb6 | 0xb7 | 0xbe | 0xbf => {
                let (rm, dst) = self.pair()?;
                let (src, high, bits) = if b & 1 == 0 {
                    let (r, h) = self.byte_reg(rm);
                    (r, h, 8)
                } else {
                    (rm, false, 16)
                };
                Ok(Op::Extend {
                    dst,
                    src,
                    bits,
                    high,
                    signed: b & 8 != 0,
                })
            }
            _ => Err(self.error()),
        }
    }
    pub(super) fn group(n: u8) -> Alu {
        match n & 7 {
            0 => Alu::Add,
            1 => Alu::Or,
            2 => Alu::Adc,
            3 => Alu::Sbb,
            4 => Alu::And,
            5 => Alu::Sub,
            6 => Alu::Xor,
            _ => Alu::Cmp,
        }
    }
    fn opcode(&mut self, b: u8, width: Width) -> Result<Op, DecodeError> {
        use Arg::{Imm, Reg};
        Ok(match b {
            0x0f => {
                let next = self.byte()?;
                self.extended(next)?
            }
            0x90 if self.rex & 1 == 0 => Op::Nop,
            0x90..=0x97 => Op::Xchg(0, self.rm(b)),
            0xb8..=0xbf => {
                let imm = if width == Width::W64 {
                    u64::from_le_bytes(self.read()?)
                } else {
                    self.i32()? as u32 as u64
                };
                Op::Mov {
                    dst: self.rm(b),
                    src: Imm(imm),
                }
            }
            0xc7 => {
                let (dst, ext) = self.pair()?;
                if ext & 7 != 0 {
                    return Err(self.error());
                }
                Op::Mov {
                    dst,
                    src: Imm(self.i32()? as u64),
                }
            }
            0x89 | 0x8b | 0x87 | 0x63 => {
                let (rm, reg) = self.pair()?;
                match b {
                    0x87 => Op::Xchg(rm, reg),
                    0x89 => Op::Mov {
                        dst: rm,
                        src: Reg(reg),
                    },
                    0x63 => Op::Extend {
                        dst: reg,
                        src: rm,
                        bits: 32,
                        high: false,
                        signed: true,
                    },
                    _ => Op::Mov {
                        dst: reg,
                        src: Reg(rm),
                    },
                }
            }
            0x8d => self.address(false)?,
            0x01..=0x3d if matches!(b & 7, 1 | 3 | 5) => {
                let (dst, src) = if b & 7 == 5 {
                    (0, Imm(self.i32()? as u64))
                } else {
                    let (rm, reg) = self.pair()?;
                    if b & 2 == 0 {
                        (rm, Reg(reg))
                    } else {
                        (reg, Reg(rm))
                    }
                };
                Op::Binary {
                    kind: Self::group(b >> 3),
                    dst,
                    src,
                }
            }
            0x81 | 0x83 => {
                let (dst, ext) = self.pair()?;
                let value = if b == 0x83 {
                    self.byte()? as i8 as u64
                } else {
                    self.i32()? as u64
                };
                Op::Binary {
                    kind: Self::group(ext),
                    dst,
                    src: Imm(value),
                }
            }
            0x85 => {
                let (dst, r) = self.pair()?;
                Op::Binary {
                    kind: Alu::Test,
                    dst,
                    src: Reg(r),
                }
            }
            0xa9 => Op::Binary {
                kind: Alu::Test,
                dst: 0,
                src: Imm(self.i32()? as u64),
            },
            0xff | 0xf7 => {
                let (dst, ext) = self.pair()?;
                let (kind, src) = match (b, ext & 7) {
                    (0xff, 0) => (Alu::Inc, Imm(1)),
                    (0xff, 1) => (Alu::Dec, Imm(1)),
                    (0xf7, 0) => (Alu::Test, Imm(self.i32()? as u64)),
                    (0xf7, 2) => return Ok(Op::Not(dst)),
                    (0xf7, 3) => (Alu::Neg, Imm(0)),
                    _ => return Err(self.error()),
                };
                Op::Binary { kind, dst, src }
            }
            0xc1 | 0xd1 | 0xd3 => {
                let (dst, ext) = self.pair()?;
                let kind = match ext & 7 {
                    4 | 6 => Shift::Shl,
                    5 => Shift::Shr,
                    7 => Shift::Sar,
                    _ => return Err(self.error()),
                };
                let count = match b {
                    0xd3 => None,
                    0xd1 => Some(1),
                    _ => Some(self.byte()? & (width.bits() - 1)),
                };
                Op::Shift { kind, dst, count }
            }
            0xeb | 0xe9 => self.branch(None, b == 0xeb)?,
            0x70..=0x7f => self.branch(Some(b & 15), true)?,
            0xc3 => Op::Ret,
            _ => return Err(self.error()),
        })
    }
    fn next(&mut self) -> Result<Inst, DecodeError> {
        self.start = self.pos;
        self.rex = 0;
        self.seg_gs = false;
        self.lock = false;
        let mut b = self.byte()?;
        let mut word_prefix = false;
        let mut rep_prefix = 0u8;
        let mut cs_prefix = false;
        loop {
            match b {
                0x65 => {
                    self.seg_gs = true;
                    b = self.byte()?;
                }
                0x66 => {
                    word_prefix = true;
                    b = self.byte()?;
                }
                0x2e => {
                    cs_prefix = true;
                    b = self.byte()?;
                }
                0xf0 => {
                    self.lock = true;
                    b = self.byte()?;
                }
                0xf2 | 0xf3 => {
                    rep_prefix = b;
                    b = self.byte()?;
                }
                _ => break,
            }
        }
        let prefix = if rep_prefix != 0 {
            rep_prefix
        } else if word_prefix {
            0x66
        } else {
            0
        };
        if (0x40..=0x4f).contains(&b) {
            self.rex = b;
            b = self.byte()?;
        }
        let mut width = if self.rex & 8 != 0 {
            Width::W64
        } else {
            Width::W32
        };
        let vector = if matches!(b, 0xc4 | 0xc5) && self.rex == 0 && prefix == 0 {
            let op = self.vex(b)?;
            if matches!(op,Op::Vex(x) if x.w) {
                width = Width::W64;
            }
            Some(op)
        } else if b == 0x0f && prefix == 0 && matches!(self.bytes.get(self.pos), Some(0xa2 | 1)) {
            Some(self.vex(0x0f)?)
        } else if b == 0x0f && prefix == 0xf3 && self.bytes.get(self.pos) == Some(&0xbc) {
            Some(self.vex(0xf3)?)
        } else if b == 0x0f {
            self.sse(prefix, width)?
        } else {
            None
        };
        let op = if let Some(op) = vector {
            op
        } else if prefix == 0xf3 && b == 0x90 && self.rex == 0 && !word_prefix && !self.lock {
            Op::Nop
        } else if matches!(prefix, 0xf2 | 0xf3) {
            return Err(self.error());
        } else {
            match self.extra(b, width, word_prefix)? {
                Some(op) => op,
                None => self.opcode(b, width)?,
            }
        };
        if self.lock {
            let valid_lock = matches!(
                op,
                Op::Extra(Extra {
                    action: Action::Swap
                        | Action::CmpXchg
                        | Action::Xadd
                        | Action::LockAlu(_)
                        | Action::LockNot,
                    dst: Operand::Mem(_),
                    ..
                })
            );
            if !valid_lock {
                return Err(self.error());
            }
        }
        if cs_prefix && op != Op::Nop {
            return Err(self.error());
        }
        if self.seg_gs {
            let has_gs_mem = match op {
                Op::Extra(e) if e.action != Action::Lea => {
                    matches!(e.dst, Operand::Mem(a) if a.seg_gs)
                        || matches!(e.src, Operand::Mem(a) if a.seg_gs)
                }
                Op::Vex(e) => matches!(e.rm, Operand::Mem(a) if a.seg_gs),
                Op::Sse(e) => matches!(e.rm, Operand::Mem(a) if a.seg_gs),
                _ => false,
            };
            if !has_gs_mem {
                return Err(self.error());
            }
        }
        if word_prefix && !matches!(op, Op::Nop | Op::Extra(_) | Op::Sse(_)) {
            return Err(self.error());
        }
        let len = self.pos.checked_sub(self.start).ok_or(TooLong)? as u8;
        Ok(Inst {
            offset: self.start,
            len,
            width,
            op,
        })
    }
}

/// Compatibility entry point for callers that require the pre-AVX subset.
/// In particular a VEX opcode is not a legacy SSE instruction.
pub fn decode(bytes: &[u8]) -> Result<Vec<Inst>, DecodeError> {
    decode_stream(bytes, false)
}
/// Full W6-3a stream, also used by the SSA lifter. PE instructions use the
/// same Reader::next directly because control edges need a different policy.
pub fn decode_avx(bytes: &[u8]) -> Result<Vec<Inst>, DecodeError> {
    decode_stream(bytes, true)
}
fn decode_stream(bytes: &[u8], avx: bool) -> Result<Vec<Inst>, DecodeError> {
    let mut reader = Reader {
        bytes,
        pos: 0,
        start: 0,
        rex: 0,
        seg_gs: false,
        lock: false,
    };
    let mut result = Vec::new();
    while reader.pos < bytes.len() {
        if result.len() >= 4096 {
            return Err(TooLong);
        }
        let inst = reader.next()?;
        if !avx
            && matches!(
                inst.op,
                Op::Vex(_)
                    | Op::Sse(Sse {
                        kind: SseKind::Rcp | SseKind::Rsqrt,
                        ..
                    })
            )
        {
            return Err(reader.error());
        }
        result.push(inst);
    }
    Ok(result)
}

/// File control edges can go outside the current slice. Keep the snippet
/// decoder's stricter closed-world branch checks unchanged.
#[derive(Clone, Copy, Debug)]
pub enum FileOp {
    Normal(Inst),
    Branch {
        delta: i32,
        cc: Option<u8>,
        call: bool,
    },
    Indirect {
        src: Operand,
        call: bool,
    },
}
pub fn file_instruction(bytes: &[u8]) -> Result<(FileOp, u8), DecodeError> {
    let mut r = Reader {
        bytes,
        pos: 0,
        start: 0,
        rex: 0,
        seg_gs: false,
        lock: false,
    };
    let mut op = r.byte()?;
    if op == 0x65 {
        r.seg_gs = true;
        op = r.byte()?;
    }
    if (0x40..=0x4f).contains(&op) {
        r.rex = op;
        op = r.byte()?;
    }
    let edge = match op {
        0xe8 | 0xe9 | 0xeb | 0x70..=0x7f if !r.seg_gs => FileOp::Branch {
            delta: if matches!(op, 0xe8 | 0xe9) {
                r.i32()?
            } else {
                i32::from(r.byte()? as i8)
            },
            cc: (op < 0x80).then_some(op & 15),
            call: op == 0xe8,
        },
        0x0f if !r.seg_gs && matches!(bytes.get(r.pos), Some(0x80..=0x8f)) => FileOp::Branch {
            cc: Some(r.byte()? & 15),
            delta: r.i32()?,
            call: false,
        },
        0xff if bytes
            .get(r.pos)
            .is_some_and(|b| matches!((b >> 3) & 7, 2 | 4) && (!r.seg_gs || (b >> 6) != 3)) =>
        {
            let m = r.byte()?;
            let src = if m >> 6 == 3 {
                Operand::Reg(r.rm(m))
            } else {
                Operand::Mem(r.ea(m)?)
            };
            FileOp::Indirect {
                src,
                call: (m >> 3) & 7 == 2,
            }
        }
        _ => {
            r.pos = 0;
            r.seg_gs = false;
            let inst = r.next()?;
            return Ok((FileOp::Normal(inst), inst.len));
        }
    };
    Ok((edge, r.pos as u8))
}

/// Exact forward instruction-length stepper for non-control x86-64 instructions
/// that `file_instruction` does not lift into IR (e.g. `66 85 c0` `testw %ax,%ax`,
/// `rep movs/stos`, `bt/bsf/bsr/shld/shrd`). Never classifies an instruction as a
/// CALL or branch; used exclusively to keep forward CFG verification synchronized
/// with true instruction boundaries without changing lifted codegen.
pub fn unlifted_x64_len(bytes: &[u8]) -> Option<u8> {
    let mut r = Reader {
        bytes,
        pos: 0,
        start: 0,
        rex: 0,
        seg_gs: false,
        lock: false,
    };
    let mut op16 = false;
    let mut b = r.byte().ok()?;
    loop {
        match b {
            0x26 | 0x2e | 0x36 | 0x3e | 0x64 | 0x65 | 0xf0 | 0xf2 | 0xf3 => b = r.byte().ok()?,
            0x66 => {
                op16 = true;
                b = r.byte().ok()?;
            }
            0x67 => return None,
            _ => break,
        }
    }
    if (0x40..=0x4f).contains(&b) {
        r.rex = b;
        b = r.byte().ok()?;
    }
    let imm_sz = |r: &mut Reader<'_>, n: usize| -> Option<()> {
        for _ in 0..n {
            r.byte().ok()?;
        }
        Some(())
    };
    let modrm = |r: &mut Reader<'_>| -> Option<u8> {
        let m = r.byte().ok()?;
        if m >> 6 != 3 {
            r.ea(m).ok()?;
        }
        Some(m)
    };
    let rex_w = (r.rex & 8) != 0;
    let imm_w = if op16 && !rex_w { 2 } else { 4 };
    match b {
        0x90..=0x9f | 0xa4..=0xa7 | 0xaa..=0xaf | 0xf5 | 0xf8..=0xfd => {}
        0x04..=0x3c if (b & 7) == 4 => imm_sz(&mut r, 1)?,
        0x05..=0x3d if (b & 7) == 5 => imm_sz(&mut r, imm_w)?,
        0xa8 => imm_sz(&mut r, 1)?,
        0xa9 => imm_sz(&mut r, imm_w)?,
        0xb0..=0xb7 => imm_sz(&mut r, 1)?,
        0xb8..=0xbf => imm_sz(&mut r, if rex_w { 8 } else { imm_w })?,
        0x00..=0x3b if (b & 7) <= 3 => {
            modrm(&mut r)?;
        }
        0x63 | 0x84..=0x8b | 0x8d | 0x8f | 0xd0..=0xd3 => {
            modrm(&mut r)?;
        }
        0x69 => {
            modrm(&mut r)?;
            imm_sz(&mut r, imm_w)?;
        }
        0x6b | 0x80 | 0x83 | 0xc0 | 0xc1 | 0xc6 => {
            modrm(&mut r)?;
            imm_sz(&mut r, 1)?;
        }
        0x81 | 0xc7 => {
            modrm(&mut r)?;
            imm_sz(&mut r, imm_w)?;
        }
        0xf6 | 0xf7 => {
            let m = modrm(&mut r)?;
            if ((m >> 3) & 7) <= 1 {
                imm_sz(&mut r, if b == 0xf6 { 1 } else { imm_w })?;
            }
        }
        0xfe => {
            let m = modrm(&mut r)?;
            if ((m >> 3) & 7) > 1 {
                return None;
            }
        }
        0x0f => {
            let b2 = r.byte().ok()?;
            match b2 {
                0xc8..=0xcf => {}
                0xa3 | 0xa5 | 0xab | 0xad | 0xaf | 0xb3 | 0xbb | 0xbc | 0xbd | 0xbe | 0xbf
                | 0xb6 | 0xb7 => {
                    modrm(&mut r)?;
                }
                0xa4 | 0xac | 0xba => {
                    modrm(&mut r)?;
                    imm_sz(&mut r, 1)?;
                }
                _ => return None,
            }
        }
        _ => return None,
    }
    u8::try_from(r.pos).ok().filter(|&n| (1..=15).contains(&n))
}
