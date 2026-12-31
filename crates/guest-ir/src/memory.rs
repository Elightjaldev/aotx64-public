//! Addressing and instruction forms that need the full guest machine.
use crate::decode::{Alu, DecodeError, Op, Reader, Shift, Width};

pub const GUEST_SNIPPET_BASE: u64 = 0x1000_0000;
pub const EXIT_ADDRESS: u64 = GUEST_SNIPPET_BASE + 0x8000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Address {
    pub base: Option<u8>,
    pub index: Option<u8>,
    pub scale: u8,
    pub disp: i32,
    pub rip_relative: bool,
    pub seg_gs: bool,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Operand {
    Reg(u8),
    High(u8),
    Mem(Address),
    Imm(u64),
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Action {
    Move,
    Extend { signed: bool, dest_bits: u8 },
    Lea,
    Swap,
    CmpXchg,
    Xadd,
    LockAlu(Alu),
    LockNot,
    Cmov(u8),
    Set(u8),
    Alu(Alu),
    Not,
    Shift(Shift, Option<u8>),
    Push,
    Pop,
    Call,
    Return(u16),
    Mul { signed: bool },
    Imul(Option<i64>),
    Div { signed: bool },
    SignPair,
    SignAx,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Extra {
    pub action: Action,
    pub dst: Operand,
    pub src: Operand,
    pub bits: u8,
}

impl Extra {
    pub fn writes_flags(self) -> bool {
        matches!(
            self.action,
            Action::Alu(_)
                | Action::LockAlu(_)
                | Action::CmpXchg
                | Action::Xadd
                | Action::Shift(..)
                | Action::Div { .. }
                | Action::Mul { .. }
                | Action::Imul(_)
        )
    }
    pub fn operands(self) -> (Vec<u8>, Vec<u8>) {
        use Action::*;
        let mut reads = Vec::new();
        let mut writes = Vec::new();
        for operand in [self.dst, self.src] {
            match operand {
                Operand::Reg(r) | Operand::High(r) => reads.push(r),
                Operand::Mem(a) => reads.extend(a.base.into_iter().chain(a.index)),
                _ => {}
            }
        }
        if matches!(self.action, Push | Pop | Call | Return(_)) {
            reads.push(4);
            writes.push(4);
        }
        if matches!(self.action, Mul { .. } | Div { .. }) {
            reads.extend([0, 2]);
            writes.extend([0, 2]);
        }
        if self.action == CmpXchg {
            reads.push(0);
            writes.push(0);
        }
        if matches!(self.action, Shift(_, None)) {
            reads.push(1);
        }
        if !matches!(self.action, Alu(super::Alu::Cmp | super::Alu::Test)) {
            if let Operand::Reg(r) | Operand::High(r) = self.dst {
                writes.push(r);
            }
        }
        if matches!(self.action, Swap | Xadd) {
            if let Operand::Reg(r) | Operand::High(r) = self.src {
                writes.push(r);
            }
        }
        reads.sort_unstable();
        reads.dedup();
        writes.sort_unstable();
        writes.dedup();
        (reads, writes)
    }
}

impl Reader<'_> {
    pub(super) fn ea(&mut self, m: u8) -> Result<Address, DecodeError> {
        let mode = m >> 6;
        if mode == 3 {
            return Err(self.error());
        }
        let sib = m & 7 == 4;
        let mut index = None;
        let mut scale = 0;
        let mut base = self.rm(m);
        if sib {
            let s = self.byte()?;
            base = self.rm(s);
            let ix = ((s >> 3) & 7) | ((self.rex & 2) << 2);
            if ix != 4 {
                index = Some(ix);
            }
            scale = s >> 6;
        }
        let absent = mode == 0 && base & 7 == 5;
        let disp = if absent || mode == 2 {
            self.i32()?
        } else if mode == 1 {
            self.byte()? as i8 as i32
        } else {
            0
        };
        Ok(Address {
            base: (!absent).then_some(base),
            index,
            scale,
            disp,
            rip_relative: absent && !sib,
            seg_gs: self.seg_gs,
        })
    }
    fn register(&self, r: u8, bits: u8) -> Operand {
        if bits == 8 && self.rex == 0 && r >= 4 {
            Operand::High(r & 3)
        } else {
            Operand::Reg(r)
        }
    }
    fn immediate(&mut self, bits: u8) -> Result<Operand, DecodeError> {
        Ok(Operand::Imm(match bits {
            8 => self.byte()? as u64,
            16 => u16::from_le_bytes(self.read()?) as u64,
            _ => self.i32()? as u64,
        }))
    }
    pub(super) fn extra(&mut self, b: u8, w: Width, word: bool) -> Result<Option<Op>, DecodeError> {
        use Action as A;
        use Operand::*;
        let size = if word && w == Width::W32 {
            16
        } else {
            w.bits()
        };
        let op = |action, dst, src, bits| {
            Some(Op::Extra(Extra {
                action,
                dst,
                src,
                bits,
            }))
        };
        let z = Imm(0);
        if !word && !self.seg_gs {
            if b <= 0x3c && b & 7 == 4 {
                return Ok(op(
                    A::Alu(Self::group(b >> 3)),
                    Reg(0),
                    Imm(u64::from(self.byte()?)),
                    8,
                ));
            }
            if b == 0xa8 {
                return Ok(op(
                    A::Alu(Alu::Test),
                    Reg(0),
                    Imm(u64::from(self.byte()?)),
                    8,
                ));
            }
            if (0xb0..=0xb7).contains(&b) {
                return Ok(op(
                    A::Move,
                    self.register(self.rm(b), 8),
                    Imm(u64::from(self.byte()?)),
                    8,
                ));
            }
        }
        if matches!(b, 0x50..=0x5f | 0x68 | 0x6a | 0xe8 | 0xc2 | 0x98 | 0x99) {
            if word {
                return Err(self.error());
            }
            return Ok(match b {
                0x50..=0x57 => op(A::Push, z, Reg(self.rm(b)), 64),
                0x58..=0x5f => op(A::Pop, Reg(self.rm(b)), z, 64),
                0x68 => op(A::Push, z, Imm(self.i32()? as u64), 64),
                0x6a => op(A::Push, z, Imm(self.byte()? as i8 as u64), 64),
                0xc2 => op(A::Return(u16::from_le_bytes(self.read()?)), z, z, 64),
                0xe8 => {
                    let delta = self.i32()?;
                    let target = self
                        .pos
                        .checked_add_signed(delta as isize)
                        .filter(|&t| t < self.bytes.len())
                        .ok_or(DecodeError::InvalidTarget { offset: self.start })?;
                    op(A::Call, z, Imm(GUEST_SNIPPET_BASE + target as u64), 64)
                }
                0x98 => op(A::SignAx, Reg(0), Reg(0), size),
                _ => op(A::SignPair, Reg(2), Reg(0), size),
            });
        }
        let saved = self.pos;
        let ext = b == 0x0f;
        let byte = if ext { self.byte()? } else { b };
        let is_alu = byte <= 0x3b && byte & 7 <= 3;
        let supported = if ext {
            matches!(
                byte,
                0x40..=0x4f | 0x90..=0x9f | 0xaf | 0xb0 | 0xb1 | 0xb6 | 0xb7 | 0xbe | 0xbf | 0xc0 | 0xc1
            )
        } else {
            is_alu
                || matches!(byte,0x63|0x69|0x6b|0x80|0x81|0x83..=0x8b|0x8d|0x8f|0xc0|0xc1|0xc6|0xc7|0xd0..=0xd3|0xf6|0xf7|0xfe|0xff)
        };
        if !supported {
            self.pos = saved;
            return Ok(None);
        }
        let m = self.byte()?;
        let group = (m >> 3) & 7;
        let is_byte = if ext {
            matches!(byte, 0xb0 | 0xc0)
        } else {
            matches!(
                byte,
                0x80 | 0x84 | 0x86 | 0x88 | 0x8a | 0xc0 | 0xc6 | 0xd0 | 0xd2 | 0xf6 | 0xfe
            ) || (is_alu && byte & 1 == 0)
        };
        let long = if ext {
            matches!(byte, 0xaf | 0xb0 | 0xb1 | 0xc0 | 0xc1)
        } else {
            matches!(byte, 0x69 | 0x6b | 0x8f)
                || (is_byte && byte != 0x86)
                || byte == 0xff && matches!(group, 2 | 6)
                || byte == 0xf7 && group >= 4
        };
        if long && size == 16 && !is_byte && !(ext && matches!(byte, 0xb1 | 0xc1)) {
            return Err(self.error());
        }
        if m >> 6 == 3 && !long || !ext && byte == 0x8d && !(m >> 6 == 0 && m & 7 == 5) {
            self.pos = saved;
            return Ok(None);
        }
        let bits = if ext {
            match byte {
                0x90..=0x9f | 0xb0 | 0xb6 | 0xbe | 0xc0 => 8,
                0xb7 | 0xbf => 16,
                _ => size,
            }
        } else if byte == 0x63 {
            32
        } else if is_byte {
            8
        } else {
            size
        };
        let rm = if m >> 6 == 3 {
            self.register(self.rm(m), bits)
        } else {
            Mem(self.ea(m)?)
        };
        let reg = Reg(self.reg(m));
        let r = self.register(self.reg(m), bits);
        if ext {
            if size == 16
                && !matches!(byte, 0x40..=0x4f | 0x90..=0x9f | 0xb0 | 0xb1 | 0xb6 | 0xbe | 0xc0 | 0xc1)
            {
                return Err(self.error());
            }
            return Ok(match byte {
                0xaf => op(A::Imul(None), reg, rm, size),
                0xb0 | 0xb1 => op(A::CmpXchg, rm, r, bits),
                0xc0 | 0xc1 => op(A::Xadd, rm, r, bits),
                0x40..=0x4f => op(A::Cmov(byte & 15), reg, rm, bits),
                0x90..=0x9f => op(A::Set(byte & 15), rm, z, 8),
                _ => op(
                    A::Extend {
                        signed: byte & 8 != 0,
                        dest_bits: size,
                    },
                    reg,
                    rm,
                    bits,
                ),
            });
        }
        if word && matches!(byte, 0x63 | 0x8d) {
            return Err(self.error());
        }
        Ok(match byte {
            0x8d => op(A::Lea, reg, rm, size),
            0x63 => op(
                A::Extend {
                    signed: true,
                    dest_bits: size,
                },
                reg,
                rm,
                32,
            ),
            0x69 | 0x6b => {
                let imm = if byte == 0x69 {
                    self.i32()? as i64
                } else {
                    self.byte()? as i8 as i64
                };
                op(A::Imul(Some(imm)), reg, rm, size)
            }
            0x88 | 0x89 => op(A::Move, rm, r, bits),
            0x8a | 0x8b => op(A::Move, r, rm, bits),
            0xc6 | 0xc7 if group == 0 => op(A::Move, rm, self.immediate(bits)?, bits),
            0x86 | 0x87 => op(A::Swap, rm, r, bits),
            0x8f if group == 0 => op(A::Pop, rm, z, 64),
            0xff if group == 2 => op(A::Call, z, rm, 64),
            0xff if group == 6 => op(A::Push, z, rm, 64),
            0xfe | 0xff if group < 2 => {
                let alu = if group == 0 { Alu::Inc } else { Alu::Dec };
                op(
                    if self.lock {
                        A::LockAlu(alu)
                    } else {
                        A::Alu(alu)
                    },
                    rm,
                    Imm(1),
                    bits,
                )
            }
            0xf6 | 0xf7 => match group {
                0 => op(A::Alu(Alu::Test), rm, self.immediate(bits)?, bits),
                2 => op(if self.lock { A::LockNot } else { A::Not }, rm, z, bits),
                3 => op(
                    if self.lock {
                        A::LockAlu(Alu::Neg)
                    } else {
                        A::Alu(Alu::Neg)
                    },
                    rm,
                    z,
                    bits,
                ),
                4 | 5 if bits >= 32 => op(A::Mul { signed: group == 5 }, z, rm, bits),
                6 | 7 if bits >= 32 => op(A::Div { signed: group == 7 }, z, rm, bits),
                _ => return Err(self.error()),
            },
            0x80 | 0x81 | 0x83 => {
                let imm = if byte == 0x83 {
                    Imm(self.byte()? as i8 as u64)
                } else {
                    self.immediate(bits)?
                };
                let alu = Self::group(group);
                let act = if self.lock && alu != Alu::Cmp {
                    A::LockAlu(alu)
                } else {
                    A::Alu(alu)
                };
                op(act, rm, imm, bits)
            }
            0xc0 | 0xc1 | 0xd0..=0xd3 => {
                let kind = match group {
                    4 | 6 => Shift::Shl,
                    5 => Shift::Shr,
                    7 => Shift::Sar,
                    _ => return Err(self.error()),
                };
                let count = match byte {
                    0xd0 | 0xd1 => Some(1),
                    0xd2 | 0xd3 => None,
                    _ => Some(self.byte()? & if bits == 64 { 63 } else { 31 }),
                };
                op(A::Shift(kind, count), rm, z, bits)
            }
            0x84 | 0x85 => op(A::Alu(Alu::Test), rm, r, bits),
            _ if is_alu => {
                let alu = Self::group(byte >> 3);
                if byte & 2 == 0 {
                    let act = if self.lock && alu != Alu::Cmp {
                        A::LockAlu(alu)
                    } else {
                        A::Alu(alu)
                    };
                    op(act, rm, r, bits)
                } else {
                    op(A::Alu(alu), r, rm, bits)
                }
            }
            _ => return Err(self.error()),
        })
    }
}
