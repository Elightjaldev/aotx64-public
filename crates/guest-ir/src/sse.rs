//! Legacy (non-VEX) SSE and SSE2. `reg` is the ModRM.reg field except for
//! immediate packed shifts. `bits` is the lane width, not the memory extent.
use crate::decode::{DecodeError, FenceKind, Op, Operand, Reader, Width};
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SseKind {
    Move,
    MoveInt,
    MoveLow,
    Mxcsr,
    Add,
    Sub,
    Mul,
    Div,
    Sqrt,
    Rcp,
    Rsqrt,
    Min,
    Max,
    And,
    AndNot,
    Or,
    Xor,
    Compare(u8),
    Comi {
        quiet: bool,
    },
    FromInt,
    ToInt {
        truncate: bool,
    },
    ChangePrecision,
    FromDq,
    ToDq {
        truncate: bool,
    },
    PackedAdd,
    PackedSub,
    Equal,
    Greater,
    Shuffle(u8),
    Permute(u8),
    Zip {
        high: bool,
    },
    Shift {
        right: bool,
        signed: bool,
        count: u8,
    },
    ByteShift {
        right: bool,
        count: u8,
    },
    Mask,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Sse {
    pub kind: SseKind,
    pub reg: u8,
    pub rm: Operand,
    pub bits: u8,
    pub scalar: bool,
    pub store: bool,
    pub aligned: bool,
}
impl Sse {
    pub fn fp(self) -> bool {
        use SseKind::*;
        matches!(
            self.kind,
            Add | Sub
                | Mul
                | Div
                | Sqrt
                | Rcp
                | Rsqrt
                | Min
                | Max
                | Compare(_)
                | Comi { .. }
                | FromInt
                | ToInt { .. }
                | ChangePrecision
                | FromDq
                | ToDq { .. }
        )
    }
    pub fn mem_bits(self, w: Width) -> u8 {
        if self.kind == SseKind::FromInt {
            w.bits()
        } else if self.scalar {
            self.bits
        } else {
            128
        }
    }
}
impl Reader<'_> {
    pub(super) fn sse(&mut self, p: u8, w: Width) -> Result<Option<Op>, DecodeError> {
        use SseKind::*;
        let saved = self.pos;
        let b = self.byte()?;
        let mut scalar = matches!(p, 0xf2 | 0xf3);
        let mut bits = if matches!(p, 0x66 | 0xf2) { 64 } else { 32 };
        let mut aligned = false;
        let mut store = false;
        let mut kind = match (p, b) {
            (_, 0x10 | 0x11) | (0 | 0x66, 0x28 | 0x29) | (0x66 | 0xf3, 0x6f | 0x7f) => {
                aligned = matches!(b, 0x28 | 0x29) || p == 0x66 && matches!(b, 0x6f | 0x7f);
                scalar &= b < 0x20;
                store = b == 0x11 || b == 0x29 || b == 0x7f;
                Move
            }
            (0x66, 0x6e | 0x7e) => {
                scalar = true;
                bits = w.bits();
                store = b == 0x7e;
                MoveInt
            }
            (0xf3, 0x7e) | (0x66, 0xd6) => {
                scalar = true;
                bits = 64;
                store = b == 0xd6;
                MoveLow
            }
            (0, 0xae) => {
                scalar = true;
                Mxcsr
            }
            (_, 0x58) => Add,
            (_, 0x5c) => Sub,
            (_, 0x59) => Mul,
            (_, 0x5e) => Div,
            (_, 0x51) => Sqrt,
            (0 | 0xf3, 0x52) => Rsqrt,
            (0 | 0xf3, 0x53) => Rcp,
            (_, 0x5d) => Min,
            (_, 0x5f) => Max,
            (0 | 0x66, 0x14 | 0x15) => Zip { high: b == 0x15 },
            (0 | 0x66, 0x54) | (0x66, 0xdb) => And,
            (0 | 0x66, 0x55) | (0x66, 0xdf) => AndNot,
            (0 | 0x66, 0x56) | (0x66, 0xeb) => Or,
            (0 | 0x66, 0x57) | (0x66, 0xef) => Xor,
            (_, 0xc2) => Compare(0),
            (0 | 0x66, 0x2e | 0x2f) => {
                scalar = true;
                Comi { quiet: b == 0x2e }
            }
            (0xf2 | 0xf3, 0x2a) => FromInt,
            (0xf2 | 0xf3, 0x2c | 0x2d) => ToInt {
                truncate: b == 0x2c,
            },
            (0xf2 | 0xf3, 0x5a) => ChangePrecision,
            (0, 0x5b) => FromDq,
            (0x66 | 0xf3, 0x5b) => {
                scalar = false;
                bits = 32;
                ToDq {
                    truncate: p == 0xf3,
                }
            }
            (0x66, 0xfc..=0xfe | 0xd4) => {
                bits = if b == 0xd4 { 64 } else { 8 << (b - 0xfc) };
                PackedAdd
            }
            (0x66, 0xf8..=0xfb) => {
                bits = 8 << (b - 0xf8);
                PackedSub
            }
            (0x66, 0x74..=0x76) => {
                bits = 8 << (b - 0x74);
                Equal
            }
            (0x66, 0x64..=0x66) => {
                bits = 8 << (b - 0x64);
                Greater
            }
            (0 | 0x66, 0xc6) => Shuffle(0),
            (0x66, 0x70) => {
                bits = 32;
                Permute(0)
            }
            (0x66, 0x60..=0x62 | 0x68..=0x6a | 0x6c | 0x6d) => {
                bits = match b {
                    0x60 | 0x68 => 8,
                    0x61 | 0x69 => 16,
                    0x62 | 0x6a => 32,
                    _ => 64,
                };
                Zip {
                    high: matches!(b, 0x68..=0x6a | 0x6d),
                }
            }
            (0x66, 0x71..=0x73) => {
                bits = 16 << (b - 0x71);
                Shift {
                    right: false,
                    signed: false,
                    count: 0,
                }
            }
            (0x66, 0xd7) | (0 | 0x66, 0x50) => {
                if b == 0xd7 {
                    bits = 8;
                }
                Mask
            }
            _ => {
                self.pos = saved;
                return Ok(None);
            }
        };
        let m = self.byte()?;
        let mut reg = self.reg(m);
        let group = (m >> 3) & 7;
        let rm = if m >> 6 == 3 {
            Operand::Reg(self.rm(m))
        } else {
            Operand::Mem(self.ea(m)?)
        };
        match kind {
            Mask if m >> 6 != 3 => return Err(self.error()),
            Mxcsr => {
                if m >> 6 == 3 {
                    return match group {
                        5 => Ok(Some(Op::Fence(FenceKind::LFence))),
                        6 => Ok(Some(Op::Fence(FenceKind::MFence))),
                        7 => Ok(Some(Op::Fence(FenceKind::SFence))),
                        _ => Err(self.error()),
                    };
                }
                if !matches!(group, 2 | 3) {
                    return Err(self.error());
                }
                store = group == 3;
            }
            Compare(_) => kind = Compare(self.byte()? & 7),
            Shuffle(_) => kind = Shuffle(self.byte()?),
            Permute(_) => kind = Permute(self.byte()?),
            Shift { .. } => {
                if m >> 6 != 3 {
                    return Err(self.error());
                }
                reg = self.rm(m);
                if bits == 64 && matches!(group, 3 | 7) {
                    bits = 8;
                    kind = ByteShift {
                        right: group == 3,
                        count: self.byte()?,
                    };
                } else if matches!(group, 2 | 6) || group == 4 && bits != 64 {
                    kind = Shift {
                        right: group != 6,
                        signed: group == 4,
                        count: self.byte()?,
                    };
                } else {
                    return Err(self.error());
                }
            }
            _ => {}
        }
        // Legacy packed arithmetic with m128 also requires alignment.
        aligned |= !scalar && kind != Move;
        Ok(Some(Op::Sse(Sse {
            kind,
            reg,
            rm,
            bits,
            scalar,
            store,
            aligned,
        })))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{decode, decode_avx, Op};

    fn one_sse(bytes: &[u8]) -> Sse {
        let Ok(insts) = decode(bytes) else {
            panic!("failed to decode {bytes:x?}");
        };
        assert_eq!(insts.len(), 1);
        let Op::Sse(e) = insts[0].op else {
            panic!("expected SSE for {bytes:x?}");
        };
        e
    }

    #[test]
    fn sse2_unpacks_and_compares_decode() {
        for (op, bits, high) in [
            (0x60u8, 8u8, false),
            (0x61, 16, false),
            (0x62, 32, false),
            (0x6c, 64, false),
            (0x68, 8, true),
            (0x69, 16, true),
            (0x6a, 32, true),
            (0x6d, 64, true),
        ] {
            let e = one_sse(&[0x66, 0x0f, op, 0xc1]);
            assert_eq!(e.kind, SseKind::Zip { high });
            assert_eq!((e.bits, e.reg, e.rm), (bits, 0, Operand::Reg(1)));
            assert!(decode_avx(&[0xc5, 0xf1, op, 0xc2]).is_ok());
        }
        for (op, bits) in [(0x74u8, 8u8), (0x75, 16), (0x76, 32)] {
            let e = one_sse(&[0x66, 0x0f, op, 0xc1]);
            assert_eq!((e.kind, e.bits), (SseKind::Equal, bits));
        }
        for (op, bits) in [(0x64u8, 8u8), (0x65, 16), (0x66, 32)] {
            let e = one_sse(&[0x66, 0x0f, op, 0xc1]);
            assert_eq!((e.kind, e.bits), (SseKind::Greater, bits));
        }
    }

    #[test]
    fn sse2_immediate_element_and_byte_shifts_decode() {
        let cases = [
            (
                0x71u8,
                0xd0u8,
                16u8,
                SseKind::Shift {
                    right: true,
                    signed: false,
                    count: 3,
                },
            ),
            (
                0x71,
                0xe0,
                16,
                SseKind::Shift {
                    right: true,
                    signed: true,
                    count: 3,
                },
            ),
            (
                0x71,
                0xf0,
                16,
                SseKind::Shift {
                    right: false,
                    signed: false,
                    count: 3,
                },
            ),
            (
                0x72,
                0xd0,
                32,
                SseKind::Shift {
                    right: true,
                    signed: false,
                    count: 3,
                },
            ),
            (
                0x72,
                0xe0,
                32,
                SseKind::Shift {
                    right: true,
                    signed: true,
                    count: 3,
                },
            ),
            (
                0x72,
                0xf0,
                32,
                SseKind::Shift {
                    right: false,
                    signed: false,
                    count: 3,
                },
            ),
            (
                0x73,
                0xd0,
                64,
                SseKind::Shift {
                    right: true,
                    signed: false,
                    count: 3,
                },
            ),
            (
                0x73,
                0xf0,
                64,
                SseKind::Shift {
                    right: false,
                    signed: false,
                    count: 3,
                },
            ),
            (
                0x73,
                0xd8,
                8,
                SseKind::ByteShift {
                    right: true,
                    count: 3,
                },
            ),
            (
                0x73,
                0xf8,
                8,
                SseKind::ByteShift {
                    right: false,
                    count: 3,
                },
            ),
        ];
        for (op, modrm, bits, expected) in cases {
            let e = one_sse(&[0x66, 0x41, 0x0f, op, modrm | 1, 3]);
            assert_eq!((e.kind, e.bits, e.reg), (expected, bits, 9));
            assert!(decode_avx(&[0xc5, 0xf1, op, modrm | 1, 3]).is_ok());
        }
        for bad in [
            &[0x66u8, 0x0f, 0x71, 0xd8, 1][..],
            &[0x66, 0x0f, 0x72, 0xf8, 1],
            &[0x66, 0x0f, 0x73, 0xe0, 1],
            &[0x66, 0x0f, 0x73, 0x18, 1],
        ] {
            assert!(decode(bad).is_err(), "{bad:x?}");
        }
    }
}
