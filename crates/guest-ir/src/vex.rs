//! The same checked-in opcode catalogue drives the native interpreter and JIT.
//! Map 4 is internal (legacy F3 TZCNT); it cannot be selected by a C4 prefix.
use crate::{decode::Reader, flags::*, DecodeError, Op, Operand};
use std::sync::OnceLock;

macro_rules! kinds {
    ($($name:ident),*) => {
        #[derive(Clone, Copy, PartialEq, Eq, Debug)]
        pub enum Kind { $($name),* }
        fn kind(name: &str) -> Option<Kind> {
            match name { $(stringify!($name) => Some(Kind::$name),)* _ => None }
        }
    }
}
kinds!(
    Andn, Bextr, Bls, Tzcnt, Bzhi, Mulx, Rorx, Sarx, Shlx, Shrx, Pdep, Pext, Zero, Move, Gmov,
    Qmov, Dup, Half, Mask, Add, Mul, Sub, Div, Sqrt, Rcp, Rsqrt, Min, Max, Cmp, Fconv, And, AndnV,
    Or, Xor, Hadd, Hsub, Blend, BlendV, Shuf, FromInt, ToInt, DqFp, FpDq, Iadd, Isub, Eq, Gt,
    ZipLo, ZipHi, Sadd, Uadd, Ssub, Usub, Broadcast, Sll, Srl, Sra, ShiftImm, Imul, Umul, Smul,
    ShufB, PackS, PackU, Srlv, Srav, Sllv, ShufI, Align, Sx, Zx, Insert, Extract, Perm2, PermD,
    PermQ, Permil, MaskMov, Gather, Fma
);
use Kind::*;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Vex {
    pub kind: Kind,
    pub opcode: u16,
    pub pp: u8,
    pub w: bool,
    pub len: u8, // bytes in the encoded vector length
    pub unit: u8,
    pub reg: u8,
    pub v: u8,
    pub rm: Operand,
    pub index: Option<u8>, // VSIB, never a GPR
    pub imm: u8,
    pub neon: u32,
    form: &'static str,
}

fn row(line: &'static str) -> Option<(u8, u8, Vex)> {
    let mut fields = line.strip_prefix("V(")?.strip_suffix(')')?.split(',');
    let opcode = u16::from_str_radix(fields.next()?, 16).ok()?;
    let pp = fields.next()?.parse().ok()?;
    let w = fields.next()?.parse().ok()?;
    let l = fields.next()?.parse().ok()?;
    let kind = kind(fields.next()?)?;
    let unit = fields.next()?.parse().ok()?;
    let neon = u32::from_str_radix(fields.next()?, 16).ok()?;
    let form = fields.next()?;
    if fields.next().is_some()
        || w > 2
        || l > 2
        || pp > 3
        || !matches!(unit, 0 | 1 | 2 | 4 | 8 | 16)
    {
        return None;
    }
    Some((
        w,
        l,
        Vex {
            kind,
            opcode,
            pp,
            w: false,
            len: 16,
            unit,
            reg: 0,
            v: 0,
            rm: Operand::Reg(0),
            index: None,
            imm: 0,
            neon,
            form,
        },
    ))
}
fn catalog() -> &'static [(u8, u8, Vex)] {
    static TABLE: OnceLock<Vec<(u8, u8, Vex)>> = OnceLock::new();
    // Fail closed on any invalid row rather than silently accepting a subset.
    TABLE.get_or_init(|| {
        include_str!("vex.inc")
            .lines()
            .filter(|l| !l.starts_with("//") && !l.is_empty())
            .map(row)
            .collect::<Option<Vec<_>>>()
            .unwrap_or_default()
    })
}

impl Reader<'_> {
    pub(super) fn vex(&mut self, lead: u8) -> Result<Op, DecodeError> {
        let (map, control) = if lead == 0x0f {
            let op = self.byte()?;
            if op == 0xa2 {
                return Ok(Op::Cpuid);
            }
            if op == 1 && self.byte()? == 0xd0 {
                return Ok(Op::Xgetbv);
            }
            return Err(self.error());
        } else if lead == 0xf3 {
            (4, ((self.rex & 8) << 4) | 0x7a)
        } else {
            let b = self.byte()?;
            if lead == 0xc5 {
                self.rex = (!b >> 5) & 4;
                (1, b & 0x7f)
            } else {
                let m = b & 31;
                if !(1..=3).contains(&m) {
                    return Err(self.error());
                }
                self.rex = !b >> 5;
                (m, self.byte()?)
            }
        };
        let (w, l, pp) = (control >> 7, (control >> 2) & 1, control & 3);
        let opcode = (u16::from(map) << 8) | u16::from(self.byte()?);
        let extra_vex = |opcode: u16, pp: u8, l: u8| -> Option<Vex> {
            let (kind, unit, neon, form) = match (opcode, pp, l) {
                (0x152, 0, _) => (Rsqrt, 4, 0, "-"),
                (0x152, 2, 0) => (Rsqrt, 4, 0, "vc"),
                (0x153, 0, _) => (Rcp, 4, 0, "-"),
                (0x153, 2, 0) => (Rcp, 4, 0, "vc"),
                (0x114, 0, _) => (ZipLo, 4, 0x4e803800, "v"),
                (0x115, 0, _) => (ZipHi, 4, 0x4e807800, "v"),
                (0x114, 1, _) => (ZipLo, 8, 0x4ec03800, "v"),
                (0x115, 1, _) => (ZipHi, 8, 0x4ec07800, "v"),
                _ => return None,
            };
            Some(Vex {
                kind,
                opcode,
                pp,
                w: false,
                len: 16,
                unit,
                reg: 0,
                v: 0,
                rm: Operand::Reg(0),
                index: None,
                imm: 0,
                neon,
                form,
            })
        };
        let mut x = catalog()
            .iter()
            .find(|(ww, ll, row)| {
                row.opcode == opcode
                    && row.pp == pp
                    && (*ww == 2 || *ww == w)
                    && (*ll == 2 || *ll == l)
            })
            .map(|(_, _, row)| *row)
            .or_else(|| extra_vex(opcode, pp, l))
            .ok_or_else(|| self.error())?;
        x.w = w != 0;
        if x.unit == 0 {
            x.unit = 4 << w;
        }
        x.len = 16 << l;
        x.v = (!control >> 3) & 15;
        if x.v != 0 && !(x.has('v') || x.has('n')) {
            return Err(self.error());
        }
        if x.kind == Zero {
            return Ok(Op::Vex(x));
        }
        let m = self.byte()?;
        x.reg = self.reg(m);
        if m >> 6 == 3 {
            if x.has('m') {
                return Err(self.error());
            }
            x.rm = Operand::Reg(self.rm(m));
        } else {
            if x.has('r') || (x.kind == Move && x.has('c') && x.v != 0) {
                return Err(self.error());
            }
            let mut a = self.ea(m)?;
            if x.kind == Gather {
                if m & 7 != 4 {
                    return Err(self.error());
                }
                let idx = a.index.take().unwrap_or(4);
                if x.reg == idx || x.reg == x.v || x.v == idx {
                    return Err(self.error());
                }
                x.index = Some(idx);
            }
            x.rm = Operand::Mem(a);
        }
        if x.kind == Bls && !(1..=3).contains(&x.reg)
            || x.kind == ShiftImm
                && !(matches!(x.reg, 2 | 6)
                    || x.unit != 8 && x.reg == 4
                    || x.unit == 8 && matches!(x.reg, 3 | 7))
        {
            return Err(self.error());
        }
        if x.has('i') {
            x.imm = self.byte()?;
        }
        Ok(Op::Vex(x))
    }
}
impl Vex {
    pub fn has(self, c: char) -> bool {
        self.form.contains(c)
    }
    pub fn undefined(self) -> Option<u32> {
        Some(
            PF | AF
                | match self.kind {
                    Bextr => SF,
                    Tzcnt => SF | OF,
                    Andn | Bls | Bzhi => 0,
                    _ => return None,
                },
        )
    }
    pub fn mem_size(self) -> u8 {
        match self.kind {
            Gmov | FromInt => 4 << self.w as u8,
            Broadcast | Half | Qmov | Insert | Extract => self.unit,
            Sll | Srl | Sra => 16,
            Dup if self.unit == 8 && self.len == 16 => 8,
            Sx | Zx => self.len / self.unit * self.source_unit(),
            Fconv | DqFp if !self.has('c') && (self.kind == Fconv) == (self.unit == 4) => {
                self.len / 2
            }
            _ if self.has('b') || self.has('c') => self.unit,
            _ => self.len,
        }
    }
    pub fn source_unit(self) -> u8 {
        [1, 1, 1, 2, 2, 4][(self.opcode & 7) as usize]
    }
    pub fn result_len(self) -> u8 {
        match self.kind {
            Extract => 16,
            Gather if self.opcode & 1 != 0 && !self.w => 16,
            Fconv | FpDq if self.unit == 8 => 16,
            _ => self.len,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        decode_avx as decode,
        ir::{file_node, Slot},
        Width,
    };
    fn instruction(code: &[u8]) -> crate::Inst {
        let ins = decode(code).unwrap();
        assert_eq!(ins.len(), 1);
        assert_eq!(ins[0].len as usize, code.len());
        ins[0]
    }
    fn vex(code: &[u8]) -> Vex {
        let Op::Vex(x) = instruction(code).op else {
            panic!("expected VEX")
        };
        x
    }
    #[test]
    fn inverted_prefixes_and_vsib() {
        let short = vex(&[0xc5, 0x34, 0x58, 0xc3]);
        let long = vex(&[0xc4, 0x61, 0x34, 0x58, 0xc3]);
        assert_eq!(short, long);
        assert_eq!(
            (short.kind, short.reg, short.v, short.rm, short.len),
            (Add, 8, 9, Operand::Reg(3), 32)
        );
        let x = vex(&[0xc4, 0x02, 0xb5, 0x93, 0x44, 0xa3, 0xf0]);
        assert_eq!((x.reg, x.v, x.index, x.unit), (8, 9, Some(12), 8));
        let Operand::Mem(a) = x.rm else { panic!() };
        assert_eq!((a.base, a.index, a.scale, a.disp), (Some(11), None, 2, -16));
        let four = vex(&[0xc4, 0xe2, 0x71, 0x90, 0x04, 0x20]);
        assert_eq!(four.index, Some(4));
        assert_eq!(vex(&[0xc4, 0xe3, 0xfb, 0xf0, 0xc3, 255]).imm, 255);
    }
    #[test]
    fn reserved_or_truncated_never_lifts() {
        for bad in [
            &[0xc5][..],
            &[0xc4, 0xe3],
            &[0xc4, 0xe0, 0x78, 0x77],
            &[0xc4, 0xe4, 0x78, 0x77],
            &[0xc4, 0xff, 0x78, 0x77],
            &[0x40, 0xc5, 0xf8, 0x77],
            &[0x66, 0xc5, 0xf8, 0x77],
            &[0xf3, 0xc4, 0xe2, 0x78, 0xf2, 0xc1],
            &[0xc5, 0xe8, 0x77],
            &[0xc5, 0xfd, 0x77],
            &[0xc5, 0xf0, 0x10, 0xc0],
            &[0xc4, 0xe2, 0x7c, 0xf2, 0xc1],
            &[0xc4, 0xe2, 0x78, 0xf3, 0xc1],
            &[0xc4, 0xe2, 0xfd, 0x78, 0xc1],
            &[0xc4, 0xe3, 0x79, 0x18, 0xc0, 1],
            &[0xc4, 0xe2, 0x71, 0x92, 0xc4],
            &[0xc4, 0xe2, 0x71, 0x92, 3],
            &[0xc4, 0xe2, 0x79, 0x92, 4, 8],
            &[0xc4, 0xe2, 0x71, 0x92, 4, 0],
            &[0xc4, 0xe2, 0x71, 0x92, 4, 8],
        ] {
            assert!(decode(bad).is_err(), "{bad:x?}");
        }
    }
    #[test]
    fn bmi_width_flags_and_dual_destination() {
        for &(w, l, row) in catalog().iter().filter(|(_, _, r)| r.has('b')) {
            assert_eq!((w, l), (2, 0));
            for wide in [false, true] {
                let mut bytes = if row.kind == Tzcnt {
                    vec![0xf3, 0x40 | (wide as u8) << 3, 15, 0xbc]
                } else {
                    vec![
                        196,
                        0xe0 | (row.opcode >> 8) as u8,
                        0x78 | (wide as u8) << 7 | row.pp,
                        row.opcode as u8,
                    ]
                };
                bytes.push(0xc9);
                if row.has('i') {
                    bytes.push(255);
                }
                let inst = instruction(&bytes);
                assert_eq!(inst.width, if wide { Width::W64 } else { Width::W32 });
                let (kills, undef) = match row.kind {
                    Andn | Bls | Bzhi => (ALL, PF | AF),
                    Tzcnt => (ALL, ALL & !(CF | ZF)),
                    Bextr => (ALL, PF | AF | SF),
                    _ => (0, CF),
                };
                assert_eq!(inst.op.flag_effect(), (0, kills));
                assert_eq!(inst.op.undefined_after(CF), undef);
            }
        }
        let same = file_node(instruction(&[196, 0xe2, 0xf3, 0xf6, 0xc9])).unwrap();
        assert_eq!(same.outputs.len(), 1);
        assert_eq!(same.outputs[0].slot, Slot::Gpr(1));
        assert!(same.inputs.iter().any(|v| v.slot == Slot::Gpr(2)));
    }
    #[test]
    fn upper_bank_is_versioned_only_on_vex_writes() {
        let writes = |bytes: &[u8]| {
            file_node(instruction(bytes))
                .unwrap()
                .outputs
                .into_iter()
                .map(|v| v.slot)
                .collect::<Vec<_>>()
        };
        assert_eq!(writes(&[15, 16, 0xc1]), [Slot::Xmm(0)]);
        assert_eq!(
            writes(&[197, 248, 16, 0xc1]),
            [Slot::Xmm(0), Slot::YmmHi(0)]
        );
        assert_eq!(
            writes(&[197, 248, 17, 0xc1]),
            [Slot::Xmm(1), Slot::YmmHi(1)]
        );
        assert!(writes(&[197, 248, 17, 0x01]).is_empty());
        assert_eq!(
            writes(&[197, 248, 119]),
            (0..16).map(Slot::YmmHi).collect::<Vec<_>>()
        );
        assert_eq!(writes(&[197, 252, 119]).len(), 32);
        assert_eq!(
            writes(&[15, 162]),
            (0..4).map(Slot::Gpr).collect::<Vec<_>>()
        );
        assert!(file_node(instruction(&[15, 1, 208])).unwrap().may_trap);
    }
    #[test]
    fn catalogue_is_unambiguous_and_widths_are_bounded() {
        assert_eq!(catalog().len(), 249);
        assert!(row("V(158,0,2,2,Add)").is_none());
        assert!(row("V(158,0,2,2,Unknown,4,0,v)").is_none());
        let mut keys = std::collections::BTreeSet::new();
        for &(w, l, mut x) in catalog() {
            for width in [0, 1] {
                for length in [0, 1] {
                    if w < 2 && width != w || l < 2 && length != l {
                        continue;
                    }
                    assert!(keys.insert((x.opcode, x.pp, width, length)));
                    x.len = 16 << length;
                    x.w = width != 0;
                    let mut decoded = x;
                    if decoded.unit == 0 {
                        decoded.unit = 4 << width;
                    }
                    assert!(matches!(decoded.mem_size(), 1 | 2 | 4 | 8 | 16 | 32));
                }
            }
        }
    }
}
