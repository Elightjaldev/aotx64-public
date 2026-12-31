//! Trusted, terminating legacy SSE templates only. All data is generated as bits
//! (in particular the host Rust compiler never quiets signalling NaNs).
use super::w1_2_cases::{DATA, ROOT};
pub const SEED: u64 = 0x5e32_13df_80ad_7721;
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Case {
    pub name: String,
    pub bytes: Vec<u8>,
    pub gpr: [u64; 16],
    pub xmm: [[u8; 16]; 16],
    pub flags: u32,
    pub mxcsr: u32,
    pub readonly: bool,
    pub fault: Option<(u32, u32)>,
    pub seed: u64,
}
fn op(p: u8, rex: u8, b: u8, m: u8) -> Vec<u8> {
    [p, rex, 15, b, m]
        .into_iter()
        .enumerate()
        .filter_map(|(i, x)| (i >= 2 || x != 0).then_some(x))
        .collect()
}
fn case(name: &str, mut bytes: Vec<u8>) -> Case {
    let mut gpr = std::array::from_fn(|i| 0xface_0012_3400_0000 + i as u64);
    gpr[3] = DATA + 0x200;
    gpr[4] = ROOT;
    gpr[6] = DATA;
    gpr[12] = 4;
    let xmm = std::array::from_fn(|i| std::array::from_fn(|j| (37 * i + 19 * j + 11) as u8));
    bytes.push(0xc3);
    Case {
        name: name.into(),
        bytes,
        gpr,
        xmm,
        flags: 0x8d7,
        mxcsr: 0x1f80,
        readonly: false,
        fault: None,
        seed: 0,
    }
}
fn lanes(wide: bool, v: u64) -> [u8; 16] {
    std::array::from_fn(|i| v.to_le_bytes()[i % if wide { 8 } else { 4 }])
}
fn real(wide: bool, v: f64) -> u64 {
    if wide {
        v.to_bits()
    } else {
        u64::from((v as f32).to_bits())
    }
}
fn pair(name: &str, p: u8, b: u8, a: u64, x: u64) -> Case {
    let wide = matches!(p, 0x66 | 0xf2);
    let mut c = case(name, op(p, 0, b, 0xc1));
    c.xmm[0] = lanes(wide, a);
    c.xmm[1] = lanes(wide, x);
    c
}
fn specials(wide: bool) -> [u64; 9] {
    if wide {
        [
            0,
            1 << 63,
            1,
            0x7ff0000000000000,
            0xfff0000000000000,
            0x7ff8123456789abc,
            0xfff8000000000180,
            0x7ff0000000000111,
            0xfff0000000000222,
        ]
    } else {
        [
            0,
            1 << 31,
            1,
            0x7f800000,
            0xff800000,
            0x7fc12345,
            0xffc00180,
            0x7f800111,
            0xff800222,
        ]
    }
}
pub fn nan_probes() -> Vec<Case> {
    let mut v = vec![];
    for (p, w) in [(0xf3, false), (0xf2, true)] {
        let inf = specials(w)[3];
        v.push(pair("zero/zero", p, 0x5e, 0, 0));
        v.push(pair("inf-inf", p, 0x5c, inf, inf));
        v.push(pair("sqrt-negative", p, 0x51, 0, real(w, -1.0)));
    }
    v
}
fn fp_cases(out: &mut Vec<Case>) {
    for p in [0, 0x66, 0xf3, 0xf2] {
        let wide = matches!(p, 0x66 | 0xf2);
        let n = |x| real(wide, x);
        let [z, nz, den, inf, ninf, q1, q2, s1, s2] = specials(wide);
        for b in [0x58, 0x59, 0x5c, 0x5d, 0x5e, 0x5f, 0x51] {
            for (a, x) in [
                (z, nz),
                (nz, z),
                (q1, n(5.)),
                (n(5.), q2),
                (q1, s2),
                (s1, q2),
                (s2, s1),
                (inf, ninf),
                (den, n(1.)),
                (n(3.), n(-2.)),
                (n(1.), z),
                (n(1.), n(3.)),
                (n(-1.), inf),
            ] {
                let mut c = pair("fp-edge", p, b, a, x);
                // Scalar instructions must ignore even signalling NaNs in high lanes.
                if p >= 0xf2 {
                    c.xmm[0][8..].copy_from_slice(&s2.to_le_bytes());
                    c.xmm[1][8..].copy_from_slice(&s1.to_le_bytes());
                }
                out.push(c);
            }
        }
        for pred in 0..8 {
            for (a, x) in [
                (z, nz),
                (n(1.), n(2.)),
                (n(2.), n(1.)),
                (q1, n(1.)),
                (s1, q2),
            ] {
                let mut c = pair("predicate", p, 0xc2, a, x);
                c.bytes.insert(c.bytes.len() - 1, pred);
                out.push(c);
            }
        }
        let normal = if wide { 1 << 52 } else { 1 << 23 };
        for mx in [0, 0x40, 0x8000, 0x8040] {
            for (b, a, x) in [
                (0x58, den, den),
                (0x59, normal, n(0.5)),
                (0x59, normal, n(-0.5)),
                (0x5e, normal, n(3.)),
                (0x5e, den, n(2.)),
                (0x51, z, den),
                (0x5d, den, z),
                (0x5f, z, den),
            ] {
                let mut c = pair("daz-ftz", p, b, a, x);
                c.mxcsr |= mx;
                out.push(c);
            }
        }
    }
    for (p, wide) in [(0, false), (0x66, true)] {
        for b in [0x2e, 0x2f] {
            for (a, x) in [
                (real(wide, -1.), 0),
                (0, 0),
                (real(wide, 2.), 0),
                (specials(wide)[5], 0),
                (specials(wide)[7], 0),
            ] {
                for cc in [4, 5, 2, 3, 6, 7, 10, 11] {
                    let mut c = pair("comi-flow", p, b, a, x);
                    c.bytes.pop();
                    // Branch skips MOV; neither it nor CMOV/SET modifies flags.
                    c.bytes.extend([
                        0x70 + cc,
                        5,
                        0xb8,
                        1,
                        0,
                        0,
                        0,
                        0x48,
                        15,
                        0x40 + cc,
                        0xd1,
                        15,
                        0x90 + cc,
                        0xc1,
                        0xc3,
                    ]);
                    out.push(c);
                }
            }
        }
    }
}
fn conversions(out: &mut Vec<Case>) {
    for (p, wide) in [(0xf3, false), (0xf2, true)] {
        let limits = [
            -2147483649.,
            -2147483648.,
            2147483648.,
            -9223372036854775808.,
            -9223372036854777856.,
            9223372036854775808.,
            -0.9,
            0.9,
        ];
        let mut values = specials(wide).to_vec();
        values.extend(limits.map(|x| real(wide, x)));
        // Immediately adjacent representable values, not decimal literals rounded to MIN.
        for power in [2147483648., 9223372036854775808.] {
            values.extend([real(wide, -power) + 1, real(wide, power) - 1]);
        }
        for x in values {
            for rex in [0, 0x48] {
                for b in [0x2c, 0x2d] {
                    let mut c = case("cvt-limit", op(p, rex, b, 0xc1));
                    c.xmm[1] = lanes(wide, x);
                    out.push(c);
                }
            }
            out.push(pair("precision", p, 0x5a, 0, x));
            if !wide {
                for prefix in [0xf3, 0x66] {
                    let mut c = case("packed-limit", op(prefix, 0, 0x5b, 0xc1));
                    c.xmm[1] = lanes(false, x);
                    c.xmm[1][4..8].copy_from_slice(&1.5f32.to_le_bytes());
                    out.push(c);
                }
            }
        }
        for rc in 0..4 {
            for x in [-2.5, -1.8, -1.5, -1.2, 1.2, 1.5, 1.8, 2.5] {
                for rex in [0, 0x48] {
                    let mut c = case("round", op(p, rex, 0x2d, 0xc1));
                    c.mxcsr |= rc << 13;
                    c.xmm[1] = lanes(wide, real(wide, x));
                    out.push(c);
                }
                if !wide {
                    let mut c = case("round-packed", op(0x66, 0, 0x5b, 0xc1));
                    c.mxcsr |= rc << 13;
                    c.xmm[1] = lanes(false, real(false, x));
                    out.push(c);
                }
            }
            for rex in [0, 0x48] {
                for x in [0, 1, 0x80000001, 0x7fffffffffffffff, 0x8000000000000001] {
                    let mut c = case("from-int", op(p, rex, 0x2a, 0xc1));
                    c.mxcsr |= rc << 13;
                    c.gpr[1] = x;
                    out.push(c);
                }
            }
        }
    }
}
fn transfers(out: &mut Vec<Case>) {
    for (p, load, store) in [
        (0, 0x10, 0x11),
        (0x66, 0x10, 0x11),
        (0xf3, 0x10, 0x11),
        (0xf2, 0x10, 0x11),
        (0, 0x28, 0x29),
        (0x66, 0x28, 0x29),
        (0x66, 0x6f, 0x7f),
        (0xf3, 0x6f, 0x7f),
        (0x66, 0x6e, 0x7e),
        (0xf3, 0x7e, 0xd6),
    ] {
        for b in [load, store] {
            let p = if b == 0xd6 { 0x66 } else { p };
            for rex in [0, 0x4c] {
                for m in [0xc1, 3] {
                    out.push(case("transfer", op(p, rex, b, m)));
                }
            }
        }
    }
    for disp in [1, 3, 7] {
        let mut bytes = op(0, 0x46, 0x10, 0x7c);
        bytes.extend([0xa3, disp]);
        out.push(case("rex-sib", bytes));
    }
    let mut bytes = op(0xf2, 0, 0x10, 5);
    bytes.extend(0x0fff_fff8u32.to_le_bytes());
    out.push(case("rip", bytes));
    for p in [0, 0x66] {
        for b in [0x54, 0x55, 0x56, 0x57, 0x50, 0xc6] {
            let mut bytes = op(p, 0x45, b, 0xc1);
            if b == 0xc6 {
                bytes.push(0x1b);
            }
            out.push(case("logic-shuffle", bytes));
        }
    }
    for b in [
        0xef, 0xeb, 0xdb, 0xdf, 0xfc, 0xfd, 0xfe, 0xd4, 0xf8, 0xf9, 0xfa, 0xfb, 0x74, 0x76, 0x66,
        0x62, 0x6a, 0x6c, 0x6d, 0xd7, 0x70,
    ] {
        let mut bytes = op(0x66, 0, b, 0xc1);
        if b == 0x70 {
            bytes.push(0x1b);
        }
        out.push(case("packed-int", bytes));
    }
    for b in [0x72, 0x73] {
        for group in [2, 4, 6] {
            if b == 0x73 && group == 4 {
                continue;
            }
            for count in [0, 1, 31, 32, 63, 64, 255] {
                let mut bytes = op(0x66, 0x41, b, 0xc1 | (group << 3));
                bytes.push(count);
                out.push(case("shift", bytes));
            }
        }
    }
    for (p, b) in [
        (0, 0x5b),
        (0xf3, 0x5b),
        (0x66, 0x5b),
        (0xf2, 0x2a),
        (0xf3, 0x2c),
        (0xf2, 0x2d),
        (0xf2, 0x5a),
        (0x66, 0xdb),
        (0, 0x2e),
        (0x66, 0x2f),
        (0x66, 0x58),
        (0xf3, 0x59),
    ] {
        out.push(case("memory", op(p, 0x4c, b, 3)));
    }
    for rc in 0..4u32 {
        let mut bytes = vec![0xc7, 3];
        bytes.extend((0x1f82 | (rc << 13)).to_le_bytes());
        bytes.extend([15, 0xae, 0x13, 0xf2, 15, 0x2d, 0xc1, 15, 0xae, 0x5b, 4]);
        let mut c = case("load-store-mxcsr", bytes);
        c.xmm[1] = lanes(true, 1.5f64.to_bits());
        out.push(c);
    }
}
pub fn edge_cases() -> Vec<Case> {
    let mut out = nan_probes();
    fp_cases(&mut out);
    conversions(&mut out);
    transfers(&mut out);
    out.push(pair("sqrt-neg-denorm", 0xf2, 0x51, 0, 0x8000000000000001));
    out.push(pair("denorm-div-zero", 0xf3, 0x5e, 1, 0));
    // Per-lane priority must not silence another lane's DE.
    let mut mixed = pair("mixed-sqrt", 0x66, 0x51, 0, 1);
    mixed.xmm[1][..8].copy_from_slice(&0x8000000000000001u64.to_le_bytes());
    out.push(mixed);
    let mut mixed = pair("mixed-div", 0, 0x5e, 1, 1.0f32.to_bits().into());
    mixed.xmm[1][..4].fill(0);
    out.push(mixed);
    // Preserved CF must still be readable after FP arithmetic. Seed sticky
    // flags and use a later STMXCSR so the check also sees their memory image.
    let mut c = case(
        "sticky-carry",
        vec![
            0x48, 0x29, 0xc8, 0xf3, 15, 0x58, 0xc1, 0x48, 0x11, 0xd0, 15, 0xae, 0x1b,
        ],
    );
    c.gpr[0] = 0;
    c.gpr[1] = 1;
    c.mxcsr |= 0x3f;
    out.push(c);
    for (p, w) in [(0xf3, false), (0xf2, true)] {
        for mx in [0, 0x40, 0x8000, 0x8040] {
            for b in [0x2c, 0x2d, 0x5a] {
                let mut c = pair("denorm-convert", p, b, 0, 1);
                c.mxcsr |= mx;
                out.push(c);
            }
            let mut c = pair("nan-denorm", p, 0x5d, specials(w)[5], 1);
            c.mxcsr |= mx;
            out.push(c);
        }
        // A 4/8 byte scalar load just below the guard must not read 16 bytes.
        for b in [0x10, 0x11, 0x58] {
            let mut c = case("scalar-width", op(p, 0, b, 3));
            c.gpr[3] = DATA + 65536 - if w { 8 } else { 4 };
            out.push(c);
        }
    }
    out
}
pub fn fault_cases() -> Vec<Case> {
    let mut out = vec![];
    for (name, bytes, addr, reason) in [
        ("addsd-guard", vec![0xf2, 15, 0x58, 3], DATA - 8, 1),
        ("movups-ro", vec![15, 0x11, 11], DATA + 0x8000, 2),
        ("movaps-align", vec![15, 0x28, 0x13], DATA + 1, 6),
        ("movdqa-align", vec![0x66, 15, 0x7f, 0x1b], DATA + 3, 6),
        ("movapd-align", vec![0x66, 15, 0x28, 3], DATA + 7, 6),
        ("movdqu-guard", vec![0xf3, 15, 0x6f, 3], DATA - 16, 1),
        ("ldmxcsr-guard", vec![15, 0xae, 0x13], DATA - 4, 1),
        ("stmxcsr-ro", vec![15, 0xae, 0x1b], DATA + 0x8000, 2),
        ("invalid-mxcsr", vec![15, 0xae, 0x13], DATA, 7),
        ("comisd-guard", vec![0x66, 15, 0x2f, 3], DATA - 8, 1),
    ] {
        let mut c = case(name, bytes);
        c.gpr[3] = addr;
        c.readonly = reason == 2;
        c.fault = Some((reason, 0));
        c.mxcsr |= 0x2032;
        out.push(c);
    }
    let mut c = case(
        "after-fp-guard",
        vec![0xf2, 15, 0x5e, 0xc0, 0xf3, 15, 0x10, 3],
    );
    c.xmm[0] = [0; 16];
    c.gpr[3] = DATA - 4;
    c.fault = Some((1, 4));
    out.push(c);
    out
}

pub fn random_cases(count: usize) -> Vec<Case> {
    let mut state = SEED;
    let mut out = Vec::with_capacity(count);
    for i in 0..count {
        let seed = state;
        let mut next = || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        let mut c = case(&format!("random-{i}"), vec![]);
        c.seed = seed;
        c.mxcsr |=
            ((i as u32 % 4) << 13) | (((i as u32 >> 2) & 1) << 6) | (((i as u32 >> 3) & 1) << 15);
        c.gpr[0] = next();
        c.gpr[1] = next();
        c.gpr[2] = next();
        for v in &mut c.xmm {
            for lane in v.chunks_mut(8) {
                lane.copy_from_slice(&next().to_le_bytes());
            }
        }
        let mut code = vec![0x48, 0x29, 0xc8, 0x48, 0x11, 0xd0, 0x48, 1, 3]; // SUB→ADC and RMW
        for _ in 0..3 + next() % 6 {
            let p = [0, 0x66, 0xf3, 0xf2][next() as usize % 4];
            let m = 0xc0 | (next() as u8 & 63);
            let rex = 0x40 | (next() as u8 & 13);
            let (mut bytes, imm) = match next() % 12 {
                0..=4 => {
                    let b = [0x58, 0x59, 0x5c, 0x5d, 0x5e, 0x5f, 0x51][next() as usize % 7];
                    (op(p, rex, b, m), false)
                }
                5 => (op(p, rex, 0xc2, m), true),
                6 => (
                    op(
                        0x66,
                        rex,
                        [
                            0xdb, 0xdf, 0xeb, 0xef, 0xfc, 0xfd, 0xfe, 0xd4, 0xf8, 0xf9, 0xfa, 0xfb,
                            0x74, 0x76, 0x66, 0x62, 0x6a, 0x6c, 0x6d,
                        ][next() as usize % 19],
                        m,
                    ),
                    false,
                ),
                7 => (op(0x66, rex, 0x70, m), true),
                8 => (
                    op([0, 0x66, 0xf3][next() as usize % 3], rex, 0x5b, m),
                    false,
                ),
                9 => (
                    op(if next() & 1 == 0 { 0xf3 } else { 0xf2 }, rex, 0x5a, m),
                    false,
                ),
                10 => (op(p, 0x44, 0x10, (m & 56) | 3), false),
                _ => (op(p, 0x44, 0x11, (m & 56) | 3), false),
            };
            if imm {
                bytes.push(next() as u8);
            }
            code.extend(bytes);
        }
        code.extend(op(
            if i & 1 != 0 { 0x66 } else { 0 },
            0,
            0x2e + ((i >> 1) & 1) as u8,
            0xc1,
        ));
        let cc = [2, 3, 4, 5, 6, 7, 10, 11][next() as usize % 8];
        code.extend([0x70 + cc, 3, 15, 0x11, 3, 15, 0x90 + cc, 0xc2, 0xc3]);
        c.bytes = code;
        out.push(c);
    }
    out
}
