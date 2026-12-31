//! Trusted, terminating register-only programs. No arbitrary input files are executed.
use super::ARITH_FLAGS;
pub const SEED: u64 = 0x8d42_64a0_7e11_503b;
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Case {
    pub name: String,
    pub seed: u64,
    pub bytes: Vec<u8>,
    pub gpr: [u64; 16],
    pub flags: u32,
}
struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn pick(&mut self, n: u8) -> u8 {
        (self.next() % u64::from(n)) as u8
    }
    fn reg(&mut self) -> u8 {
        let r = self.pick(15);
        if r >= 4 {
            r + 1
        } else {
            r
        }
    }
}
fn manual(name: &str, bytes: &[u8], rax: u64, rcx: u64, flags: u32) -> Case {
    let mut regs = std::array::from_fn(|i| 0xdead_beef_0000_0000 | (0x1234 + i as u64));
    regs[0] = rax;
    regs[1] = rcx;
    let mut code = bytes.to_vec();
    code.push(0xc3);
    Case {
        name: name.into(),
        seed: 0,
        bytes: code,
        gpr: regs,
        flags: (flags & ARITH_FLAGS) | 2,
    }
}

pub fn edge_cases() -> Vec<Case> {
    let mut cases = Vec::new();
    const MIN: u64 = 1 << 63;
    for (name, code, a, b) in [
        ("0-1", &[0x48, 0x29, 0xc8][..], 0, 1),
        ("0-0", &[0x48, 0x29, 0xc8], 0, 0),
        ("0xf+1", &[0x48, 1, 0xc8], 15, 1),
        ("min64-1", &[0x48, 0x29, 0xc8], MIN, 1),
        ("max64+1", &[0x48, 1, 0xc8], MIN - 1, 1),
        ("min32-1", &[0x29, 0xc8], 1 << 31, 1),
        ("neg0", &[0x48, 0xf7, 0xd8], 0, 0),
        ("neg1", &[0x48, 0xf7, 0xd8], 1, 0),
        ("neg-min64", &[0x48, 0xf7, 0xd8], MIN, 0),
        ("neg-min32", &[0xf7, 0xd8], 1 << 31, 0),
        ("add-sbb", &[0x48, 1, 0xc8, 0x48, 0x19, 0xc8], u64::MAX, 1),
        ("sub-adc", &[0x48, 0x29, 0xc8, 0x48, 0x11, 0xc8], 0, 1),
        ("sub-sbb", &[0x48, 0x29, 0xc8, 0x48, 0x19, 0xc8], 0, 1),
        ("xor-adc", &[0x31, 0xc0, 0x48, 0x11, 0xc8], u64::MAX, 7),
        (
            "test-cmovb-cmovae",
            &[0x85, 0xc0, 0x48, 15, 0x42, 0xd1, 0x48, 15, 0x43, 0xd9],
            1,
            2,
        ),
        (
            "zero-r8d",
            &[
                0x49, 0xb8, 255, 255, 255, 255, 255, 255, 255, 255, 0x41, 0x83, 0xc0, 0,
            ],
            0,
            0,
        ),
        ("zero-r9d", &[0x45, 0x31, 0xc9], 0, 0),
        ("zero-r10d", &[0x41, 0xba, 1, 0, 0, 0], 0, 0),
        ("lea-rsp", &[0x48, 0x8d, 0x44, 0x24, 0xf0], 0, 0),
        ("write-rsp", &[0x48, 0x83, 0xc4, 8], 0, 0),
        ("read-rsp", &[0x48, 0x89, 0xe0, 0x48, 0x8b, 0xcc], 0, 0),
        (
            "extend-high",
            &[0x0f, 0xb6, 0xc4, 0x48, 0x0f, 0xbe, 0xd0],
            0x8077,
            0,
        ),
        ("set-ah", &[0x0f, 0x92, 0xc4], u64::MAX, 0),
        ("movsxd", &[0x48, 0x63, 0xc1], 0, 0x80000000),
        ("c7-sign", &[0x49, 0xc7, 0xc2, 1, 0, 0, 0x80], 0, 0),
        ("jmp-near", &[0xe9, 3, 0, 0, 0, 0x48, 0xff, 0xc0], 0, 0),
        ("nop", &[0x90, 0x66, 0x90, 0x0f, 0x1f, 0x44, 0, 0], 0, 0),
        (
            "shift-dynamic-join",
            &[0x48, 0x85, 0xc0, 0x74, 3, 0x48, 0xd3, 0xe0],
            0,
            3,
        ),
        ("xchg", &[0x49, 0x91, 0x45, 0x87, 0xc1], 7, 8),
    ] {
        cases.push(manual(name, code, a, b, ARITH_FLAGS));
    }
    for (a, b) in [
        (0, 0),
        (0, 15),
        (MIN, 0),
        (MIN - 1, 0),
        (u64::MAX, u64::MAX),
        (0x7fff_ffff, 0),
    ] {
        for carry in [0, 1] {
            for opcode in [0x11, 0x19] {
                cases.push(manual("carry-in-64", &[0x48, opcode, 0xc8], a, b, carry));
                cases.push(manual("carry-in-32", &[opcode, 0xc8], a, b, carry));
            }
        }
    }
    for count in [0, 1, 2, 31, 32, 63, 64] {
        let rcx = 0x8000000080000000 | count;
        cases.push(manual("ecx-by-cl", &[0xd3, 0xe1], 0, rcx, ARITH_FLAGS));
        cases.push(manual(
            "rcx-by-cl",
            &[0x48, 0xd3, 0xf9],
            0,
            rcx,
            ARITH_FLAGS,
        ));
    }
    // Untaken CMOV r32 clears the high half as well. Prior carry may cross
    // flag-neutral SETcc/CMOVcc, a masked zero shift or a CFG join.
    cases.push(manual("cmov32-false", &[0x0f, 0x42, 0xc1], u64::MAX, 0, 0));
    cases.push(manual(
        "carry-keep",
        &[
            0x48, 0x29, 0xc8, 0x0f, 0x92, 0xc3, 0x0f, 0x42, 0xd1, 0x48, 0x19, 0xc8,
        ],
        0,
        1,
        0,
    ));
    cases.push(manual(
        "carry-join",
        &[0x48, 0x29, 0xc8, 0x72, 2, 0x31, 0xc0, 0x48, 0x11, 0xc8],
        0,
        1,
        0,
    ));
    cases.push(manual(
        "logic-zero-shift",
        &[0x31, 0xc0, 0xd3, 0xe0, 0x0f, 0x9a, 0xc2],
        1,
        32,
        ARITH_FLAGS,
    ));
    cases.push(manual(
        "multi-nop",
        &[0x66, 0x0f, 0x1f, 0x84, 0x00, 0, 0, 0, 0],
        1,
        2,
        0,
    ));
    cases.push(manual(
        "signed-disp32",
        &[0x4b, 0x8d, 0x84, 0xd1, 4, 0, 0, 0x80],
        1,
        2,
        0,
    ));
    cases.push(manual("neg-not", &[0xf7, 0xd8, 0xf7, 0xd0], 1, 2, 0));
    for cc in [2, 3, 6, 7] {
        for a in [0, 3, u64::MAX] {
            let (alu, unary) = if cc < 6 { (0x29, 0xc0) } else { (1, 0xc8) };
            cases.push(manual(
                "preserve-carry",
                &[0x48, alu, 0xc8, 0x48, 0xff, unary, 0x70 | cc, 2, 0x89, 0xca],
                a,
                1,
                0,
            ));
            cases.push(manual(
                "sub-jcc",
                &[0x48, 0x29, 0xc8, 0x70 | cc, 2, 0x89, 0xca],
                a,
                1,
                0,
            ));
        }
    }
    for wide in [false, true] {
        for kind in [4, 5, 7] {
            for n in [0, 1, 31, 32, 63, 64] {
                for immediate in [false, true] {
                    let mut code = Vec::new();
                    if wide {
                        code.push(0x48);
                    }
                    code.extend([if immediate { 0xc1 } else { 0xd3 }, 0xc0 | (kind << 3)]);
                    if immediate {
                        code.push(n);
                    }
                    cases.push(manual(
                        "shift",
                        &code,
                        0x8000000180000003,
                        n.into(),
                        ARITH_FLAGS,
                    ));
                }
            }
        }
    }
    for cc in 0..16 {
        // Both truth values, including PF, signed comparisons and overflow.
        for flags in [0, ARITH_FLAGS, 0x80, 0x800] {
            let bytes = [
                0x48,
                15,
                0x40 | cc,
                0xd1,
                15,
                0x90 | cc,
                0xc3,
                0x70 | cc,
                2,
                0x89,
                0xc8,
            ];
            cases.push(manual("cmov-set-jcc", &bytes, 5, 77, flags));
            cases.push(manual(
                "near-jcc",
                &[15, 0x80 | cc, 2, 0, 0, 0, 0x89, 0xc8],
                5,
                77,
                flags,
            ));
        }
        for a in [0, 1, 3, MIN] {
            cases.push(manual(
                "computed-cc",
                &[
                    0x48,
                    0x39,
                    0xc8,
                    15,
                    0x90 | cc,
                    0xc2,
                    15,
                    0x40 | cc,
                    0xd9,
                    0x70 | cc,
                    2,
                    0x89,
                    0xc8,
                ],
                a,
                0,
                0,
            ));
        }
    }
    for scale in 0..4 {
        cases.push(manual(
            "lea",
            &[0x48, 0x8d, 0x54, 0x08 | (scale << 6), 0xf0],
            0x1000,
            7,
            ARITH_FLAGS,
        ));
        cases.push(manual(
            "lea-rex",
            &[0x4f, 0x8d, 0x94, 0x21 | (scale << 6), 0xf0, 255, 255, 255],
            0,
            0,
            0,
        ));
    }
    cases
}

fn rex(w: u8, reg: u8, rm: u8) -> u8 {
    0x40 | (w << 3) | ((reg >> 3) << 2) | (rm >> 3)
}
fn pair(reg: u8, rm: u8) -> u8 {
    0xc0 | ((reg & 7) << 3) | (rm & 7)
}
fn instruction(r: &mut Rng) -> Vec<u8> {
    let w = r.pick(2);
    let dst = r.reg();
    let src = r.reg();
    let prefix = rex(w, src, dst);
    let modrm = pair(src, dst);
    // These conditions never consume OF (undefined after a multibit shift).
    let cc = 2 + r.pick(10);
    match r.pick(32) {
        0..=12 => vec![prefix, 1 + (r.pick(8) << 3), modrm],
        13..=15 => vec![rex(w, 0, dst), 0x83, pair(r.pick(8), dst), r.next() as u8],
        16 => vec![prefix, 0x85, modrm],
        17 => vec![prefix, 0x89, modrm],
        18 => vec![prefix, 0x87, modrm],
        19 => vec![rex(w, 0, dst), 0xff, pair(r.pick(2), dst)],
        20 => vec![rex(w, 0, dst), 0xf7, pair(2 + r.pick(2), dst)],
        21..=24 => {
            let group = [4, 5, 7][r.pick(3) as usize];
            let mut code = vec![rex(w, 0, dst), 0xd3, pair(group, dst)];
            if r.pick(2) == 0 {
                code[1] = 0xc1;
                code.push(r.next() as u8);
            }
            code
        }
        25 => vec![prefix, 15, 0x40 | cc, modrm],
        26 => vec![rex(0, 0, dst), 15, 0x90 | cc, pair(0, dst)],
        27 => vec![
            prefix,
            15,
            [0xb6, 0xb7, 0xbe, 0xbf][r.pick(4) as usize],
            modrm,
        ],
        28 => {
            let mut code = vec![rex(w, 0, dst), 0xb8 | (dst & 7)];
            code.extend(&r.next().to_le_bytes()[..if w == 1 { 8 } else { 4 }]);
            code
        }
        29 => vec![
            rex(w, dst, 4) | ((src >> 3) << 1),
            0x8d,
            0x44 | ((dst & 7) << 3),
            (r.pick(4) << 6) | ((src & 7) << 3) | 1,
            r.next() as u8,
        ],
        30 => {
            let mut code = vec![rex(w, 0, dst), 0x81, pair(r.pick(8), dst)];
            code.extend((r.next() as u32).to_le_bytes());
            code
        }
        _ => vec![prefix, 3 + (r.pick(8) << 3), modrm],
    }
}

pub fn random_cases(count: usize) -> Vec<Case> {
    let mut rng = Rng(SEED);
    (0..count)
        .map(|id| {
            let seed = rng.0;
            let gpr = std::array::from_fn(|_| rng.next());
            let flags = (rng.next() as u32 & ARITH_FLAGS) | 2;
            let mut bytes = Vec::new();
            let mut left = 3 + rng.pick(13);
            while left != 0 {
                let op = instruction(&mut rng);
                if left > 1 && rng.pick(6) == 0 {
                    let branch = if rng.pick(6) == 0 {
                        0xeb
                    } else {
                        0x72 + rng.pick(10)
                    };
                    bytes.extend([branch, op.len() as u8]);
                    left -= 1;
                }
                bytes.extend(op);
                left -= 1;
            }
            bytes.push(0xc3);
            Case {
                name: format!("random-{id}"),
                seed,
                bytes,
                gpr,
                flags,
            }
        })
        .collect()
}
