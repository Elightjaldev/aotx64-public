//! Trusted, terminating W1-2 corpus. No external byte streams enter the runners.
pub const BASE: u64 = 0x1000_0000;
pub const DATA: u64 = 0x2000_0000;
pub const STACK: u64 = 0x3000_0000;
pub const ROOT: u64 = STACK + 0xf000;
pub const SEED: u64 = 0xa012_4d55_4c44_4956;
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Case {
    pub name: String,
    pub bytes: Vec<u8>,
    pub gpr: [u64; 16],
    pub flags: u32,
    pub readonly: bool,
    pub expected_fault: Option<(u32, u32)>,
    pub seed: u64,
}
fn case(name: &str, bytes: &[u8]) -> Case {
    let mut gpr = std::array::from_fn(|i| 0xabcd_ef00_1234_5678 + i as u64);
    gpr[1] = 3;
    gpr[3] = DATA + 0x200;
    gpr[4] = ROOT;
    gpr[6] = DATA;
    let mut code = bytes.to_vec();
    code.push(0xc3);
    Case {
        name: name.into(),
        bytes: code,
        gpr,
        flags: 0x8d7,
        readonly: false,
        expected_fault: None,
        seed: 0,
    }
}
fn division(name: &str, wide: bool, signed: bool, hi: u64, lo: u64, divisor: u64) -> Case {
    let mut bytes = Vec::new();
    if wide {
        bytes.push(0x48);
    }
    bytes.extend([0xf7, if signed { 0xfb } else { 0xf3 }]);
    let mut c = case(name, &bytes);
    c.gpr[0] = lo;
    c.gpr[2] = hi;
    c.gpr[3] = divisor;
    c
}

pub fn edge_cases() -> Vec<Case> {
    let mut cases = Vec::new();
    for scale in 0..4 {
        let sib = (scale << 6) | 0x0b;
        cases.push(case("sib-disp8", &[0x48, 0x8b, 0x44, sib, 0xf9]));
        cases.push(case(
            "sib-disp32",
            &[0x48, 0x89, 0x84, sib, 0x0f, 0xff, 0xff, 0xff],
        ));
        cases.push(case(
            "sib-index-only",
            &[0x48, 0x8b, 0x04, (scale << 6) | 0x0d, 0, 0, 0, 0x20],
        ));
        cases.push(case("sib-base", &[0x48, 0x8b, 0x04, sib]));
        let mut c = case("rex-x-b-r", &[0x4f, 0x8b, 0x54, (scale << 6) | 0x21, 0xfd]);
        c.gpr[9] = DATA + 0x300;
        c.gpr[12] = 11;
        cases.push(c);
    }
    for op in [0x8b, 0x89, 0x8d] {
        let mut bytes = vec![0x48, op, 0x05];
        bytes.extend(((DATA + 7 - BASE - 7) as i32).to_le_bytes());
        cases.push(case("rip-relative", &bytes));
    }
    for off in [1, 3, 7] {
        cases.push(case(
            "unaligned",
            &[0x48, 0x89, 0x46, off, 0x48, 0x8b, 0x56, off],
        ));
    }
    for (name, code) in [
        ("empty", &[][..]),
        ("imm-store", &[0x48, 0xc7, 3, 0xfe, 255, 255, 255]),
        (
            "narrow-mov",
            &[
                0x88, 0x23, 0x8a, 0x63, 1, 0x66, 0x89, 3, 0x66, 0x8b, 0x4b, 1,
            ],
        ),
        (
            "high-store",
            &[0xc6, 3, 0x80, 0x48, 15, 0xbe, 3, 15, 0xb6, 0x0b],
        ),
        (
            "extend16",
            &[0x66, 0xc7, 3, 0xf1, 0x80, 0x48, 15, 0xbf, 3, 15, 0xb7, 0x0b],
        ),
        ("movsxd", &[0x48, 0x63, 0x43, 3]),
        ("push-pop", &[0x50, 0x5a]),
        ("push-rsp", &[0x54, 0x58]),
        ("pop-rsp", &[0x54, 0x5c]),
        (
            "push-imm",
            &[0x6a, 0xff, 0x68, 0x55, 0, 0, 0x80, 0x58, 0x5a],
        ),
        ("pop-mem", &[0xff, 0x33, 0x8f, 0x43, 3]),
        ("pop-overlap", &[0x50, 0x8f, 0x44, 0x24, 0xf8]),
        ("pop-post-rsp", &[0x50, 0x51, 0x8f, 4, 0x24, 0x58]),
        ("push-rsp-mem", &[0x50, 0xff, 0x34, 0x24, 0x59, 0x5a]),
        ("call-rel", &[0xe8, 1, 0, 0, 0, 0xc3, 0x48, 0x8b, 4, 0x24]),
        (
            "nested",
            &[
                0xe8, 1, 0, 0, 0, 0xc3, 0xe8, 1, 0, 0, 0, 0xc3, 0x48, 0xff, 0xc0,
            ],
        ),
        ("ret-imm", &[0x50, 0xe8, 1, 0, 0, 0, 0xc3, 0xc2, 8, 0]),
        (
            "cmov-mem",
            &[0x48, 15, 0x42, 3, 0x48, 15, 0x43, 0x0b, 15, 0x92, 3],
        ),
        ("test", &[0x48, 0x85, 3]),
        ("test-imm", &[0x48, 0xf7, 3, 0xff, 0, 0, 0]),
        ("cdq", &[0xb8, 0, 0, 0, 0x80, 0x99]),
        ("cqo", &[0x48, 0x99]),
        ("cwde", &[0x98]),
        ("cdqe", &[0x48, 0x98]),
        ("imul-mem", &[0x48, 15, 0xaf, 3]),
        ("imul-imm8", &[0x48, 0x6b, 3, 0xfc]),
        ("imul-imm32", &[0x69, 3, 0xff, 0xff, 0xff, 0xff]),
        ("mul-mem", &[0x48, 0xf7, 0x23]),
        ("imul-mem-pair", &[0xf7, 0x2b]),
        ("div-mem", &[0x31, 0xd2, 0x48, 0xf7, 0x33]),
        ("idiv-mem", &[0x48, 0x99, 0x48, 0xf7, 0x3b]),
        ("mul-chain-inc", &[0x48, 0xf7, 0xe1, 0xff, 3]),
        ("div-chain-inc", &[0x31, 0xd2, 0x48, 0xf7, 0xf1, 0xff, 0xc0]),
    ] {
        cases.push(case(name, code));
    }
    cases.push(case("movzx-ax-m8", &[0x66, 0x0f, 0xb6, 0x03]));
    cases.push(case("movsx-ax-m8", &[0x66, 0x0f, 0xbe, 0x43, 0x04]));
    cases.push(case("rex-w-shl-byte-32", &[0x48, 0xc0, 0x23, 32]));
    for off in [1, 3, 7] {
        cases.push(case("xchg-unaligned", &[0x48, 0x87, 0x43, off]));
    }
    cases.push(case("rip-read-code", &[0x48, 0x8b, 5, 0xf9, 255, 255, 255]));
    let mut reg = case("call-reg", &[0xff, 0xd0, 0xc3, 0x48, 0xff, 0xc1]);
    reg.gpr[0] = BASE + 3;
    cases.push(reg);
    let mut mem = case(
        "call-mem",
        &[0x48, 0x89, 3, 0xff, 0x13, 0xc3, 0x48, 0xff, 0xc1],
    );
    mem.gpr[0] = BASE + 6;
    cases.push(mem);
    for bits in [8, 16, 32, 64] {
        let prefix: &[u8] = match bits {
            16 => &[0x66],
            64 => &[0x48],
            _ => &[],
        };
        for opcode in [
            0x01u8, 3, 9, 11, 17, 19, 25, 27, 33, 35, 41, 43, 49, 51, 57, 59, 0x85, 0x87,
        ] {
            let mut code = prefix.to_vec();
            code.extend([opcode - u8::from(bits == 8), 3]);
            cases.push(case("alu-or-xchg", &code));
        }
        for (opcode, m) in [(0xff, 3), (0xff, 11), (0xf7, 19), (0xf7, 27)] {
            let mut code = prefix.to_vec();
            code.extend([opcode - u8::from(bits == 8), m]);
            cases.push(case("unary-rmw", &code));
        }
        for m in [0x23, 0x2b, 0x3b] {
            for k in [0, 1, 3, 8, 16, 31, 32, 63, 64] {
                let mut code = prefix.to_vec();
                code.extend([0xc1 - u8::from(bits == 8), m, k]);
                cases.push(case("shift-rmw", &code));
            }
        }
    }
    for wide in [false, true] {
        let min = if wide { 1 << 63 } else { 1 << 31 };
        let max = if wide { u64::MAX } else { u64::from(u32::MAX) };
        for (a, b) in [(3, 7), (max, 2), (min, max), (min, 2), (max, max), (min, 0)] {
            for instruction in [
                &[0xf7, 0xe3][..],
                &[0xf7, 0xeb],
                &[15, 0xaf, 0xc3],
                &[0x6b, 0xc3, 0xfe],
                &[0x69, 0xc3, 3, 0, 0, 0],
            ] {
                let mut code = Vec::new();
                if wide {
                    code.push(0x48);
                }
                code.extend(instruction);
                let mut c = case("mul-width", &code);
                c.gpr[0] = a;
                c.gpr[3] = b;
                cases.push(c);
            }
        }
        for (hi, lo, d) in [
            (0, max, 3),
            (2, 0, 3),
            (max - 1, max, max),
            (min, 1, min + 1),
            (1, min, 7),
        ] {
            cases.push(division("udiv", wide, false, hi, lo, d));
        }
        for (hi, lo, d) in [
            (max, min, 1),
            (max, min, 3),
            (0, min, max),
            (max, 0, 7),
            (1, 0, 7),
            (0, min, 2),
            (max, max, min),
            (max - 1, 1, max - 6),
            (max, min, min),
        ] {
            cases.push(division("idiv", wide, true, hi, lo, d));
        }
    }
    cases
}

pub fn fault_cases() -> Vec<Case> {
    let mut faults = Vec::new();
    let mut add = |mut c: Case, reason, offset| {
        c.expected_fault = Some((reason, offset));
        faults.push(c);
    };
    for (name, code) in [
        ("add-unmapped", &[0x48, 3, 3][..]),
        ("cmov-false-unmapped", &[0x48, 15, 0x43, 3]),
        ("push-unmapped", &[0xff, 0x33]),
        ("call-unmapped", &[0xff, 0x13]),
    ] {
        let mut c = case(name, code);
        c.gpr[3] = DATA - 8;
        add(c, 1, 0);
    }
    for (name, code) in [
        ("add-ro", &[0x48, 1, 3][..]),
        ("mov-ro", &[0x48, 0x89, 3]),
        ("xchg-ro", &[0x48, 0x87, 3]),
        ("adc-ro", &[0x48, 0x11, 3]),
        ("sbb-ro", &[0x48, 0x19, 3]),
        ("shift-ro", &[0x48, 0xd3, 0x23]),
        ("pop-ro", &[0x8f, 3]),
    ] {
        let mut c = case(name, code);
        c.gpr[3] = DATA + 0x8000;
        c.readonly = true;
        add(c, 2, 0);
    }
    add(
        case("rip-store-code-ro", &[0x48, 0x89, 5, 0xf9, 255, 255, 255]),
        2,
        0,
    );
    let mut c = case("after-sub-ro", &[0x48, 0x29, 0xc8, 0x48, 1, 3]);
    c.gpr[3] = DATA + 0x8000;
    c.readonly = true;
    add(c, 2, 3);
    for (name, opcode, sp, reason) in [
        ("pop-guard", 0x5b, STACK - 8, 1),
        ("push-guard", 0x50, STACK, 2),
        ("ret-guard", 0xc3, STACK - 8, 1),
    ] {
        let mut c = case(name, &[opcode]);
        c.gpr[4] = sp;
        add(c, reason, 0);
    }
    for wide in [false, true] {
        let min = if wide { 1 << 63 } else { 1 << 31 };
        add(division("div-zero", wide, false, 0, 77, 0), 3, 0);
        add(
            division("idiv-min-neg1", wide, true, u64::MAX, min, u64::MAX),
            4,
            0,
        );
        add(division("div-hi-overflow", wide, false, 7, 3, 7), 4, 0);
        add(division("signed-q-overflow", wide, true, 0, min, 1), 4, 0);
    }
    let c = case(
        "div-mem-zero",
        &[0x48, 0xc7, 3, 0, 0, 0, 0, 0x48, 0xf7, 0x33],
    );
    add(c, 3, 7);
    faults
}

pub fn random_cases(count: usize) -> Vec<Case> {
    let mut seed = SEED;
    let mut cases = Vec::new();
    for i in 0..count {
        let start = seed;
        let mut next = || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };
        let mut c = case(&format!("random-{i}"), &[]);
        c.seed = start;
        c.flags = (next() as u32 & 0x8d5) | 2;
        c.gpr[0] = next();
        c.gpr[1] = next();
        c.gpr[2] = next();
        c.gpr[3] = DATA + 0x100 + (next() & 0x3ff);
        c.gpr[7] = next() | 1;
        c.gpr[8] = next();
        c.gpr[9] = next();
        let mut bytes = Vec::new();
        for _ in 0..3 + next() % 6 {
            let disp = next() as u8;
            let reg = (next() as u8 & 3) % 3;
            let m = 0x43 | (reg << 3);
            let prefix = if next() & 1 == 1 { 0x48 } else { 0x40 };
            let alu = 1 + 8 * (next() as u8 & 7);
            match next() % 14 {
                0 => bytes.extend([prefix, 0x89, m, disp]),
                1 => bytes.extend([prefix, 0x8b, m, disp]),
                2 => bytes.extend([prefix, alu, m, disp]),
                3 => bytes.extend([prefix, alu + 2, m, disp]),
                4 => bytes.extend([0x50 + reg, 0x58 + ((reg + 1) % 3)]),
                5 => bytes.extend([0xff, 0x73, disp, 0x8f, 0x43, disp.wrapping_add(1)]),
                // Supply CL explicitly so the checker can independently
                // determine the executed mask even when a later DIV traps.
                6 => bytes.extend([
                    0xb9,
                    disp.rotate_left(3),
                    0,
                    0,
                    0,
                    prefix,
                    0xd3,
                    0x63 + 8 * [0, 1, 3][(next() % 3) as usize],
                    disp,
                ]),
                7 => bytes.extend([
                    prefix,
                    0x39,
                    0xc8,
                    0x72 + (next() % 10) as u8,
                    4,
                    prefix,
                    0x83,
                    0xc0,
                    disp,
                ]),
                8 => bytes.extend([prefix, 0x6b, m, disp, next() as u8]),
                9 => bytes.extend([prefix, 15, 0xaf, m, disp]),
                10 => bytes.extend([prefix, 0xf7, 0xe7 + 8 * (next() as u8 & 1)]),
                11 => bytes.extend([0x66, 0x89, m, disp]),
                12 => bytes.extend([prefix, 0x01, 0xc8, prefix, 0x19, 0xc8]),
                _ => bytes.extend([prefix, 0x29, 0xc8, prefix, 0x11, 0xc8]),
            }
        }
        // Call a local leaf that reads the x86 return address into R8.
        if i % 3 == 0 {
            bytes.extend([0xe8, 2, 0, 0, 0, 0xeb, 6, 0x4c, 0x8b, 4, 0x24, 0x90, 0xc3]);
        }
        match i % 8 {
            0..=2 => {
                let wide = i % 2 == 0;
                if wide {
                    bytes.push(0x48);
                }
                bytes.extend([0xf7, if i % 3 == 0 { 0xff } else { 0xf7 }]);
            }
            3 => bytes.extend([0x48, 0x99, 0x48, 0xf7, 0xff]),
            4 => bytes.extend([0x99, 0xf7, 0xff]),
            5 => bytes.extend([0x48, 0xf7, 0xe7]),
            6 => bytes.extend([0x48, 0x0f, 0xaf, 0xc7]),
            _ => bytes.extend([0x48, 0x83, 3, 0x81]),
        }
        bytes.push(0xc3);
        c.bytes = bytes;
        cases.push(c);
    }
    cases
}
