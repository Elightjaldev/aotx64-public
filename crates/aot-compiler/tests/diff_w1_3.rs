use aot_compiler::{
    compile_memory_snippet as compile,
    guest_ir::{decode, Op, TrapKind::*},
    EmitOpts,
};
use oracle::w1_3_cases::{edge_cases, fault_cases, nan_probes, random_cases};
use oracle_fuzz as oracle;
use pe_parser as sha256;
#[test]
fn scalar_commits_and_integer_indefinite() {
    for p in [0xf3, 0xf2] {
        let out = compile(&[p, 15, 0x58, 0xc1, 0xc3], EmitOpts::default()).unwrap();
        let lane = if p == 0xf3 { 0x6e040400 } else { 0x6e080400 };
        assert!(out.words.contains(&(lane | (19 << 5)))); // INS XMM0, scratch.s/d[0]
        for (rex, indef) in [
            (&[][..], [0x52800017, 0x72b00017]),
            (&[0x48], [0xd2800017, 0xf2f00017]),
        ] {
            let bytes = [&[p][..], rex, &[15, 0x2c, 0xc1, 0xc3]].concat();
            let out = compile(&bytes, EmitOpts::default()).unwrap();
            assert!(out.words.windows(2).any(|words| words == indef));
        }
    }
}
#[test]
fn alignment_and_no_early_commit() {
    for c in edge_cases().into_iter().chain(fault_cases()) {
        let out = compile(&c.bytes, EmitOpts::default()).unwrap();
        for inst in decode(&c.bytes).unwrap() {
            let Op::Sse(_) = inst.op else { continue };
            let sites: Vec<_> = out
                .trap_sites
                .iter()
                .filter(|s| s.guest_rip == inst.guest_rip())
                .collect();
            let traps = inst.traps();
            assert_eq!(sites.len(), traps.len());
            for (s, t) in sites.iter().zip(traps) {
                assert_eq!(s.kind, t.kind);
                assert!(s.is_commit_safe);
                let word = out.words[s.arm64_word_off];
                match t.kind {
                    InvalidMxcsr | AlignFault => assert_eq!(word, 0xd4200000),
                    Load | Store => {
                        assert_eq!((word >> 5) & 31, 24);
                        assert_eq!((word >> 22) & 1, u32::from(t.kind == Load));
                        if t.kind == Load {
                            assert!(matches!(word & 31, 16 | 28));
                        }
                    }
                    _ => panic!("non-SSE trap"),
                }
            }
            if inst.offset == 0 && !sites.is_empty() {
                // Until the last site: address setup, non-S extraction and CBZ,
                // alignment BRK, scratch load (LDMXCSR) or context read only.
                let end = sites.last().unwrap().arm64_word_off;
                for &w in &out.words[2..end] {
                    if w == 0xd4200000 || w & 0x7f000000 == 0x34000000 {
                        continue;
                    }
                    assert!(
                        matches!(
                            w & 0xff000000,
                            0xd2000000
                                | 0xf2000000
                                | 0x8b000000
                                | 0xd3000000
                                | 0x53000000
                                | 0xb9000000
                        ),
                        "{:x} {}",
                        w,
                        c.name
                    );
                    assert!(matches!(w & 31, 16 | 17 | 24));
                }
            }
        }
    }
}
#[test]
fn flagm2_is_independent_and_nan_fixups_are_explicit() {
    for c in edge_cases().into_iter().filter(|c| c.name == "comi-flow") {
        let regular = compile(
            &c.bytes,
            EmitOpts {
                use_flagm: true,
                ..Default::default()
            },
        )
        .unwrap();
        let fast = compile(
            &c.bytes,
            EmitOpts {
                use_flagm2: true,
                ..Default::default()
            },
        )
        .unwrap();
        assert!(!regular.words.contains(&0xd500405f));
        assert!(fast.words.contains(&0xd500405f));
        assert_eq!(regular.words.len(), fast.words.len() + 1);
    }
    for c in nan_probes() {
        let fixed = compile(&c.bytes, EmitOpts::default()).unwrap();
        let raw = compile(
            &c.bytes,
            EmitOpts {
                native_nan: true,
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(
            fixed.words.len() - raw.words.len(),
            if c.name == "sqrt-negative" { 10 } else { 13 }
        );
    }
}
#[test]
fn deterministic_sse() {
    let mut cases = edge_cases();
    cases.extend(fault_cases());
    cases.extend(random_cases(5000));
    for mode in [false, true] {
        let opts = EmitOpts {
            use_flagm: mode,
            use_flagm2: mode,
            ..Default::default()
        };
        let mut bytes = vec![];
        for c in &cases {
            let a = compile(&c.bytes, opts).unwrap();
            let b = compile(&c.bytes, opts).unwrap();
            assert_eq!(a, b);
            bytes.extend(a.words.into_iter().flat_map(u32::to_le_bytes));
        }
        let hash: String = sha256::sha256(&bytes)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        println!("W1-3 flagm={mode} cases={} sha256={hash}", cases.len());
    }
}
