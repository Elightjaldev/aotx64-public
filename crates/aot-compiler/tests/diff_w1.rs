//! Offline integration coverage. Run the sibling w1_diff CLI for hardware execution.
use aot_compiler::{
    compile_snippet_x64_to_arm64 as compile,
    guest_ir::{decode, flags::*, Op},
    EmitOpts,
};
use oracle::w1_cases::{edge_cases, random_cases};
use oracle_fuzz as oracle;
use pe_parser as sha256;

#[test]
fn cf_provenance_and_fallback_instructions() {
    for (code, inversions, naive) in [
        (&[0x29, 0xc8, 0x19, 0xc8, 0xc3][..], 0, 2), // sub; sbb
        (&[0x29, 0xc8, 0x72, 1, 0x90, 0xc3], 0, 1),  // sub; jb
        (&[0x29, 0xc8, 0x11, 0xc8, 0xc3], 1, 1),     // sub; adc
        (&[1, 0xc8, 0x19, 0xc8, 0xc3], 1, 1),        // add; sbb
        (&[0x31, 0xc0, 0x11, 0xc8, 0xc3], 0, 0),     // xor; adc
    ] {
        let fallback = compile(code, EmitOpts::default()).unwrap();
        let fast = compile(
            code,
            EmitOpts {
                use_flagm: true,
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(
            (fallback.cf_inv_count, fast.cf_inv_count),
            (inversions, inversions)
        );
        assert_eq!(fast.naive_cf_inv_count, naive);
        assert_eq!(
            fast.words.iter().filter(|&&w| w == 0xd500401f).count(),
            inversions
        );
        assert_eq!(
            fallback
                .words
                .windows(3)
                .filter(|w| *w == [0xd53b4210, 0xd2630210, 0xd51b4210])
                .count(),
            inversions
        );
        assert_eq!(fallback.words.len(), fast.words.len() + 2 * inversions);
        if code[0] == 0x31 {
            let opcodes = fast
                .words
                .iter()
                .map(|w| w & 0xffe00000)
                .collect::<Vec<_>>();
            assert!(opcodes.contains(&0x2b000000));
            assert!(!opcodes.contains(&0x3a000000));
        }
    }
}

#[test]
fn live_exit_eliminates_dead_flag_work() {
    let body = [0x48, 0x01, 0xc8, 0xc3];
    let options = |mask| EmitOpts {
        exit_live_flags: mask,
        ..Default::default()
    };
    let all = compile(&body, options(ALL)).unwrap();
    let carry = compile(&body, options(CF)).unwrap();
    let dead = compile(&body, options(0)).unwrap();
    assert!(all.words.len() > carry.words.len() && carry.words.len() > dead.words.len());
    assert_eq!(all.lazy_flag_saves, 0);
    assert_eq!(all.eflags_undefined_mask, 0);
    assert_eq!(
        compile(&[0x48, 0xd3, 0xe0, 0xc3], options(ALL))
            .unwrap()
            .eflags_undefined_mask,
        AF | OF
    );
}

#[test]
fn deterministic_corpus_and_emitted_sha256() {
    let mut cases = edge_cases();
    let hand = cases.len();
    cases.extend(random_cases(10_000));
    assert_eq!(&cases[hand..], random_cases(10_000));
    let mut branches = 0;
    for case in &cases[hand..] {
        let program = decode(&case.bytes).unwrap();
        assert!((3..=16).contains(&program.len()));
        for step in program {
            if let Op::Jump { target, .. } = step.op {
                assert!(target > step.offset);
                branches += 1;
            }
        }
    }
    assert!(branches > 1000);
    for flagm in [false, true] {
        let opts = EmitOpts {
            use_flagm: flagm,
            ..Default::default()
        };
        let digest = || {
            let mut data = Vec::new();
            for case in &cases {
                let output = compile(&case.bytes, opts).unwrap();
                assert_eq!(output.eflags_undefined_mask & !(AF | OF), 0);
                for word in output.words {
                    data.extend(word.to_le_bytes());
                }
            }
            sha256::sha256(&data)
        };
        let first = digest();
        assert_eq!(first, digest());
        let hex: String = first.iter().map(|b| format!("{b:02x}")).collect();
        println!(
            "SHA256 flagm={flagm} cases={} random_branches={branches} {hex}",
            cases.len()
        );
    }
}
