use aot_compiler::{
    compile_memory_snippet as compile,
    guest_ir::{flags::*, TrapKind::*, GUEST_SNIPPET_BASE},
    EmitOpts,
};
use oracle::w1_2_cases::{edge_cases, fault_cases, random_cases};
use oracle_fuzz as oracle;
use pe_parser as sha256;

#[test]
fn mre_movzx_ax_does_not_zero_rax() {
    // tests/mre/w1-2-59-false.txt: formerly emitted MOV W0,W21.
    let output = compile(&[0x66, 0x0f, 0xb6, 3, 0xc3], EmitOpts::default()).unwrap();
    assert!(output.words.contains(&0xb3403ea0)); // bfxil x0,x21,#0,#16
}

#[test]
fn trap_offsets_cover_only_the_faulting_words() {
    for c in edge_cases().into_iter().chain(fault_cases()) {
        let out = compile(&c.bytes, EmitOpts::default()).unwrap();
        let mut last = None;
        for site in &out.trap_sites {
            assert!(site.is_commit_safe);
            assert!(last.is_none_or(|p| p < site.arm64_word_off));
            last = Some(site.arm64_word_off);
            assert!(
                (GUEST_SNIPPET_BASE..GUEST_SNIPPET_BASE + c.bytes.len() as u64)
                    .contains(&site.guest_rip)
            );
            let word = out.words[site.arm64_word_off];
            match site.kind {
                DivZero | DivOverflow | BadTarget | AlignFault | InvalidMxcsr | GsBaseNull => {
                    assert_eq!(word, 0xd4200000)
                }
                Load | CallTarget | StackRead => assert_ne!(word & (1 << 22), 0),
                Store | Rmw | StackWrite => assert_eq!(word & (1 << 22), 0),
                DivCheck => panic!("abstract site not lowered"),
            }
        }
    }
}

#[test]
fn no_commit_before_final_fault() {
    for case in fault_cases()
        .into_iter()
        .filter(|c| matches!(c.expected_fault, Some((_, 0))))
    {
        let out = compile(&case.bytes, EmitOpts::default()).unwrap();
        // Reverse reachability inside the first guest instruction. A B to
        // another guest instruction (including recursive calls) is a boundary.
        let sites: Vec<_> = out
            .trap_sites
            .iter()
            .filter(|s| s.guest_rip == GUEST_SNIPPET_BASE)
            .map(|s| s.arm64_word_off)
            .collect();
        let end = *sites.last().unwrap();
        let mut preds = vec![Vec::new(); end + 1];
        for (i, &word) in out.words.iter().enumerate().take(end).skip(2) {
            if word == 0xd4200000 || word == 0xd65f03c0 {
                continue;
            }
            if word & 0x7c000000 == 0x14000000 {
                let delta = ((word << 6) as i32) >> 6;
                if delta > 0 && i + delta as usize <= end {
                    preds[i + delta as usize].push(i);
                }
                continue;
            }
            if word & 0x7e000000 == 0x34000000 {
                let delta = ((word << 8) as i32) >> 13;
                if let Some(target) = preds.get_mut(i.wrapping_add_signed(delta as isize)) {
                    target.push(i);
                }
            }
            preds[i + 1].push(i);
        }
        let mut pending = sites;
        let mut visited = vec![false; end + 1];
        while let Some(site) = pending.pop() {
            if visited[site] {
                continue;
            }
            visited[site] = true;
            pending.extend(&preds[site]);
            let word = out.words[site];
            if word == 0xd4200000
                || word & 0x7c000000 == 0x14000000
                || word & 0x7e000000 == 0x34000000
            {
                continue;
            }
            assert!(
                !matches!(
                    word & 0x7f000000,
                    0x2b000000 | 0x6b000000 | 0x3a000000 | 0x7a000000 | 0x6a000000 | 0x71000000
                ),
                "NZCV before fault: {word:x}"
            );
            assert!(
                matches!(word & 31, 16 | 17 | 21..=25 | 31),
                "{}: early write {word:x}",
                case.name
            );
        }
    }
    for (code, kind) in [
        (&[0x48, 1, 3][..], Rmw),
        (&[0x8f, 3], Store),
        (&[0xff, 0x33], StackWrite),
    ] {
        let out = compile(&[code, &[0xc3]].concat(), EmitOpts::default()).unwrap();
        let sites = &out.trap_sites;
        assert_eq!(sites[1].kind, kind);
        assert!(sites[1].arm64_word_off > sites[0].arm64_word_off);
    }
}

#[test]
fn division_and_multiply_flags() {
    for (code, mask) in [
        (&[0x48, 0xf7, 0xf3][..], ALL),
        (&[0xf7, 0xeb], ALL & !(CF | OF)),
        (&[0x48, 0xf7, 0xf3, 0xff, 0xc0], CF),
    ] {
        let out = compile(&[code, &[0xc3]].concat(), EmitOpts::default()).unwrap();
        assert_eq!(out.eflags_undefined_mask, mask);
    }
}

#[test]
fn deterministic_memory_and_trap_tables() {
    let mut cases = edge_cases();
    cases.extend(fault_cases());
    cases.extend(random_cases(5000));
    for flagm in [false, true] {
        let opts = EmitOpts {
            use_flagm: flagm,
            ..Default::default()
        };
        let mut stream = Vec::new();
        for c in &cases {
            let first = compile(&c.bytes, opts).unwrap();
            let second = compile(&c.bytes, opts).unwrap();
            assert_eq!(first, second);
            stream.extend(first.words.iter().flat_map(|w| w.to_le_bytes()));
        }
        let hex: String = sha256::sha256(&stream)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        println!(
            "W1-2 deterministic flagm={flagm} cases={} sha256={hex}",
            cases.len()
        );
    }
}
