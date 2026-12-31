use aot_compiler::{
    aot_format::decode_header,
    compile_memory_snippet,
    guest_ir::TrapKind,
    pe_compile::{compile_pe, L1_HIT_WORDS, LOOKUP},
    verify_map::verify_map,
    EmitOpts,
};

const PE: &[u8] = include_bytes!("../../../tests/fixtures/pe/synthetic_minimal_x64.exe");

#[test]
fn l1_lookup_is_six_words_and_nzcv_safe() {
    assert_eq!(L1_HIT_WORDS, 6);
    assert_eq!(LOOKUP.len(), 5);
    assert_eq!(LOOKUP[0], 0x92402611); // and x17, x16, #1023
    assert_eq!(LOOKUP[1], 0x8b111351); // add x17, x26, x17, lsl #4
    assert_eq!(LOOKUP[2], 0xa9405a35); // ldp x21, x22, [x17]
    assert_eq!(LOOKUP[3], 0xcb150211); // sub x17, x16, x21 (no S bit!)
    assert_eq!(LOOKUP[4], 0xb5000011); // cbnz x17, cold
                                       // Verify no emitted word in LOOKUP sets NZCV (neither SUBS/CMP nor ADDS nor ANDS).
    assert_ne!(LOOKUP[3], 0xeb15021f);
    assert_eq!(LOOKUP[3] & (1 << 29), 0);
}

#[test]
fn gs_teb_lowering_checks_gs_base_before_load_or_store() {
    // mov rax, qword ptr gs:[0x30]; mov dword ptr gs:[0x68], eax; ret
    let code = [
        0x65, 0x48, 0x8b, 0x04, 0x25, 0x30, 0x00, 0x00, 0x00, // mov rax, gs:[0x30]
        0x65, 0x89, 0x04, 0x25, 0x68, 0x00, 0x00, 0x00, // mov gs:[0x68], eax
        0xc3, // ret
    ];
    let out = compile_memory_snippet(&code, EmitOpts::default()).unwrap();
    // ldr x16, [x28, #0x10] = 0xf9400b90 and cbnz x16, +8 = 0xb5000050
    let ldr_gs = out.words.iter().filter(|&&w| w == 0xf9400b90).count();
    let cbnz_gs = out.words.iter().filter(|&&w| w == 0xb5000050).count();
    assert_eq!(ldr_gs, 2);
    assert_eq!(cbnz_gs, 2);
    let kinds: Vec<_> = out.trap_sites.iter().map(|s| s.kind).collect();
    assert_eq!(
        kinds,
        vec![
            TrapKind::GsBaseNull,
            TrapKind::Load,
            TrapKind::GsBaseNull,
            TrapKind::Store,
            TrapKind::StackRead,
            TrapKind::BadTarget,
        ]
    );
    // INV-3: GsBaseNull trap precedes Load/Store PC.
    assert!(out.trap_sites[0].arm64_word_off < out.trap_sites[1].arm64_word_off);
    assert!(out.trap_sites[2].arm64_word_off < out.trap_sites[3].arm64_word_off);
}

#[test]
fn pe_compile_binds_known_iat_and_stubs_unknown_iat() {
    // 1) Known KERNEL32.dll!ExitProcess at RVA 4060 -> bound via thunk-abi + L1.
    let mut known_pe = PE.to_vec();
    known_pe[0x400..0x407].copy_from_slice(&[0xff, 0x15, 0x5a, 0x30, 0, 0, 0xc3]);
    let bound = compile_pe(&known_pe, EmitOpts::default(), true).unwrap();
    assert_eq!(bound.bound_iat_sites, 1);
    assert_eq!(bound.lookups, 1);
    assert_eq!(bound.lifted, 2);
    assert_eq!(bound.deopt, 0);
    assert!(verify_map(&bound.bytes).is_ok());

    // Confirm the emitted .aot code contains SUB x17, x16, x21 and CBNZ x17, cold (not CMP).
    let h = decode_header(&bound.bytes).unwrap();
    let code = &bound.bytes[h.aot_code_off as usize..(h.aot_code_off + h.aot_code_size) as usize];
    let words: Vec<u32> = code
        .as_chunks::<4>()
        .0
        .iter()
        .map(|&c| u32::from_le_bytes(c))
        .collect();
    assert!(words.contains(&0xcb150211));
    assert!(words.iter().any(|&w| (w & 0xff00_001f) == 0xb500_0011));
    assert!(!words.contains(&0xeb15021f));

    // 2) Rename ExitProcess in import hint/name table to unrecognized symbol -> IAT_STUB.
    let mut unknown_pe = known_pe;
    let pos = unknown_pe
        .windows(b"ExitProcess".len())
        .position(|w| w == b"ExitProcess")
        .unwrap();
    unknown_pe[pos..pos + 11].copy_from_slice(b"FakeUnknown");
    let stubbed = compile_pe(&unknown_pe, EmitOpts::default(), true).unwrap();
    assert_eq!(stubbed.bound_iat_sites, 0);
    assert_eq!(stubbed.deopt, 1);
    assert!(verify_map(&stubbed.bytes).is_ok());
}

#[test]
fn pe_compile_lifts_gs_teb_and_records_gs_base_null_safepoint() {
    let mut pe = PE.to_vec();
    // mov rax, gs:[0x30]; mov edx, gs:[0x68]; ret
    let fn_bytes = [
        0x65, 0x48, 0x8b, 0x04, 0x25, 0x30, 0x00, 0x00, 0x00, // 9 bytes
        0x65, 0x8b, 0x14, 0x25, 0x68, 0x00, 0x00, 0x00, // 8 bytes
        0xc3, // 1 byte
    ];
    pe[0x400..0x400 + fn_bytes.len()].copy_from_slice(&fn_bytes);
    let compiled = compile_pe(&pe, EmitOpts::default(), true).unwrap();
    assert_eq!(compiled.lifted, 2);
    assert_eq!(compiled.deopt, 0);
    let report = verify_map(&compiled.bytes).unwrap();
    assert_eq!(report.functions, 2);
    assert!(report.safepoints >= 5);
}
