use abi_defs::{CfStyle, PAGE16K_SAFE};
use aot_compiler::{
    aot_format::{
        decode_entry, decode_header, default_homes, encode_header, FlagDesc, LocationRecord, Pools,
        SafepointInput, AOTMAP_COMPACT_V1_1, ENTRY, ENTRY_FLAG_HAS_GUEST_PDATA,
        ENTRY_FLAG_REV_THUNK_ENTRY, HEADER,
    },
    crc32c::crc32c,
    pe_compile::compile_pe,
    verify_map::verify_map,
    EmitOpts, FnDirEntryV1,
};

const PE: &[u8] = include_bytes!("../../../tests/fixtures/pe/synthetic_minimal_x64.exe");

fn renew(b: &mut [u8]) {
    b[0xa0..0xa4].fill(0);
    let sum = crc32c(&b[..HEADER]);
    b[0xa0..0xa4].copy_from_slice(&sum.to_le_bytes());
}

/// Build a valid synthetic PE32+ with `fn_count` functions in `.text` + `.pdata`,
/// each containing 12 trapping memory instructions interleaved with ALU ops so
/// ARM64 function code exceeds 128 words and exercises delta `pc_word_off` and
/// both `NZCV_WITH_MASK` and `MATERIALIZED_REG` flag descriptors.
fn large_pe(fn_count: usize) -> Vec<u8> {
    let mut fn_body = Vec::new();
    for k in 0u8..12 {
        // add eax, edx (01 d0) or sub eax, edx (29 d0) -> mov ecx, [r8 + disp8] (41 8b 48 disp)
        // -> add eax, 1 (83 c0 01)
        if k % 2 == 0 {
            fn_body.extend_from_slice(&[0x01, 0xd0]);
        } else {
            fn_body.extend_from_slice(&[0x29, 0xd0]);
        }
        fn_body.extend_from_slice(&[0x41, 0x8b, 0x48, k.wrapping_mul(8)]);
        fn_body.extend_from_slice(&[0x83, 0xc0, 0x01]);
    }
    fn_body.push(0xc3); // ret
    let stride = (fn_body.len() + 15) & !15;
    let text_raw = (fn_count * stride).next_multiple_of(0x200);
    let pdata_raw = (fn_count * 12).next_multiple_of(0x200);
    let text_va = 0x1000u32;
    let pdata_va = text_va + (text_raw as u32).next_multiple_of(0x1000);
    let xdata_va = pdata_va + (pdata_raw as u32).next_multiple_of(0x1000);
    let image_size = xdata_va + 0x1000;

    let text_file_off = 0x400usize;
    let pdata_file_off = text_file_off + text_raw;
    let xdata_file_off = pdata_file_off + pdata_raw;
    let total_file = xdata_file_off + 0x200;

    let mut pe = vec![0u8; total_file];
    // Copy DOS + PE headers from synthetic_minimal_x64.exe (first 0x200 bytes).
    pe[..0x200].copy_from_slice(&PE[..0x200]);
    let pe_off = u32::from_le_bytes(pe[60..64].try_into().unwrap()) as usize;
    // Set NumberOfSections = 3 (.text, .pdata, .xdata).
    pe[pe_off + 6..pe_off + 8].copy_from_slice(&3u16.to_le_bytes());
    // Clear data directories except Exception Directory [3] (offset pe_off + 0x88 + 3*8).
    for dir in 0..16 {
        let off = pe_off + 0x88 + dir * 8;
        pe[off..off + 8].fill(0);
    }
    pe[pe_off + 0x88 + 3 * 8..pe_off + 0x88 + 3 * 8 + 4].copy_from_slice(&pdata_va.to_le_bytes());
    pe[pe_off + 0x88 + 3 * 8 + 4..pe_off + 0x88 + 3 * 8 + 8]
        .copy_from_slice(&((fn_count * 12) as u32).to_le_bytes());
    // SizeOfImage
    pe[pe_off + 0x50..pe_off + 0x54].copy_from_slice(&image_size.to_le_bytes());
    // AddressOfEntryPoint = text_va
    pe[pe_off + 0x28..pe_off + 0x2c].copy_from_slice(&text_va.to_le_bytes());

    let opt_size = u16::from_le_bytes(pe[pe_off + 20..pe_off + 22].try_into().unwrap()) as usize;
    let sec_off = pe_off + 24 + opt_size;
    pe[sec_off..sec_off + 5 * 40].fill(0);
    let write_sec = |buf: &mut [u8],
                     idx: usize,
                     name: &[u8; 8],
                     vsize: u32,
                     va: u32,
                     rsize: u32,
                     raw: u32,
                     ch: u32| {
        let s = sec_off + idx * 40;
        buf[s..s + 8].copy_from_slice(name);
        buf[s + 8..s + 12].copy_from_slice(&vsize.to_le_bytes());
        buf[s + 12..s + 16].copy_from_slice(&va.to_le_bytes());
        buf[s + 16..s + 20].copy_from_slice(&rsize.to_le_bytes());
        buf[s + 20..s + 24].copy_from_slice(&raw.to_le_bytes());
        buf[s + 36..s + 40].copy_from_slice(&ch.to_le_bytes());
    };
    write_sec(
        &mut pe,
        0,
        b".text\0\0\0",
        (fn_count * stride) as u32,
        text_va,
        text_raw as u32,
        text_file_off as u32,
        0x6000_0020,
    );
    write_sec(
        &mut pe,
        1,
        b".pdata\0\0",
        (fn_count * 12) as u32,
        pdata_va,
        pdata_raw as u32,
        pdata_file_off as u32,
        0x4000_0040,
    );
    write_sec(
        &mut pe,
        2,
        b".xdata\0\0",
        16,
        xdata_va,
        0x200,
        xdata_file_off as u32,
        0x4000_0040,
    );
    // Minimal UNWIND_INFO version 1 (0 codes) at xdata_va.
    pe[xdata_file_off..xdata_file_off + 4].copy_from_slice(&[1, 0, 0, 0]);
    for i in 0..fn_count {
        let at = text_file_off + i * stride;
        pe[at..at + fn_body.len()].copy_from_slice(&fn_body);
        let begin = text_va + (i * stride) as u32;
        let end = begin + fn_body.len() as u32;
        let row = pdata_file_off + i * 12;
        pe[row..row + 4].copy_from_slice(&begin.to_le_bytes());
        pe[row + 4..row + 8].copy_from_slice(&end.to_le_bytes());
        pe[row + 8..row + 12].copy_from_slice(&xdata_va.to_le_bytes());
    }
    pe
}

#[test]
fn v1_1_round_trip_determinism_and_compression_on_64_functions() {
    let pe = large_pe(64);
    let parsed = pe_parser::parse_pe(&pe).unwrap();
    assert_eq!(parsed.pdata.len(), 64);

    let v10 = compile_pe(&pe, EmitOpts::default(), true).unwrap();
    let v11_a = compile_pe(
        &pe,
        EmitOpts {
            compact_map: true,
            ..Default::default()
        },
        true,
    )
    .unwrap();
    let v11_b = compile_pe(
        &pe,
        EmitOpts {
            compact_map: true,
            ..Default::default()
        },
        true,
    )
    .unwrap();
    // INV-8 determinism
    assert_eq!(v11_a.bytes, v11_b.bytes);
    assert_eq!(v10.lifted, 64);
    assert_eq!(v11_a.lifted, 64);

    let r10 = verify_map(&v10.bytes).unwrap();
    let r11 = verify_map(&v11_a.bytes).unwrap();
    assert_eq!(r10.format_variant, "v1.0");
    assert_eq!(r11.format_variant, "v1.1");
    assert_eq!(r10.functions, 64);
    assert_eq!(r11.functions, 64);
    assert!(r11.safepoints >= 64 * 13);
    assert_eq!(r11.entry_pdata_count, 64);
    assert_eq!(r10.entry_pdata_count, 0);

    // v1.1 safepoint_pool must be strictly smaller than v1.0 due to delta pc_word_off,
    // and total metadata_bytes must stay well below 25% of unpadded code size.
    assert!(
        r11.safepoint_pool_size < r10.safepoint_pool_size,
        "v1.1 safepoint_pool {} not < v1.0 {}",
        r11.safepoint_pool_size,
        r10.safepoint_pool_size
    );
    let sp_saved_pct = 100.0 * (r10.safepoint_pool_size - r11.safepoint_pool_size) as f64
        / r10.safepoint_pool_size as f64;
    let meta_ratio_pct =
        100.0 * v11_a.metrics.metadata_bytes() as f64 / v11_a.metrics.code_bytes_unpadded as f64;
    assert!(
        meta_ratio_pct <= 25.0,
        "meta_ratio_pct={meta_ratio_pct:.2}%"
    );
    // Compact mode also avoids redundant str w19 before every trap, shrinking ARM64 code!
    assert!(v11_a.metrics.code_bytes_unpadded < v10.metrics.code_bytes_unpadded);
    // Uses both NzcvWithMask (tag 4) and MaterializedReg/Materialized in flags_pool.
    assert!(
        r11.flags >= 3,
        "expected multiple FlagDesc tags, got {}",
        r11.flags
    );
    println!(
        "64-fn PE ({} safepoints): safepoint_pool v1.0={}B -> v1.1={}B (-{:.1}%), code v1.0={}B -> v1.1={}B, metadata/code={:.1}%",
        r11.safepoints,
        r10.safepoint_pool_size,
        r11.safepoint_pool_size,
        sp_saved_pct,
        v10.metrics.code_bytes_unpadded,
        v11_a.metrics.code_bytes_unpadded,
        meta_ratio_pct,
    );
}

#[test]
fn sparse_loc_pool_v1_1_shrinks_multi_state_tables() {
    let image = pe_parser::parse_pe(PE).unwrap();
    let base = image.headers.image_base;
    let mut p10 = Pools::new(false);
    let mut p11 = Pools::new(true);

    let mut pts10 = Vec::new();
    let mut pts11 = Vec::new();
    for i in 0u32..24 {
        let mut st = default_homes();
        if i > 0 {
            st[(i as usize) % 16] = LocationRecord::SpillHostSp(-(i as i64) * 8);
        }
        pts10.push(SafepointInput {
            word: 1 + i as usize * 16,
            rip: base + 0x1000 + u64::from(i),
            kind_and_flags: 0,
            flags: FlagDesc::Materialized,
            state: st,
        });
        pts11.push(SafepointInput {
            word: 1 + i as usize * 16,
            rip: base + 0x1000 + u64::from(i),
            kind_and_flags: 0,
            flags: FlagDesc::MaterializedReg(19, 0x10),
            state: st,
        });
    }
    let make_entry = |entry_flags: u16| FnDirEntryV1 {
        arm64_start_off: 0,
        code_size: 4096,
        guest_start_rva: 0x1000,
        guest_size: 0x200,
        safepoint_off: 0,
        safepoint_count: 0,
        entry_flags,
        unwind_id: 0,
        reserved: 0,
    };

    p10.add_detailed(make_entry(0), &pts10, base).unwrap();
    p11.add_detailed(make_entry(ENTRY_FLAG_HAS_GUEST_PDATA), &pts11, base)
        .unwrap();

    let (b10, m10) = p10.pack(&image, 0, vec![0xd503_201f; 1024]).unwrap();
    let (b11, m11) = p11.pack(&image, 0, vec![0xd503_201f; 1024]).unwrap();
    let r10 = verify_map(&b10).unwrap();
    let r11 = verify_map(&b11).unwrap();
    assert_eq!(r10.states, 24);
    assert_eq!(r11.states, 24);
    // v1.0 writes ~35 bytes per diff state; v1.1 sparse 0x01 writes ~6 bytes per diff state!
    assert!(
        m11.loc_pool_size * 3 < m10.loc_pool_size,
        "expected >3x loc_pool compression: v1.0={}B, v1.1={}B",
        m10.loc_pool_size,
        m11.loc_pool_size
    );
    println!(
        "24-state loc_pool: v1.0={}B -> v1.1={}B (-{:.1}%)",
        m10.loc_pool_size,
        m11.loc_pool_size,
        100.0 * (m10.loc_pool_size - m11.loc_pool_size) as f64 / m10.loc_pool_size as f64
    );
}

#[test]
fn w3_0_f4_and_f6_negative_validation_cases() {
    let v10 = compile_pe(PE, EmitOpts::default(), true).unwrap().bytes;
    let v11 = compile_pe(
        PE,
        EmitOpts {
            compact_map: true,
            ..Default::default()
        },
        true,
    )
    .unwrap()
    .bytes;

    // 1. W3-0-F6: PAGE16K_SAFE == 0 rejected in both v1.0 and v1.1
    for sample in [&v10, &v11] {
        let mut b = sample.clone();
        let ff = u32::from_le_bytes(b[0x0c..0x10].try_into().unwrap()) & !PAGE16K_SAFE;
        b[0x0c..0x10].copy_from_slice(&ff.to_le_bytes());
        renew(&mut b);
        assert!(verify_map(&b).unwrap_err().contains("PAGE16K_SAFE"));
    }

    // 2. W3-0-F6: nonzero entry_flags rejected in v1.0
    {
        let h = decode_header(&v10).unwrap();
        let mut b = v10.clone();
        let ef_off = h.fn_dir_off as usize + 0x16;
        b[ef_off..ef_off + 2].copy_from_slice(&ENTRY_FLAG_HAS_GUEST_PDATA.to_le_bytes());
        assert!(verify_map(&b).unwrap_err().contains("entry_flags"));
    }

    // 3. W3-0-F6: unknown entry_flags bit 0x0004 rejected in v1.1
    {
        let h = decode_header(&v11).unwrap();
        let mut b = v11.clone();
        let ef_off = h.fn_dir_off as usize + 0x16;
        b[ef_off..ef_off + 2].copy_from_slice(&0x0004u16.to_le_bytes());
        assert!(verify_map(&b).unwrap_err().contains("entry_flags"));
    }

    // 4. W3-0-F4: sparse loc_pool header 0x01 forbidden at state 0
    {
        let h = decode_header(&v11).unwrap();
        let mut b = v11.clone();
        b[h.loc_pool_off as usize] = 1;
        assert!(verify_map(&b).unwrap_err().contains("state 0"));
    }

    // 5. W3-0-F4: unknown loc_pool state header 0x02 rejected
    {
        let h = decode_header(&v11).unwrap();
        let mut b = v11.clone();
        b[h.loc_pool_off as usize] = 2;
        assert!(verify_map(&b).unwrap_err().contains("state header"));
    }

    // 6. Craft a v1.1 container with 2 loc states to test sparse slot monotonicity & nested PATCH_PREV
    let image = pe_parser::parse_pe(PE).unwrap();
    let make_custom_v11 = |loc_bytes: Vec<u8>, flags_bytes: Vec<u8>, kind_flags: u8| -> Vec<u8> {
        let mut out = vec![0u8; HEADER];
        let mut fn_dir = Vec::new();
        let e = FnDirEntryV1 {
            arm64_start_off: 0,
            code_size: 16,
            guest_start_rva: 0x1000,
            guest_size: 32,
            safepoint_off: 0,
            safepoint_count: 1,
            entry_flags: ENTRY_FLAG_HAS_GUEST_PDATA,
            unwind_id: 0,
            reserved: 0,
        };
        // Encode FnDirEntryV1 manually LE
        for v in [
            e.arm64_start_off,
            e.code_size,
            e.guest_start_rva,
            e.guest_size,
            e.safepoint_off,
        ] {
            fn_dir.extend(v.to_le_bytes());
        }
        fn_dir.extend(e.safepoint_count.to_le_bytes());
        fn_dir.extend(e.entry_flags.to_le_bytes());
        fn_dir.extend(e.unwind_id.to_le_bytes());
        fn_dir.extend(e.reserved.to_le_bytes());
        assert_eq!(fn_dir.len(), ENTRY);

        let sp_bytes = vec![0u8, 0, kind_flags, 0, 0]; // pc_delta=0, rip_delta=0, kind, f=0, s=0
        let unwind_bytes = vec![1u8, 16, 0x80, 0x80, 0x80, 0x84, 0x04]; // (1,16,0x40800000)

        let fn_dir_off = out.len() as u64;
        out.extend(&fn_dir);
        let sp_off = out.len() as u64;
        out.extend(&sp_bytes);
        let loc_off = out.len() as u64;
        out.extend(&loc_bytes);
        let flg_off = out.len() as u64;
        out.extend(&flags_bytes);
        let unw_off = out.len() as u64;
        out.extend(&unwind_bytes);
        out.resize(out.len().next_multiple_of(16384), 0);
        let code_off = out.len() as u64;
        for _ in 0..4096 {
            out.extend(0xd503_201fu32.to_le_bytes());
        }
        let h = abi_defs::AotHeaderV1 {
            magic: abi_defs::AOT_MAGIC,
            abi_version: abi_defs::ABI_VERSION,
            feature_flags: PAGE16K_SAFE | AOTMAP_COMPACT_V1_1,
            guest_image_sha256: image.sha256,
            guest_image_base: image.headers.image_base,
            guest_image_size: image.headers.size_of_image.into(),
            aot_code_off: code_off,
            aot_code_size: 16384,
            fn_dir_off,
            fn_dir_count: 1,
            reserved0: 0,
            safepoint_pool_off: sp_off,
            safepoint_pool_size: sp_bytes.len() as u64,
            loc_pool_off: loc_off,
            loc_pool_size: loc_bytes.len() as u64,
            flags_pool_off: flg_off,
            flags_pool_size: flags_bytes.len() as u64,
            unwind_pool_off: unw_off,
            unwind_pool_size: unwind_bytes.len() as u64,
            header_crc32c: 0,
            reserved1: 0,
            reserved_tail: [0; 88],
        };
        out[..HEADER].copy_from_slice(&encode_header(&h).unwrap());
        out
    };

    let mut base_state0 = vec![0u8];
    for rec in default_homes() {
        rec.encode(&mut base_state0);
    }

    // Valid baseline custom v1.1 passes verify_map!
    assert!(verify_map(&make_custom_v11(base_state0.clone(), vec![0], 0)).is_ok());

    // Non-monotonic sparse slot (slot 5 then slot 5) -> Err
    let mut bad_dup = base_state0.clone();
    bad_dup.extend([1, 2, 5, 0, 5, 5, 0, 5]);
    assert!(verify_map(&make_custom_v11(bad_dup, vec![0], 0))
        .unwrap_err()
        .contains("non-monotonic"));

    // Nested PATCH_PREV (tag 5) inside sparse state -> Err
    let mut bad_patch = base_state0.clone();
    bad_patch.extend([1, 1, 2, 5]);
    assert!(verify_map(&make_custom_v11(bad_patch, vec![0], 0))
        .unwrap_err()
        .contains("patch"));

    // Empty sparse count == 0 -> Err
    let mut bad_zero = base_state0.clone();
    bad_zero.extend([1, 0]);
    assert!(verify_map(&make_custom_v11(bad_zero, vec![0], 0))
        .unwrap_err()
        .contains("sparse loc_pool count"));

    // W3-0-F4: MATERIALIZED_REG (tag 3) with forbidden regs 18 (INV-1), 31, 32 -> Err
    for bad_reg in [18u8, 31, 32] {
        let b = make_custom_v11(base_state0.clone(), vec![3, bad_reg, 0], 0);
        assert!(
            verify_map(&b).unwrap_err().contains("materialized_reg"),
            "reg {bad_reg}"
        );
    }
    // Valid MATERIALIZED_REG (reg 19, undef_mask 0x10) -> PASS
    assert!(verify_map(&make_custom_v11(base_state0.clone(), vec![3, 19, 0x10], 0)).is_ok());

    // W3-0-F4: NZCV_WITH_MASK (tag 4) with Dirty (3) -> Err
    assert!(
        verify_map(&make_custom_v11(base_state0.clone(), vec![4, 3, 0], 0))
            .unwrap_err()
            .contains("flags descriptor")
    );
    // Valid NZCV_WITH_MASK (Sub=1, undef_mask=0) -> PASS
    assert!(verify_map(&make_custom_v11(base_state0.clone(), vec![4, 1, 0], 0)).is_ok());

    // kind_and_flags bit 6 set (0x40 > 0x3F) -> Err
    assert!(
        verify_map(&make_custom_v11(base_state0.clone(), vec![0], 0x40))
            .unwrap_err()
            .contains("kind_and_flags")
    );
    // Valid v1.1 kind_and_flags with POST_COMMIT (0x10) and REV_THUNK_BOUNDARY (0x20) -> PASS
    assert!(verify_map(&make_custom_v11(base_state0, vec![0], 0x30)).is_ok());

    // Verify decode_entry rejects reserved != 0
    let h = decode_header(&v11).unwrap();
    let mut bad_res = v11.clone();
    bad_res[h.fn_dir_off as usize + 0x1c] = 1;
    assert!(decode_entry(&bad_res[h.fn_dir_off as usize..]).is_err());
}

#[test]
fn five_thousand_deterministic_v1_1_mutations() {
    let pe = large_pe(12);
    let a = compile_pe(
        &pe,
        EmitOpts {
            compact_map: true,
            ..Default::default()
        },
        true,
    )
    .unwrap()
    .bytes;
    let h = decode_header(&a).unwrap();
    assert_ne!(h.feature_flags & AOTMAP_COMPACT_V1_1, 0);
    let end = (h.unwind_pool_off + h.unwind_pool_size) as usize;
    let mut seed = 0x9e37_79b9_7f4a_7c15u64;
    let mut rejected = 0;
    for i in 0..5000 {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        let mut b = a.clone();
        let n = seed as usize;
        match i % 5 {
            0 => b.truncate(n % b.len()),
            1 => b[n % HEADER] ^= 1 << ((n >> 16) % 8),
            2 => {
                b[n % HEADER] ^= 1 << ((n >> 16) % 8);
                renew(&mut b);
            }
            3 => b[HEADER + n % (end - HEADER)] ^= 1 << ((n >> 16) % 8),
            _ => {
                let start = HEADER + n % (end - HEADER);
                b[start..(start + 12).min(end)].fill(0xff);
            }
        }
        rejected += usize::from(verify_map(&b).is_err());
    }
    assert!(rejected >= 3500, "rejected={rejected}");
    println!(
        "5000 v1.1 map mutations: {rejected} rejected, {} structurally valid",
        5000 - rejected
    );
}

#[test]
fn flag_desc_cf_style_coverage() {
    for cf in [CfStyle::Add, CfStyle::Sub, CfStyle::Zero] {
        let mut buf = Vec::new();
        FlagDesc::NzcvWithMask(cf, 0x14).encode(&mut buf);
        assert_eq!(buf, vec![4, cf as u8, 0x14]);
    }
}

#[test]
fn xdata_handler_rva_tagged_rev_thunk_entry() {
    // Build a 2-function PE where both functions are in .pdata (unexported), and point
    // function 0's UNWIND_INFO (UNW_FLAG_EHANDLER = 1) at function 1's RVA.
    let mut pe = large_pe(2);
    let pdata_file_off = 0x400 + 0x200; // text_raw = 0x200 for 2 functions
    let handler_rva = u32::from_le_bytes(
        pe[pdata_file_off + 12..pdata_file_off + 16]
            .try_into()
            .unwrap(),
    );
    let xdata_file_off = pdata_file_off + 0x200; // pdata_raw = 0x200
    pe[xdata_file_off] = 0x09; // version=1, flags=EHANDLER(1)
    pe[xdata_file_off + 4..xdata_file_off + 8].copy_from_slice(&handler_rva.to_le_bytes());

    let c = compile_pe(
        &pe,
        EmitOpts {
            compact_map: true,
            ..Default::default()
        },
        true,
    )
    .unwrap();
    let rep = verify_map(&c.bytes).unwrap();
    assert_eq!(rep.functions, 2);
    assert_eq!(c.metrics.entry_pdata_count, 2);
    assert_eq!(c.metrics.entry_rev_count, 1);
    assert_eq!(rep.entry_pdata_count, 2);
    assert_eq!(rep.entry_rev_count, 1);
    let h = decode_header(&c.bytes).unwrap();
    let mut saw_handler = false;
    for i in 0..h.fn_dir_count as usize {
        let off = h.fn_dir_off as usize + i * ENTRY;
        let row = decode_entry(&c.bytes[off..off + ENTRY]).unwrap();
        if row.guest_start_rva == handler_rva {
            assert_eq!(
                row.entry_flags,
                ENTRY_FLAG_HAS_GUEST_PDATA | ENTRY_FLAG_REV_THUNK_ENTRY
            );
            saw_handler = true;
        }
    }
    assert!(
        saw_handler,
        "unexported .xdata handler_rva in .pdata must be tagged REV_THUNK_ENTRY"
    );
}
