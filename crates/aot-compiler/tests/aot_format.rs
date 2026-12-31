use abi_defs::{ABI_VERSION, AOT_MAGIC, FEAT_FLAGM, PAGE16K_SAFE, PRESERVE_FLAGS_AT_TRAPS};
use aot_compiler::{
    aot_format::{decode_entry, decode_header, encode_header, ENTRY, HEADER, PAGE},
    crc32c::crc32c,
    pe_compile::compile_pe,
    verify_map::verify_map,
    EmitOpts,
};
const PE: &[u8] = include_bytes!("../../../tests/fixtures/pe/synthetic_minimal_x64.exe");
fn minimal() -> Vec<u8> {
    compile_pe(PE, EmitOpts::default(), true).unwrap().bytes
}
fn renew(b: &mut [u8]) {
    b[0xa0..0xa4].fill(0);
    let sum = crc32c(&b[..HEADER]);
    b[0xa0..0xa4].copy_from_slice(&sum.to_le_bytes());
}
#[test]
fn round_trip_shared_state() {
    let opts = EmitOpts {
        use_flagm: true,
        use_flagm2: true,
        ..Default::default()
    };
    let a = compile_pe(PE, opts, true).unwrap();
    assert_eq!(a.bytes, compile_pe(PE, opts, true).unwrap().bytes);
    let h = decode_header(&a.bytes).unwrap();
    assert_eq!(encode_header(&h).unwrap(), a.bytes[..HEADER]);
    assert_eq!((h.magic, h.abi_version), (AOT_MAGIC, ABI_VERSION));
    assert_eq!(h.guest_image_sha256, pe_parser::sha256(PE));
    assert_eq!(
        h.feature_flags,
        PAGE16K_SAFE | PRESERVE_FLAGS_AT_TRAPS | FEAT_FLAGM
    );
    assert_eq!(
        (h.aot_code_off, h.aot_code_size),
        (PAGE as u64, PAGE as u64)
    );
    let r = verify_map(&a.bytes).unwrap();
    assert_eq!(
        (r.functions, r.safepoints, r.states, r.flags, r.unwind),
        (2, 2, 1, 1, 1)
    );
    let f = decode_entry(&a.bytes[h.fn_dir_off as usize..]).unwrap();
    assert_eq!((f.guest_start_rva, f.safepoint_count), (0x1000, 1));
}
#[test]
fn bad_header_and_sections() {
    let a = minimal();
    for (at, value, error) in [
        (0, 0, "magic"),
        (8, 7, "ABI version"),
        (0x40, 1, "alignment"),
        (0x48, 1, "alignment"),
        (0x70, 0, "overlap"),
        (0x92, 42, "EOF"),
        (0xff, 1, "reserved"),
    ] {
        let mut b = a.clone();
        b[at] = value;
        renew(&mut b);
        assert!(verify_map(&b).unwrap_err().contains(error), "{at}");
    }
    let mut b = a.clone();
    b[0xa0] ^= 1;
    assert!(verify_map(&b).unwrap_err().contains("CRC32C"));
    let mut b = a.clone();
    b[0x60..0x68].fill(255);
    renew(&mut b);
    assert!(verify_map(&b).unwrap_err().contains("overflow"));
    assert!(verify_map(&a[..a.len() - 1]).is_err());
}
#[test]
fn invalid_directory_and_point_ids() {
    let a = minimal();
    let h = decode_header(&a).unwrap();
    let d = h.fn_dir_off as usize;
    let p = h.safepoint_pool_off as usize;
    for (at, value, error) in [
        (d + ENTRY, 0, "unordered"),
        (d + 4, 3, "misaligned"),
        (d + 16, 1, "safepoint_off"),
        (d + 20, 0, "safepoint_off"),
        (d + 24, 1, "unwind_id"),
        (p, 64, "PC"),
        (p + 1, 127, "RIP"),
        (p + 3, 1, "flags_meta_id"),
        (p + 4, 1, "state_desc_id"),
        (h.loc_pool_off as usize, 5, "patch"),
        (h.flags_pool_off as usize, 8, "flags descriptor"),
        (h.unwind_pool_off as usize + 1, 9, "frame"),
    ] {
        let mut b = a.clone();
        b[at] = value;
        let actual = verify_map(&b).unwrap_err();
        assert!(actual.contains(error), "{at}: {actual} not {error}");
    }
    let mut b = a.clone();
    b[p + h.safepoint_pool_size as usize - 1] = 0x80;
    assert!(verify_map(&b).unwrap_err().contains("truncated"));
}
#[test]
fn five_thousand_deterministic_map_mutations() {
    let a = minimal();
    let h = decode_header(&a).unwrap();
    let end = (h.unwind_pool_off + h.unwind_pool_size) as usize;
    let mut seed = 0x218a_35b6_1789_45cdu64;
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
    assert!(rejected >= 3500);
    println!(
        "5000 map mutations: {rejected} rejected, {} structurally valid",
        5000 - rejected
    );
}
#[test]
fn partial_text_and_rip_relative_iat_exit() {
    let mut input = PE.to_vec();
    // call [rip+disp32] => first ExitProcess IAT slot at RVA 4060.
    input[0x400..0x406].copy_from_slice(&[0xff, 0x15, 0x5a, 0x30, 0, 0]);
    input[0x440..0x460].fill(0x66);
    let opts = EmitOpts {
        no_thunk: true,
        ..Default::default()
    };
    let c = compile_pe(&input, opts, true).unwrap();
    assert_eq!((c.lifted, c.deopt, c.lookups), (0, 2, 0));
    let h = decode_header(&c.bytes).unwrap();
    let p = h.safepoint_pool_off as usize;
    assert_eq!(c.bytes[p + 2], 14);
    assert_eq!(verify_map(&c.bytes).unwrap().functions, 2);
}
#[test]
fn discovery_handles_missing_pdata_and_backward_leaf_calls() {
    let mut pe = PE.to_vec();
    // Remove pdata and exports; entry retained and TLS still supplies 1040.
    pe[0x120..0x128].fill(0);
    pe[0x108..0x110].fill(0);
    pe[0x440..0x446].copy_from_slice(&[0xe8, 0xdb, 0xff, 0xff, 0xff, 0xc3]);
    pe[0x420] = 0xc3;
    let a = compile_pe(&pe, EmitOpts::default(), true).unwrap();
    assert_eq!(a.lifted, 3);
    assert_eq!(verify_map(&a.bytes).unwrap().functions, 3);
}
