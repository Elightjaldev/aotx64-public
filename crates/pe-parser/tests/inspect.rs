mod support;
use pe_parser::{parse_pe, sha256, InspectOptions, PeError};
use support::*;

const EXE: &[u8] = include_bytes!("../../../tests/fixtures/pe/synthetic_minimal_x64.exe");
const TRUNCATED: &[u8] = include_bytes!("../../../tests/fixtures/pe/truncated_dos.exe");
const GOLDEN: &str = include_str!("../../../tests/golden/pe_inspect/synthetic_minimal_x64.json");

fn digest(data: &[u8]) -> String {
    sha256(data).iter().map(|b| format!("{b:02x}")).collect()
}

#[test]
fn sha256_reference_vectors() {
    assert_eq!(
        digest(b""),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
    assert_eq!(
        digest(b"abc"),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
    // 56 bytes exercise the second final padding block.
    assert_eq!(
        digest(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
        "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
    );
}

#[test]
fn byte_exact_fixture_and_golden() {
    assert_eq!(fixture(), EXE);
    assert_eq!(&EXE[..62], TRUNCATED);
    assert_eq!(
        digest(EXE),
        "7dd84bb137a56655d51934125e9b2ad67acb62e0ed68b798eefd32f713948b3f"
    );
    assert_eq!(
        digest(TRUNCATED),
        "2763413a00a58660a4b396118f06c5ec886edc7c2801c412bb26ee4365f74d09"
    );
    let image = parse_pe(EXE).unwrap();
    let json = image.to_json(&InspectOptions::default());
    assert_eq!(format!("{json}\n"), GOLDEN);
    assert_eq!(
        json,
        parse_pe(EXE).unwrap().to_json(&InspectOptions::default())
    );
    let selected = image.to_json(&InspectOptions {
        imports: true,
        ..Default::default()
    });
    assert!(selected.contains("\"imports\":"));
    for key in ["sections", "pdata", "exports", "tls", "timestamp", "path"] {
        assert!(!selected.contains(&format!("\"{key}\":")));
    }
}

#[test]
fn valid_amd64_full_image() {
    let image = parse_pe(EXE).unwrap();
    assert_eq!(image.headers.image_base, BASE);
    assert_eq!(image.sections.len(), 5);
    assert_eq!(image.sections[0].name, ".text");
    assert_eq!(image.pdata.len(), 2);
    assert_eq!(image.pdata[0].begin_rva, 0x1000);
    let info = &image.pdata[0].unwind;
    assert_eq!(
        (
            info.version,
            info.flags,
            info.size_of_prolog,
            info.count_of_codes
        ),
        (1, 4, 4, 1)
    );
    assert_eq!((info.frame_register, info.frame_offset), (5, 2));
    let chained = info.chained.as_ref().unwrap();
    assert_eq!(chained.unwind.version, 2);
    assert_eq!(chained.unwind.handler_rva, Some(0x1080));
    assert_eq!(image.pdata[1].unwind_info_rva, chained.unwind_info_rva);
    let dll = &image.imports[0];
    assert_eq!(dll.dll_name, "KERNEL32.dll");
    assert_eq!(dll.symbols[0].name.as_deref(), Some("ExitProcess"));
    assert_eq!(dll.symbols[0].hint, Some(7));
    assert_eq!(dll.symbols[1].ordinal, Some(42));
    assert_eq!(dll.symbols[1].iat_rva, 0x4068);
    let exports = image.exports.as_ref().unwrap();
    assert_eq!(exports.dll_name, "sample.exe");
    assert_eq!(exports.ordinal_base, 5);
    assert_eq!(exports.entries[0].name.as_deref(), Some("Run"));
    assert_eq!(
        exports.entries[1].forwarder.as_deref(),
        Some("KERNEL32.Sleep")
    );
    assert_eq!(exports.entries[2].ordinal, 7);
    assert!(exports.entries[2].name.is_none());
    assert_eq!(image.tls.unwrap().callback_rvas, [0x1040]);
}

#[test]
fn only_file_backed_ranges() {
    let image = parse_pe(EXE).unwrap();
    assert_eq!(image.rva_to_offset(0, 2), Some(0));
    assert_eq!(image.rva_to_offset(0x3ff, 2), None);
    assert_eq!(image.rva_to_offset(0x1000, 0x200), Some(0x400));
    assert_eq!(image.rva_to_offset(0x11ff, 2), None);
    assert_eq!(image.rva_to_offset(0x1200, 1), None); // zero-filled tail
    assert_eq!(image.rva_to_offset(0x2018, 1), None); // raw alignment padding
    assert_eq!(image.rva_to_offset(0x1000, usize::MAX), None);
    assert_eq!(image.rva_to_offset(u32::MAX, 1), None);
}

fn error(edit: impl FnOnce(&mut [u8])) -> PeError {
    let mut image = fixture();
    edit(&mut image);
    parse_pe(&image).unwrap_err()
}

#[test]
fn malformed_headers_and_pe32() {
    assert_eq!(parse_pe(TRUNCATED).unwrap_err(), PeError::Truncated);
    assert_eq!(error(|b| w16(b, OPT, 0x10b)), PeError::UnsupportedPeFormat);
    assert_eq!(
        error(|b| w16(b, COFF, 0xAA64)),
        PeError::UnsupportedMachine(0xAA64)
    );
    assert_eq!(error(|b| w32(b, 0x3c, u32::MAX)), PeError::Truncated);
    assert_eq!(
        error(|b| w16(b, COFF + 2, 97)),
        PeError::Invalid("NumberOfSections")
    );
    assert_eq!(error(|b| w16(b, COFF + 16, 20)), PeError::Truncated);
    assert_eq!(
        error(|b| w32(b, SECTIONS + 20, u32::MAX)),
        PeError::Overflow
    );
    assert_eq!(error(|b| w32(b, SECTIONS + 20, 0xdff)), PeError::Truncated);
    assert_eq!(error(|b| b[0] = 0), PeError::Invalid("MZ signature"));
    assert_eq!(error(|b| b[0x80] = 0), PeError::Invalid("PE signature"));
}

#[test]
fn truncated_or_invalid_pdata() {
    assert_eq!(
        error(|b| w32(b, DIR + 3 * 8 + 4, 23)),
        PeError::Invalid("exception directory size")
    );
    assert_eq!(
        error(|b| w32(b, DIR + 3 * 8 + 4, 36)),
        PeError::InvalidRva(0x2000)
    );
    assert_eq!(
        error(|b| w32(b, PDATA + 4, 0x1040)),
        PeError::Invalid("RUNTIME_FUNCTION range")
    );
    assert_eq!(
        error(|b| b[XDATA] = 0x29),
        PeError::Invalid("UNWIND_INFO version or flags")
    );
    assert_eq!(error(|b| b[XDATA + 2] = 255), PeError::Truncated);
}

#[test]
fn unwind_chain_cycle_and_depth() {
    assert_eq!(
        error(|b| w32(b, XDATA + 16, 0x3000)),
        PeError::UnwindChainLoop
    );
    let mut image = fixture();
    chain(&mut image, 16);
    assert!(parse_pe(&image).is_ok());
    chain(&mut image, 17);
    assert_eq!(parse_pe(&image).unwrap_err(), PeError::UnwindChainTooDeep);
}

#[test]
fn thunk_fallback_and_import_bounds() {
    let mut image = fixture();
    w32(&mut image, IMPORT, 0);
    assert_eq!(
        parse_pe(&image).unwrap().imports[0].symbols[1].ordinal,
        Some(42)
    );
    assert_eq!(
        error(|b| {
            w32(b, IMPORT + 12, 0x41fc);
            put(b, TLS - 4, b"oops");
        }),
        PeError::UnterminatedString
    );
    assert_eq!(
        error(|b| w32(b, DIR + 12, 20)),
        PeError::Invalid("unterminated import descriptors")
    );
    assert_eq!(
        error(|b| {
            w32(b, IMPORT, 0x41f8);
            w64(b, TLS - 8, (1 << 63) | 1);
        }),
        PeError::Invalid("unterminated thunk array")
    );
}

#[test]
fn export_table_and_forwarder_bounds() {
    for at in [28, 32, 36] {
        assert_eq!(
            error(|b| w32(b, EXPORT + at, 0x41ff)),
            PeError::InvalidRva(0x41ff)
        );
    }
    assert_eq!(
        error(|b| w16(b, EXPORT + 0x60, 3)),
        PeError::Invalid("export name or ordinal index")
    );
    assert_eq!(
        error(|b| w32(b, EXPORT + 20, 65537)),
        PeError::Limit("export table")
    );
    assert_eq!(
        error(|b| w32(b, DIR + 4, 0x92)),
        PeError::UnterminatedString
    );
}

#[test]
fn va_is_not_rva_and_tls_is_bounded() {
    assert_eq!(
        error(|b| w64(b, TLS + 24, BASE - 1)),
        PeError::InvalidVa(BASE - 1)
    );
    assert_eq!(
        error(|b| w64(b, TLS + 0x40, BASE + 0x6000)),
        PeError::InvalidVa(BASE + 0x6000)
    );
    assert_eq!(error(|b| w32(b, DIR + 9 * 8 + 4, 39)), PeError::Truncated);
    assert_eq!(
        error(|b| {
            w64(b, TLS + 24, BASE + 0x51f8);
            w64(b, 0xdf8, BASE + 0x1040);
        }),
        PeError::Invalid("unterminated TLS callbacks")
    );
}

#[test]
fn deterministic_smoke_5000_no_panics() {
    let mut seed = 0x9e3779b97f4a7c15u64;
    let mut next = || {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed as usize
    };
    for i in 0..5000 {
        let mut bytes = EXE.to_vec();
        for _ in 0..=next() % 12 {
            bytes[next() % EXE.len()] ^= (next() as u8) | 1;
        }
        if i % 2 == 0 {
            bytes.truncate(next() % EXE.len());
        }
        if let Ok(image) = parse_pe(&bytes) {
            let _ = image.to_json(&InspectOptions::default());
        }
    }
}
