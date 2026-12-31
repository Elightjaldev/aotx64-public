use std::{
    fs,
    path::Path,
    process::{Command, Output},
};
const MINIMAL: &[u8] = include_bytes!("../../../tests/fixtures/pe/synthetic_minimal_x64.exe");

// A fresh in-memory PE with real RUNTIME_FUNCTION entries and a file-backed
// pointer table at RVA 41e0. No assembler, SDK, fixture or golden writes.
fn synthetic() -> Vec<u8> {
    let mut pe = MINIMAL.to_vec();
    let functions: &[&[u8]] = &[
        &[0xb8, 37, 0, 0, 0, 0xe8, 22, 0, 0, 0, 0xc3], // entry
        &[
            0x4c, 0x8b, 0x14, 0x24, 0x83, 0xc0, 5, 0xf2, 0x0f, 0x58, 0xc1, 0xc3,
        ],
        &[
            0xb9, 4, 0, 0, 0, 0x48, 0x8b, 5, 0x94, 0x31, 0, 0, 0xff, 0xd0, 0xff, 0xc9, 0x75, 0xf3,
            0xc3,
        ],
        &[0x48, 0x8b, 0x1d, 0x81, 0x31, 0, 0, 0xff, 0xe3],
        &[0x48, 0xff, 0xc2, 0xc3],
        &[
            0xb8, 41, 0, 0, 0, 0xbb, 23, 0, 0, 0, 0xf2, 0x0f, 0x58, 0xc1, 0x83, 0xc0, 1, 0x0f, 0x0b,
        ],
        &[0xf3, 0x0f], // truncated suffix (not allowed to consume next function)
        &[0xff, 0xd0, 0xc3],
        &[0xf7, 0xf1, 0xc3],
        &[0x0f, 0x28, 0, 0xc3],
        &[0xff, 0x15, 0x9a, 0x30, 0, 0, 0xc3],
        &[0xe9, 0xbb, 0xfe, 0xff, 0xff],
        &[0xff, 0x15, 0xda, 0x2e, 0, 0, 0xc3], // call [RIP + disp] => ExitProcess IAT
        &[0xe8, 0xfb, 0xfe, 0xff, 0xff, 0xc3], // call unsupported: nested deopt
    ];
    for off in [0x124, 0x1b8] {
        pe[off..off + 4].copy_from_slice(&(functions.len() as u32 * 12).to_le_bytes());
    }
    pe[0x800..0x804].copy_from_slice(&[1, 0, 0, 0]);
    for (i, function) in functions.iter().enumerate() {
        let at = 0x400 + 32 * i;
        pe[at..at + function.len()].copy_from_slice(function);
        let begin = 0x1000 + 32 * i as u32;
        for (j, word) in [begin, begin + function.len() as u32, 0x3000]
            .into_iter()
            .enumerate()
        {
            let pos = 0x600 + 12 * i + j * 4;
            pe[pos..pos + 4].copy_from_slice(&word.to_le_bytes());
        }
    }
    pe[0xbe0..0xbe8].copy_from_slice(&0x140001060u64.to_le_bytes());
    pe[0xbe8..0xbf0].copy_from_slice(&0x140001080u64.to_le_bytes());
    pe
}
fn cli(command: &str, path: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_recomp-cli"))
        .arg(command)
        .arg(path)
        .args(args)
        .output()
        .unwrap()
}
#[test]
fn synthetic_file_pipeline() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target/w21");
    fs::create_dir_all(&dir).unwrap();
    let path = dir.join("synthetic.exe");
    let out = dir.join("synthetic.aot");
    let pe = synthetic();
    assert_eq!(pe_parser::parse_pe(&pe).unwrap().pdata.len(), 14);
    fs::write(&path, pe).unwrap();
    let mut builds = Vec::new();
    for _ in 0..2 {
        let result = cli(
            "compile",
            &path,
            &[
                "-o",
                out.to_str().unwrap(),
                "--preserve-flags",
                "--flagm",
                "--flagm2",
                "--no-thunk",
                "--stats-json",
            ],
        );
        assert!(result.status.success(), "{:?}", result.stderr);
        let stats = String::from_utf8(result.stdout).unwrap();
        assert!(
            stats.contains(r#""lifted":11,"deopt":3,"l1_sites":4,"l1_hit_words":6"#),
            "{stats}"
        );
        builds.push(fs::read(&out).unwrap());
    }
    assert_eq!(builds[0], builds[1]);
    let verified = cli("verify-map", &out, &["--format", "json"]);
    assert!(verified.status.success());
    assert!(String::from_utf8(verified.stdout)
        .unwrap()
        .contains(r#""status":"PASS","functions":14"#));

    // Default thunk-enabled mode binds the known KERNEL32.dll!ExitProcess IAT slot.
    let out_thunk = dir.join("synthetic_thunk.aot");
    let thunked = cli(
        "compile",
        &path,
        &[
            "-o",
            out_thunk.to_str().unwrap(),
            "--preserve-flags",
            "--flagm",
            "--flagm2",
            "--stats-json",
        ],
    );
    assert!(thunked.status.success(), "{:?}", thunked.stderr);
    let thunk_stats = String::from_utf8(thunked.stdout).unwrap();
    assert!(
        thunk_stats.contains(r#""lifted":12,"deopt":2,"l1_sites":5,"l1_hit_words":6"#)
            && thunk_stats.contains(r#""bound_iat_sites":1"#),
        "{thunk_stats}"
    );
    let verified_thunk = cli("verify-map", &out_thunk, &["--format", "json"]);
    assert!(verified_thunk.status.success());

    // Compact v1.1 mode (--compact-map) sets format_variant=v1.1 and passes verify-map.
    let out_v11 = dir.join("synthetic_v11.aot");
    let v11 = cli(
        "compile",
        &path,
        &[
            "-o",
            out_v11.to_str().unwrap(),
            "--preserve-flags",
            "--flagm",
            "--flagm2",
            "--compact-map",
            "--stats-json",
        ],
    );
    assert!(v11.status.success(), "{:?}", v11.stderr);
    let v11_stats = String::from_utf8(v11.stdout).unwrap();
    assert!(
        v11_stats.contains(r#""format_variant":"v1.1""#)
            && v11_stats.contains(r#""safepoint_pool_size":"#)
            && v11_stats.contains(r#""has_guest_pdata":14"#),
        "{v11_stats}"
    );
    let verified_v11 = cli("verify-map", &out_v11, &["--format", "json"]);
    assert!(verified_v11.status.success());
    let ver_v11 = String::from_utf8(verified_v11.stdout).unwrap();
    assert!(
        ver_v11.contains(r#""status":"PASS""#) && ver_v11.contains(r#""format_variant":"v1.1""#),
        "{ver_v11}"
    );
}
#[test]
fn invalid_input_fails_without_panicking() {
    for cmd in ["verify-map", "compile"] {
        let pe =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/fixtures/pe/truncated_dos.exe");
        let args = if cmd == "compile" {
            &["-o", "unused.aot"][..]
        } else {
            &[]
        };
        let bad = cli(cmd, &pe, args);
        let err = String::from_utf8_lossy(&bad.stderr);
        assert_eq!(bad.status.code(), Some(1));
        assert!(
            bad.stdout.is_empty()
                && err.starts_with(cmd)
                && !err.contains("panicked")
                && !err.contains("backtrace")
        );
    }
}
