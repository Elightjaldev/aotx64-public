use pe_parser::{parse_pe, InspectOptions};
use std::{path::Path, process::Command};

#[test]
fn inspect_matches_workspace_parser() {
    let file = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../tests/fixtures/pe/synthetic_minimal_x64.exe");
    let bytes = std::fs::read(&file).unwrap();
    let expected = parse_pe(&bytes).unwrap().to_json(&InspectOptions {
        imports: true,
        tls: true,
        ..Default::default()
    });
    let output = Command::new(env!("CARGO_BIN_EXE_recomp-cli"))
        .arg("inspect")
        .arg(file)
        .args(["--imports", "--tls", "--format", "json"])
        .output()
        .unwrap();
    assert!(output.status.success(), "{:?}", output.stderr);
    assert_eq!(output.stdout, format!("{expected}\n").as_bytes());
}
