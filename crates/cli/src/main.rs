use abi_defs::{AotHeaderV1, FnDirEntryV1, ThreadContext, ABI_VERSION};
use core::mem::{align_of, size_of};
use std::{env, ffi::OsString, fs, path::PathBuf, process::ExitCode};

const USAGE: &str = "Usage: recomp-cli --version | --abi-check | inspect <file.exe> [--sections] [--pdata] [--imports] [--exports] [--tls] [--all] [--format json]";

fn inspect(mut args: impl Iterator<Item = OsString>) -> Result<(), String> {
    let path = PathBuf::from(args.next().ok_or(USAGE)?);
    let mut filters = pe_parser::InspectOptions::default();
    let mut all = false;
    while let Some(flag) = args.next() {
        match flag.to_str() {
            Some("--sections") => filters.sections = true,
            Some("--pdata") => filters.pdata = true,
            Some("--imports") => filters.imports = true,
            Some("--exports") => filters.exports = true,
            Some("--tls") => filters.tls = true,
            Some("--all") => all = true,
            Some("--format") => {
                if args.next().as_deref() != Some(std::ffi::OsStr::new("json")) {
                    return Err("expected --format json".into());
                }
            }
            _ => return Err(format!("unknown option {flag:?}\n{USAGE}")),
        }
    }
    if all {
        filters = pe_parser::InspectOptions::default();
    }
    let bytes = fs::read(&path).map_err(|e| format!("{}: {e}", path.display()))?;
    let image = pe_parser::parse_pe(&bytes).map_err(|e| format!("{}: {e}", path.display()))?;
    println!("{}", image.to_json(&filters));
    Ok(())
}

fn print_layout<T>(name: &str, offsets: &[(&str, usize)]) {
    let size = size_of::<T>();
    println!("{name}: size={size:#X} ({size}), align={}", align_of::<T>());
    for (field, offset) in offsets {
        println!("  {field}: {offset:#04X}");
    }
}

fn file_command(compile: bool, mut args: impl Iterator<Item = OsString>) -> Result<(), String> {
    use aot_compiler::{
        hwcap_meta::{format_hwcap_meta, HwcapMetaInput},
        pe_compile::compile_pe_optimized,
        verify_map::verify_map,
        EmitOpts, TsoMode,
    };
    let input = PathBuf::from(args.next().ok_or("missing input path")?);
    let mut output = None;
    let mut json = false;
    let mut opts = EmitOpts::default();
    let mut preserve = false;
    let mut profile = None;
    let mut stack_opt = false;
    let mut tso_set = false;
    let mut hwcap_meta = None;
    while let Some(flag) = args.next() {
        match (compile, flag.to_str()) {
            (true, Some("-o")) if output.is_none() => {
                output = Some(PathBuf::from(args.next().ok_or("missing output path")?))
            }
            (true, Some("--pgo-profile")) if profile.is_none() => {
                profile = Some(PathBuf::from(args.next().ok_or("missing profile path")?));
            }
            (true, Some("--pdata-stack-opt")) if !stack_opt => stack_opt = true,
            (true, Some("--tso-mode")) if !tso_set => {
                tso_set = true;
                opts.tso_mode = match args.next().as_deref().and_then(|s| s.to_str()) {
                    Some("off") => TsoMode::Off,
                    Some("barrier") => TsoMode::Barrier,
                    Some("lrcpc2") => TsoMode::Lrcpc2,
                    _ => return Err("expected --tso-mode off|barrier|lrcpc2".into()),
                };
            }
            (true, Some("--fast-fp")) => opts.fast_fp = true,
            (true, Some("--emit-hwcap-meta")) if hwcap_meta.is_none() => {
                hwcap_meta = Some(PathBuf::from(
                    args.next().ok_or("missing hwcap metadata path")?,
                ));
            }
            (true, Some("--flagm")) => opts.use_flagm = true,
            (true, Some("--flagm2")) => {
                opts.use_flagm = true;
                opts.use_flagm2 = true;
            }
            (true, Some("--preserve-flags")) => preserve = true,
            (true, Some("--no-thunk")) => opts.no_thunk = true,
            (true, Some("--compact-map")) => opts.compact_map = true,
            (true, Some("--stats-json")) => json = true,
            (false, Some("--format")) if args.next().is_some_and(|s| s == "json") => json = true,
            _ => return Err(format!("invalid option {flag:?}")),
        }
    }
    let bytes = fs::read(&input).map_err(|e| format!("{}: {e}", input.display()))?;
    if compile {
        let output = output.ok_or("expected -o <output.aot>")?;
        if output == input
            || (output.exists() && fs::canonicalize(&input).ok() == fs::canonicalize(&output).ok())
        {
            return Err("output is input".into());
        }
        let profile_bytes = if let Some(path) = profile {
            use std::io::Read;
            if output == path
                || (output.exists()
                    && fs::canonicalize(&path).ok() == fs::canonicalize(&output).ok())
            {
                return Err("output is profile".into());
            }
            let mut buf = Vec::new();
            fs::File::open(&path)
                .and_then(|f| f.take(512 * 1024 + 1).read_to_end(&mut buf))
                .map_err(|e| format!("{}: {e}", path.display()))?;
            Some(buf)
        } else {
            None
        };
        let file =
            compile_pe_optimized(&bytes, opts, preserve, profile_bytes.as_deref(), stack_opt)?;
        fs::write(&output, &file.bytes).map_err(|e| format!("{}: {e}", output.display()))?;
        if let Some(meta_path) = hwcap_meta {
            if meta_path == input || meta_path == output {
                return Err("hwcap metadata path collides with input/output".into());
            }
            let meta = format_hwcap_meta(&HwcapMetaInput {
                pe_sha256: pe_parser::sha256(&bytes),
                aot_sha256: pe_parser::sha256(&file.bytes),
                compiler_version: env!("CARGO_PKG_VERSION"),
                opts,
                pgo_sha256: profile_bytes.as_deref().map(pe_parser::sha256),
                pdata_stack_opt: stack_opt,
                uses_lse_atomics: false,
            });
            fs::write(&meta_path, meta).map_err(|e| format!("{}: {e}", meta_path.display()))?;
        }
        if json {
            println!("{}", file.json());
        } else {
            println!(
                "{}: {} lifted, {} deopt",
                output.display(),
                file.lifted,
                file.deopt
            );
        }
    } else {
        let report = verify_map(&bytes)?;
        if json {
            println!("{}", report.json());
        } else {
            println!(
                "PASS: {} functions, {} safepoints",
                report.functions, report.safepoints
            );
        }
    }
    Ok(())
}

fn main() -> ExitCode {
    let mut args = env::args_os().skip(1);
    let command = args.next();
    match command.as_deref().and_then(|s| s.to_str()) {
        Some(cmd @ ("compile" | "verify-map")) => {
            if let Err(message) = file_command(cmd == "compile", args) {
                eprintln!("{cmd}: {message}");
                return ExitCode::FAILURE;
            }
        }
        Some("inspect") => {
            if let Err(message) = inspect(args) {
                eprintln!("inspect: {message}");
                return ExitCode::FAILURE;
            }
        }
        Some("--version") if args.next().is_none() => {
            println!("recomp-cli {}", env!("CARGO_PKG_VERSION"))
        }
        Some("--abi-check") if args.next().is_none() => {
            println!("ABI_VERSION={ABI_VERSION}");
            print_layout::<ThreadContext>("ThreadContext", ThreadContext::FIELD_OFFSETS);
            print_layout::<AotHeaderV1>("AotHeaderV1", AotHeaderV1::FIELD_OFFSETS);
            print_layout::<FnDirEntryV1>("FnDirEntryV1", FnDirEntryV1::FIELD_OFFSETS);
        }
        _ => {
            eprintln!("{USAGE}");
            return ExitCode::from(2);
        }
    }
    ExitCode::SUCCESS
}
