//! cargo run --release -p aot-compiler --bin w1_3_diff [-- --smoke]
//! Only built-in deterministic generators are accepted, never user executables.
use aot_compiler::{
    compile_memory_snippet,
    guest_ir::{flags::*, TrapKind},
    CompiledSnippet, EmitOpts,
};
use oracle::w1_2_cases::BASE;
use oracle::{
    diff_guest_states,
    w1_3_cases::{edge_cases, fault_cases, nan_probes, random_cases, Case, SEED},
    GuestState,
};
use oracle_fuzz as oracle;
use std::{
    fs,
    io::{self, Error, Write},
    process::Command,
};
const NATIVE: &str = "crates/runtime-core/native/build_w1_3_runner.sh";
const ARM: &str = "target/native-arm64";
const HOST: &str = "target/native-x64/w1_3_host_x64";
const OUTPUT_SIZE: usize = 440;
fn run(cmd: &mut Command) -> io::Result<Vec<u8>> {
    let output = cmd.output()?;
    if !output.status.success() {
        return Err(Error::other(format!(
            "{cmd:?}: {} {}",
            output.status,
            String::from_utf8_lossy(&output.stderr)
        )));
    }
    for line in String::from_utf8_lossy(&output.stderr)
        .lines()
        .filter(|l| l.starts_with("PASS "))
    {
        println!("{line}");
    }
    Ok(output.stdout)
}
struct Phone(String);
impl Phone {
    fn open() -> io::Result<Self> {
        let dir = format!("/data/local/tmp/aotx_w1_3_{}", std::process::id());
        run(Command::new("adb").args(["shell", "mkdir", &dir]))?;
        let phone = Self(dir);
        phone.push(&format!("{ARM}/w1_3_runner"), "runner")?;
        run(Command::new("adb").args(["shell", "chmod", "700", &format!("{}/runner", phone.0)]))?;
        Ok(phone)
    }
    fn push(&self, local: &str, name: &str) -> io::Result<()> {
        run(Command::new("adb").args(["push", local, &format!("{}/{name}", self.0)]))?;
        Ok(())
    }
    fn execute(&self, packet: &[u8]) -> io::Result<Vec<u8>> {
        let file = format!("{ARM}/w1_3-input.bin");
        fs::write(&file, packet)?;
        let sent = self.push(&file, "input");
        fs::remove_file(file)?;
        sent?;
        run(Command::new("adb").args([
            "shell",
            "-T",
            &format!("{}/runner", self.0),
            &format!("{}/input", self.0),
        ]))
    }
}
impl Drop for Phone {
    fn drop(&mut self) {
        let cmd = format!(
            "cd {} && rm -f runner input && cd .. && rmdir {}",
            self.0, self.0
        );
        if let Err(e) = run(Command::new("adb").args(["shell", &cmd])) {
            eprintln!("cleanup: {e}");
        }
    }
}
fn compiled(c: &Case, opts: EmitOpts) -> io::Result<CompiledSnippet> {
    compile_memory_snippet(&c.bytes, opts)
        .map_err(|e| Error::other(format!("{} {:02x?}: {e:?}", c.name, c.bytes)))
}
fn packet(cases: &[Case], mode: Option<EmitOpts>) -> io::Result<Vec<u8>> {
    let mut buffer = (cases.len() as u32).to_le_bytes().to_vec();
    for c in cases {
        let (bytes, sites) = if let Some(flagm) = mode {
            let code = compiled(c, flagm)?;
            (
                code.words.into_iter().flat_map(u32::to_le_bytes).collect(),
                code.trap_sites,
            )
        } else {
            (c.bytes.clone(), vec![])
        };
        for v in [
            bytes.len() as u32,
            sites.len() as u32,
            u32::from(c.readonly),
            c.flags,
            if mode.is_some() {
                c.bytes.len() as u32
            } else {
                0
            },
        ] {
            buffer.extend(v.to_le_bytes());
        }
        for r in c.gpr {
            buffer.extend(r.to_le_bytes());
        }
        for v in c.xmm {
            buffer.extend(v);
        }
        buffer.extend(c.mxcsr.to_le_bytes());
        if mode.is_some() {
            buffer.extend_from_slice(&c.bytes);
        }
        buffer.extend(bytes);
        for site in sites {
            assert!(site.is_commit_safe);
            let kind = match site.kind {
                TrapKind::Load | TrapKind::StackRead | TrapKind::CallTarget => 1,
                TrapKind::Store | TrapKind::Rmw | TrapKind::StackWrite => 2,
                TrapKind::DivZero => 3,
                TrapKind::DivOverflow => 4,
                TrapKind::BadTarget => 5,
                TrapKind::AlignFault => 6,
                TrapKind::InvalidMxcsr => 7,
                TrapKind::GsBaseNull => return Err(Error::other("unexpected GS trap in W1-3")),
                TrapKind::DivCheck => return Err(Error::other("unlowered divide check")),
            };
            for v in [
                site.arm64_word_off as u32,
                (site.guest_rip - BASE) as u32,
                kind,
            ] {
                buffer.extend(v.to_le_bytes());
            }
        }
    }
    Ok(buffer)
}
fn frame(row: &[u8; OUTPUT_SIZE]) -> (GuestState, u32, u32) {
    let u32_at = |i: usize| u32::from_le_bytes(row[i..i + 4].try_into().unwrap());
    let state = GuestState {
        gpr: std::array::from_fn(|i| u64::from_le_bytes(row[i * 8..i * 8 + 8].try_into().unwrap())),
        eflags: u32_at(128),
        rip: u32_at(140).into(),
        mem_digest: row[144..176].try_into().unwrap(),
        xmm: std::array::from_fn(|i| row[176 + i * 16..192 + i * 16].try_into().unwrap()),
        mxcsr: u32_at(432),
    };
    (state, u32_at(136), u32_at(132))
}
fn check(
    cases: &[Case],
    manual: usize,
    faults: usize,
    opts: EmitOpts,
    host: &[u8],
    arm: &[u8],
) -> io::Result<()> {
    if host.len() != cases.len() * OUTPUT_SIZE || arm.len() != host.len() {
        return Err(Error::other(format!(
            "bad output lengths: {} / {}",
            host.len(),
            arm.len()
        )));
    }
    let mut sticky = [0usize; 6];
    let mut sub = [0usize; 4];
    let mut reasons = [0usize; 8];
    let mut errors = 0;
    let mut words = 0;
    let mut compares = 0;
    let mut comi_words = 0;
    let baseline = frame(&host.as_chunks::<OUTPUT_SIZE>().0[0]).0.mem_digest;
    for (i, c) in cases.iter().enumerate() {
        let (x, t, _) = frame(&host.as_chunks::<OUTPUT_SIZE>().0[i]);
        let (a, u, mask) = frame(&arm.as_chunks::<OUTPUT_SIZE>().0[i]);
        let diff = diff_guest_states(&x, &a, ALL | oracle::DF);
        let (reason, rip) = c
            .fault
            .map(|(r, off)| (r, BASE + u64::from(off)))
            .unwrap_or_default();
        let mut bad = t != reason || u != reason || x.rip != rip || mask != 0 || !diff.is_empty();
        if c.fault.is_some_and(|(_, off)| off == 0) {
            bad |= x.gpr != c.gpr
                || x.xmm != c.xmm
                || x.mxcsr != c.mxcsr
                || x.mem_digest != baseline
                || (x.eflags ^ c.flags) & ALL != 0;
        }
        let snippet = compiled(c, opts)?;
        words += snippet.words.len();
        if c.name == "comi-flow" {
            compares += 1;
            comi_words += snippet.words.len();
        }
        if bad {
            errors += 1;
            if errors <= 4 {
                let path = format!("tests/mre/w1-3-{i}-{}.txt", opts.use_flagm2);
                fs::write(&path,format!("case={} seed={:#x} bytes={:02x?}\ngpr={:x?}\nxmm={:02x?}\ninitial MXCSR={:#x} EFLAGS={:#x} readonly={}\n{opts:?}\nexpected_trap={reason}/{rip:x}, actual={t}/{u}, MXCSR={:x}/{:x}\n{diff:?}\n",c.name,c.seed,c.bytes,c.gpr,c.xmm,c.mxcsr,c.flags,c.readonly,x.mxcsr,a.mxcsr))?;
                eprintln!(
                    "{path} {} {:02x?} trap={t}/{u} mxcsr={:x}/{:x} {:?}",
                    c.name,
                    c.bytes,
                    x.mxcsr,
                    a.mxcsr,
                    diff.mismatches.first()
                );
            }
        }
        for (f, n) in sticky.iter_mut().enumerate() {
            *n += usize::from(x.mxcsr & (1 << f) != 0);
        }
        reasons[reason as usize] += 1;
        sub[(((c.mxcsr >> 6) & 1) | ((c.mxcsr >> 14) & 2)) as usize] += 1;
    }
    if errors != 0 {
        return Err(Error::other(format!(
            "{errors} failing programs out of {}",
            cases.len()
        )));
    }
    println!("PASS W1-3 flagm={} flagm2={} seed={SEED:#x} manual={manual} INV3={faults} random={} GPR_diff=0 XMM_diff=0 EFLAGS_diff=0 MXCSR_diff=0 mem_digest_diff=0 trap_kind_diff=0 trap_guest_rip_diff=0",opts.use_flagm,opts.use_flagm2,cases.len()-manual-faults);
    println!("XMM_bits={} MXCSR[IE,DE,ZE,OE,UE,PE]={sticky:?} DAZ_FTZ[none,daz,ftz,both]={sub:?} traps={reasons:?} words={words} comi_flow={compares} comi_words={comi_words}",cases.len()*2048);
    Ok(())
}
fn main() -> io::Result<()> {
    let count = if std::env::args().nth(1).as_deref() == Some("--smoke") {
        32
    } else {
        5000
    };
    let data =
        run(Command::new("adb").args(["shell", "grep", "-m1", "Features", "/proc/cpuinfo"]))?;
    let features = String::from_utf8_lossy(&data);
    let has = |feature| features.split_whitespace().any(|f| f == feature);
    if !has("flagm") {
        return Err(Error::other("device lacks FlagM"));
    }
    let modes = [
        EmitOpts::default(),
        EmitOpts {
            use_flagm: true,
            use_flagm2: has("flagm2"),
            ..Default::default()
        },
    ];
    run(Command::new("bash").arg(NATIVE))?;
    let mut cases = edge_cases();
    let manual = cases.len();
    cases.extend(fault_cases());
    let faults = cases.len() - manual;
    let raw = EmitOpts {
        native_nan: true,
        ..Default::default()
    };
    let probes = nan_probes();
    let mut dump = io::BufWriter::new(fs::File::create(format!("{ARM}/w1_3_emitted_check.S"))?);
    writeln!(dump, ".text\n.p2align 2")?;
    for mode in [modes[0], modes[1], raw] {
        for c in if mode.native_nan { &probes } else { &cases } {
            for word in compiled(c, mode)?.words {
                writeln!(dump, ".inst 0x{word:08x}")?;
            }
        }
    }
    dump.flush()?;
    run(Command::new("bash").args([NATIVE, "--emitted"]))?;
    cases.extend(random_cases(count));
    let path = "target/native-x64/w1_3-input.bin";
    fs::write(path, packet(&cases, None)?)?;
    let host = run(Command::new(HOST).arg(path));
    fs::remove_file(path)?;
    let host = host?;
    let phone = Phone::open()?;
    let native = phone.execute(&packet(&probes, Some(raw))?)?;
    if native.len() != probes.len() * OUTPUT_SIZE || host.len() != cases.len() * OUTPUT_SIZE {
        return Err(Error::other("short probe packet"));
    }
    for mode in modes {
        let output = phone.execute(&packet(&cases, Some(mode))?)?;
        if !mode.use_flagm && output.len() == host.len() {
            for (i, c) in probes.iter().enumerate() {
                let low = |data: &[u8]| {
                    let row = &data.as_chunks::<OUTPUT_SIZE>().0[i];
                    let len = if c.bytes[0] == 0xf2 { 8 } else { 4 };
                    let mut bytes = [0; 8];
                    bytes[..len].copy_from_slice(&row[176..176 + len]);
                    u64::from_le_bytes(bytes)
                };
                println!(
                    "NaN {} x86={:#x} ARM_native={:#x} ARM_fixed={:#x} extra_words={}",
                    c.name,
                    low(&host),
                    low(&native),
                    low(&output),
                    compiled(c, mode)?.words.len() - compiled(c, raw)?.words.len()
                );
            }
        }
        check(&cases, manual, faults, mode, &host, &output)?;
    }
    Ok(())
}
