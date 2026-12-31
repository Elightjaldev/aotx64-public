//! cargo run --release -p aot-compiler --bin w1_2_diff [-- --smoke]
//! Only built-in deterministic generators are accepted, never user executables.
use aot_compiler::{
    compile_memory_snippet,
    guest_ir::{flags::*, TrapKind},
    CompiledSnippet, EmitOpts,
};
use oracle::{
    diff_guest_states,
    w1_2_cases::{edge_cases, fault_cases, random_cases, Case, BASE, SEED},
    GuestState,
};
use oracle_fuzz as oracle;
use std::{
    fs,
    io::{self, Error, Write},
    process::Command,
};
const NATIVE: &str = "crates/runtime-core/native/build_w1_2_runner.sh";
const ARM: &str = "target/native-arm64";
const HOST: &str = "target/native-x64/w1_2_host_x64";
const OUTPUT_SIZE: usize = 176;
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
        let dir = format!("/data/local/tmp/aotx_w1_2_{}", std::process::id());
        run(Command::new("adb").args(["shell", "mkdir", &dir]))?;
        let phone = Self(dir);
        phone.push(&format!("{ARM}/w1_2_runner"), "runner")?;
        run(Command::new("adb").args(["shell", "chmod", "700", &format!("{}/runner", phone.0)]))?;
        Ok(phone)
    }
    fn push(&self, local: &str, name: &str) -> io::Result<()> {
        run(Command::new("adb").args(["push", local, &format!("{}/{name}", self.0)]))?;
        Ok(())
    }
    fn execute(&self, packet: &[u8]) -> io::Result<Vec<u8>> {
        let file = format!("{ARM}/w1_2-input.bin");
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
fn compiled(c: &Case, flagm: bool) -> io::Result<CompiledSnippet> {
    compile_memory_snippet(
        &c.bytes,
        EmitOpts {
            use_flagm: flagm,
            ..Default::default()
        },
    )
    .map_err(|e| Error::other(format!("{} {:02x?}: {e:?}", c.name, c.bytes)))
}
fn packet(cases: &[Case], mode: Option<bool>) -> io::Result<Vec<u8>> {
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
                TrapKind::AlignFault | TrapKind::InvalidMxcsr | TrapKind::GsBaseNull => {
                    return Err(Error::other("unexpected SSE/GS trap in W1-2"))
                }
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
        mem_digest: row[144..].try_into().unwrap(),
        ..Default::default()
    };
    (state, u32_at(136), u32_at(132))
}
/// Independent of the ARM mask, static liveness and Op::undefined_after.
/// This is specific to the generated templates, not a general x86 interpreter:
/// Jcc skips ADD only after CMP (both fully defined), leaf calls run once,
/// and a CL shift is preceded by MOV ECX,imm. A trap excludes its own effects.
fn expected_mask(c: &Case, trap_rip: u64) -> io::Result<u32> {
    use aot_compiler::guest_ir::{decode, Action, Alu, Arg, Op, Shift};
    let mut mask = 0;
    let mut count_reg = None;
    for inst in decode(&c.bytes).map_err(|e| Error::other(format!("{e:?}")))? {
        if inst.guest_rip() == trap_rip {
            break;
        }
        let count = count_reg.take();
        let op = match inst.op {
            Op::Binary { kind, .. } => Action::Alu(kind),
            Op::Extra(e) => e.action,
            Op::Mov {
                dst: 1,
                src: Arg::Imm(x),
            } => {
                count_reg = Some(x as u8);
                continue;
            }
            _ => continue,
        };
        mask = match op {
            Action::Alu(Alu::Inc | Alu::Dec) => mask & CF,
            Action::Alu(Alu::Or | Alu::And | Alu::Xor | Alu::Test) => AF,
            Action::Alu(_) => 0,
            Action::Mul { .. } | Action::Imul(_) => PF | AF | ZF | SF,
            Action::Div { .. } => ALL,
            Action::Shift(kind, imm) => {
                let Op::Extra(e) = inst.op else {
                    return Err(Error::other("not a memory shift"));
                };
                let n = imm.or(count).ok_or(Error::other("unknown CL in corpus"))?
                    & if e.bits == 64 { 63 } else { 31 };
                match n {
                    0 => mask,
                    1 => AF,
                    _ if n >= e.bits && kind != Shift::Sar => AF | OF | CF,
                    _ => AF | OF,
                }
            }
            _ => mask,
        }
    }
    Ok(mask)
}
fn check(
    cases: &[Case],
    manual: usize,
    faults: usize,
    flagm: bool,
    host: &[u8],
    arm: &[u8],
) -> io::Result<()> {
    if host.len() != cases.len() * OUTPUT_SIZE || arm.len() != host.len() {
        return Err(Error::other(format!(
            "short output: host={} arm={}",
            host.len(),
            arm.len()
        )));
    }
    let mut by_reason = [0usize; 5];
    let mut masks = std::collections::BTreeMap::new();
    let initial = cases
        .iter()
        .position(|c| c.name == "empty")
        .ok_or(Error::other("missing control"))?;
    let left = host.as_chunks::<OUTPUT_SIZE>().0;
    let right = arm.as_chunks::<OUTPUT_SIZE>().0;
    let baseline = frame(&left[initial]).0.mem_digest;
    for (i, c) in cases.iter().enumerate() {
        let (expect, xtrap, _) = frame(&left[i]);
        let (got, atrap, mask) = frame(&right[i]);
        let expected = expected_mask(c, expect.rip)?;
        let diff = diff_guest_states(&expect, &got, ALL & !expected);
        let mut bad = atrap != xtrap || !diff.is_empty() || xtrap > 4 || mask != expected;
        if let Some((reason, offset)) = c.expected_fault {
            bad |= xtrap != reason || expect.rip != BASE + u64::from(offset) || mask != 0;
            if offset == 0 {
                bad |= expect.gpr != c.gpr
                    || (expect.eflags ^ c.flags) & ALL != 0
                    || expect.mem_digest != baseline;
            }
        } else if i < manual || xtrap == 1 || xtrap == 2 {
            bad |= xtrap != 0;
        }
        if bad {
            let code = compiled(c, flagm)?;
            let path = format!("tests/mre/w1-2-{i}-{flagm}.txt");
            fs::write(&path,format!("{c:?}\nx86={:02x?}\nwords={:08x?}\ntrap_sites={:?}\nx86_trap={xtrap} rip={:#x} arm_trap={atrap} rip={:#x} mask={mask:#x} expected={expected:#x}\n{diff:?}\n",c.bytes,code.words,code.trap_sites,expect.rip,got.rip))?;
            return Err(Error::other(format!(
                "{}: {path} host={xtrap} arm={atrap}, {diff:?}",
                c.name
            )));
        }
        by_reason[xtrap as usize] += 1;
        *masks.entry(mask).or_insert(0usize) += 1;
    }
    println!("PASS W1-2 flagm={flagm} seed={SEED:#x} manual={manual} INV3={faults} random={} GPR_diff=0 EFLAGS_diff=0 mem_digest_diff=0 trap_kind_diff=0 trap_guest_rip_diff=0 mask_diff=0",cases.len()-manual-faults);
    println!("[NONE,READ,WRITE,DIV_ZERO,DIV_OVERFLOW]={by_reason:?} undefined_masks={masks:x?}");
    Ok(())
}
fn main() -> io::Result<()> {
    let count = if std::env::args().nth(1).as_deref() == Some("--smoke") {
        32
    } else {
        5000
    };
    let features =
        run(Command::new("adb").args(["shell", "grep", "-m1", "Features", "/proc/cpuinfo"]))?;
    let flagm = String::from_utf8_lossy(&features)
        .split_whitespace()
        .any(|f| f == "flagm");
    run(Command::new("bash").arg(NATIVE))?;
    let mut cases = edge_cases();
    let manual = cases.len();
    cases.extend(fault_cases());
    let faults = cases.len() - manual;
    let mut dump = io::BufWriter::new(fs::File::create(format!("{ARM}/w1_2_emitted_check.S"))?);
    writeln!(dump, ".text\n.p2align 2")?;
    for mode in [false, true] {
        for c in &cases {
            for word in compiled(c, mode)?.words {
                writeln!(dump, ".inst 0x{word:08x}")?;
            }
        }
    }
    dump.flush()?;
    run(Command::new("bash").args([NATIVE, "--emitted"]))?;
    cases.extend(random_cases(count));
    let first = packet(&cases, Some(false))?;
    let path = "target/native-x64/w1_2-input.bin";
    fs::write(path, packet(&cases, None)?)?;
    let host = run(Command::new(HOST).arg(path));
    fs::remove_file(path)?;
    let host = host?;
    let phone = Phone::open()?;
    let arm = phone.execute(&first)?;
    check(&cases, manual, faults, false, &host, &arm)?;
    if flagm {
        let arm = phone.execute(&packet(&cases, Some(true))?)?;
        check(&cases, manual, faults, true, &host, &arm)?;
    } else {
        println!("SKIP flagm=true: CPU lacks flagm");
    }
    Ok(())
}
