//! Run from repository root: cargo run --release -p aot-compiler --bin w1_diff
//! Only trusted built-in programs are accepted. Requires an authorized ARM64 adb device.
use aot_compiler::{
    compile_snippet_x64_to_arm64 as compile,
    guest_ir::{decode, flags::*, Op},
    CompiledSnippet, EmitOpts,
};
use oracle::{
    diff_guest_states,
    w1_cases::{edge_cases, random_cases, Case, SEED},
    GuestState, StateDiff,
};
use oracle_fuzz as oracle;
use std::io::Error;
use std::{
    fs::{self, File},
    io::{self, Write},
    process::Command,
};

const BUILD: &str = "crates/runtime-core/native/build_w1_runner.sh";
const ARM: &str = "target/native-arm64";
const HOST: &str = "target/native-x64";
const RANDOM: usize = 10_000;

fn run(cmd: &mut Command) -> io::Result<Vec<u8>> {
    let output = cmd.output()?;
    if !output.status.success() {
        return Err(Error::other(format!(
            "{cmd:?}: {}: {}",
            output.status,
            String::from_utf8_lossy(&output.stderr)
        )));
    }
    Ok(output.stdout)
}

struct Device {
    dir: String,
}
impl Device {
    fn open() -> io::Result<Self> {
        let dir = format!("/data/local/tmp/aotx_w1_{}", std::process::id());
        run(Command::new("adb").args(["shell", "mkdir", &dir]))?;
        let device = Self { dir };
        device.push(&format!("{ARM}/w1_runner"), "runner")?;
        run(Command::new("adb").args([
            "shell",
            "chmod",
            "700",
            &format!("{}/runner", device.dir),
        ]))?;
        Ok(device)
    }
    fn push(&self, local: &str, name: &str) -> io::Result<()> {
        run(Command::new("adb").args(["push", local, &format!("{}/{name}", self.dir)]))?;
        Ok(())
    }
    fn execute(&self, packet: &[u8]) -> io::Result<Vec<u8>> {
        let file = format!("{ARM}/w1-input.bin");
        fs::write(&file, packet)?;
        let pushed = self.push(&file, "input");
        fs::remove_file(file)?;
        pushed?;
        run(Command::new("adb").args([
            "shell",
            "-T",
            &format!("{}/runner", self.dir),
            &format!("{}/input", self.dir),
        ]))
    }
}
impl Drop for Device {
    fn drop(&mut self) {
        let cmd = format!(
            "cd {} && rm -f runner input && cd .. && rmdir {}",
            self.dir, self.dir
        );
        if let Err(e) = run(Command::new("adb").args(["shell", &cmd])) {
            eprintln!("cleanup: {e}");
        }
    }
}

struct Batch {
    rsp: u64,
    states: Vec<(GuestState, u32)>,
}
fn read_packet(data: &[u8], count: usize) -> io::Result<Batch> {
    if data.len() != 8 + count * 136 {
        return Err(Error::other(format!(
            "invalid result length: {} for {count}",
            data.len()
        )));
    }
    let u64_at = |b: &[u8]| u64::from_le_bytes(b.try_into().unwrap());
    let u32_at = |b: &[u8]| u32::from_le_bytes(b.try_into().unwrap());
    let states = data[8..]
        .as_chunks::<136>()
        .0
        .iter()
        .map(|row| {
            let state = GuestState {
                gpr: std::array::from_fn(|i| u64_at(&row[8 * i..8 * i + 8])),
                eflags: u32_at(&row[128..132]),
                ..Default::default()
            };
            (state, u32_at(&row[132..]))
        })
        .collect();
    Ok(Batch {
        rsp: u64_at(&data[..8]),
        states,
    })
}
fn append_record(out: &mut Vec<u8>, case: &Case, rsp: u64, code: &[u8]) {
    out.extend((code.len() as u32).to_le_bytes());
    out.extend(case.flags.to_le_bytes());
    let mut regs = case.gpr;
    regs[4] = rsp;
    for r in regs {
        out.extend(r.to_le_bytes());
    }
    out.extend(code);
}
fn reference(cases: &[Case]) -> io::Result<Batch> {
    let mut packet = (cases.len() as u32).to_le_bytes().to_vec();
    for case in cases {
        append_record(&mut packet, case, 0, &case.bytes);
    }
    let file = format!("{HOST}/w1-input.bin");
    fs::write(&file, &packet)?;
    let input = File::open(&file)?;
    fs::remove_file(&file)?;
    let data = run(Command::new(format!("{HOST}/w1_host_x64")).stdin(input))?;
    read_packet(&data, cases.len())
}

fn build(case: &Case, flagm: bool) -> io::Result<CompiledSnippet> {
    let opts = EmitOpts {
        use_flagm: flagm,
        ..Default::default()
    };
    compile(&case.bytes, opts)
        .map_err(|e| Error::other(format!("{} {:02x?}: {e:?}", case.name, case.bytes)))
}
#[derive(Default)]
struct Stats {
    naive: usize,
    inversions: usize,
    words: usize,
    lazy: usize,
    masked_af: usize,
    masked_of: usize,
}
struct Failure {
    index: usize,
    diff: StateDiff,
    mask: u32,
}
fn compare(
    device: &Device,
    cases: &[Case],
    expected: &Batch,
    flagm: bool,
) -> io::Result<(Stats, Option<Failure>)> {
    let mut packet = (cases.len() as u32).to_le_bytes().to_vec();
    let mut possible = Vec::new();
    let mut stats = Stats::default();
    for case in cases {
        let snippet = build(case, flagm)?;
        stats.naive += snippet.naive_cf_inv_count;
        stats.inversions += snippet.cf_inv_count;
        stats.words += snippet.words.len();
        stats.lazy += snippet.lazy_flag_saves;
        possible.push(snippet.eflags_undefined_mask);
        let code: Vec<_> = snippet
            .words
            .into_iter()
            .flat_map(u32::to_le_bytes)
            .collect();
        append_record(&mut packet, case, expected.rsp, &code);
    }
    let actual = read_packet(&device.execute(&packet)?, cases.len())?;
    for (index, ((left, _), (right, mask))) in expected.states.iter().zip(actual.states).enumerate()
    {
        if !matches!(mask, 0 | AF) && mask != (AF | OF) || mask & !possible[index] != 0 {
            return Err(Error::other(format!(
                "invalid undefined mask {mask:#x} at {index}"
            )));
        }
        stats.masked_af += usize::from(mask & AF != 0);
        stats.masked_of += usize::from(mask & OF != 0);
        let diff = diff_guest_states(left, &right, ALL & !mask);
        if !diff.is_empty() {
            return Ok((stats, Some(Failure { index, diff, mask })));
        }
    }
    Ok((stats, None))
}

// Delete one whole non-RET instruction and retarget all forward relative
// branches, including branches that used to land on the removed instruction.
fn remove_one(case: &Case, index: usize) -> Option<Case> {
    let inst = decode(&case.bytes).ok()?;
    let removed = inst.get(index)?;
    if removed.op == Op::Ret {
        return None;
    }
    let remap = |off: usize| {
        if off <= removed.offset {
            off
        } else {
            off - removed.len as usize
        }
    };
    let mut next = case.clone();
    next.bytes
        .drain(removed.offset..removed.offset + removed.len as usize);
    for (i, node) in inst.iter().enumerate() {
        if i == index {
            continue;
        }
        if let Op::Jump { target, .. } = node.op {
            let end = remap(node.offset + node.len as usize);
            let delta = remap(target) as i32 - end as i32;
            if node.len == 2 {
                next.bytes[end - 1] = i8::try_from(delta).ok()? as u8;
            } else {
                next.bytes[end - 4..end].copy_from_slice(&delta.to_le_bytes());
            }
        }
    }
    Some(next)
}
fn save_mre(
    device: &Device,
    original: &Case,
    flagm: bool,
    mut failure: Failure,
    rsp: u64,
) -> io::Result<()> {
    let path = format!("tests/mre/w1-{}-{flagm}.txt", original.name);
    let mut case = original.clone();
    let mut initial_rsp = rsp;
    loop {
        let words = build(&case, flagm)?.words;
        case.gpr[4] = initial_rsp;
        fs::write(&path,format!("seed={:#x} flagm={flagm} flags={:#x} gpr={:016x?}\noriginal={:02x?}\nx86={:02x?}\narm64={:08x?}\nundefined={:#x}\n{:?}\n",original.seed,case.flags,case.gpr,original.bytes,case.bytes,words,failure.mask,failure.diff))?;
        let mut smaller = false;
        let mut index = 0;
        while let Some(candidate) = remove_one(&case, index) {
            let one = std::slice::from_ref(&candidate);
            let host = reference(one)?;
            if let Some(new) = compare(device, one, &host, flagm)?.1 {
                case = candidate;
                failure = new;
                initial_rsp = host.rsp;
                smaller = true;
                break;
            }
            index += 1;
        }
        if !smaller {
            return Err(Error::other(format!(
                "mismatch: {path}: {:?}",
                failure.diff
            )));
        }
    }
}
fn main() -> io::Result<()> {
    let features =
        run(Command::new("adb").args(["shell", "grep", "-m1", "Features", "/proc/cpuinfo"]))?;
    let flagm = String::from_utf8_lossy(&features)
        .split_whitespace()
        .any(|f| f == "flagm");
    run(Command::new("bash").arg(BUILD))?;
    let mut cases = edge_cases();
    let hand = cases.len();
    let mut dump = io::BufWriter::new(File::create(format!("{ARM}/w1_emitted_check.S"))?);
    writeln!(dump, ".text\n.p2align 2")?;
    for mode in [false, true] {
        for case in &cases {
            for word in build(case, mode)?.words {
                writeln!(dump, ".inst 0x{word:08x}")?;
            }
        }
    }
    dump.flush()?;
    run(Command::new("bash").args([BUILD, "--emitted"]))?;
    cases.extend(random_cases(RANDOM));
    // Validate the generated instruction stream before handing any code to C.
    for case in &cases {
        build(case, false)?;
    }
    let expected = reference(&cases)?;
    let device = Device::open()?;
    for mode in [false, true] {
        if mode && !flagm {
            println!("SKIP flagm=true: CPU lacks flagm");
            continue;
        }
        let (s, failure) = compare(&device, &cases, &expected, mode)?;
        if let Some(failure) = failure {
            return save_mre(&device, &cases[failure.index], mode, failure, expected.rsp);
        }
        println!("PASS flagm={mode} seed={SEED:#x} manual={hand} random={RANDOM} GPR_diff=0 EFLAGS_diff=0 naive={} inversions={} lazy_saves={} words={} undefined_AF={} undefined_OF={}",s.naive,s.inversions,s.lazy,s.words,s.masked_af,s.masked_of);
    }
    Ok(())
}
