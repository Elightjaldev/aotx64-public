//! Direct ARM64 lowering of AMD64 snippets with precise guest trap sites.
pub use abi_defs::{AotHeaderV1, FnDirEntryV1};
pub use guest_ir;
mod arm64_enc;
mod lower;
mod memory;
mod multiply;
mod sse;
mod vex;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum TsoMode {
    #[default]
    Off,
    Barrier,
    Lrcpc2,
}

impl TsoMode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::Barrier => "barrier",
            Self::Lrcpc2 => "lrcpc2",
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub struct EmitOpts {
    pub use_flagm: bool,
    pub use_flagm2: bool,
    /// Diagnostic mode: retain ARM NaN sign/payload for FP arithmetic.
    pub native_nan: bool,
    pub exit_live_flags: u32,
    /// Compatibility switch (W2-1): route all RIP-relative IAT calls to IAT_STUB.
    pub no_thunk: bool,
    /// Emit .aotmap v1.1 compact pools (`feature_flags |= 0x10`).
    pub compact_map: bool,
    /// Memory ordering mode for guest loads and stores (W7-1).
    pub tso_mode: TsoMode,
    /// Opt-in fast FP lowering with FPCR.FZ save/restore (W7-1).
    pub fast_fp: bool,
}
impl Default for EmitOpts {
    fn default() -> Self {
        Self {
            use_flagm: false,
            use_flagm2: false,
            native_nan: false,
            exit_live_flags: guest_ir::flags::ALL,
            no_thunk: false,
            compact_map: false,
            tso_mode: TsoMode::Off,
            fast_fp: false,
        }
    }
}
#[derive(Debug, Default, PartialEq, Eq)]
pub struct CompiledSnippet {
    pub trap_sites: Vec<EmittedTrapSite>,
    pub words: Vec<u32>,
    pub cf_inv_count: usize,
    pub naive_cf_inv_count: usize,
    /// This slice materializes live flags directly, without lazy tuple stores.
    pub lazy_flag_saves: usize,
    /// Static may-mask; the test trampoline reads the executed mask from w20.
    pub eflags_undefined_mask: u32,
}
#[derive(Debug, PartialEq, Eq)]
pub enum CompileError {
    Decode(guest_ir::DecodeError),
    BranchRange,
    InvalidRegister,
}

pub fn compile_snippet_x64_to_arm64(
    bytes: &[u8],
    opts: EmitOpts,
) -> Result<CompiledSnippet, CompileError> {
    let graph = guest_ir::lift(bytes, opts.exit_live_flags).map_err(CompileError::Decode)?;
    lower::emit(&graph, opts)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EmittedTrapSite {
    pub arm64_word_off: usize,
    pub guest_rip: u64,
    pub kind: guest_ir::TrapKind,
    pub cf_style: abi_defs::CfStyle,
    pub is_commit_safe: bool,
}
/// Full guest RET semantics: the harness puts EXIT_ADDRESS on the guest stack.
pub fn compile_memory_snippet(
    bytes: &[u8],
    opts: EmitOpts,
) -> Result<CompiledSnippet, CompileError> {
    let graph = guest_ir::lift(bytes, opts.exit_live_flags).map_err(CompileError::Decode)?;
    lower::emit_full(&graph, opts, true)
}

pub mod aot_format;
pub mod crc32c;
pub mod hwcap_meta;
pub mod pe_compile;
pub mod verify_map;
