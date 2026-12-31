//! Frozen v1 layouts shared by the compiler and runtime (see `spec/`).
//! Disk fields are little-endian; `repr(C)` alone is not a decoder.
#![no_std]

use core::mem::{align_of, offset_of, size_of};

pub const ABI_VERSION: u32 = 1;
pub const THREAD_CONTEXT_MAGIC: u64 = 0x414F5458_43545831;
pub const AOT_MAGIC: [u8; 8] = *b"AOTX64\x00\x01";

pub const PRESERVE_FLAGS_AT_TRAPS: u32 = 1 << 0;
pub const FEAT_FLAGM: u32 = 1 << 1;
pub const FEAT_LRCPC: u32 = 1 << 2;
pub const PAGE16K_SAFE: u32 = 1 << 3;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u32)]
pub enum CfStyle {
    Add = 0,
    Sub = 1,
    Zero = 2,
    Dirty = 3,
}

#[repr(C, align(64))]
pub struct ThreadContext {
    pub magic: u64,
    pub abi_version: u32,
    pub cf_style: u32,
    pub gs_base: u64,
    pub fs_base: u64,
    pub l1_icache_ptr: u64,
    pub dispatch_slow_fn: u64,
    pub deopt_stage1_fn: u64,
    pub smc_epoch: u64,
    pub host_tramp_sp: u64,
    pub alt_stack_top: u64,
    pub rev_thunk_frames_ptr: u64,
    pub arena_base: u64,
    pub mxcsr: u32,
    pub df_flag: u32,
    pub eflags_mat: u32,
    pub reserved0: u32,
    pub lazy_op: u64,
    pub lazy_lhs: u64,
    pub lazy_rhs: u64,
    pub lazy_res: u64,
    pub lazy_prev_cf: u64,
    pub pending_exc_ptr: u64,
    pub pending_ctx_ptr: u64,
    pub padding0: [u8; 24],
    pub spill_gpr: [u64; 16],
    pub spill_xmm: [[u8; 16]; 16],
    pub spill_ymm_hi: [[u8; 16]; 16],
}

#[repr(C)]
pub struct AotHeaderV1 {
    pub magic: [u8; 8],
    pub abi_version: u32,
    pub feature_flags: u32,
    pub guest_image_sha256: [u8; 32],
    pub guest_image_base: u64,
    pub guest_image_size: u64,
    pub aot_code_off: u64,
    pub aot_code_size: u64,
    pub fn_dir_off: u64,
    pub fn_dir_count: u32,
    pub reserved0: u32,
    pub safepoint_pool_off: u64,
    pub safepoint_pool_size: u64,
    pub loc_pool_off: u64,
    pub loc_pool_size: u64,
    pub flags_pool_off: u64,
    pub flags_pool_size: u64,
    pub unwind_pool_off: u64,
    pub unwind_pool_size: u64,
    pub header_crc32c: u32,
    pub reserved1: u32,
    pub reserved_tail: [u8; 88],
}

#[repr(C)]
pub struct FnDirEntryV1 {
    pub arm64_start_off: u32,
    pub code_size: u32,
    pub guest_start_rva: u32,
    pub guest_size: u32,
    pub safepoint_off: u32,
    pub safepoint_count: u16,
    pub entry_flags: u16,
    pub unwind_id: u32,
    pub reserved: u32,
}

// Check the same contract during `cargo check` (including cross targets) and
// in named unit tests. Expose measured offsets, not expected values, to tools.
macro_rules! check_layout {
    ($test:ident, $ty:ty, $size:literal, $align:literal, { $($field:ident: $off:literal,)+ }) => {
        const _: () = {
            assert!(size_of::<$ty>() == $size);
            assert!(align_of::<$ty>() == $align);
            $(assert!(offset_of!($ty, $field) == $off);)+
        };

        #[test]
        fn $test() {
            assert_eq!(size_of::<$ty>(), $size);
            assert_eq!(align_of::<$ty>(), $align);
            $(assert_eq!(offset_of!($ty, $field), $off, stringify!($field));)+
        }

        impl $ty {
            pub const FIELD_OFFSETS: &'static [(&'static str, usize)] = &[
                $((stringify!($field), offset_of!($ty, $field)),)+
            ];
        }
    };
}

check_layout!(thread_context_layout, ThreadContext, 0x340, 64, {
    magic: 0x00,
    abi_version: 0x08,
    cf_style: 0x0C,
    gs_base: 0x10,
    fs_base: 0x18,
    l1_icache_ptr: 0x20,
    dispatch_slow_fn: 0x28,
    deopt_stage1_fn: 0x30,
    smc_epoch: 0x38,
    host_tramp_sp: 0x40,
    alt_stack_top: 0x48,
    rev_thunk_frames_ptr: 0x50,
    arena_base: 0x58,
    mxcsr: 0x60,
    df_flag: 0x64,
    eflags_mat: 0x68,
    reserved0: 0x6C,
    lazy_op: 0x70,
    lazy_lhs: 0x78,
    lazy_rhs: 0x80,
    lazy_res: 0x88,
    lazy_prev_cf: 0x90,
    pending_exc_ptr: 0x98,
    pending_ctx_ptr: 0xA0,
    padding0: 0xA8,
    spill_gpr: 0xC0,
    spill_xmm: 0x140,
    spill_ymm_hi: 0x240,
});

check_layout!(aot_header_layout, AotHeaderV1, 0x100, 8, {
    magic: 0x00,
    abi_version: 0x08,
    feature_flags: 0x0C,
    guest_image_sha256: 0x10,
    guest_image_base: 0x30,
    guest_image_size: 0x38,
    aot_code_off: 0x40,
    aot_code_size: 0x48,
    fn_dir_off: 0x50,
    fn_dir_count: 0x58,
    reserved0: 0x5C,
    safepoint_pool_off: 0x60,
    safepoint_pool_size: 0x68,
    loc_pool_off: 0x70,
    loc_pool_size: 0x78,
    flags_pool_off: 0x80,
    flags_pool_size: 0x88,
    unwind_pool_off: 0x90,
    unwind_pool_size: 0x98,
    header_crc32c: 0xA0,
    reserved1: 0xA4,
    reserved_tail: 0xA8,
});

check_layout!(fn_dir_entry_layout, FnDirEntryV1, 0x20, 4, {
    arm64_start_off: 0x00,
    code_size: 0x04,
    guest_start_rva: 0x08,
    guest_size: 0x0C,
    safepoint_off: 0x10,
    safepoint_count: 0x14,
    entry_flags: 0x16,
    unwind_id: 0x18,
    reserved: 0x1C,
});

const _: () = {
    assert!(size_of::<CfStyle>() == 4);
    assert!(align_of::<CfStyle>() == 4);
};

#[test]
fn cf_style_contract() {
    assert_eq!(size_of::<CfStyle>(), 4);
    assert_eq!(align_of::<CfStyle>(), 4);
    assert_eq!(CfStyle::Add as u32, 0);
    assert_eq!(CfStyle::Sub as u32, 1);
    assert_eq!(CfStyle::Zero as u32, 2);
    assert_eq!(CfStyle::Dirty as u32, 3);
}
