//! Deterministic Windows x64 <-> AAPCS64 thunk ABI descriptors, split IAT
//! classification, and GetProcAddress routing (`INV-1`, `INV-2`, `INV-8`).
#![no_std]

extern crate alloc;

pub mod com;
pub use com::*;

use abi_defs::ThreadContext;
use alloc::collections::BTreeMap;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::mem::offset_of;

/// Synthetic high-canonical VA range for intercepted native WinAPI thunks.
/// 16-byte stride keeps each stub VA aligned and non-aliasing with guest code.
pub const THUNK_VA_BASE: u64 = 0x7FFF_F000_0000;
pub const THUNK_VA_STRIDE: u64 = 16;
pub const MAX_THUNK_ID: u32 = 0xFFFF;

/// Synthetic sentinel range used on the guest stack for reverse callbacks.
pub const REV_SENTINEL_BASE: u64 = 0xDEAD_0000_0000_1000;
pub const MAX_REV_DEPTH: usize = 16;

/// Win32 error codes synchronized with `TEB.LastErrorValue`.
pub const ERROR_SUCCESS: u32 = 0;
pub const ERROR_ACCESS_DENIED: u32 = 5;
pub const ERROR_INVALID_PARAMETER: u32 = 87;
pub const ERROR_MOD_NOT_FOUND: u32 = 126;
pub const ERROR_PROC_NOT_FOUND: u32 = 127;

/// Windows x64 TEB field offsets relative to `ThreadContext.gs_base`.
pub const TEB_STACK_BASE_OFF: u32 = 0x0008;
pub const TEB_STACK_LIMIT_OFF: u32 = 0x0010;
pub const TEB_SELF_OFF: u32 = 0x0030;
pub const TEB_TLS_ARRAY_OFF: u32 = 0x0058;
pub const TEB_PEB_OFF: u32 = 0x0060;
pub const TEB_LAST_ERROR_OFF: u32 = 0x0068;
pub const TEB_TLS_SLOTS_OFF: u32 = 0x1480;

/// Windows x64 calling convention stack geometry at callee entry (`call` pushed RIP).
pub const WIN64_SHADOW_SPACE: u32 = 32;
pub const WIN64_STACK_ARG_BASE: u32 = 0x28;
pub const MAX_THUNK_ARGS: usize = 16;

/// Windows x64 callee-saved GPRs (`RBX, RBP, RSI, RDI, R12..R15`).
/// Note: `RSI` (6) and `RDI` (7) are callee-saved on Win64 unlike SysV AMD64.
pub const WIN64_CALLEE_SAVED_GPRS: [u8; 8] = [3, 5, 6, 7, 12, 13, 14, 15];

/// Windows x64 callee-saved XMMs (`XMM6..XMM15`, full 128 bits preserved).
pub const WIN64_CALLEE_SAVED_XMMS: [u8; 10] = [6, 7, 8, 9, 10, 11, 12, 13, 14, 15];

/// Positional integer register IDs on Windows x64 (`RCX, RDX, R8, R9`).
pub const WIN64_INT_ARG_GPRS: [u8; 4] = [1, 2, 8, 9];

/// Pseudo-handles for intercepted native system DLLs.
pub const HMOD_KERNEL32: u64 = 0x7FFF_0001_0000;
pub const HMOD_KERNELBASE: u64 = 0x7FFF_0002_0000;
pub const HMOD_UCRTBASE: u64 = 0x7FFF_0003_0000;
pub const HMOD_MSVCRT: u64 = 0x7FFF_0004_0000;
pub const HMOD_NTDLL: u64 = 0x7FFF_0005_0000;
pub const HMOD_D3D11: u64 = 0x7FFF_0006_0000;
pub const HMOD_DXGI: u64 = 0x7FFF_0007_0000;

/// Verify ABI v1 `ThreadContext` offsets referenced by thunk bridges.
pub const CTX_GS_BASE_OFF: usize = offset_of!(ThreadContext, gs_base);
pub const CTX_L1_ICACHE_OFF: usize = offset_of!(ThreadContext, l1_icache_ptr);
pub const CTX_DISPATCH_SLOW_OFF: usize = offset_of!(ThreadContext, dispatch_slow_fn);
pub const CTX_DEOPT_STAGE1_OFF: usize = offset_of!(ThreadContext, deopt_stage1_fn);
pub const CTX_REV_THUNK_FRAMES_OFF: usize = offset_of!(ThreadContext, rev_thunk_frames_ptr);
pub const CTX_SPILL_GPR_OFF: usize = offset_of!(ThreadContext, spill_gpr);
pub const CTX_SPILL_XMM_OFF: usize = offset_of!(ThreadContext, spill_xmm);

const _: () = {
    assert!(CTX_GS_BASE_OFF == 0x10);
    assert!(CTX_L1_ICACHE_OFF == 0x20);
    assert!(CTX_DISPATCH_SLOW_OFF == 0x28);
    assert!(CTX_DEOPT_STAGE1_OFF == 0x30);
    assert!(CTX_REV_THUNK_FRAMES_OFF == 0x50);
    assert!(CTX_SPILL_GPR_OFF == 0xC0);
    assert!(CTX_SPILL_XMM_OFF == 0x140);
};

/// System DLLs routed to native host thunks (ASCII case-insensitive).
pub const NATIVE_SYSTEM_DLLS: [&str; 7] = [
    "kernel32.dll",
    "kernelbase.dll",
    "msvcrt.dll",
    "ucrtbase.dll",
    "ntdll.dll",
    "d3d11.dll",
    "dxgi.dll",
];

/// Stable numeric thunk IDs shared with the native WinAPI host bridge.
pub mod thunk_ids {
    pub const EXIT_PROCESS: u32 = 1;
    pub const GET_STD_HANDLE: u32 = 2;
    pub const WRITE_FILE: u32 = 3;
    pub const GET_PROCESS_HEAP: u32 = 4;
    pub const HEAP_ALLOC: u32 = 5;
    pub const HEAP_FREE: u32 = 6;
    pub const VIRTUAL_ALLOC: u32 = 7;
    pub const VIRTUAL_FREE: u32 = 8;
    pub const TLS_ALLOC: u32 = 9;
    pub const TLS_GET_VALUE: u32 = 10;
    pub const TLS_SET_VALUE: u32 = 11;
    pub const GET_LAST_ERROR: u32 = 12;
    pub const SET_LAST_ERROR: u32 = 13;
    pub const GET_TICK_COUNT64: u32 = 14;
    pub const QUERY_PERFORMANCE_COUNTER: u32 = 15;
    pub const QUERY_PERFORMANCE_FREQUENCY: u32 = 16;
    pub const GET_MODULE_HANDLE_A: u32 = 17;
    pub const GET_PROC_ADDRESS: u32 = 18;
    pub const TLS_FREE: u32 = 19;
    pub const RUN_CALLBACK_DEMO: u32 = 20;
    pub const SUM_MIXED_DEMO: u32 = 21;
    pub const D3D11_CREATE_DEVICE_AND_SWAP_CHAIN: u32 = 22;
    pub const CREATE_DXGI_FACTORY1: u32 = 23;
}

pub const fn thunk_va(id: u32) -> Option<u64> {
    if id == 0 || id > MAX_THUNK_ID {
        None
    } else {
        Some(THUNK_VA_BASE + (id as u64) * THUNK_VA_STRIDE)
    }
}

pub const fn thunk_id_from_va(va: u64) -> Option<u32> {
    if va < THUNK_VA_BASE + THUNK_VA_STRIDE {
        return None;
    }
    let delta = va - THUNK_VA_BASE;
    if !delta.is_multiple_of(THUNK_VA_STRIDE) {
        return None;
    }
    let id = delta / THUNK_VA_STRIDE;
    if id == 0 || id > MAX_THUNK_ID as u64 {
        None
    } else {
        Some(id as u32)
    }
}

/// Normalize a DLL name to canonical lowercase ASCII with `.dll` suffix.
pub fn normalize_dll_name(raw: &str) -> String {
    let mut lower = String::with_capacity(raw.len() + 4);
    for b in raw.bytes() {
        lower.push(b.to_ascii_lowercase() as char);
    }
    if !lower.ends_with(".dll") {
        lower.push_str(".dll");
    }
    lower
}

pub fn is_native_system_dll(name: &str) -> bool {
    let norm = normalize_dll_name(name);
    NATIVE_SYSTEM_DLLS.iter().any(|&d| d == norm)
}

pub fn native_dll_pseudo_handle(name: &str) -> Option<u64> {
    match normalize_dll_name(name).as_str() {
        "kernel32.dll" => Some(HMOD_KERNEL32),
        "kernelbase.dll" => Some(HMOD_KERNELBASE),
        "ucrtbase.dll" => Some(HMOD_UCRTBASE),
        "msvcrt.dll" => Some(HMOD_MSVCRT),
        "ntdll.dll" => Some(HMOD_NTDLL),
        "d3d11.dll" => Some(HMOD_D3D11),
        "dxgi.dll" => Some(HMOD_DXGI),
        _ => None,
    }
}

pub fn native_dll_from_handle(handle: u64) -> Option<&'static str> {
    match handle {
        HMOD_KERNEL32 => Some("kernel32.dll"),
        HMOD_KERNELBASE => Some("kernelbase.dll"),
        HMOD_UCRTBASE => Some("ucrtbase.dll"),
        HMOD_MSVCRT => Some("msvcrt.dll"),
        HMOD_NTDLL => Some("ntdll.dll"),
        HMOD_D3D11 => Some("d3d11.dll"),
        HMOD_DXGI => Some("dxgi.dll"),
        _ => None,
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ThunkArgKind {
    Int64,
    Int32,
    Ptr,
    F32,
    F64,
    GuestCallback,
}

impl ThunkArgKind {
    pub const fn is_fp(self) -> bool {
        matches!(self, Self::F32 | Self::F64)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ThunkRetKind {
    Void,
    Int64,
    Int32,
    Ptr,
    F32,
    F64,
}

impl ThunkRetKind {
    pub const fn is_fp(self) -> bool {
        matches!(self, Self::F32 | Self::F64)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ThunkSig {
    pub args: &'static [ThunkArgKind],
    pub ret: ThunkRetKind,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Win64Loc {
    /// Guest GPR index (`0=RAX, 1=RCX, 2=RDX, 8=R8, 9=R9`).
    Gpr(u8),
    /// Guest XMM register index (`0..=3`).
    Xmm(u8),
    /// Byte offset from guest `RSP` at callee entry (`0x28 + 8*(slot - 4)`).
    Stack(u32),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Aapcs64Loc {
    /// ARM64 GPR `x0..=x7`.
    X(u8),
    /// ARM64 SIMD/FP register `v0..=v7`.
    V(u8),
    /// Byte offset from native `sp` (`0, 8, 16, ...`).
    Stack(u32),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ArgTransfer {
    pub index: usize,
    pub kind: ThunkArgKind,
    pub win64: Win64Loc,
    pub aapcs64: Aapcs64Loc,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AbiError {
    TooManyArgs(usize),
    ForbiddenRegister(u8),
    InvalidSlot(usize),
    MisalignedStack(u32),
    MissingCalleeSavedPreservation,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AbiPlan {
    pub args: Vec<ArgTransfer>,
    pub ret_win64: Option<Win64Loc>,
    pub ret_aapcs64: Option<Aapcs64Loc>,
    pub win64_shadow_bytes: u32,
    pub guest_stack_args_bytes: u32,
    pub native_stack_args_bytes: u32,
    pub preserve_guest_gprs: [u8; 8],
    pub preserve_guest_xmms: [u8; 10],
    pub has_guest_callback: bool,
}

/// Build a deterministic Windows x64 -> AAPCS64 argument transfer plan.
///
/// Windows x64 assigns the first 4 arguments **positionally** (`slot i` uses
/// `XMMi` for float/double OR `RCX/RDX/R8/R9[i]` for integer/pointer), while
/// AAPCS64 maintains **independent** counters for `x0..x7` and `v0..v7`.
pub fn plan_win64_to_aapcs64(sig: &ThunkSig) -> Result<AbiPlan, AbiError> {
    if sig.args.len() > MAX_THUNK_ARGS {
        return Err(AbiError::TooManyArgs(sig.args.len()));
    }
    let mut args = Vec::with_capacity(sig.args.len());
    let mut next_x: u8 = 0;
    let mut next_v: u8 = 0;
    let mut next_native_stack: u32 = 0;
    let mut has_guest_callback = false;

    for (i, &kind) in sig.args.iter().enumerate() {
        if kind == ThunkArgKind::GuestCallback {
            has_guest_callback = true;
        }
        let win64 = if i < 4 {
            if kind.is_fp() {
                Win64Loc::Xmm(i as u8)
            } else {
                Win64Loc::Gpr(WIN64_INT_ARG_GPRS[i])
            }
        } else {
            Win64Loc::Stack(WIN64_STACK_ARG_BASE + ((i - 4) as u32) * 8)
        };

        let aapcs64 = if kind.is_fp() {
            if next_v < 8 {
                let loc = Aapcs64Loc::V(next_v);
                next_v += 1;
                loc
            } else {
                let loc = Aapcs64Loc::Stack(next_native_stack);
                next_native_stack += 8;
                loc
            }
        } else if next_x < 8 {
            let loc = Aapcs64Loc::X(next_x);
            next_x += 1;
            loc
        } else {
            let loc = Aapcs64Loc::Stack(next_native_stack);
            next_native_stack += 8;
            loc
        };

        args.push(ArgTransfer {
            index: i,
            kind,
            win64,
            aapcs64,
        });
    }

    let (ret_win64, ret_aapcs64) = match sig.ret {
        ThunkRetKind::Void => (None, None),
        ThunkRetKind::F32 | ThunkRetKind::F64 => (Some(Win64Loc::Xmm(0)), Some(Aapcs64Loc::V(0))),
        ThunkRetKind::Int32 | ThunkRetKind::Int64 | ThunkRetKind::Ptr => {
            (Some(Win64Loc::Gpr(0)), Some(Aapcs64Loc::X(0)))
        }
    };

    let guest_stack_args_bytes = if sig.args.len() > 4 {
        ((sig.args.len() - 4) as u32) * 8
    } else {
        0
    };
    let native_stack_args_bytes = (next_native_stack + 15) & !15;

    let plan = AbiPlan {
        args,
        ret_win64,
        ret_aapcs64,
        win64_shadow_bytes: WIN64_SHADOW_SPACE,
        guest_stack_args_bytes,
        native_stack_args_bytes,
        preserve_guest_gprs: WIN64_CALLEE_SAVED_GPRS,
        preserve_guest_xmms: WIN64_CALLEE_SAVED_XMMS,
        has_guest_callback,
    };
    validate_abi_plan(&plan)?;
    Ok(plan)
}

/// Validate invariants (`INV-1`, `INV-2`, Win64 callee-saved preservation) on a plan.
pub fn validate_abi_plan(plan: &AbiPlan) -> Result<(), AbiError> {
    if plan.win64_shadow_bytes != WIN64_SHADOW_SPACE {
        return Err(AbiError::MisalignedStack(plan.win64_shadow_bytes));
    }
    if !plan.native_stack_args_bytes.is_multiple_of(16) {
        return Err(AbiError::MisalignedStack(plan.native_stack_args_bytes));
    }
    if plan.preserve_guest_gprs != WIN64_CALLEE_SAVED_GPRS
        || plan.preserve_guest_xmms != WIN64_CALLEE_SAVED_XMMS
    {
        return Err(AbiError::MissingCalleeSavedPreservation);
    }
    for (idx, arg) in plan.args.iter().enumerate() {
        if arg.index != idx {
            return Err(AbiError::InvalidSlot(idx));
        }
        match arg.aapcs64 {
            Aapcs64Loc::X(r) if r == 18 || r >= 8 => return Err(AbiError::ForbiddenRegister(r)),
            Aapcs64Loc::V(r) if r >= 8 => return Err(AbiError::ForbiddenRegister(r)),
            _ => {}
        }
        match arg.win64 {
            Win64Loc::Gpr(r) if idx < 4 => {
                if arg.kind.is_fp() || r != WIN64_INT_ARG_GPRS[idx] {
                    return Err(AbiError::InvalidSlot(idx));
                }
            }
            Win64Loc::Xmm(r) if idx < 4 => {
                if !arg.kind.is_fp() || r != idx as u8 {
                    return Err(AbiError::InvalidSlot(idx));
                }
            }
            Win64Loc::Stack(off) if idx >= 4 => {
                if off != WIN64_STACK_ARG_BASE + ((idx - 4) as u32) * 8 {
                    return Err(AbiError::InvalidSlot(idx));
                }
            }
            _ => return Err(AbiError::InvalidSlot(idx)),
        }
    }
    Ok(())
}

/// Stack frame geometry for invoking a guest x86-64 callback from native ARM64.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReverseCallbackPlan {
    pub args: Vec<ArgTransfer>,
    pub ret_win64: Option<Win64Loc>,
    pub guest_frame_bytes: u32,
    pub ret_addr_offset: u32,
    pub shadow_offset: u32,
    pub stack_arg_base: u32,
    pub expected_entry_rsp_mod16: u32,
}

/// Build and validate a reverse-thunk invocation plan (native ARM64 -> guest Win64).
pub fn plan_reverse_callback(sig: &ThunkSig) -> Result<ReverseCallbackPlan, AbiError> {
    let fwd = plan_win64_to_aapcs64(sig)?;
    let extra = fwd.guest_stack_args_bytes;
    let body_aligned = (WIN64_SHADOW_SPACE + extra + 15) & !15;
    // Before pushing the 8-byte sentinel return address, RSP is 16-byte aligned;
    // immediately after pushing sentinel_ret_va, entry RSP % 16 == 8.
    let guest_frame_bytes = body_aligned + 8;
    if !(guest_frame_bytes - 8).is_multiple_of(16) {
        return Err(AbiError::MisalignedStack(guest_frame_bytes));
    }
    Ok(ReverseCallbackPlan {
        args: fwd.args,
        ret_win64: fwd.ret_win64,
        guest_frame_bytes,
        ret_addr_offset: 0,
        shadow_offset: 8,
        stack_arg_base: WIN64_STACK_ARG_BASE,
        expected_entry_rsp_mod16: 8,
    })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ThunkEntry {
    pub id: u32,
    pub dll: &'static str,
    pub name: &'static str,
    pub sig: ThunkSig,
}

impl ThunkEntry {
    pub const fn synthetic_va(&self) -> Option<u64> {
        thunk_va(self.id)
    }
}

/// Deterministic registry of intercepted native WinAPI functions (no `HashMap`).
#[derive(Clone, Debug)]
pub struct ThunkRegistry {
    by_name: BTreeMap<(String, String), ThunkEntry>,
    by_id: BTreeMap<u32, ThunkEntry>,
}

const STANDARD_THUNKS: &[ThunkEntry] = {
    use thunk_ids::*;
    use ThunkArgKind::*;
    use ThunkRetKind as R;
    &[
        ThunkEntry {
            id: EXIT_PROCESS,
            dll: "kernel32.dll",
            name: "ExitProcess",
            sig: ThunkSig {
                args: &[Int32],
                ret: R::Void,
            },
        },
        ThunkEntry {
            id: GET_STD_HANDLE,
            dll: "kernel32.dll",
            name: "GetStdHandle",
            sig: ThunkSig {
                args: &[Int32],
                ret: R::Ptr,
            },
        },
        ThunkEntry {
            id: WRITE_FILE,
            dll: "kernel32.dll",
            name: "WriteFile",
            sig: ThunkSig {
                args: &[Ptr, Ptr, Int32, Ptr, Ptr],
                ret: R::Int32,
            },
        },
        ThunkEntry {
            id: GET_PROCESS_HEAP,
            dll: "kernel32.dll",
            name: "GetProcessHeap",
            sig: ThunkSig {
                args: &[],
                ret: R::Ptr,
            },
        },
        ThunkEntry {
            id: HEAP_ALLOC,
            dll: "kernel32.dll",
            name: "HeapAlloc",
            sig: ThunkSig {
                args: &[Ptr, Int32, Int64],
                ret: R::Ptr,
            },
        },
        ThunkEntry {
            id: HEAP_FREE,
            dll: "kernel32.dll",
            name: "HeapFree",
            sig: ThunkSig {
                args: &[Ptr, Int32, Ptr],
                ret: R::Int32,
            },
        },
        ThunkEntry {
            id: VIRTUAL_ALLOC,
            dll: "kernel32.dll",
            name: "VirtualAlloc",
            sig: ThunkSig {
                args: &[Ptr, Int64, Int32, Int32],
                ret: R::Ptr,
            },
        },
        ThunkEntry {
            id: VIRTUAL_FREE,
            dll: "kernel32.dll",
            name: "VirtualFree",
            sig: ThunkSig {
                args: &[Ptr, Int64, Int32],
                ret: R::Int32,
            },
        },
        ThunkEntry {
            id: TLS_ALLOC,
            dll: "kernel32.dll",
            name: "TlsAlloc",
            sig: ThunkSig {
                args: &[],
                ret: R::Int32,
            },
        },
        ThunkEntry {
            id: TLS_GET_VALUE,
            dll: "kernel32.dll",
            name: "TlsGetValue",
            sig: ThunkSig {
                args: &[Int32],
                ret: R::Ptr,
            },
        },
        ThunkEntry {
            id: TLS_SET_VALUE,
            dll: "kernel32.dll",
            name: "TlsSetValue",
            sig: ThunkSig {
                args: &[Int32, Ptr],
                ret: R::Int32,
            },
        },
        ThunkEntry {
            id: GET_LAST_ERROR,
            dll: "kernel32.dll",
            name: "GetLastError",
            sig: ThunkSig {
                args: &[],
                ret: R::Int32,
            },
        },
        ThunkEntry {
            id: SET_LAST_ERROR,
            dll: "kernel32.dll",
            name: "SetLastError",
            sig: ThunkSig {
                args: &[Int32],
                ret: R::Void,
            },
        },
        ThunkEntry {
            id: GET_TICK_COUNT64,
            dll: "kernel32.dll",
            name: "GetTickCount64",
            sig: ThunkSig {
                args: &[],
                ret: R::Int64,
            },
        },
        ThunkEntry {
            id: QUERY_PERFORMANCE_COUNTER,
            dll: "kernel32.dll",
            name: "QueryPerformanceCounter",
            sig: ThunkSig {
                args: &[Ptr],
                ret: R::Int32,
            },
        },
        ThunkEntry {
            id: QUERY_PERFORMANCE_FREQUENCY,
            dll: "kernel32.dll",
            name: "QueryPerformanceFrequency",
            sig: ThunkSig {
                args: &[Ptr],
                ret: R::Int32,
            },
        },
        ThunkEntry {
            id: GET_MODULE_HANDLE_A,
            dll: "kernel32.dll",
            name: "GetModuleHandleA",
            sig: ThunkSig {
                args: &[Ptr],
                ret: R::Ptr,
            },
        },
        ThunkEntry {
            id: GET_PROC_ADDRESS,
            dll: "kernel32.dll",
            name: "GetProcAddress",
            sig: ThunkSig {
                args: &[Ptr, Ptr],
                ret: R::Ptr,
            },
        },
        ThunkEntry {
            id: TLS_FREE,
            dll: "kernel32.dll",
            name: "TlsFree",
            sig: ThunkSig {
                args: &[Int32],
                ret: R::Int32,
            },
        },
        ThunkEntry {
            id: RUN_CALLBACK_DEMO,
            dll: "ucrtbase.dll",
            name: "RunCallbackDemo",
            sig: ThunkSig {
                args: &[GuestCallback, Int64, Int64, Int64, Int64, Int64],
                ret: R::Int64,
            },
        },
        ThunkEntry {
            id: SUM_MIXED_DEMO,
            dll: "ucrtbase.dll",
            name: "SumMixedDemo",
            sig: ThunkSig {
                args: &[Int32, F64, Int32, F64, Int32, F64],
                ret: R::F64,
            },
        },
        ThunkEntry {
            id: D3D11_CREATE_DEVICE_AND_SWAP_CHAIN,
            dll: "d3d11.dll",
            name: "D3D11CreateDeviceAndSwapChain",
            sig: ThunkSig {
                args: &[
                    Ptr,   // pAdapter
                    Int32, // DriverType
                    Ptr,   // Software
                    Int32, // Flags
                    Ptr,   // pFeatureLevels
                    Int32, // FeatureLevels
                    Int32, // SDKVersion
                    Ptr,   // pSwapChainDesc
                    Ptr,   // ppSwapChain
                    Ptr,   // ppDevice
                    Ptr,   // pFeatureLevel
                    Ptr,   // ppImmediateContext
                ],
                ret: R::Int32,
            },
        },
        ThunkEntry {
            id: CREATE_DXGI_FACTORY1,
            dll: "dxgi.dll",
            name: "CreateDXGIFactory1",
            sig: ThunkSig {
                args: &[Ptr, Ptr],
                ret: R::Int32,
            },
        },
    ]
};

impl ThunkRegistry {
    pub fn empty() -> Self {
        Self {
            by_name: BTreeMap::new(),
            by_id: BTreeMap::new(),
        }
    }

    pub fn register(&mut self, entry: ThunkEntry) -> Result<(), AbiError> {
        let _ = plan_win64_to_aapcs64(&entry.sig)?;
        let dll = normalize_dll_name(entry.dll);
        self.by_name.insert((dll, entry.name.to_string()), entry);
        self.by_id.insert(entry.id, entry);
        Ok(())
    }

    /// Standard WinAPI registry with `kernelbase.dll` forwarding for `kernel32.dll`
    /// and `msvcrt.dll` aliasing for `ucrtbase.dll` runtime helpers.
    pub fn standard_winapi() -> Self {
        let mut reg = Self::empty();
        for &entry in STANDARD_THUNKS {
            let dll = normalize_dll_name(entry.dll);
            reg.by_name
                .insert((dll.clone(), entry.name.to_string()), entry);
            if dll == "kernel32.dll" {
                reg.by_name.insert(
                    ("kernelbase.dll".to_string(), entry.name.to_string()),
                    entry,
                );
            } else if dll == "ucrtbase.dll" {
                reg.by_name
                    .insert(("msvcrt.dll".to_string(), entry.name.to_string()), entry);
            }
            reg.by_id.insert(entry.id, entry);
        }
        reg
    }

    pub fn lookup(&self, dll: &str, symbol: &str) -> Option<&ThunkEntry> {
        let norm = normalize_dll_name(dll);
        self.by_name.get(&(norm, symbol.to_string()))
    }

    pub fn lookup_by_id(&self, id: u32) -> Option<&ThunkEntry> {
        self.by_id.get(&id)
    }

    pub fn lookup_by_va(&self, va: u64) -> Option<&ThunkEntry> {
        let id = thunk_id_from_va(va)?;
        self.lookup_by_id(id)
    }

    pub fn len(&self) -> usize {
        self.by_id.len()
    }

    pub fn is_empty(&self) -> bool {
        self.by_id.is_empty()
    }

    pub fn entries(&self) -> impl Iterator<Item = &ThunkEntry> {
        self.by_id.values()
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ImportSymbol {
    Name(String),
    Ordinal(u16),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IatEntryKind {
    NativeThunk { thunk_id: u32 },
    GuestExport,
    UnresolvedStub,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SplitIatEntry {
    pub dll_name: String,
    pub symbol: ImportSymbol,
    pub iat_rva: u32,
    pub iat_va: u64,
    pub kind: IatEntryKind,
    pub target_va: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GuestModule {
    pub name: String,
    pub image_base: u64,
    pub exports_by_name: BTreeMap<String, u32>,
    pub exports_by_ordinal: BTreeMap<u32, u32>,
}

impl GuestModule {
    pub fn new(name: impl Into<String>, image_base: u64) -> Self {
        Self {
            name: name.into(),
            image_base,
            exports_by_name: BTreeMap::new(),
            exports_by_ordinal: BTreeMap::new(),
        }
    }

    pub fn add_export(&mut self, name: Option<&str>, ordinal: u32, rva: u32) {
        self.exports_by_ordinal.insert(ordinal, rva);
        if let Some(sym) = name {
            self.exports_by_name.insert(sym.to_string(), rva);
        }
    }

    pub fn lookup_name(&self, name: &str) -> Option<u64> {
        let rva = *self.exports_by_name.get(name)?;
        self.image_base.checked_add(u64::from(rva))
    }

    pub fn lookup_ordinal(&self, ordinal: u32) -> Option<u64> {
        let rva = *self.exports_by_ordinal.get(&ordinal)?;
        self.image_base.checked_add(u64::from(rva))
    }
}

/// Deterministic split IAT table: separates native thunks, direct guest exports,
/// and unresolved stub slots while preserving PE descriptor order.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SplitIat {
    entries: Vec<SplitIatEntry>,
    by_va: BTreeMap<u64, usize>,
}

impl SplitIat {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn push_import(
        &mut self,
        image_base: u64,
        dll_name: &str,
        symbol: ImportSymbol,
        iat_rva: u32,
        registry: &ThunkRegistry,
        guest_modules: &[GuestModule],
    ) {
        let iat_va = image_base.wrapping_add(u64::from(iat_rva));
        let (kind, target_va) = if is_native_system_dll(dll_name) {
            match &symbol {
                ImportSymbol::Name(sym) => match registry.lookup(dll_name, sym) {
                    Some(entry) => match entry.synthetic_va() {
                        Some(va) => (IatEntryKind::NativeThunk { thunk_id: entry.id }, va),
                        None => (IatEntryKind::UnresolvedStub, 0),
                    },
                    None => (IatEntryKind::UnresolvedStub, 0),
                },
                ImportSymbol::Ordinal(_) => (IatEntryKind::UnresolvedStub, 0),
            }
        } else {
            let norm = normalize_dll_name(dll_name);
            let matched = guest_modules
                .iter()
                .find(|m| normalize_dll_name(&m.name) == norm)
                .and_then(|m| match &symbol {
                    ImportSymbol::Name(sym) => m.lookup_name(sym),
                    ImportSymbol::Ordinal(ord) => m.lookup_ordinal(u32::from(*ord)),
                });
            match matched {
                Some(va) => (IatEntryKind::GuestExport, va),
                None => (IatEntryKind::UnresolvedStub, 0),
            }
        };

        let idx = self.entries.len();
        self.entries.push(SplitIatEntry {
            dll_name: dll_name.to_string(),
            symbol,
            iat_rva,
            iat_va,
            kind,
            target_va,
        });
        self.by_va.insert(iat_va, idx);
    }

    pub fn entries(&self) -> &[SplitIatEntry] {
        &self.entries
    }

    pub fn get_by_va(&self, iat_va: u64) -> Option<&SplitIatEntry> {
        let &idx = self.by_va.get(&iat_va)?;
        self.entries.get(idx)
    }

    pub fn native_count(&self) -> usize {
        self.entries
            .iter()
            .filter(|e| matches!(e.kind, IatEntryKind::NativeThunk { .. }))
            .count()
    }

    pub fn guest_count(&self) -> usize {
        self.entries
            .iter()
            .filter(|e| matches!(e.kind, IatEntryKind::GuestExport))
            .count()
    }

    pub fn unresolved_count(&self) -> usize {
        self.entries
            .iter()
            .filter(|e| matches!(e.kind, IatEntryKind::UnresolvedStub))
            .count()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProcQuery<'a> {
    ByName(&'a str),
    ByOrdinal(u16),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ModuleTarget<'a> {
    NativeSystemDll(&'a str),
    Guest(&'a GuestModule),
    Unknown,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProcAddressResult {
    NativeThunk { thunk_id: u32, target_va: u64 },
    GuestExport { guest_va: u64 },
    NotFound,
}

impl ProcAddressResult {
    pub const fn target_va(self) -> u64 {
        match self {
            Self::NativeThunk { target_va, .. } => target_va,
            Self::GuestExport { guest_va } => guest_va,
            Self::NotFound => 0,
        }
    }
}

/// Unified `GetProcAddress` router separating native system DLL thunks from
/// direct guest module exports. Sets `ERROR_PROC_NOT_FOUND` (127) on failure.
pub fn resolve_proc_address(
    registry: &ThunkRegistry,
    module: ModuleTarget<'_>,
    query: ProcQuery<'_>,
    teb_last_error: &mut u32,
) -> ProcAddressResult {
    match module {
        ModuleTarget::NativeSystemDll(dll) if is_native_system_dll(dll) => match query {
            ProcQuery::ByName(name) => {
                if let Some(entry) = registry.lookup(dll, name) {
                    if let Some(target_va) = entry.synthetic_va() {
                        return ProcAddressResult::NativeThunk {
                            thunk_id: entry.id,
                            target_va,
                        };
                    }
                }
                *teb_last_error = ERROR_PROC_NOT_FOUND;
                ProcAddressResult::NotFound
            }
            ProcQuery::ByOrdinal(_) => {
                *teb_last_error = ERROR_PROC_NOT_FOUND;
                ProcAddressResult::NotFound
            }
        },
        ModuleTarget::Guest(guest) => {
            let found = match query {
                ProcQuery::ByName(name) => guest.lookup_name(name),
                ProcQuery::ByOrdinal(ord) => guest.lookup_ordinal(u32::from(ord)),
            };
            if let Some(guest_va) = found {
                ProcAddressResult::GuestExport { guest_va }
            } else {
                *teb_last_error = ERROR_PROC_NOT_FOUND;
                ProcAddressResult::NotFound
            }
        }
        ModuleTarget::NativeSystemDll(_) | ModuleTarget::Unknown => {
            *teb_last_error = ERROR_PROC_NOT_FOUND;
            ProcAddressResult::NotFound
        }
    }
}
