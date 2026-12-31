//! Deterministic COM vtable contracts for `IUnknown`, `DXGI`, and `D3D11`
//! (`INV-1`, `INV-2`, `INV-8`, zero `HashMap`, strict Win64 `this` in `RCX`).

use crate::{
    plan_win64_to_aapcs64, thunk_va, Aapcs64Loc, AbiError, AbiPlan, ThunkArgKind, ThunkRetKind,
    ThunkSig, Win64Loc,
};
use alloc::collections::{BTreeMap, BTreeSet};
use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

/// Canonical Windows `HRESULT` values returned in `EAX`/`w0`.
pub mod hresult {
    pub const S_OK: i32 = 0;
    pub const E_NOINTERFACE: i32 = 0x8000_4002_u32 as i32;
    pub const E_POINTER: i32 = 0x8000_4003_u32 as i32;
    pub const E_FAIL: i32 = 0x8000_4005_u32 as i32;
    pub const E_INVALIDARG: i32 = 0x8007_0057_u32 as i32;
    pub const E_OUTOFMEMORY: i32 = 0x8007_000E_u32 as i32;
}

/// Base thunk ID for COM interface vtable methods (`COM_THUNK_ID_BASE + (iface << 8) + slot`).
pub const COM_THUNK_ID_BASE: u32 = 0x1000;
pub const COM_MAX_INTERFACE_ID: u8 = 15;

pub mod com_iface_ids {
    pub const IUNKNOWN: u8 = 1;
    pub const IDXGI_SWAP_CHAIN: u8 = 2;
    pub const ID3D11_DEVICE: u8 = 3;
    pub const ID3D11_DEVICE_CONTEXT: u8 = 4;
    pub const ID3D11_TEXTURE2D: u8 = 5;
    pub const ID3D11_BUFFER: u8 = 6;
    pub const ID3D11_RENDER_TARGET_VIEW: u8 = 7;
    pub const ID3D11_VERTEX_SHADER: u8 = 8;
    pub const ID3D11_PIXEL_SHADER: u8 = 9;
    pub const IDXGI_FACTORY1: u8 = 10;
}

pub const fn com_thunk_id(interface_id: u8, slot: u8) -> Option<u32> {
    if interface_id == 0 || interface_id > COM_MAX_INTERFACE_ID {
        None
    } else {
        Some(COM_THUNK_ID_BASE + ((interface_id as u32) << 8) + (slot as u32))
    }
}

pub const fn com_thunk_decode(thunk_id: u32) -> Option<(u8, u8)> {
    if thunk_id < COM_THUNK_ID_BASE + 0x100 {
        return None;
    }
    let rel = thunk_id - COM_THUNK_ID_BASE;
    let (iface, slot) = (rel >> 8, rel & 0xFF);
    if iface == 0 || iface > COM_MAX_INTERFACE_ID as u32 {
        None
    } else {
        Some((iface as u8, slot as u8))
    }
}

pub const fn com_method_va(interface_id: u8, slot: u8) -> Option<u64> {
    match com_thunk_id(interface_id, slot) {
        Some(id) => thunk_va(id),
        None => None,
    }
}

/// Windows COM `GUID` (16-byte little-endian `Data1/Data2/Data3` + 8-byte `Data4`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct ComGuid {
    pub data1: u32,
    pub data2: u16,
    pub data3: u16,
    pub data4: [u8; 8],
}

impl ComGuid {
    pub const fn new(data1: u32, data2: u16, data3: u16, data4: [u8; 8]) -> Self {
        Self {
            data1,
            data2,
            data3,
            data4,
        }
    }

    pub const fn to_le_bytes(self) -> [u8; 16] {
        let (d1, d2, d3) = (
            self.data1.to_le_bytes(),
            self.data2.to_le_bytes(),
            self.data3.to_le_bytes(),
        );
        [
            d1[0],
            d1[1],
            d1[2],
            d1[3],
            d2[0],
            d2[1],
            d3[0],
            d3[1],
            self.data4[0],
            self.data4[1],
            self.data4[2],
            self.data4[3],
            self.data4[4],
            self.data4[5],
            self.data4[6],
            self.data4[7],
        ]
    }

    pub const fn from_le_bytes(b: [u8; 16]) -> Self {
        Self {
            data1: u32::from_le_bytes([b[0], b[1], b[2], b[3]]),
            data2: u16::from_le_bytes([b[4], b[5]]),
            data3: u16::from_le_bytes([b[6], b[7]]),
            data4: [b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]],
        }
    }

    pub fn to_hex_string(self) -> String {
        format!(
            "{{{:08x}-{:04x}-{:04x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}}}",
            self.data1,
            self.data2,
            self.data3,
            self.data4[0],
            self.data4[1],
            self.data4[2],
            self.data4[3],
            self.data4[4],
            self.data4[5],
            self.data4[6],
            self.data4[7]
        )
    }
}

/// Official Microsoft COM / DXGI / D3D11 Interface Identifiers (IIDs).
pub mod com_iids {
    use super::ComGuid;
    pub const IID_IUNKNOWN: ComGuid = ComGuid::new(
        0x0000_0000,
        0x0000,
        0x0000,
        [0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46],
    );
    pub const IID_IDXGI_OBJECT: ComGuid = ComGuid::new(
        0xAEC2_2FB8,
        0x76F3,
        0x4639,
        [0x9B, 0xE0, 0x28, 0xEB, 0x43, 0xA6, 0x7A, 0x2E],
    );
    pub const IID_IDXGI_DEVICE_SUB_OBJECT: ComGuid = ComGuid::new(
        0x3D3E_0379,
        0xF9DE,
        0x4D58,
        [0xBB, 0x6C, 0x18, 0xD6, 0x29, 0x92, 0xF1, 0xA6],
    );
    pub const IID_IDXGI_SWAP_CHAIN: ComGuid = ComGuid::new(
        0x310D_36A0,
        0xD2E7,
        0x4C0A,
        [0xAA, 0x04, 0x6A, 0x9D, 0x23, 0xB8, 0x88, 0x6A],
    );
    pub const IID_IDXGI_FACTORY: ComGuid = ComGuid::new(
        0x7B71_66EC,
        0x21C7,
        0x44AE,
        [0xB2, 0x1A, 0xC9, 0xAE, 0x32, 0x1A, 0xE3, 0x69],
    );
    pub const IID_IDXGI_FACTORY1: ComGuid = ComGuid::new(
        0x770A_AE78,
        0xF26F,
        0x4DBA,
        [0xA8, 0x29, 0x25, 0x3C, 0x83, 0xD1, 0xB3, 0x87],
    );
    pub const IID_ID3D11_DEVICE: ComGuid = ComGuid::new(
        0xDB6F_6DDB,
        0xAC77,
        0x4E88,
        [0x82, 0x53, 0x81, 0x9D, 0xF9, 0xBB, 0xF1, 0x40],
    );
    pub const IID_ID3D11_DEVICE_CHILD: ComGuid = ComGuid::new(
        0x1841_E5C8,
        0x16B0,
        0x489B,
        [0xBC, 0xC8, 0x44, 0xCF, 0xB0, 0xD5, 0xDE, 0xAE],
    );
    pub const IID_ID3D11_RESOURCE: ComGuid = ComGuid::new(
        0xDC8E_63F3,
        0xD12B,
        0x4952,
        [0xB4, 0x7B, 0x5E, 0x45, 0x02, 0x6A, 0x86, 0x2D],
    );
    pub const IID_ID3D11_BUFFER: ComGuid = ComGuid::new(
        0x4857_0B85,
        0xD1EE,
        0x4FCD,
        [0xA2, 0x50, 0xEB, 0x35, 0x07, 0x22, 0xB0, 0x37],
    );
    pub const IID_ID3D11_TEXTURE2D: ComGuid = ComGuid::new(
        0x6F15_AAF2,
        0xD208,
        0x4E89,
        [0x9A, 0xB4, 0x48, 0x95, 0x35, 0xD3, 0x4F, 0x9C],
    );
    pub const IID_ID3D11_VIEW: ComGuid = ComGuid::new(
        0x839D_1216,
        0xBB2E,
        0x412B,
        [0xB7, 0xF4, 0xA9, 0xDB, 0xEB, 0xE0, 0x8E, 0xD1],
    );
    pub const IID_ID3D11_RENDER_TARGET_VIEW: ComGuid = ComGuid::new(
        0xDFDB_A067,
        0x0B8D,
        0x4865,
        [0x87, 0x5B, 0xD7, 0xB4, 0x51, 0x6C, 0xC1, 0x64],
    );
    pub const IID_ID3D11_VERTEX_SHADER: ComGuid = ComGuid::new(
        0x3B30_1D64,
        0xD678,
        0x4289,
        [0x88, 0x97, 0x22, 0xF8, 0x92, 0x8B, 0x72, 0xF3],
    );
    pub const IID_ID3D11_PIXEL_SHADER: ComGuid = ComGuid::new(
        0xEA82_E40D,
        0x51DC,
        0x4F33,
        [0x93, 0xD4, 0xDB, 0x7C, 0x91, 0x25, 0xAE, 0x8C],
    );
    pub const IID_ID3D11_DEVICE_CONTEXT: ComGuid = ComGuid::new(
        0xC0BF_A96C,
        0xE089,
        0x44FB,
        [0x8E, 0xAF, 0x26, 0xF8, 0x79, 0x61, 0x90, 0xDA],
    );
}

/// Canonical COM vtable slot indices matching Microsoft SDK `unknwn.h`, `dxgi.h`, `d3d11.h`.
pub mod com_slots {
    pub const IUNKNOWN_QUERY_INTERFACE: u8 = 0;
    pub const IUNKNOWN_ADD_REF: u8 = 1;
    pub const IUNKNOWN_RELEASE: u8 = 2;
    pub const IDXGI_DEVICE_SUB_OBJECT_GET_DEVICE: u8 = 7;
    pub const SWAP_CHAIN_PRESENT: u8 = 8;
    pub const SWAP_CHAIN_GET_BUFFER: u8 = 9;
    pub const SWAP_CHAIN_GET_DESC: u8 = 12;
    pub const SWAP_CHAIN_RESIZE_BUFFERS: u8 = 13;
    pub const DXGI_FACTORY_CREATE_SWAP_CHAIN: u8 = 10;
    pub const DXGI_FACTORY1_ENUM_ADAPTERS1: u8 = 12;
    pub const DXGI_FACTORY1_IS_CURRENT: u8 = 13;
    pub const D3D11_DEV_CREATE_BUFFER: u8 = 3;
    pub const D3D11_DEV_CREATE_TEXTURE2D: u8 = 5;
    pub const D3D11_DEV_CREATE_RENDER_TARGET_VIEW: u8 = 9;
    pub const D3D11_DEV_CREATE_VERTEX_SHADER: u8 = 12;
    pub const D3D11_DEV_CREATE_PIXEL_SHADER: u8 = 15;
    pub const D3D11_DEV_GET_IMMEDIATE_CONTEXT: u8 = 40;
    pub const D3D11_CHILD_GET_DEVICE: u8 = 3;
    pub const D3D11_RES_GET_TYPE: u8 = 7;
    pub const D3D11_BUF_GET_DESC: u8 = 10;
    pub const D3D11_TEX2D_GET_DESC: u8 = 10;
    pub const D3D11_VIEW_GET_RESOURCE: u8 = 7;
    pub const D3D11_RTV_GET_DESC: u8 = 8;
    pub const D3D11_CTX_PS_SET_SHADER: u8 = 9;
    pub const D3D11_CTX_VS_SET_SHADER: u8 = 11;
    pub const D3D11_CTX_DRAW: u8 = 13;
    pub const D3D11_CTX_MAP: u8 = 14;
    pub const D3D11_CTX_UNMAP: u8 = 15;
    pub const D3D11_CTX_IA_SET_VERTEX_BUFFERS: u8 = 18;
    pub const D3D11_CTX_IA_SET_PRIMITIVE_TOPOLOGY: u8 = 24;
    pub const D3D11_CTX_OM_SET_RENDER_TARGETS: u8 = 33;
    pub const D3D11_CTX_RS_SET_VIEWPORTS: u8 = 44;
    pub const D3D11_CTX_CLEAR_RENDER_TARGET_VIEW: u8 = 50;
    pub const D3D11_CTX_SET_RESOURCE_MIN_LOD: u8 = 55;
    pub const D3D11_CTX_GET_RESOURCE_MIN_LOD: u8 = 56;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ComMethodDesc {
    pub slot: u8,
    pub name: &'static str,
    pub sig: ThunkSig,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ComInterfaceDesc {
    pub id: u8,
    pub name: &'static str,
    pub iid: ComGuid,
    pub parent_iid: Option<ComGuid>,
    pub parent_vtable_slots: u8,
    pub total_vtable_slots: u8,
    pub methods: &'static [ComMethodDesc],
}

impl ComInterfaceDesc {
    pub fn find_method_by_slot(&self, slot: u8) -> Option<&ComMethodDesc> {
        self.methods.iter().find(|m| m.slot == slot)
    }

    pub fn find_method_by_name(&self, name: &str) -> Option<&ComMethodDesc> {
        self.methods.iter().find(|m| m.name == name)
    }

    pub const fn method_va(&self, slot: u8) -> Option<u64> {
        if slot >= self.total_vtable_slots {
            None
        } else {
            com_method_va(self.id, slot)
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ComError {
    MissingThisArg,
    InvalidInterfaceId(u8),
    SlotOutOfRange { slot: u8, total: u8 },
    DuplicateSlot(u8),
    InvalidIUnknownPrefix,
    ParentSlotCountMismatch,
    Abi(AbiError),
    RefCountUnderflow,
    RefCountOverflow,
}

impl From<AbiError> for ComError {
    fn from(value: AbiError) -> Self {
        Self::Abi(value)
    }
}

pub fn plan_com_method(method: &ComMethodDesc) -> Result<AbiPlan, ComError> {
    if method.sig.args.first() != Some(&ThunkArgKind::Ptr) {
        return Err(ComError::MissingThisArg);
    }
    let plan = plan_win64_to_aapcs64(&method.sig)?;
    match plan.args.first() {
        Some(first) if first.win64 == Win64Loc::Gpr(1) && first.aapcs64 == Aapcs64Loc::X(0) => {
            Ok(plan)
        }
        _ => Err(ComError::MissingThisArg),
    }
}

pub fn validate_com_interface(iface: &ComInterfaceDesc) -> Result<(), ComError> {
    if iface.id == 0 || iface.id > COM_MAX_INTERFACE_ID {
        return Err(ComError::InvalidInterfaceId(iface.id));
    }
    if iface.total_vtable_slots < 3 || iface.parent_vtable_slots > iface.total_vtable_slots {
        return Err(ComError::ParentSlotCountMismatch);
    }
    let mut seen_slots = BTreeSet::new();
    for m in iface.methods {
        if m.slot >= iface.total_vtable_slots {
            return Err(ComError::SlotOutOfRange {
                slot: m.slot,
                total: iface.total_vtable_slots,
            });
        }
        if !seen_slots.insert(m.slot) {
            return Err(ComError::DuplicateSlot(m.slot));
        }
        let _ = plan_com_method(m)?;
    }
    let iunk_ok = matches!(
        (
            iface.find_method_by_slot(0),
            iface.find_method_by_slot(1),
            iface.find_method_by_slot(2)
        ),
        (
            Some(ComMethodDesc {
                name: "QueryInterface",
                sig: ThunkSig {
                    args: [ThunkArgKind::Ptr, ThunkArgKind::Ptr, ThunkArgKind::Ptr],
                    ret: ThunkRetKind::Int32
                },
                ..
            }),
            Some(ComMethodDesc {
                name: "AddRef",
                sig: ThunkSig {
                    args: [ThunkArgKind::Ptr],
                    ret: ThunkRetKind::Int32
                },
                ..
            }),
            Some(ComMethodDesc {
                name: "Release",
                sig: ThunkSig {
                    args: [ThunkArgKind::Ptr],
                    ret: ThunkRetKind::Int32
                },
                ..
            })
        )
    );
    if !iunk_ok {
        return Err(ComError::InvalidIUnknownPrefix);
    }
    Ok(())
}

pub fn build_guest_vtable(iface: &ComInterfaceDesc) -> Result<Vec<u64>, ComError> {
    validate_com_interface(iface)?;
    let mut table = vec![0u64; usize::from(iface.total_vtable_slots)];
    for m in iface.methods {
        if let Some(va) = com_method_va(iface.id, m.slot) {
            if let Some(slot_ref) = table.get_mut(usize::from(m.slot)) {
                *slot_ref = va;
            }
        }
    }
    Ok(table)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ComRefCount {
    count: u32,
}

impl ComRefCount {
    pub const fn new() -> Self {
        Self { count: 1 }
    }
    pub const fn count(self) -> u32 {
        self.count
    }
    pub fn add_ref(&mut self) -> Result<u32, ComError> {
        self.count = self
            .count
            .checked_add(1)
            .ok_or(ComError::RefCountOverflow)?;
        Ok(self.count)
    }
    pub fn release(&mut self) -> Result<u32, ComError> {
        if self.count == 0 {
            return Err(ComError::RefCountUnderflow);
        }
        self.count -= 1;
        Ok(self.count)
    }
}

impl Default for ComRefCount {
    fn default() -> Self {
        Self::new()
    }
}

const fn cm(
    slot: u8,
    name: &'static str,
    args: &'static [ThunkArgKind],
    ret: ThunkRetKind,
) -> ComMethodDesc {
    ComMethodDesc {
        slot,
        name,
        sig: ThunkSig { args, ret },
    }
}

use ThunkArgKind::{Int32 as AI32, Int64 as AI64, Ptr as AP, F32 as AF32};
use ThunkRetKind::{Int32 as RI32, Void as RV, F32 as RF32};

const M_QI: ComMethodDesc = cm(
    com_slots::IUNKNOWN_QUERY_INTERFACE,
    "QueryInterface",
    &[AP, AP, AP],
    RI32,
);
const M_AR: ComMethodDesc = cm(com_slots::IUNKNOWN_ADD_REF, "AddRef", &[AP], RI32);
const M_RL: ComMethodDesc = cm(com_slots::IUNKNOWN_RELEASE, "Release", &[AP], RI32);
const M_DEV: ComMethodDesc = cm(
    com_slots::D3D11_CHILD_GET_DEVICE,
    "GetDevice",
    &[AP, AP],
    RV,
);

pub const IUNKNOWN_DESC: ComInterfaceDesc = ComInterfaceDesc {
    id: com_iface_ids::IUNKNOWN,
    name: "IUnknown",
    iid: com_iids::IID_IUNKNOWN,
    parent_iid: None,
    parent_vtable_slots: 0,
    total_vtable_slots: 3,
    methods: &[M_QI, M_AR, M_RL],
};

pub const IDXGI_SWAP_CHAIN_DESC: ComInterfaceDesc = ComInterfaceDesc {
    id: com_iface_ids::IDXGI_SWAP_CHAIN,
    name: "IDXGISwapChain",
    iid: com_iids::IID_IDXGI_SWAP_CHAIN,
    parent_iid: Some(com_iids::IID_IDXGI_DEVICE_SUB_OBJECT),
    parent_vtable_slots: 8,
    total_vtable_slots: 18,
    methods: &[
        M_QI,
        M_AR,
        M_RL,
        cm(
            com_slots::IDXGI_DEVICE_SUB_OBJECT_GET_DEVICE,
            "GetDevice",
            &[AP, AP, AP],
            RI32,
        ),
        cm(
            com_slots::SWAP_CHAIN_PRESENT,
            "Present",
            &[AP, AI32, AI32],
            RI32,
        ),
        cm(
            com_slots::SWAP_CHAIN_GET_BUFFER,
            "GetBuffer",
            &[AP, AI32, AP, AP],
            RI32,
        ),
        cm(com_slots::SWAP_CHAIN_GET_DESC, "GetDesc", &[AP, AP], RI32),
        cm(
            com_slots::SWAP_CHAIN_RESIZE_BUFFERS,
            "ResizeBuffers",
            &[AP, AI32, AI32, AI32, AI32, AI32],
            RI32,
        ),
    ],
};

pub const IDXGI_FACTORY1_DESC: ComInterfaceDesc = ComInterfaceDesc {
    id: com_iface_ids::IDXGI_FACTORY1,
    name: "IDXGIFactory1",
    iid: com_iids::IID_IDXGI_FACTORY1,
    parent_iid: Some(com_iids::IID_IDXGI_FACTORY),
    parent_vtable_slots: 12,
    total_vtable_slots: 14,
    methods: &[
        M_QI,
        M_AR,
        M_RL,
        cm(
            com_slots::DXGI_FACTORY_CREATE_SWAP_CHAIN,
            "CreateSwapChain",
            &[AP, AP, AP, AP],
            RI32,
        ),
        cm(
            com_slots::DXGI_FACTORY1_ENUM_ADAPTERS1,
            "EnumAdapters1",
            &[AP, AI32, AP],
            RI32,
        ),
        cm(
            com_slots::DXGI_FACTORY1_IS_CURRENT,
            "IsCurrent",
            &[AP],
            RI32,
        ),
    ],
};

pub const ID3D11_DEVICE_DESC: ComInterfaceDesc = ComInterfaceDesc {
    id: com_iface_ids::ID3D11_DEVICE,
    name: "ID3D11Device",
    iid: com_iids::IID_ID3D11_DEVICE,
    parent_iid: Some(com_iids::IID_IUNKNOWN),
    parent_vtable_slots: 3,
    total_vtable_slots: 43,
    methods: &[
        M_QI,
        M_AR,
        M_RL,
        cm(
            com_slots::D3D11_DEV_CREATE_BUFFER,
            "CreateBuffer",
            &[AP, AP, AP, AP],
            RI32,
        ),
        cm(
            com_slots::D3D11_DEV_CREATE_TEXTURE2D,
            "CreateTexture2D",
            &[AP, AP, AP, AP],
            RI32,
        ),
        cm(
            com_slots::D3D11_DEV_CREATE_RENDER_TARGET_VIEW,
            "CreateRenderTargetView",
            &[AP, AP, AP, AP],
            RI32,
        ),
        cm(
            com_slots::D3D11_DEV_CREATE_VERTEX_SHADER,
            "CreateVertexShader",
            &[AP, AP, AI64, AP, AP],
            RI32,
        ),
        cm(
            com_slots::D3D11_DEV_CREATE_PIXEL_SHADER,
            "CreatePixelShader",
            &[AP, AP, AI64, AP, AP],
            RI32,
        ),
        cm(
            com_slots::D3D11_DEV_GET_IMMEDIATE_CONTEXT,
            "GetImmediateContext",
            &[AP, AP],
            RV,
        ),
    ],
};

pub const ID3D11_DEVICE_CONTEXT_DESC: ComInterfaceDesc = ComInterfaceDesc {
    id: com_iface_ids::ID3D11_DEVICE_CONTEXT,
    name: "ID3D11DeviceContext",
    iid: com_iids::IID_ID3D11_DEVICE_CONTEXT,
    parent_iid: Some(com_iids::IID_ID3D11_DEVICE_CHILD),
    parent_vtable_slots: 7,
    total_vtable_slots: 115,
    methods: &[
        M_QI,
        M_AR,
        M_RL,
        M_DEV,
        cm(
            com_slots::D3D11_CTX_PS_SET_SHADER,
            "PSSetShader",
            &[AP, AP, AP, AI32],
            RV,
        ),
        cm(
            com_slots::D3D11_CTX_VS_SET_SHADER,
            "VSSetShader",
            &[AP, AP, AP, AI32],
            RV,
        ),
        cm(com_slots::D3D11_CTX_DRAW, "Draw", &[AP, AI32, AI32], RV),
        cm(
            com_slots::D3D11_CTX_MAP,
            "Map",
            &[AP, AP, AI32, AI32, AI32, AP],
            RI32,
        ),
        cm(com_slots::D3D11_CTX_UNMAP, "Unmap", &[AP, AP, AI32], RV),
        cm(
            com_slots::D3D11_CTX_IA_SET_VERTEX_BUFFERS,
            "IASetVertexBuffers",
            &[AP, AI32, AI32, AP, AP, AP],
            RV,
        ),
        cm(
            com_slots::D3D11_CTX_IA_SET_PRIMITIVE_TOPOLOGY,
            "IASetPrimitiveTopology",
            &[AP, AI32],
            RV,
        ),
        cm(
            com_slots::D3D11_CTX_OM_SET_RENDER_TARGETS,
            "OMSetRenderTargets",
            &[AP, AI32, AP, AP],
            RV,
        ),
        cm(
            com_slots::D3D11_CTX_RS_SET_VIEWPORTS,
            "RSSetViewports",
            &[AP, AI32, AP],
            RV,
        ),
        cm(
            com_slots::D3D11_CTX_CLEAR_RENDER_TARGET_VIEW,
            "ClearRenderTargetView",
            &[AP, AP, AP],
            RV,
        ),
        cm(
            com_slots::D3D11_CTX_SET_RESOURCE_MIN_LOD,
            "SetResourceMinLOD",
            &[AP, AP, AF32],
            RV,
        ),
        cm(
            com_slots::D3D11_CTX_GET_RESOURCE_MIN_LOD,
            "GetResourceMinLOD",
            &[AP, AP],
            RF32,
        ),
    ],
};

pub const ID3D11_TEXTURE2D_DESC: ComInterfaceDesc = ComInterfaceDesc {
    id: com_iface_ids::ID3D11_TEXTURE2D,
    name: "ID3D11Texture2D",
    iid: com_iids::IID_ID3D11_TEXTURE2D,
    parent_iid: Some(com_iids::IID_ID3D11_RESOURCE),
    parent_vtable_slots: 10,
    total_vtable_slots: 11,
    methods: &[
        M_QI,
        M_AR,
        M_RL,
        M_DEV,
        cm(com_slots::D3D11_RES_GET_TYPE, "GetType", &[AP, AP], RV),
        cm(com_slots::D3D11_TEX2D_GET_DESC, "GetDesc", &[AP, AP], RV),
    ],
};

pub const ID3D11_BUFFER_DESC: ComInterfaceDesc = ComInterfaceDesc {
    id: com_iface_ids::ID3D11_BUFFER,
    name: "ID3D11Buffer",
    iid: com_iids::IID_ID3D11_BUFFER,
    parent_iid: Some(com_iids::IID_ID3D11_RESOURCE),
    parent_vtable_slots: 10,
    total_vtable_slots: 11,
    methods: &[
        M_QI,
        M_AR,
        M_RL,
        M_DEV,
        cm(com_slots::D3D11_RES_GET_TYPE, "GetType", &[AP, AP], RV),
        cm(com_slots::D3D11_BUF_GET_DESC, "GetDesc", &[AP, AP], RV),
    ],
};

pub const ID3D11_RENDER_TARGET_VIEW_DESC: ComInterfaceDesc = ComInterfaceDesc {
    id: com_iface_ids::ID3D11_RENDER_TARGET_VIEW,
    name: "ID3D11RenderTargetView",
    iid: com_iids::IID_ID3D11_RENDER_TARGET_VIEW,
    parent_iid: Some(com_iids::IID_ID3D11_VIEW),
    parent_vtable_slots: 8,
    total_vtable_slots: 9,
    methods: &[
        M_QI,
        M_AR,
        M_RL,
        M_DEV,
        cm(
            com_slots::D3D11_VIEW_GET_RESOURCE,
            "GetResource",
            &[AP, AP],
            RV,
        ),
        cm(com_slots::D3D11_RTV_GET_DESC, "GetDesc", &[AP, AP], RV),
    ],
};

pub const ID3D11_VERTEX_SHADER_DESC: ComInterfaceDesc = ComInterfaceDesc {
    id: com_iface_ids::ID3D11_VERTEX_SHADER,
    name: "ID3D11VertexShader",
    iid: com_iids::IID_ID3D11_VERTEX_SHADER,
    parent_iid: Some(com_iids::IID_ID3D11_DEVICE_CHILD),
    parent_vtable_slots: 7,
    total_vtable_slots: 7,
    methods: &[M_QI, M_AR, M_RL, M_DEV],
};

pub const ID3D11_PIXEL_SHADER_DESC: ComInterfaceDesc = ComInterfaceDesc {
    id: com_iface_ids::ID3D11_PIXEL_SHADER,
    name: "ID3D11PixelShader",
    iid: com_iids::IID_ID3D11_PIXEL_SHADER,
    parent_iid: Some(com_iids::IID_ID3D11_DEVICE_CHILD),
    parent_vtable_slots: 7,
    total_vtable_slots: 7,
    methods: &[M_QI, M_AR, M_RL, M_DEV],
};

pub const STANDARD_COM_INTERFACES: &[&ComInterfaceDesc] = &[
    &IUNKNOWN_DESC,
    &IDXGI_SWAP_CHAIN_DESC,
    &ID3D11_DEVICE_DESC,
    &ID3D11_DEVICE_CONTEXT_DESC,
    &ID3D11_TEXTURE2D_DESC,
    &ID3D11_BUFFER_DESC,
    &ID3D11_RENDER_TARGET_VIEW_DESC,
    &ID3D11_VERTEX_SHADER_DESC,
    &ID3D11_PIXEL_SHADER_DESC,
    &IDXGI_FACTORY1_DESC,
];

/// Deterministic registry of COM interface descriptors (no `HashMap`, `INV-8`).
#[derive(Clone, Debug)]
pub struct ComInterfaceRegistry {
    by_iid: BTreeMap<ComGuid, &'static ComInterfaceDesc>,
    by_id: BTreeMap<u8, &'static ComInterfaceDesc>,
}

impl ComInterfaceRegistry {
    pub fn empty() -> Self {
        Self {
            by_iid: BTreeMap::new(),
            by_id: BTreeMap::new(),
        }
    }

    pub fn register(&mut self, iface: &'static ComInterfaceDesc) -> Result<(), ComError> {
        validate_com_interface(iface)?;
        self.by_iid.insert(iface.iid, iface);
        self.by_id.insert(iface.id, iface);
        Ok(())
    }

    pub fn standard_dxgi_d3d11() -> Self {
        let mut reg = Self::empty();
        for &iface in STANDARD_COM_INTERFACES {
            reg.by_iid.insert(iface.iid, iface);
            reg.by_id.insert(iface.id, iface);
        }
        reg
    }

    pub fn lookup_by_iid(&self, iid: &ComGuid) -> Option<&'static ComInterfaceDesc> {
        self.by_iid.get(iid).copied()
    }

    pub fn lookup_by_id(&self, id: u8) -> Option<&'static ComInterfaceDesc> {
        self.by_id.get(&id).copied()
    }

    pub fn lookup_method_by_thunk_id(
        &self,
        thunk_id: u32,
    ) -> Option<(&'static ComInterfaceDesc, &'static ComMethodDesc)> {
        let (iface_id, slot) = com_thunk_decode(thunk_id)?;
        let iface = self.lookup_by_id(iface_id)?;
        let method = iface.methods.iter().find(|m| m.slot == slot)?;
        Some((iface, method))
    }

    pub fn len(&self) -> usize {
        self.by_id.len()
    }
    pub fn is_empty(&self) -> bool {
        self.by_id.is_empty()
    }
    pub fn interfaces(&self) -> impl Iterator<Item = &'static ComInterfaceDesc> + '_ {
        self.by_id.values().copied()
    }
}
