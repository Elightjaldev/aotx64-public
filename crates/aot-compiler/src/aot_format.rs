//! Fixed ABI tables + embedded map (v1.0 and v1.1 compact under feature_flags bit 4).
//! See `spec/aotmap_v1.md` for frozen tags, varint rules, and bounds.
use crate::crc32c::crc32c;
use abi_defs::*;
use std::collections::BTreeMap;
use std::mem::{offset_of, size_of};

pub const PAGE: usize = 16384;
pub const HEADER: usize = size_of::<AotHeaderV1>();
pub const ENTRY: usize = size_of::<FnDirEntryV1>();

/// Bit 4 of `AotHeaderV1.feature_flags`: enables compact `.aotmap` v1.1 pools.
pub const AOTMAP_COMPACT_V1_1: u32 = 1 << 4;
/// Known `FnDirEntryV1.entry_flags` bits in v1.1 (`spec/aotmap_v1.md`).
pub const ENTRY_FLAG_HAS_GUEST_PDATA: u16 = 0x0001;
pub const ENTRY_FLAG_REV_THUNK_ENTRY: u16 = 0x0002;
pub const ENTRY_FLAGS_V1_1_MASK: u16 = ENTRY_FLAG_HAS_GUEST_PDATA | ENTRY_FLAG_REV_THUNK_ENTRY;
/// Upper bits of `safepoint_pool.kind_and_flags` in v1.1 (`bits[3:0]` = TrapKind 0..=15).
pub const SP_FLAG_POST_COMMIT: u8 = 1 << 4;
pub const SP_FLAG_REV_THUNK_BOUNDARY: u8 = 1 << 5;
pub const SP_KIND_FLAGS_V1_1_MAX: u64 = 0x3F;

pub type Result<T> = std::result::Result<T, &'static str>;

pub(crate) struct Reader<'a>(pub &'a [u8]);
impl Reader<'_> {
    fn take<const N: usize>(&mut self) -> Result<[u8; N]> {
        let (a, b) = self.0.split_first_chunk::<N>().ok_or("truncated map")?;
        self.0 = b;
        Ok(*a)
    }
    pub(crate) fn byte(&mut self) -> Result<u8> {
        Ok(u8::from_le_bytes(self.take()?))
    }
    // Decode in a wider accumulator so the tenth group cannot silently wrap.
    fn leb(&mut self, signed: bool) -> Result<i128> {
        let mut v = 0i128;
        let mut previous = 0;
        for shift in (0..70).step_by(7) {
            let b = self.byte()?;
            v |= i128::from(b & 127) << shift;
            if b < 128 {
                if shift != 0
                    && ((b == 0 && (!signed || previous & 64 == 0))
                        || (signed && b == 127 && previous & 64 != 0))
                {
                    return Err("non-canonical LEB128");
                }
                if signed && b & 64 != 0 {
                    v |= -1i128 << (shift + 7);
                }
                return Ok(v);
            }
            previous = b;
        }
        Err("overlong LEB128")
    }
    pub fn u(&mut self) -> Result<u64> {
        self.leb(false)?.try_into().map_err(|_| "ULEB128 overflow")
    }
    pub fn s(&mut self) -> Result<i64> {
        self.leb(true)?.try_into().map_err(|_| "SLEB128 overflow")
    }
}

pub(crate) fn encode_u(out: &mut Vec<u8>, mut v: u64) {
    while v >= 128 {
        out.push(v as u8 | 128);
        v >>= 7;
    }
    out.push(v as u8);
}

pub(crate) fn encode_s(out: &mut Vec<u8>, mut v: i64) {
    while !(-64..64).contains(&v) {
        out.push(v as u8 | 128);
        v >>= 7;
    }
    out.push(v as u8 & 127);
}

// Sequential, explicit LE fields, no transmute or host padding.
trait Field: Sized {
    fn emit(&self, v: &mut Vec<u8>);
    fn read(r: &mut Reader) -> Result<Self>;
}
macro_rules! number {
    ($t:ty) => {
        impl Field for $t {
            fn emit(&self, v: &mut Vec<u8>) {
                v.extend(self.to_le_bytes());
            }
            fn read(r: &mut Reader) -> Result<Self> {
                Ok(Self::from_le_bytes(r.take()?))
            }
        }
    };
}
number!(u16);
number!(u32);
number!(u64);
impl<const N: usize> Field for [u8; N] {
    fn emit(&self, v: &mut Vec<u8>) {
        v.extend(self);
    }
    fn read(r: &mut Reader) -> Result<Self> {
        r.take()
    }
}
macro_rules! table {($ty:ident,$($field:ident),+)=>{impl Field for $ty{
 fn emit(&self,v:&mut Vec<u8>){$(self.$field.emit(v);)+}
 fn read(r:&mut Reader)->Result<Self>{Ok(Self{$($field:Field::read(r)?,)+})}
}}}
table!(
    AotHeaderV1,
    magic,
    abi_version,
    feature_flags,
    guest_image_sha256,
    guest_image_base,
    guest_image_size,
    aot_code_off,
    aot_code_size,
    fn_dir_off,
    fn_dir_count,
    reserved0,
    safepoint_pool_off,
    safepoint_pool_size,
    loc_pool_off,
    loc_pool_size,
    flags_pool_off,
    flags_pool_size,
    unwind_pool_off,
    unwind_pool_size,
    header_crc32c,
    reserved1,
    reserved_tail
);
table!(
    FnDirEntryV1,
    arm64_start_off,
    code_size,
    guest_start_rva,
    guest_size,
    safepoint_off,
    safepoint_count,
    entry_flags,
    unwind_id,
    reserved
);

pub fn encode_header(h: &AotHeaderV1) -> Result<Vec<u8>> {
    let mut bytes = Vec::with_capacity(HEADER);
    h.emit(&mut bytes);
    let crc = offset_of!(AotHeaderV1, header_crc32c);
    bytes.get_mut(crc..crc + 4).ok_or("CRC slot")?.fill(0);
    let sum = crc32c(&bytes);
    bytes
        .get_mut(crc..crc + 4)
        .ok_or("CRC slot")?
        .copy_from_slice(&sum.to_le_bytes());
    Ok(bytes)
}

pub fn decode_header(bytes: &[u8]) -> Result<AotHeaderV1> {
    let h = AotHeaderV1::read(&mut Reader(bytes))?;
    if h.magic != AOT_MAGIC {
        return Err("bad AOT magic");
    }
    if h.abi_version != ABI_VERSION {
        return Err("unsupported ABI version");
    }
    if Some(encode_header(&h)?.as_slice()) != bytes.get(..HEADER) {
        return Err("bad header CRC32C");
    }
    let known_features =
        PRESERVE_FLAGS_AT_TRAPS | FEAT_FLAGM | FEAT_LRCPC | PAGE16K_SAFE | AOTMAP_COMPACT_V1_1;
    if h.reserved0 != 0
        || h.reserved1 != 0
        || h.reserved_tail != [0; 88]
        || h.feature_flags & !known_features != 0
    {
        return Err("reserved header bits");
    }
    // W3-0-F6: PAGE16K_SAFE is mandatory for all v1.0 and v1.1 images (INV-7).
    if h.feature_flags & PAGE16K_SAFE == 0 {
        return Err("missing PAGE16K_SAFE feature flag");
    }
    Ok(h)
}

pub fn decode_entry(bytes: &[u8]) -> Result<FnDirEntryV1> {
    let e = FnDirEntryV1::read(&mut Reader(bytes))?;
    if e.reserved != 0 {
        return Err("reserved directory field");
    }
    Ok(e)
}

pub const fn slot_width(slot: u8) -> u64 {
    match slot {
        0..=15 => 8,
        16..=31 => 16,
        _ => 4,
    }
}

pub fn default_homes() -> [LocationRecord; 33] {
    std::array::from_fn(|i| match i {
        0..=15 => LocationRecord::InReg(i as u8),
        16..=31 => LocationRecord::InReg(i as u8 + 16),
        _ => LocationRecord::SpillCtx(offset_of!(ThreadContext, mxcsr) as u32),
    })
}

// Dense, zero-based pool IDs. Each state has 33 ordered locations: GPRs,
// XMMs (host vector registers numbered 32..47), MXCSR. PatchPrev inherits
// this slot from the preceding state; explicit locations replace other slots.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub enum LocationRecord {
    InReg(u8),
    SpillHostSp(i64),
    SpillCtx(u32),
    ConstImm(u64),
    AffineRegImm(u8, i64),
    PatchPrev,
}

impl LocationRecord {
    pub fn encode(self, v: &mut Vec<u8>) {
        use LocationRecord::*;
        match self {
            InReg(r) => v.extend([0, r]),
            SpillHostSp(i) => {
                v.push(1);
                encode_s(v, i);
            }
            SpillCtx(i) => {
                v.push(2);
                encode_u(v, i.into());
            }
            ConstImm(i) => {
                v.push(3);
                encode_u(v, i);
            }
            AffineRegImm(r, i) => {
                v.extend([4, r]);
                encode_s(v, i);
            }
            PatchPrev => v.push(5),
        }
    }

    pub(crate) fn decode(r: &mut Reader, previous: bool, width: u64) -> Result<Self> {
        use LocationRecord::*;
        let reg = |r: &mut Reader| match r.byte()? {
            n @ (0..=17 | 19..=30 | 32..=63) => Ok(n),
            _ => Err("bad location register"),
        };
        Ok(match r.byte()? {
            0 => InReg(reg(r)?),
            1 => SpillHostSp(r.s()?),
            2 => {
                let i = r.u()?;
                if i > (size_of::<ThreadContext>() as u64)
                    .checked_sub(width)
                    .ok_or("location width")?
                {
                    return Err("bad context offset");
                }
                SpillCtx(i as u32)
            }
            3 => ConstImm(r.u()?),
            4 => AffineRegImm(reg(r)?, r.s()?),
            5 if previous => PatchPrev,
            _ => return Err("bad location tag or patch base"),
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FlagDesc {
    Materialized,
    NzcvOnly(CfStyle),
    LazyTuple(CfStyle),
    /// v1.1 tag 3: materialized flags in a live ARM64 GPR (`0..=17 | 19..=30`) + undef mask.
    MaterializedReg(u8, u32),
    /// v1.1 tag 4: `pstate.NZCV` with known `cf_style != Dirty` + undef mask.
    NzcvWithMask(CfStyle, u32),
}

impl FlagDesc {
    pub fn key(self) -> (u8, u8, u32) {
        match self {
            Self::Materialized => (0, 0, 0),
            Self::NzcvOnly(c) => (1, c as u8, 0),
            Self::LazyTuple(c) => (2, c as u8, 0),
            Self::MaterializedReg(r, m) => (3, r, m),
            Self::NzcvWithMask(c, m) => (4, c as u8, m),
        }
    }

    pub fn encode(self, out: &mut Vec<u8>) {
        match self {
            Self::Materialized => out.push(0),
            Self::NzcvOnly(c) => out.extend([1, c as u8]),
            Self::LazyTuple(c) => out.extend([2, c as u8]),
            Self::MaterializedReg(r, m) => {
                out.extend([3, r]);
                encode_u(out, m.into());
            }
            Self::NzcvWithMask(c, m) => {
                out.extend([4, c as u8]);
                encode_u(out, m.into());
            }
        }
    }

    pub(crate) fn decode_with_mode(r: &mut Reader, compact: bool) -> Result<Self> {
        let tag = r.byte()?;
        let max_tag = if compact { 4 } else { 2 };
        if tag > max_tag {
            return Err("bad flags descriptor");
        }
        if tag == 0 {
            return Ok(Self::Materialized);
        }
        if tag == 3 {
            let reg = match r.byte()? {
                n @ (0..=17 | 19..=30) => n,
                _ => return Err("bad materialized_reg register"),
            };
            let mask = u32::try_from(r.u()?).map_err(|_| "bad flags undefined_mask")?;
            return Ok(Self::MaterializedReg(reg, mask));
        }
        let style = match r.byte()? {
            0 => CfStyle::Add,
            1 => CfStyle::Sub,
            2 => CfStyle::Zero,
            3 => CfStyle::Dirty,
            _ => return Err("bad cf_style"),
        };
        match tag {
            1 if style != CfStyle::Dirty => Ok(Self::NzcvOnly(style)),
            2 => Ok(Self::LazyTuple(style)),
            4 if style != CfStyle::Dirty => {
                let mask = u32::try_from(r.u()?).map_err(|_| "bad flags undefined_mask")?;
                Ok(Self::NzcvWithMask(style, mask))
            }
            _ => Err("bad flags descriptor"),
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub struct SafepointInput {
    pub word: usize,
    pub rip: u64,
    pub kind_and_flags: u8,
    pub flags: FlagDesc,
    pub state: [LocationRecord; 33],
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct PoolMetrics {
    pub fn_dir_bytes: u64,
    pub safepoint_pool_size: u64,
    pub loc_pool_size: u64,
    pub flags_pool_size: u64,
    pub unwind_pool_size: u64,
    pub code_bytes_unpadded: u64,
    pub entry_pdata_count: u32,
    pub entry_rev_count: u32,
}

impl PoolMetrics {
    pub const fn metadata_bytes(self) -> u64 {
        self.fn_dir_bytes
            + self.safepoint_pool_size
            + self.loc_pool_size
            + self.flags_pool_size
            + self.unwind_pool_size
    }
}

pub struct Pools {
    has_leaf: bool,
    has_fast_fp: bool,
    compact: bool,
    dir: Vec<u8>,
    points: Vec<u8>,
    locations: Vec<u8>,
    flags_bytes: Vec<u8>,
    states: BTreeMap<[LocationRecord; 33], u64>,
    last_state: Option<[LocationRecord; 33]>,
    flag_ids: BTreeMap<(u8, u8, u32), u64>,
    entry_pdata_count: u32,
    entry_rev_count: u32,
}

impl Default for Pools {
    fn default() -> Self {
        Self::new(false)
    }
}

impl Pools {
    pub fn new(compact: bool) -> Self {
        let mut pools = Self {
            compact,
            has_leaf: false,
            has_fast_fp: false,
            dir: Vec::new(),
            points: Vec::new(),
            locations: Vec::new(),
            flags_bytes: Vec::new(),
            states: BTreeMap::new(),
            last_state: None,
            flag_ids: BTreeMap::new(),
            entry_pdata_count: 0,
            entry_rev_count: 0,
        };
        if !compact {
            // Preserve v1.0 layout where flag ID 0 is always Materialized.
            let _ = pools.intern_flag(FlagDesc::Materialized);
        }
        pools
    }

    pub fn intern_flag(&mut self, desc: FlagDesc) -> Result<u64> {
        if !self.compact
            && matches!(
                desc,
                FlagDesc::MaterializedReg(..) | FlagDesc::NzcvWithMask(..)
            )
        {
            return Err("v1.1 flag tag in v1.0 mode");
        }
        let key = desc.key();
        if let Some(&id) = self.flag_ids.get(&key) {
            return Ok(id);
        }
        let next = self.flag_ids.len() as u64;
        desc.encode(&mut self.flags_bytes);
        self.flag_ids.insert(key, next);
        Ok(next)
    }

    pub fn intern_state(&mut self, homes: [LocationRecord; 33]) -> Result<u64> {
        if let Some(&id) = self.states.get(&homes) {
            return Ok(id);
        }
        let next = self.states.len() as u64;
        if self.compact {
            if let Some(prev) = self.last_state {
                let mut sparse = Vec::new();
                let mut diffs: Vec<(u8, LocationRecord)> = Vec::new();
                for (slot, (&cur, &old)) in homes.iter().zip(prev.iter()).enumerate() {
                    if cur != old {
                        if cur == LocationRecord::PatchPrev {
                            return Err("nested PATCH_PREV in sparse state");
                        }
                        diffs.push((slot as u8, cur));
                    }
                }
                let has_diffs = !diffs.is_empty();
                sparse.push(1);
                encode_u(&mut sparse, diffs.len() as u64);
                for (slot, rec) in diffs {
                    sparse.push(slot);
                    rec.encode(&mut sparse);
                }
                let mut full = Vec::new();
                full.push(0);
                for rec in homes {
                    rec.encode(&mut full);
                }
                if has_diffs && sparse.len() < full.len() {
                    self.locations.extend(sparse);
                } else {
                    self.locations.extend(full);
                }
            } else {
                self.locations.push(0);
                for rec in homes {
                    rec.encode(&mut self.locations);
                }
            }
        } else if let Some(prev) = self.last_state {
            for (&cur, &old) in homes.iter().zip(prev.iter()) {
                if cur == old {
                    LocationRecord::PatchPrev.encode(&mut self.locations);
                } else {
                    cur.encode(&mut self.locations);
                }
            }
        } else {
            for rec in homes {
                rec.encode(&mut self.locations);
            }
        }
        self.last_state = Some(homes);
        self.states.insert(homes, next);
        Ok(next)
    }

    pub fn add_detailed(
        &mut self,
        mut entry: FnDirEntryV1,
        points: &[SafepointInput],
        base: u64,
    ) -> Result<()> {
        self.has_leaf |= entry.unwind_id == 1;
        self.has_fast_fp |= entry.unwind_id == 2;
        if !self.compact && entry.entry_flags != 0 {
            return Err("entry_flags forbidden in v1.0");
        }
        if self.compact && (entry.entry_flags & !ENTRY_FLAGS_V1_1_MASK) != 0 {
            return Err("unknown v1.1 entry_flags");
        }
        if entry.entry_flags & ENTRY_FLAG_HAS_GUEST_PDATA != 0 {
            self.entry_pdata_count = self
                .entry_pdata_count
                .checked_add(1)
                .ok_or("entry count overflow")?;
        }
        if entry.entry_flags & ENTRY_FLAG_REV_THUNK_ENTRY != 0 {
            self.entry_rev_count = self
                .entry_rev_count
                .checked_add(1)
                .ok_or("entry count overflow")?;
        }
        entry.safepoint_off = self.points.len().try_into().map_err(|_| "point offset")?;
        entry.safepoint_count = points.len().try_into().map_err(|_| "point count")?;
        entry.emit(&mut self.dir);

        let mut prev_pc: i64 = -1;
        for pt in points {
            let pc = (pt.word as u64)
                .checked_sub(u64::from(entry.arm64_start_off / 4))
                .ok_or("point PC")?;
            let delta = i128::from(pt.rip) - i128::from(base) - i128::from(entry.guest_start_rva);
            let flag_id = self.intern_flag(pt.flags)?;
            let state_id = self.intern_state(pt.state)?;
            if self.compact {
                let pc_i64 = i64::try_from(pc).map_err(|_| "point PC")?;
                let pc_delta = pc_i64
                    .checked_sub(prev_pc)
                    .and_then(|d| d.checked_sub(1))
                    .ok_or("unordered point PC")?;
                if pc_delta < 0 {
                    return Err("unordered point PC");
                }
                encode_u(&mut self.points, pc_delta as u64);
                prev_pc = pc_i64;
            } else {
                encode_u(&mut self.points, pc);
            }
            encode_s(&mut self.points, delta.try_into().map_err(|_| "RIP delta")?);
            encode_u(&mut self.points, u64::from(pt.kind_and_flags));
            encode_u(&mut self.points, flag_id);
            encode_u(&mut self.points, state_id);
        }
        Ok(())
    }

    pub fn pack(
        mut self,
        image: &pe_parser::PeImage,
        features: u32,
        code: Vec<u32>,
    ) -> Result<(Vec<u8>, PoolMetrics)> {
        if self.flags_bytes.is_empty() {
            let _ = self.intern_flag(FlagDesc::Materialized)?;
        }
        let mut unwind = vec![1, 16];
        encode_u(&mut unwind, (1 << 23) | (1 << 30)); // stp x23,lr,[sp,#-16]!
        if self.has_leaf || self.has_fast_fp {
            unwind.extend([0, 0, 0]); // ID 1: no prologue, native SP unchanged, LR live
        }
        if self.has_fast_fp {
            unwind.extend([5, 32]);
            encode_u(&mut unwind, (1 << 23) | (1 << 30)); // ID 2: 5-word FPCR.FZ prologue, 32B frame
        }
        let mut out = vec![0; HEADER];
        let mut append = |bytes: &[u8]| {
            let off = out.len() as u64;
            out.extend(bytes);
            off
        };
        let code_bytes_unpadded = (code.len() as u64)
            .checked_mul(4)
            .ok_or("code length overflow")?;
        let extra_feature = if self.compact { AOTMAP_COMPACT_V1_1 } else { 0 };
        let mut h = AotHeaderV1 {
            magic: AOT_MAGIC,
            abi_version: ABI_VERSION,
            feature_flags: features | PAGE16K_SAFE | extra_feature,
            guest_image_sha256: image.sha256,
            guest_image_base: image.headers.image_base,
            guest_image_size: image.headers.size_of_image.into(),
            aot_code_off: 0,
            aot_code_size: 0,
            fn_dir_off: append(&self.dir),
            fn_dir_count: (self.dir.len() / ENTRY)
                .try_into()
                .map_err(|_| "directory count")?,
            reserved0: 0,
            safepoint_pool_off: append(&self.points),
            safepoint_pool_size: self.points.len() as u64,
            loc_pool_off: append(&self.locations),
            loc_pool_size: self.locations.len() as u64,
            flags_pool_off: append(&self.flags_bytes),
            flags_pool_size: self.flags_bytes.len() as u64,
            unwind_pool_off: append(&unwind),
            unwind_pool_size: unwind.len() as u64,
            header_crc32c: 0,
            reserved1: 0,
            reserved_tail: [0; 88],
        };
        let metrics = PoolMetrics {
            fn_dir_bytes: self.dir.len() as u64,
            safepoint_pool_size: h.safepoint_pool_size,
            loc_pool_size: h.loc_pool_size,
            flags_pool_size: h.flags_pool_size,
            unwind_pool_size: h.unwind_pool_size,
            code_bytes_unpadded,
            entry_pdata_count: self.entry_pdata_count,
            entry_rev_count: self.entry_rev_count,
        };
        out.resize(
            out.len()
                .checked_next_multiple_of(PAGE)
                .ok_or("page alignment overflow")?,
            0,
        );
        h.aot_code_off = out.len() as u64;
        for word in code {
            out.extend(word.to_le_bytes());
        }
        while !out.len().is_multiple_of(PAGE) {
            out.extend(0xd503201fu32.to_le_bytes());
        }
        h.aot_code_size = (out.len() as u64)
            .checked_sub(h.aot_code_off)
            .ok_or("code length")?;
        out.get_mut(..HEADER)
            .ok_or("header")?
            .copy_from_slice(&encode_header(&h)?);
        Ok((out, metrics))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn leb_boundaries() {
        for i in [i64::MIN, -8193, -65, -64, -1, 0, 63, 64, 8192, i64::MAX] {
            let mut v = vec![];
            encode_s(&mut v, i);
            assert_eq!(Reader(&v).s(), Ok(i));
        }
        for i in [0, 127, 128, u64::MAX] {
            let mut v = vec![];
            encode_u(&mut v, i);
            assert_eq!(Reader(&v).u(), Ok(i));
        }
        let mut v = vec![0x80; 9];
        v.push(2);
        assert!(Reader(&v).u().is_err());
        assert!(Reader(&v).s().is_err());
        assert!(Reader(&[0x80; 10]).u().is_err());
        assert!(Reader(&[0x80]).s().is_err());
        assert!(Reader(&[0xff, 0x7f]).s().is_err());
        assert!(Reader(&[0x80, 0]).u().is_err());
    }
    #[test]
    fn location_and_flag_dialects() {
        use LocationRecord::*;
        for loc in [
            InReg(15),
            SpillHostSp(-16),
            SpillCtx(0xc0),
            ConstImm(u64::MAX),
            AffineRegImm(4, -8),
            PatchPrev,
        ] {
            let mut b = vec![];
            loc.encode(&mut b);
            assert_eq!(LocationRecord::decode(&mut Reader(&b), true, 8), Ok(loc));
        }
        for f in [
            FlagDesc::Materialized,
            FlagDesc::NzcvOnly(CfStyle::Sub),
            FlagDesc::LazyTuple(CfStyle::Dirty),
        ] {
            let mut b = vec![];
            f.encode(&mut b);
            assert_eq!(FlagDesc::decode_with_mode(&mut Reader(&b), false), Ok(f));
        }
        for f in [
            FlagDesc::MaterializedReg(19, 0x10),
            FlagDesc::NzcvWithMask(CfStyle::Add, 0x14),
        ] {
            let mut b = vec![];
            f.encode(&mut b);
            assert!(FlagDesc::decode_with_mode(&mut Reader(&b), false).is_err());
            assert_eq!(FlagDesc::decode_with_mode(&mut Reader(&b), true), Ok(f));
        }
    }
}
