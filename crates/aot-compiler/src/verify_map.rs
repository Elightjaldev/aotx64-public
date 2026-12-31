//! Structural verification for `.aotmap` v1.0 and compact v1.1 (`feature_flags & 0x10`).
//! Not cryptographic authentication of native instructions.
use crate::aot_format::*;
use std::collections::BTreeSet;

#[derive(Debug)]
pub struct VerifyReport {
    pub format_variant: &'static str,
    pub functions: u32,
    pub code_bytes: u64,
    pub safepoints: u64,
    pub states: u64,
    pub flags: u64,
    pub unwind: usize,
    pub fn_dir_bytes: u64,
    pub safepoint_pool_size: u64,
    pub loc_pool_size: u64,
    pub flags_pool_size: u64,
    pub unwind_pool_size: u64,
    pub metadata_bytes: u64,
    pub entry_pdata_count: u32,
    pub entry_rev_count: u32,
}

impl VerifyReport {
    pub fn json(&self) -> String {
        format!(
            r#"{{"status":"PASS","functions":{},"code_bytes":{},"safepoints":{},"states":{},"flags":{},"unwind":{},"format_variant":"{}","fn_dir_bytes":{},"safepoint_pool_size":{},"loc_pool_size":{},"flags_pool_size":{},"unwind_pool_size":{},"metadata_bytes":{},"entry_flags_counts":{{"has_guest_pdata":{},"rev_thunk_entry":{}}}}}"#,
            self.functions,
            self.code_bytes,
            self.safepoints,
            self.states,
            self.flags,
            self.unwind,
            self.format_variant,
            self.fn_dir_bytes,
            self.safepoint_pool_size,
            self.loc_pool_size,
            self.flags_pool_size,
            self.unwind_pool_size,
            self.metadata_bytes,
            self.entry_pdata_count,
            self.entry_rev_count
        )
    }
}

pub fn verify_map(bytes: &[u8]) -> Result<VerifyReport> {
    let h = decode_header(bytes)?;
    let compact = h.feature_flags & AOTMAP_COMPACT_V1_1 != 0;
    if h.aot_code_size == 0
        || !h.aot_code_off.is_multiple_of(PAGE as u64)
        || !h.aot_code_size.is_multiple_of(PAGE as u64)
    {
        return Err("code alignment (16384)");
    }
    if h.guest_image_size == 0
        || h.guest_image_size > u32::MAX.into()
        || h.guest_image_base.checked_add(h.guest_image_size).is_none()
    {
        return Err("guest image range");
    }
    let mut ranges = vec![(0u64, HEADER as u64)];
    let mut region = |off: u64, size: u64| {
        let end = off.checked_add(size).ok_or("section overflow")?;
        if end > bytes.len() as u64 {
            return Err("section past EOF");
        }
        if ranges
            .iter()
            .any(|&(a, b)| off < b && end > a && size != 0 && a != b)
        {
            return Err("section overlap");
        }
        ranges.push((off, end));
        bytes.get(off as usize..end as usize).ok_or("bad section")
    };
    region(h.aot_code_off, h.aot_code_size)?;
    let fn_dir_bytes = u64::from(h.fn_dir_count)
        .checked_mul(ENTRY as u64)
        .ok_or("directory overflow")?;
    let directory = region(h.fn_dir_off, fn_dir_bytes)?;
    let pool = region(h.safepoint_pool_off, h.safepoint_pool_size)?;
    let mut loc = Reader(region(h.loc_pool_off, h.loc_pool_size)?);
    let mut flags = Reader(region(h.flags_pool_off, h.flags_pool_size)?);
    let mut unwind = Reader(region(h.unwind_pool_off, h.unwind_pool_size)?);

    let mut states = 0u64;
    while !loc.0.is_empty() {
        if compact {
            match loc.byte()? {
                0 => {
                    for slot in 0u8..33 {
                        LocationRecord::decode(&mut loc, states != 0, slot_width(slot))?;
                    }
                }
                1 => {
                    if states == 0 {
                        return Err("sparse loc_pool patch at state 0");
                    }
                    let count = loc.u()?;
                    if count == 0 || count > 33 {
                        return Err("bad sparse loc_pool count");
                    }
                    let mut prev_slot: Option<u8> = None;
                    for _ in 0..count {
                        let slot = loc.byte()?;
                        if slot >= 33 || prev_slot.is_some_and(|p| slot <= p) {
                            return Err("non-monotonic or out-of-range sparse slot");
                        }
                        prev_slot = Some(slot);
                        // W3-0-F4: nested PATCH_PREV (tag 5) forbidden inside sparse list.
                        LocationRecord::decode(&mut loc, false, slot_width(slot))?;
                    }
                }
                _ => return Err("bad loc_pool state header"),
            }
        } else {
            for slot in 0u8..33 {
                LocationRecord::decode(&mut loc, states != 0, slot_width(slot))?;
            }
        }
        states = states.checked_add(1).ok_or("state count")?;
    }

    let mut flag_count = 0u64;
    while !flags.0.is_empty() {
        FlagDesc::decode_with_mode(&mut flags, compact)?;
        flag_count = flag_count.checked_add(1).ok_or("flag count")?;
    }

    let mut prologues = Vec::new();
    while !unwind.0.is_empty() {
        let words = u32::try_from(unwind.u()?).map_err(|_| "prologue words")?;
        let frame = unwind.u()?;
        let mask = unwind.u()?;
        if frame > u32::MAX.into()
            || !frame.is_multiple_of(16)
            || mask >> 31 != 0
            || mask & (1 << 18) != 0
            || u64::from(mask.count_ones()) * 8 > frame
        {
            return Err("unwind frame or mask");
        }
        prologues.push(words);
    }

    let mut previous_end = 0;
    let mut starts = BTreeSet::new();
    let mut points = Reader(pool);
    let mut total = 0u64;
    let mut entry_pdata_count = 0u32;
    let mut entry_rev_count = 0u32;
    for row in directory.as_chunks::<ENTRY>().0 {
        let f = decode_entry(row)?;
        // W3-0-F6: strict entry_flags validation for v1.0 vs v1.1.
        if !compact {
            if f.entry_flags != 0 {
                return Err("nonzero entry_flags in v1.0");
            }
        } else {
            if f.entry_flags & !ENTRY_FLAGS_V1_1_MASK != 0 {
                return Err("unknown entry_flags in v1.1");
            }
            if f.entry_flags & ENTRY_FLAG_HAS_GUEST_PDATA != 0 {
                entry_pdata_count = entry_pdata_count
                    .checked_add(1)
                    .ok_or("entry_flags count")?;
            }
            if f.entry_flags & ENTRY_FLAG_REV_THUNK_ENTRY != 0 {
                entry_rev_count = entry_rev_count.checked_add(1).ok_or("entry_flags count")?;
            }
        }
        if f.arm64_start_off < previous_end
            || !f.arm64_start_off.is_multiple_of(4)
            || f.code_size == 0
            || !f.code_size.is_multiple_of(4)
        {
            return Err("unordered, overlapping or misaligned function");
        }
        previous_end = f
            .arm64_start_off
            .checked_add(f.code_size)
            .ok_or("PC overflow")?;
        if u64::from(previous_end) > h.aot_code_size {
            return Err("function outside code");
        }
        let end = f
            .guest_start_rva
            .checked_add(f.guest_size)
            .ok_or("RVA overflow")?;
        if f.guest_size == 0
            || u64::from(end) > h.guest_image_size
            || !starts.insert(f.guest_start_rva)
        {
            return Err("guest function range");
        }
        if *prologues.get(f.unwind_id as usize).ok_or("unwind_id")? > f.code_size / 4 {
            return Err("prologue exceeds function");
        }
        if pool.len().checked_sub(points.0.len()) != Some(f.safepoint_off as usize) {
            return Err("safepoint_off");
        }
        let mut prev_v1_0: Option<u64> = None;
        let mut prev_v1_1: i64 = -1;
        for _ in 0..f.safepoint_count {
            let pc = if compact {
                let delta = i64::try_from(points.u()?).map_err(|_| "safepoint PC")?;
                let next = prev_v1_1
                    .checked_add(1)
                    .and_then(|v| v.checked_add(delta))
                    .ok_or("safepoint PC")?;
                if next < 0 {
                    return Err("safepoint PC");
                }
                prev_v1_1 = next;
                next as u64
            } else {
                let val = points.u()?;
                if prev_v1_0.is_some_and(|p| p >= val) {
                    return Err("safepoint PC");
                }
                prev_v1_0 = Some(val);
                val
            };
            if pc >= u64::from(f.code_size / 4) {
                return Err("safepoint PC");
            }
            let rip = points.s()?;
            if rip < 0 || rip >= i64::from(f.guest_size) {
                return Err("safepoint RIP");
            }
            let kf = points.u()?;
            let kf_max = if compact { SP_KIND_FLAGS_V1_1_MAX } else { 15 };
            if kf > kf_max {
                return Err("kind_and_flags");
            }
            if points.u()? >= flag_count {
                return Err("flags_meta_id");
            }
            if points.u()? >= states {
                return Err("state_desc_id");
            }
        }
        total = total
            .checked_add(u64::from(f.safepoint_count))
            .ok_or("point count")?;
    }
    if !points.0.is_empty() {
        return Err("unused safepoints");
    }
    let metadata_bytes = fn_dir_bytes
        .checked_add(h.safepoint_pool_size)
        .and_then(|v| v.checked_add(h.loc_pool_size))
        .and_then(|v| v.checked_add(h.flags_pool_size))
        .and_then(|v| v.checked_add(h.unwind_pool_size))
        .ok_or("metadata size overflow")?;
    Ok(VerifyReport {
        format_variant: if compact { "v1.1" } else { "v1.0" },
        functions: h.fn_dir_count,
        code_bytes: h.aot_code_size,
        safepoints: total,
        states,
        flags: flag_count,
        unwind: prologues.len(),
        fn_dir_bytes,
        safepoint_pool_size: h.safepoint_pool_size,
        loc_pool_size: h.loc_pool_size,
        flags_pool_size: h.flags_pool_size,
        unwind_pool_size: h.unwind_pool_size,
        metadata_bytes,
        entry_pdata_count,
        entry_rev_count,
    })
}
