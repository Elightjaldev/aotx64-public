use super::{Budget, Bytes, Invalid, Overflow, PeError, PeImage, Result};
use std::collections::BTreeSet;

#[derive(Debug)]
pub struct RuntimeFunction {
    pub begin_rva: u32,
    pub end_rva: u32,
    pub unwind_info_rva: u32,
    pub unwind: UnwindInfo,
}

#[derive(Debug)]
pub struct UnwindInfo {
    pub version: u8,
    pub flags: u8,
    pub size_of_prolog: u8,
    pub count_of_codes: u8,
    pub frame_register: u8,
    pub frame_offset: u8,
    pub handler_rva: Option<u32>,
    pub chained: Option<Box<RuntimeFunction>>,
}

const EHANDLER: u8 = 1;
const UHANDLER: u8 = 2;
const CHAININFO: u8 = 4;

fn function(
    image: &PeImage<'_>,
    row: Bytes<'_>,
    seen: &mut BTreeSet<u32>,
    budget: &mut Budget,
) -> Result<RuntimeFunction> {
    let begin_rva = row.u32(0)?;
    let end_rva = row.u32(4)?;
    let unwind_info_rva = row.u32(8)?;
    if end_rva <= begin_rva || end_rva > image.headers.size_of_image {
        return Err(Invalid("RUNTIME_FUNCTION range"));
    }
    if !seen.insert(unwind_info_rva) {
        return Err(PeError::UnwindChainLoop);
    }
    if seen.len() > 16 {
        return Err(PeError::UnwindChainTooDeep);
    }
    budget.record()?;
    let data = image.tail(unwind_info_rva)?;
    let [first, size_of_prolog, count_of_codes, frame] = data.array(0)?;
    let version = first & 7;
    let flags = first >> 3;
    if !matches!(version, 1 | 2) || flags > CHAININFO {
        return Err(Invalid("UNWIND_INFO version or flags"));
    }
    let slots = usize::from(count_of_codes).checked_add(1).ok_or(Overflow)? & !1;
    let after_codes = 4usize
        .checked_add(slots.checked_mul(2).ok_or(Overflow)?)
        .ok_or(Overflow)?;
    data.range(0, after_codes)?;
    let handler_rva = if flags & (EHANDLER | UHANDLER) != 0 {
        Some(data.u32(after_codes)?)
    } else {
        None
    };
    let chained = if flags == CHAININFO {
        Some(Box::new(function(
            image,
            data.range(after_codes, 12)?,
            seen,
            budget,
        )?))
    } else {
        None
    };
    Ok(RuntimeFunction {
        begin_rva,
        end_rva,
        unwind_info_rva,
        unwind: UnwindInfo {
            version,
            flags,
            size_of_prolog,
            count_of_codes,
            frame_register: frame & 15,
            frame_offset: frame >> 4,
            handler_rva,
            chained,
        },
    })
}

pub(super) fn parse(image: &PeImage<'_>, budget: &mut Budget) -> Result<Vec<RuntimeFunction>> {
    let Some((_, data)) = image.directory(3)? else {
        return Ok(Vec::new());
    };
    let (rows, remainder) = data.0.as_chunks::<12>();
    if !remainder.is_empty() {
        return Err(Invalid("exception directory size"));
    }
    let mut result = Vec::new();
    for row in rows {
        // Independent chains may share the same UNWIND_INFO.
        result.push(function(image, Bytes(row), &mut BTreeSet::new(), budget)?);
    }
    result.sort_by_key(|r| (r.begin_rva, r.end_rva));
    Ok(result)
}

impl PeImage<'_> {
    /// A fixed, frameless Win64 allocation. No chained records, handlers,
    /// pushed nonvolatiles, frame pointer, or multi-slot unwind operations.
    /// The caller still has to match the actual instruction and epilogue.
    pub fn simple_stack_size(&self, f: &RuntimeFunction) -> Option<u32> {
        let u = &f.unwind;
        if u.version != 1
            || u.flags != 0
            || u.frame_register != 0
            || u.frame_offset != 0
            || u.handler_rva.is_some()
            || u.chained.is_some()
            || !f.unwind_info_rva.is_multiple_of(4)
        {
            return None;
        }
        match (u.count_of_codes, u.size_of_prolog) {
            (0, 0) => Some(0),
            (1, 4 | 7) => {
                let [offset, op] = self.tail(f.unwind_info_rva).ok()?.array(4).ok()?;
                if offset != u.size_of_prolog || op & 15 != 2 {
                    return None;
                } // UWOP_ALLOC_SMALL
                Some(8 * (1 + u32::from(op >> 4)))
            }
            _ => None,
        }
    }
}
