use super::{Budget, Bytes, Invalid, Limit, Overflow, PeImage, Result};
use std::collections::BTreeMap;

#[derive(Debug)]
pub struct Exports {
    pub dll_name: String,
    pub ordinal_base: u32,
    pub entries: Vec<Export>,
}

#[derive(Debug)]
pub struct Export {
    pub ordinal: u32,
    pub name: Option<String>,
    pub rva: u32,
    pub forwarder: Option<String>,
}

fn table<'a>(image: &PeImage<'a>, rva: u32, count: usize, width: usize) -> Result<Bytes<'a>> {
    if count == 0 {
        return Ok(Bytes(&[]));
    }
    if count > 65536 {
        return Err(Limit("export table"));
    }
    if rva == 0 {
        return Err(Invalid("export table RVA"));
    }
    image.at(rva, count.checked_mul(width).ok_or(Overflow)?)
}

pub(super) fn parse(image: &PeImage<'_>, budget: &mut Budget) -> Result<Option<Exports>> {
    let Some((dir, data)) = image.directory(0)? else {
        return Ok(None);
    };
    let end = dir.rva.checked_add(dir.size).ok_or(Overflow)?;
    let name = data.u32(12)?;
    if name == 0 {
        return Err(Invalid("export DLL name"));
    }
    let dll_name = budget.string(image.tail(name)?)?;
    let ordinal_base = data.u32(16)?;
    let count = data.u32(20)? as usize;
    let named = data.u32(24)? as usize;
    let functions = table(image, data.u32(28)?, count, 4)?;
    let names = table(image, data.u32(32)?, named, 4)?;
    let ordinals = table(image, data.u32(36)?, named, 2)?;
    let mut aliases = BTreeMap::<usize, Vec<u32>>::new();
    for (name, index) in names
        .0
        .as_chunks::<4>()
        .0
        .iter()
        .zip(ordinals.0.as_chunks::<2>().0)
    {
        let slot = u16::from_le_bytes(*index) as usize;
        let rva = u32::from_le_bytes(*name);
        if slot >= count || rva == 0 {
            return Err(Invalid("export name or ordinal index"));
        }
        aliases.entry(slot).or_default().push(rva);
    }
    let mut entries = Vec::new();
    for (index, item) in functions.0.as_chunks::<4>().0.iter().enumerate() {
        let rva = u32::from_le_bytes(*item);
        if rva == 0 {
            continue;
        } // unused EAT slot
        if rva >= image.headers.size_of_image {
            return Err(Invalid("export function RVA"));
        }
        let ordinal = ordinal_base.checked_add(index as u32).ok_or(Overflow)?;
        // Emit aliases in name table order, or one anonymous ordinal.
        let mut emit = |name_rva: Option<u32>| -> Result<()> {
            let name = name_rva
                .map(|addr| budget.string(image.tail(addr)?))
                .transpose()?;
            budget.record()?;
            let forwarder = if (dir.rva..end).contains(&rva) {
                let size = end.checked_sub(rva).ok_or(Overflow)? as usize;
                Some(budget.string(image.at(rva, size)?)?)
            } else {
                None
            };
            entries.push(Export {
                ordinal,
                name,
                rva,
                forwarder,
            });
            Ok(())
        };
        if let Some(names) = aliases.remove(&index) {
            for name in names {
                emit(Some(name))?;
            }
        } else {
            emit(None)?;
        }
    }
    if !aliases.is_empty() {
        return Err(Invalid("name references unused export"));
    }
    Ok(Some(Exports {
        dll_name,
        ordinal_base,
        entries,
    }))
}
