use super::{Budget, Bytes, Invalid, Limit, Overflow, PeImage, Result};

#[derive(Debug)]
pub struct ImportDll {
    pub dll_name: String,
    pub first_thunk: u32,
    pub symbols: Vec<Import>,
}

#[derive(Debug)]
pub struct Import {
    pub iat_rva: u32,
    pub ordinal: Option<u16>,
    pub hint: Option<u16>,
    pub name: Option<String>,
}

fn thunks(image: &PeImage<'_>, lookup: u32, iat: u32, budget: &mut Budget) -> Result<Vec<Import>> {
    let mut result = Vec::new();
    for (i, item) in image.tail(lookup)?.0.as_chunks::<8>().0.iter().enumerate() {
        let thunk = u64::from_le_bytes(*item);
        if thunk == 0 {
            return Ok(result);
        }
        if i >= 65536 {
            return Err(Limit("import thunks"));
        }
        budget.record()?;
        let delta = (i as u32).checked_mul(8).ok_or(Overflow)?;
        let iat_rva = iat.checked_add(delta).ok_or(Overflow)?;
        image.at(iat_rva, 8)?;
        let (ordinal, hint, name) = if thunk & (1u64 << 63) != 0 {
            (Some(thunk as u16), None, None)
        } else {
            let rva = u32::try_from(thunk).map_err(|_| Invalid("import name RVA"))?;
            let data = image.tail(rva)?;
            let text = data.0.get(2..).ok_or(super::Truncated)?;
            (None, Some(data.u16(0)?), Some(budget.string(Bytes(text))?))
        };
        result.push(Import {
            iat_rva,
            ordinal,
            hint,
            name,
        });
    }
    Err(Invalid("unterminated thunk array"))
}

// Keep descriptor order and original IAT slot order.
pub(super) fn parse(image: &PeImage<'_>, budget: &mut Budget) -> Result<Vec<ImportDll>> {
    let Some((_, data)) = image.directory(1)? else {
        return Ok(Vec::new());
    };
    let mut result = Vec::new();
    for row in data.0.as_chunks::<20>().0 {
        if row.iter().all(|&b| b == 0) {
            return Ok(result);
        }
        if result.len() >= 4096 {
            return Err(Limit("import DLLs"));
        }
        budget.record()?;
        let row = Bytes(row);
        let original = row.u32(0)?;
        let name = row.u32(12)?;
        let first_thunk = row.u32(16)?;
        if name == 0 || first_thunk == 0 {
            return Err(Invalid("import descriptor"));
        }
        let lookup = if original == 0 { first_thunk } else { original };
        result.push(ImportDll {
            dll_name: budget.string(image.tail(name)?)?,
            first_thunk,
            symbols: thunks(image, lookup, first_thunk, budget)?,
        });
    }
    Err(Invalid("unterminated import descriptors"))
}
