use super::{Bytes, Directory, PeError, PeImage, Result};

#[derive(Debug)]
pub struct Section {
    pub name: String,
    pub virtual_address: u32,
    pub virtual_size: u32,
    pub raw_data_ptr: u32,
    pub raw_data_size: u32,
    pub characteristics: u32,
}

pub(super) fn parse(row: Bytes<'_>) -> Result<Section> {
    let name = row.range(0, 8)?;
    let len = name.0.iter().take_while(|&&b| b != 0).count();
    Ok(Section {
        name: String::from_utf8_lossy(name.range(0, len)?.0).into_owned(),
        virtual_address: row.u32(12)?,
        virtual_size: row.u32(8)?,
        raw_data_ptr: row.u32(20)?,
        raw_data_size: row.u32(16)?,
        characteristics: row.u32(36)?,
    })
}

impl<'a> PeImage<'a> {
    // Return file offset and remaining readable bytes in this mapping only.
    fn mapping(&self, rva: u32) -> Option<(usize, usize)> {
        if rva < self.headers.size_of_headers {
            return Some((
                rva as usize,
                self.headers.size_of_headers.checked_sub(rva)? as usize,
            ));
        }
        self.sections.iter().find_map(|s| {
            let delta = rva.checked_sub(s.virtual_address)?;
            let backed = s.virtual_size.min(s.raw_data_size);
            if delta >= backed {
                return None;
            }
            Some((
                s.raw_data_ptr.checked_add(delta)? as usize,
                backed.checked_sub(delta)? as usize,
            ))
        })
    }

    /// The entire range must be file-backed; never cross into padding or BSS.
    pub fn rva_to_offset(&self, rva: u32, len: usize) -> Option<usize> {
        let (offset, available) = self.mapping(rva)?;
        if len > available || offset.checked_add(len)? > self.bytes.len() {
            return None;
        }
        Some(offset)
    }

    pub(super) fn at(&self, rva: u32, len: usize) -> Result<Bytes<'a>> {
        let offset = self
            .rva_to_offset(rva, len)
            .ok_or(PeError::InvalidRva(rva))?;
        Bytes(self.bytes).range(offset, len)
    }

    pub(super) fn tail(&self, rva: u32) -> Result<Bytes<'a>> {
        let (offset, len) = self.mapping(rva).ok_or(PeError::InvalidRva(rva))?;
        Bytes(self.bytes).range(offset, len)
    }

    pub(super) fn directory(&self, index: usize) -> Result<Option<(Directory, Bytes<'a>)>> {
        let Some(dir) = self.headers.directory(index)? else {
            return Ok(None);
        };
        Ok(Some((dir, self.at(dir.rva, dir.size as usize)?)))
    }
}
