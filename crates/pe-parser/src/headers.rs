use super::{sections, Bytes, Directory, Invalid, Overflow, PeError, Result, Section, Truncated};

#[derive(Debug)]
pub struct Headers {
    pub machine: u16,
    pub entry_point_rva: u32,
    pub image_base: u64,
    pub size_of_image: u32,
    pub size_of_headers: u32,
    directories: Vec<Directory>,
}

impl Headers {
    pub(super) fn directory(&self, index: usize) -> Result<Option<Directory>> {
        match self.directories.get(index).copied() {
            None | Some(Directory { rva: 0, size: 0 }) => Ok(None),
            Some(Directory { rva: 0, .. } | Directory { size: 0, .. }) => {
                Err(Invalid("data directory"))
            }
            Some(d) => Ok(Some(d)),
        }
    }
}

pub(super) fn parse(file: Bytes<'_>) -> Result<(Headers, Vec<Section>)> {
    if file.array::<2>(0)? != *b"MZ" {
        return Err(Invalid("MZ signature"));
    }
    let pe = file.u32(0x3c)? as usize;
    if pe < 64 || file.array::<4>(pe)? != *b"PE\0\0" {
        return Err(Invalid("PE signature"));
    }
    let coff = file.range(pe.checked_add(4).ok_or(Overflow)?, 20)?;
    let machine = coff.u16(0)?;
    let count = coff.u16(2)? as usize;
    let size = coff.u16(16)? as usize;
    let start = pe.checked_add(24).ok_or(Overflow)?;
    let opt = file.range(start, size)?;
    if opt.u16(0)? != 0x020b {
        return Err(PeError::UnsupportedPeFormat);
    }
    if machine != 0x8664 {
        return Err(PeError::UnsupportedMachine(machine));
    }
    if !(1..=96).contains(&count) {
        return Err(Invalid("NumberOfSections"));
    }
    let dir_count = opt.u32(108)? as usize;
    let dir_data = opt.range(112, dir_count.checked_mul(8).ok_or(Overflow)?)?;
    let mut directories = Vec::new();
    for item in dir_data.0.as_chunks::<8>().0.iter().take(16) {
        let item = Bytes(item);
        directories.push(Directory {
            rva: item.u32(0)?,
            size: item.u32(4)?,
        });
    }
    let headers = Headers {
        machine,
        entry_point_rva: opt.u32(16)?,
        image_base: opt.u64(24)?,
        size_of_image: opt.u32(56)?,
        size_of_headers: opt.u32(60)?,
        directories,
    };
    if headers.size_of_headers > headers.size_of_image {
        return Err(Invalid("SizeOfImage"));
    }
    headers
        .image_base
        .checked_add(u64::from(headers.size_of_image))
        .ok_or(Overflow)?;
    let table = start.checked_add(size).ok_or(Overflow)?;
    let len = count.checked_mul(40).ok_or(Overflow)?;
    let header_data = file.range(0, headers.size_of_headers as usize)?;
    let section_data = header_data.range(table, len)?;
    let mut sections = Vec::with_capacity(count);
    for item in section_data.0.as_chunks::<40>().0 {
        let section = sections::parse(Bytes(item))?;
        let end = section
            .raw_data_ptr
            .checked_add(section.raw_data_size)
            .ok_or(Overflow)?;
        if end as usize > file.0.len() {
            return Err(Truncated);
        }
        if section
            .virtual_address
            .checked_add(section.virtual_size)
            .ok_or(Overflow)?
            > headers.size_of_image
        {
            return Err(Invalid("section virtual range"));
        }
        sections.push(section);
    }
    Ok((headers, sections))
}
