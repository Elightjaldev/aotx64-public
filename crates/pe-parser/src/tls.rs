use super::{Invalid, Limit, PeError, PeImage, Result};

#[derive(Debug)]
pub struct Tls {
    pub start_address_of_raw_data: u64,
    pub end_address_of_raw_data: u64,
    pub address_of_index: u64,
    pub address_of_callbacks: u64,
    pub size_of_zero_fill: u32,
    pub characteristics: u32,
    pub callback_rvas: Vec<u32>,
}

pub(super) fn parse(image: &PeImage<'_>) -> Result<Option<Tls>> {
    let Some((_, data)) = image.directory(9)? else {
        return Ok(None);
    };
    let data = data.range(0, 40)?;
    let mut tls = Tls {
        start_address_of_raw_data: data.u64(0)?,
        end_address_of_raw_data: data.u64(8)?,
        address_of_index: data.u64(16)?,
        address_of_callbacks: data.u64(24)?,
        size_of_zero_fill: data.u32(32)?,
        characteristics: data.u32(36)?,
        callback_rvas: Vec::new(),
    };
    if tls.address_of_callbacks == 0 {
        return Ok(Some(tls));
    }
    let to_rva = |va: u64| {
        va.checked_sub(image.headers.image_base)
            .filter(|&rva| rva < u64::from(image.headers.size_of_image))
            .map(|rva| rva as u32)
            .ok_or(PeError::InvalidVa(va))
    };
    let array = image.tail(to_rva(tls.address_of_callbacks)?)?;
    for item in array.0.as_chunks::<8>().0 {
        let va = u64::from_le_bytes(*item);
        if va == 0 {
            return Ok(Some(tls));
        }
        if tls.callback_rvas.len() >= 1024 {
            return Err(Limit("TLS callbacks"));
        }
        tls.callback_rvas.push(to_rva(va)?);
    }
    Err(Invalid("unterminated TLS callbacks"))
}
