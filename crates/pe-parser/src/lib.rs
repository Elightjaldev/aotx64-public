//! Read-only PE32+ inspection. No loading, callbacks or relocation of guest data.
mod error;
mod exports;
mod headers;
mod imports;
mod json;
mod pdata;
mod sections;
mod sha256;
mod tls;

pub use error::PeError;
pub use exports::{Export, Exports};
pub use headers::Headers;
pub use imports::{Import, ImportDll};
pub use json::InspectOptions;
pub use pdata::{RuntimeFunction, UnwindInfo};
pub use sections::Section;
pub use sha256::sha256;
pub use tls::Tls;

use PeError::{Invalid, Limit, Overflow, Truncated};
type Result<T> = std::result::Result<T, PeError>;

#[derive(Debug)]
pub struct PeImage<'a> {
    bytes: &'a [u8],
    pub sha256: [u8; 32],
    pub headers: Headers,
    pub sections: Vec<Section>,
    pub pdata: Vec<RuntimeFunction>,
    pub imports: Vec<ImportDll>,
    pub exports: Option<Exports>,
    pub tls: Option<Tls>,
}

// A borrowed, already bounded file region. Offsets below are relative to it.
#[derive(Clone, Copy)]
struct Bytes<'a>(&'a [u8]);

impl<'a> Bytes<'a> {
    fn range(self, at: usize, len: usize) -> Result<Self> {
        let end = at.checked_add(len).ok_or(Overflow)?;
        self.0.get(at..end).map(Self).ok_or(Truncated)
    }

    fn array<const N: usize>(self, at: usize) -> Result<[u8; N]> {
        self.range(at, N)?.0.try_into().map_err(|_| Truncated)
    }

    fn u16(self, at: usize) -> Result<u16> {
        Ok(u16::from_le_bytes(self.array(at)?))
    }

    fn u32(self, at: usize) -> Result<u32> {
        Ok(u32::from_le_bytes(self.array(at)?))
    }

    fn u64(self, at: usize) -> Result<u64> {
        Ok(u64::from_le_bytes(self.array(at)?))
    }
}

#[derive(Debug, Clone, Copy)]
struct Directory {
    rva: u32,
    size: u32,
}

// Per-table caps alone don't bound repeated references to the same strings or
// unwind records. Also bound total expansion independently of the input size.
struct Budget {
    records: usize,
    text: usize,
}

impl Budget {
    fn record(&mut self) -> Result<()> {
        self.records = self.records.checked_sub(1).ok_or(Limit("total records"))?;
        Ok(())
    }

    fn string(&mut self, data: Bytes<'_>) -> Result<String> {
        let len = data
            .0
            .iter()
            .take(4097)
            .position(|&b| b == 0)
            .ok_or(PeError::UnterminatedString)?;
        self.text = self
            .text
            .checked_sub(len)
            .ok_or(Limit("total string bytes"))?;
        Ok(String::from_utf8_lossy(data.range(0, len)?.0).into_owned())
    }
}

pub fn parse_pe(bytes: &[u8]) -> Result<PeImage<'_>> {
    let (headers, sections) = headers::parse(Bytes(bytes))?;
    let mut image = PeImage {
        bytes,
        headers,
        sections,
        sha256: [0; 32],
        pdata: Vec::new(),
        imports: Vec::new(),
        exports: None,
        tls: None,
    };
    let mut budget = Budget {
        records: 262_144,
        text: 8 * 1024 * 1024,
    };
    image.pdata = pdata::parse(&image, &mut budget)?;
    image.imports = imports::parse(&image, &mut budget)?;
    image.exports = exports::parse(&image, &mut budget)?;
    image.tls = tls::parse(&image)?;
    image.sha256 = sha256(bytes);
    Ok(image)
}
