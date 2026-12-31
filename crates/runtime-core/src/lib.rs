//! Native ABI metadata and guest protection checks. No target C linkage on the host.
#![no_std]

pub use abi_defs::{ThreadContext, ABI_VERSION, THREAD_CONTEXT_MAGIC};
use core::mem::{align_of, offset_of, size_of};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NativeAbiInfo {
    pub version: u32,
    pub magic: u64,
    pub context_size: usize,
    pub context_alignment: usize,
    pub spill_gpr: usize,
    pub spill_xmm: usize,
}

pub const NATIVE_ABI: NativeAbiInfo = NativeAbiInfo {
    version: ABI_VERSION,
    magic: THREAD_CONTEXT_MAGIC,
    context_size: size_of::<ThreadContext>(),
    context_alignment: align_of::<ThreadContext>(),
    spill_gpr: offset_of!(ThreadContext, spill_gpr),
    spill_xmm: offset_of!(ThreadContext, spill_xmm),
};

pub const GUEST_PAGE_SIZE: usize = 4096;
pub const NONE: u8 = 0;
pub const READ: u8 = 1;
pub const WRITE: u8 = 2;
pub const EXECUTE: u8 = 4;
pub const RO: u8 = READ;
pub const RW: u8 = READ | WRITE;
pub const RX: u8 = READ | EXECUTE;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SmokeError {
    InvalidHostPageSize,
    InvalidSubpageCount,
    InvalidPermissions,
    WriteExecute,
    OutOfBounds,
    AccessDenied { subpage: usize },
}

/// One host page, split into logical Windows pages. Never OR their rights into
/// an OS mapping. A caller must split requests spanning two host pages first.
pub struct HostPage<'a> {
    size: usize,
    rights: &'a [u8],
}

fn validate_rights(bits: u8) -> Result<(), SmokeError> {
    if bits & !(READ | WRITE | EXECUTE) != 0 {
        return Err(SmokeError::InvalidPermissions);
    }
    if bits & WRITE != 0 && bits & EXECUTE != 0 {
        return Err(SmokeError::WriteExecute);
    }
    Ok(())
}

impl<'a> HostPage<'a> {
    pub fn new(host_page_size: usize, rights: &'a [u8]) -> Result<Self, SmokeError> {
        if host_page_size < GUEST_PAGE_SIZE || !host_page_size.is_power_of_two() {
            return Err(SmokeError::InvalidHostPageSize);
        }
        if rights.len() != host_page_size / GUEST_PAGE_SIZE {
            return Err(SmokeError::InvalidSubpageCount);
        }
        for &bits in rights {
            validate_rights(bits)?;
        }
        Ok(Self {
            size: host_page_size,
            rights,
        })
    }

    /// Check every logical page touched by a nonempty byte range.
    pub fn check(&self, offset: usize, len: usize, requested: u8) -> Result<(), SmokeError> {
        validate_rights(requested)?;
        if requested == NONE {
            return Err(SmokeError::InvalidPermissions);
        }
        let end = offset.checked_add(len).ok_or(SmokeError::OutOfBounds)?;
        if len == 0 || end > self.size {
            return Err(SmokeError::OutOfBounds);
        }
        let first = offset / GUEST_PAGE_SIZE;
        let last = (end - 1) / GUEST_PAGE_SIZE;
        for (subpage, bits) in self.rights.iter().enumerate().take(last + 1).skip(first) {
            if bits & requested != requested {
                return Err(SmokeError::AccessDenied { subpage });
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn native_abi_v1() {
        assert_eq!(
            NATIVE_ABI,
            NativeAbiInfo {
                version: 1,
                magic: 0x414f545843545831,
                context_size: 832,
                context_alignment: 64,
                spill_gpr: 0xc0,
                spill_xmm: 0x140,
            }
        );
    }

    #[test]
    fn mixed_16k_is_not_a_union_of_rights() {
        let page = HostPage::new(16384, &[RX, RW, RO, NONE]).unwrap();
        for (i, bits) in [RX, RW, RO, NONE].into_iter().enumerate() {
            for access in [READ, WRITE, EXECUTE] {
                assert_eq!(
                    page.check(i * GUEST_PAGE_SIZE, GUEST_PAGE_SIZE, access)
                        .is_ok(),
                    bits & access != 0
                );
            }
        }
        assert_eq!(
            page.check(4095, 2, EXECUTE),
            Err(SmokeError::AccessDenied { subpage: 1 })
        );
        assert_eq!(
            page.check(8191, 2, WRITE),
            Err(SmokeError::AccessDenied { subpage: 2 })
        );
        assert_eq!(page.check(0, 12288, READ), Ok(()));
        assert_eq!(
            page.check(0, 12289, READ),
            Err(SmokeError::AccessDenied { subpage: 3 })
        );
    }

    #[test]
    fn bounds_and_wx() {
        assert!(matches!(
            HostPage::new(4096, &[WRITE | EXECUTE]),
            Err(SmokeError::WriteExecute)
        ));
        assert!(HostPage::new(16384, &[RX]).is_err());
        assert!(HostPage::new(6144, &[RO]).is_err());
        assert!(HostPage::new(4096, &[8]).is_err());
        let page = HostPage::new(65536, &[RX; 16]).unwrap();
        assert_eq!(page.check(65535, 1, EXECUTE), Ok(()));
        assert_eq!(page.check(65535, 2, READ), Err(SmokeError::OutOfBounds));
        assert_eq!(
            page.check(usize::MAX, 2, READ),
            Err(SmokeError::OutOfBounds)
        );
        let small = HostPage::new(4096, &[RW]).unwrap();
        assert_eq!(small.check(0, 4096, WRITE), Ok(()));
        assert_eq!(
            small.check(0, 1, WRITE | EXECUTE),
            Err(SmokeError::WriteExecute)
        );
    }
}
