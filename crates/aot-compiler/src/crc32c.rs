//! Reflected Castagnoli, init and xorout all ones.
pub fn crc32c(bytes: &[u8]) -> u32 {
    let mut crc = !0u32;
    for &byte in bytes {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            crc = (crc >> 1) ^ (0x82f63b78 & 0u32.wrapping_sub(crc & 1));
        }
    }
    !crc
}

#[test]
fn castagnoli() {
    assert_eq!(crc32c(b"123456789"), 0xe3069283);
}
