//! Deterministic AMD64 PE32+ builder. All file offsets are fixture constants.
pub const BASE: u64 = 0x140000000;
pub const COFF: usize = 0x84;
pub const OPT: usize = COFF + 20;
pub const DIR: usize = OPT + 112;
pub const SECTIONS: usize = OPT + 240;
pub const PDATA: usize = 0x600;
pub const XDATA: usize = 0x800;
pub const IMPORT: usize = 0xa00;
pub const EXPORT: usize = 0xb00;
pub const TLS: usize = 0xc00;

pub fn put(data: &mut [u8], at: usize, bytes: &[u8]) {
    data[at..at + bytes.len()].copy_from_slice(bytes);
}
pub fn w16(data: &mut [u8], at: usize, value: u16) {
    put(data, at, &value.to_le_bytes());
}
pub fn w32(data: &mut [u8], at: usize, value: u32) {
    put(data, at, &value.to_le_bytes());
}
pub fn w64(data: &mut [u8], at: usize, value: u64) {
    put(data, at, &value.to_le_bytes());
}

fn function(data: &mut [u8], at: usize, begin: u32, unwind: u32) {
    w32(data, at, begin);
    w32(data, at + 4, begin + 0x20);
    w32(data, at + 8, unwind);
}

pub fn chain(data: &mut [u8], levels: usize) {
    for i in 0..levels {
        let at = XDATA + i * 24;
        let last = i + 1 == levels;
        // One UNWIND_CODE slot plus padding before the handler or chained row.
        put(
            data,
            at,
            &[if last { 0x0a } else { 0x21 }, 4, 1, 0x25, 4, 0x12, 0, 0],
        );
        if last {
            w32(data, at + 8, 0x1080);
        } else {
            function(data, at + 8, 0x1040, 0x3000 + (i as u32 + 1) * 24);
        }
    }
}

pub fn fixture() -> Vec<u8> {
    let mut image = vec![0; 0xe00];
    let b = &mut image;
    put(b, 0, b"MZ");
    w32(b, 0x3c, 0x80);
    put(b, 0x80, b"PE\0\0");
    w16(b, COFF, 0x8664);
    w16(b, COFF + 2, 5);
    w16(b, COFF + 16, 240);
    w16(b, COFF + 18, 0x22);
    w16(b, OPT, 0x20b);
    w32(b, OPT + 4, 0x200);
    w32(b, OPT + 8, 0x800);
    w32(b, OPT + 16, 0x1000);
    w32(b, OPT + 20, 0x1000);
    w64(b, OPT + 24, BASE);
    w32(b, OPT + 32, 0x1000);
    w32(b, OPT + 36, 0x200);
    w16(b, OPT + 40, 6);
    w16(b, OPT + 48, 6);
    w32(b, OPT + 56, 0x6000);
    w32(b, OPT + 60, 0x400);
    w16(b, OPT + 68, 3);
    for offset in [72, 88] {
        w64(b, OPT + offset, 0x100000);
        w64(b, OPT + offset + 8, 0x1000);
    }
    w32(b, OPT + 108, 16);
    for (index, rva, size) in [
        (0, 0x4100, 0xd0),
        (1, 0x4000, 40),
        (3, 0x2000, 24),
        (9, 0x5000, 40),
        (12, 0x4060, 24),
    ] {
        w32(b, DIR + index * 8, rva);
        w32(b, DIR + index * 8 + 4, size);
    }
    for (i, (name, size, flags)) in [
        (".text", 0x300, 0x60000020),
        (".pdata", 24, 0x40000040),
        (".xdata", 0x200, 0x40000040),
        (".rdata", 0x200, 0xc0000040),
        (".tls", 0x200, 0xc0000040),
    ]
    .into_iter()
    .enumerate()
    {
        let at = SECTIONS + i * 40;
        put(b, at, name.as_bytes());
        w32(b, at + 8, size);
        w32(b, at + 12, (i as u32 + 1) * 0x1000);
        w32(b, at + 16, 0x200);
        w32(b, at + 20, 0x400 + i as u32 * 0x200);
        w32(b, at + 36, flags);
    }
    for offset in [0x400, 0x440, 0x480] {
        b[offset] = 0xc3;
    }
    function(b, PDATA, 0x1040, 0x3018);
    function(b, PDATA + 12, 0x1000, 0x3000);
    chain(b, 2);
    w32(b, IMPORT, 0x4040);
    w32(b, IMPORT + 12, 0x4080);
    w32(b, IMPORT + 16, 0x4060);
    for at in [IMPORT + 0x40, IMPORT + 0x60] {
        w64(b, at, 0x4090);
        w64(b, at + 8, (1 << 63) | 42);
    }
    put(b, IMPORT + 0x80, b"KERNEL32.dll\0");
    w16(b, IMPORT + 0x90, 7);
    put(b, IMPORT + 0x92, b"ExitProcess\0");
    for (i, v) in [0x4170, 5, 3, 1, 0x4140, 0x4150, 0x4160]
        .into_iter()
        .enumerate()
    {
        w32(b, EXPORT + 12 + i * 4, v);
    }
    w32(b, EXPORT + 0x40, 0x1000);
    w32(b, EXPORT + 0x44, 0x4190);
    w32(b, EXPORT + 0x48, 0x1040);
    w32(b, EXPORT + 0x50, 0x4180);
    w16(b, EXPORT + 0x60, 0);
    put(b, EXPORT + 0x70, b"sample.exe\0");
    put(b, EXPORT + 0x80, b"Run\0");
    put(b, EXPORT + 0x90, b"KERNEL32.Sleep\0");
    w64(b, TLS, BASE + 0x5080);
    w64(b, TLS + 8, BASE + 0x5088);
    w64(b, TLS + 16, BASE + 0x5070);
    w64(b, TLS + 24, BASE + 0x5040);
    w64(b, TLS + 0x40, BASE + 0x1040);
    image
}
