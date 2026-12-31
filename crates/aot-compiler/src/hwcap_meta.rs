//! Opt-in Linux AArch64 AT_HWCAP / AT_HWCAP2 sidecar metadata and cache key (W7-1).
//! Bit positions verified against Android NDK 26.3.11579264 `<asm/hwcap.h>`.
use crate::{EmitOpts, TsoMode};
use pe_parser::sha256;

pub const HWCAP_FP: u64 = 1 << 0;
pub const HWCAP_ASIMD: u64 = 1 << 1;
pub const HWCAP_ATOMICS: u64 = 1 << 8;
pub const HWCAP_LRCPC: u64 = 1 << 15;
pub const HWCAP_ILRCPC: u64 = 1 << 26;
pub const HWCAP_FLAGM: u64 = 1 << 27;
pub const HWCAP2_FLAGM2: u64 = 1 << 7;
pub const TARGET_PAGE_SIZE: u32 = 16384;

pub fn required_hwcaps(opts: EmitOpts, uses_lse_atomics: bool) -> (u64, u64) {
    let mut hwcap = HWCAP_FP | HWCAP_ASIMD;
    let mut hwcap2 = 0u64;
    if opts.tso_mode == TsoMode::Lrcpc2 {
        hwcap |= HWCAP_LRCPC | HWCAP_ILRCPC;
    }
    if opts.use_flagm || opts.use_flagm2 {
        hwcap |= HWCAP_FLAGM;
    }
    if opts.use_flagm2 {
        hwcap2 |= HWCAP2_FLAGM2;
    }
    if uses_lse_atomics {
        hwcap |= HWCAP_ATOMICS;
    }
    (hwcap, hwcap2)
}

fn hex32(digest: [u8; 32]) -> String {
    let mut out = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

pub struct HwcapMetaInput<'a> {
    pub pe_sha256: [u8; 32],
    pub aot_sha256: [u8; 32],
    pub compiler_version: &'a str,
    pub opts: EmitOpts,
    pub pgo_sha256: Option<[u8; 32]>,
    pub pdata_stack_opt: bool,
    pub uses_lse_atomics: bool,
}

pub fn format_hwcap_meta(input: &HwcapMetaInput<'_>) -> String {
    let pe_hex = hex32(input.pe_sha256);
    let aot_hex = hex32(input.aot_sha256);
    let pgo_hex = input
        .pgo_sha256
        .map(hex32)
        .unwrap_or_else(|| "none".to_string());
    let tso_mode = input.opts.tso_mode.as_str();
    let fast_fp = u8::from(input.opts.fast_fp);
    let pdata_opt = u8::from(input.pdata_stack_opt);
    let (req_hwcap, req_hwcap2) = required_hwcaps(input.opts, input.uses_lse_atomics);
    let key_payload = format!(
        "AOTX_CACHE_KEY_V1\n\
         pe_sha256={pe_hex}\n\
         compiler_version={}\n\
         tso_mode={tso_mode}\n\
         fast_fp={fast_fp}\n\
         pgo_sha256={pgo_hex}\n\
         pdata_stack_opt={pdata_opt}\n\
         required_hwcap=0x{req_hwcap:016x}\n\
         required_hwcap2=0x{req_hwcap2:016x}\n\
         target_page_size={TARGET_PAGE_SIZE}\n",
        input.compiler_version
    );
    let cache_key_hex = hex32(sha256(key_payload.as_bytes()));
    format!(
        "AOTX_HWCAP_META_V1\n\
         cache_key_version=AOTX_CACHE_KEY_V1\n\
         cache_key_sha256={cache_key_hex}\n\
         pe_sha256={pe_hex}\n\
         aot_sha256={aot_hex}\n\
         compiler_version={}\n\
         tso_mode={tso_mode}\n\
         fast_fp={fast_fp}\n\
         pgo_sha256={pgo_hex}\n\
         pdata_stack_opt={pdata_opt}\n\
         required_hwcap=0x{req_hwcap:016x}\n\
         required_hwcap2=0x{req_hwcap2:016x}\n\
         target_page_size={TARGET_PAGE_SIZE}\n",
        input.compiler_version
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hwcap_bitmasks_match_linux_aarch64_abi() {
        assert_eq!(HWCAP_FP, 1 << 0);
        assert_eq!(HWCAP_ASIMD, 1 << 1);
        assert_eq!(HWCAP_ATOMICS, 1 << 8);
        assert_eq!(HWCAP_LRCPC, 1 << 15);
        assert_eq!(HWCAP_ILRCPC, 1 << 26);
        assert_eq!(HWCAP_FLAGM, 1 << 27);
        assert_eq!(HWCAP2_FLAGM2, 1 << 7);

        let base = required_hwcaps(EmitOpts::default(), false);
        assert_eq!(base, (HWCAP_FP | HWCAP_ASIMD, 0));

        let lrcpc = required_hwcaps(
            EmitOpts {
                tso_mode: TsoMode::Lrcpc2,
                ..Default::default()
            },
            false,
        );
        assert_eq!(
            lrcpc,
            (HWCAP_FP | HWCAP_ASIMD | HWCAP_LRCPC | HWCAP_ILRCPC, 0)
        );

        let full = required_hwcaps(
            EmitOpts {
                tso_mode: TsoMode::Lrcpc2,
                use_flagm: true,
                use_flagm2: true,
                ..Default::default()
            },
            true,
        );
        assert_eq!(
            full,
            (
                HWCAP_FP | HWCAP_ASIMD | HWCAP_ATOMICS | HWCAP_LRCPC | HWCAP_ILRCPC | HWCAP_FLAGM,
                HWCAP2_FLAGM2
            )
        );
    }

    #[test]
    fn hwcap_sidecar_format_and_cache_key_determinism() {
        let input = HwcapMetaInput {
            pe_sha256: [0x11; 32],
            aot_sha256: [0x22; 32],
            compiler_version: "0.1.0",
            opts: EmitOpts {
                tso_mode: TsoMode::Lrcpc2,
                fast_fp: true,
                use_flagm: true,
                ..Default::default()
            },
            pgo_sha256: None,
            pdata_stack_opt: false,
            uses_lse_atomics: false,
        };
        let a = format_hwcap_meta(&input);
        let b = format_hwcap_meta(&input);
        assert_eq!(a, b);
        assert!(!a.contains('\r'));
        assert!(a.ends_with('\n'));
        let lines: Vec<&str> = a.lines().collect();
        assert_eq!(lines.len(), 13);
        assert_eq!(lines[0], "AOTX_HWCAP_META_V1");
        assert_eq!(lines[1], "cache_key_version=AOTX_CACHE_KEY_V1");
        assert_eq!(lines[6], "tso_mode=lrcpc2");
        assert_eq!(lines[7], "fast_fp=1");
        assert_eq!(lines[8], "pgo_sha256=none");
        assert_eq!(lines[9], "pdata_stack_opt=0");
        assert_eq!(lines[10], "required_hwcap=0x000000000c008003");
        assert_eq!(lines[11], "required_hwcap2=0x0000000000000000");
        assert_eq!(lines[12], "target_page_size=16384");

        // Verify cache_key_sha256 changes when any key parameter changes.
        let mut changed = input;
        changed.opts.fast_fp = false;
        assert_ne!(
            lines[2],
            format_hwcap_meta(&changed).lines().nth(2).unwrap()
        );
    }
}
