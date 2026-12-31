use guest_ir::{flags::*, *};

#[test]
fn reject_truncated_unsupported_and_invalid_edges() {
    for bytes in [
        &[0x48, 0xb8, 0x10][..],
        &[0x0f],
        &[0x48, 0x8d, 0x44],
        &[0xe9, 0, 0],
        &[0xc1, 0xe0],
    ] {
        assert!(matches!(decode(bytes), Err(DecodeError::Truncated { .. })));
    }
    for bytes in [
        &[0x48, 0x8d, 0xc0][..],
        &[0x0f, 0x05],
        &[0xf4],
        &[0x66, 0x01, 0xc8],
    ] {
        assert!(matches!(
            decode(bytes),
            Err(DecodeError::UnsupportedOpcode { offset: 0, .. })
        ));
    }
    for bytes in [
        &[0xeb, 0xff, 0xc3][..],
        &[0xeb, 0x80, 0xc3],
        &[0x0f, 0x84, 0xff, 0xff, 0xff, 0x7f, 0xc3],
    ] {
        assert!(matches!(
            lift(bytes, ALL),
            Err(DecodeError::InvalidTarget { .. })
        ));
    }
    assert!(matches!(
        lift(&[0x90], ALL),
        Err(DecodeError::MissingReturn)
    ));
}

#[test]
fn bounded_arbitrary_bytes() {
    let mut seed = 0x7400_1313_5f21u64;
    for n in 0..5000 {
        let bytes: Vec<u8> = (0..n % 64)
            .map(|_| {
                seed ^= seed << 13;
                seed ^= seed >> 7;
                seed ^= seed << 17;
                seed as u8
            })
            .collect();
        let _ = lift(&bytes, ALL);
    }
}

#[test]
fn ssa_join_and_liveness() {
    // sub; inc; jc skip; xor; adc; ret
    let graph = lift(
        &[
            0x29, 0xc8, 0xff, 0xc2, 0x72, 2, 0x31, 0xd2, 0x11, 0xc8, 0xc3,
        ],
        ALL,
    )
    .unwrap();
    assert_eq!(graph.blocks.len(), 3);
    let b = &graph.blocks[0];
    assert_eq!(b.successors, [2, 1]);
    assert_eq!(b.nodes[0].live_after, CF);
    assert_eq!(b.nodes[1].cf_before, CfStyle::Sub);
    assert_ne!(b.params[0], b.outgoing[0]);
    assert_eq!(graph.blocks[2].live_in, CF);
    assert_eq!(graph.blocks[2].nodes[0].cf_before, CfStyle::Dirty);
    assert_eq!(graph.undefined_mask, 0);
}

#[test]
fn masked_counts_and_undefined_flags() {
    for (n, mask) in [(0, 0), (1, AF), (31, AF | OF), (32, 0)] {
        assert_eq!(
            lift(&[0xc1, 0xe0, n, 0xc3], ALL).unwrap().undefined_mask,
            mask
        );
    }
    assert_eq!(
        lift(&[0x74, 2, 0x31, 0xc0, 0xc3], ALL)
            .unwrap()
            .undefined_mask,
        AF
    );
    assert_eq!(
        lift(&[0x48, 0xd3, 0xf8, 0xc3], ALL).unwrap().undefined_mask,
        AF | OF
    );
}
