use guest_ir::{flags::ALL, ir::Slot, *};
fn one(bytes: &[u8]) -> Sse {
    let decoded = decode(bytes).unwrap();
    assert_eq!(decoded.len(), 1);
    let Op::Sse(e) = decoded[0].op else {
        panic!("expected SSE")
    };
    e
}
#[test]
fn forms_and_addressing() {
    let e = one(&[0xf2, 0x4f, 15, 0x58, 0x7c, 0xa1, 0xf7]);
    assert_eq!((e.reg, e.bits, e.scalar), (15, 64, true));
    assert_eq!(
        e.rm,
        Operand::Mem(Address {
            base: Some(9),
            index: Some(12),
            scale: 2,
            disp: -9,
            rip_relative: false,
            seg_gs: false,
        })
    );
    for (p, bits, scalar) in [
        (&[][..], 32, false),
        (&[0x66], 64, false),
        (&[0xf3], 32, true),
        (&[0xf2], 64, true),
    ] {
        for b in [0x58, 0x59, 0x5c, 0x5d, 0x5e, 0x5f, 0x51] {
            let e = one(&[p, &[0x45, 15, b, 0xc1]].concat());
            assert_eq!(
                (e.bits, e.scalar, e.reg, e.rm),
                (bits, scalar, 8, Operand::Reg(9))
            );
        }
        for k in 0..8 {
            assert_eq!(
                one(&[p, &[15, 0xc2, 0xc1, k]].concat()).kind,
                SseKind::Compare(k)
            );
        }
    }
    let e = one(&[0x66, 0x41, 15, 0x73, 0xf1, 64]);
    assert_eq!(e.reg, 9);
    assert_eq!(
        e.kind,
        SseKind::Shift {
            right: false,
            signed: false,
            count: 64
        }
    );
    let i = decode(&[0xf3, 0x4c, 15, 0x2a, 5, 0xf7, 255, 255, 255]).unwrap()[0];
    let Op::Sse(e) = i.op else { panic!() };
    assert_eq!(i.next_rip(), GUEST_SNIPPET_BASE + 9);
    assert_eq!(e.mem_bits(i.width), 64);
    assert!(matches!(
        e.rm,
        Operand::Mem(Address {
            rip_relative: true,
            disp: -9,
            ..
        })
    ));
}
#[test]
fn sse_negative_and_prefix_truncation() {
    for bytes in [
        &[0xf3, 15, 0x53, 0xc1][..],
        &[0xf3, 15, 0x52, 0xc1],
        &[15, 0x53, 0xc1],
        &[0xf2, 15, 0x28, 0xc1],
        &[0x66, 15, 0xd7, 3],
        &[15, 0x50, 3],
        &[15, 0xae, 0xd0],
        &[0x66, 15, 0x73, 0xe0, 1],
        &[0x66, 15, 0x72, 0x33, 1],
        &[0xc5, 0xf8, 0x58, 0xc1],
    ] {
        assert!(
            matches!(
                decode(bytes),
                Err(DecodeError::UnsupportedOpcode { offset: 0, .. })
            ),
            "{bytes:x?}"
        );
    }
    for code in [
        &[0xf2, 0x4e, 15, 0xc2, 0x84, 0x24, 0, 0, 0, 0, 1][..],
        &[0x66, 15, 0x73, 0xf1, 17],
        &[0xf3, 15, 0x10, 0x44, 0x24, 4],
    ] {
        for len in 1..code.len() {
            assert!(matches!(
                decode(&code[..len]),
                Err(DecodeError::Truncated { .. })
            ));
        }
    }
    let mut over = vec![0x66; 14];
    over.extend([15, 0x58, 0xc0]);
    assert!(decode(&over).is_err());
}
#[test]
fn xmm_mxcsr_and_flags_are_ssa_values() {
    let graph = lift(
        &[
            0xf2, 15, 0x58, 3, 0x66, 15, 0x2e, 0xc1, 15, 0xae, 0x1b, 0xc3,
        ],
        ALL,
    )
    .unwrap();
    let n = &graph.blocks[0].nodes;
    assert!(n[0].may_trap);
    assert_eq!(n[0].trap_sites[0].kind, TrapKind::Load);
    for slot in [Slot::Mxcsr, Slot::Xmm(0)] {
        let output = n[0].outputs.iter().find(|x| x.slot == slot).unwrap();
        assert!(n[1].inputs.contains(output));
    }
    assert!(!n[1].may_trap);
    assert!(n[1].outputs.iter().any(|v| v.slot == Slot::Flags));
    assert!(n[2].outputs.is_empty());
    assert_eq!(n[2].trap_sites[0].kind, TrapKind::Store);
}
#[test]
fn arbitrary_prefixes_are_checked_without_unwraps() {
    for source in [
        include_str!("../src/lib.rs"),
        include_str!("../src/decode.rs"),
        include_str!("../src/sse.rs"),
        include_str!("../src/flags.rs"),
        include_str!("../src/ir.rs"),
        include_str!("../src/memory.rs"),
    ] {
        assert!(!source.contains(".unwrap(") && !source.contains(".expect("));
    }
    let mut seed = 0x5e3213df80ad7721u64;
    for i in 0..5000 {
        let mut bytes = vec![[0x66, 0xf2, 0xf3, 0x48][i % 4], 15];
        for _ in 0..i % 18 {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            bytes.push(seed as u8);
        }
        bytes.push(0xc3);
        let _ = lift(&bytes, ALL);
    }
}
