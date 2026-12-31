use guest_ir::{flags::*, *};

fn extra(bytes: &[u8]) -> Extra {
    let inst = decode(bytes).unwrap();
    assert_eq!(inst.len(), 1);
    assert_eq!(inst[0].len as usize, bytes.len());
    let Op::Extra(e) = inst[0].op else {
        panic!("expected memory form")
    };
    e
}

#[test]
fn displacement_and_sib_encodings() {
    for (bytes, base, index, scale, disp, rip_relative) in [
        (&[0x48, 0x8b, 3][..], Some(3), None, 0, 0, false),
        (&[0x49, 0x8b, 0x45, 0xf8], Some(13), None, 0, -8, false),
        (
            &[0x4f, 0x8b, 0x94, 0xe1, 0, 0xff, 255, 255],
            Some(9),
            Some(12),
            3,
            -256,
            false,
        ),
        (
            &[0x4a, 0x8b, 4, 0x65, 8, 0, 0, 0],
            None,
            Some(12),
            1,
            8,
            false,
        ),
        (
            &[0x48, 0x8b, 5, 0xf9, 255, 255, 255],
            None,
            None,
            0,
            -7,
            true,
        ),
    ] {
        assert_eq!(
            extra(bytes).src,
            Operand::Mem(Address {
                base,
                index,
                scale,
                disp,
                rip_relative,
                seg_gs: false,
            })
        );
    }
    let mov = extra(&[0x48, 0x89, 8]);
    assert_eq!(mov.action, Action::Move);
    assert!(matches!(mov.dst, Operand::Mem(_)));
    let inst = decode(&[0x48, 0xc7, 5, 0, 0, 0, 0, 0, 0, 0, 0]).unwrap()[0];
    assert_eq!(inst.next_rip(), GUEST_SNIPPET_BASE + 11);
}

#[test]
fn memory_fault_classification() {
    use TrapKind::*;
    for (code, kinds) in [
        (&[0x48, 1, 3][..], vec![Rmw]),
        (&[0x48, 3, 3], vec![Load]),
        (&[0x48, 0x89, 3], vec![Store]),
        (&[0x48, 0x8d, 5, 1, 0, 0, 0], vec![]),
        (&[0x8f, 3], vec![StackRead, Store]),
        (&[0xff, 0x33], vec![Load, StackWrite]),
        (&[0xff, 0x13], vec![CallTarget, StackWrite]),
        (&[0x48, 0xf7, 0x33], vec![Load, DivCheck]),
        (&[0x48, 0xf7, 0xfb], vec![DivCheck]),
        (&[0xc2, 8, 0], vec![StackRead]),
    ] {
        let graph = lift(&[code, &[0xc3]].concat(), ALL).unwrap();
        let node = &graph.blocks[0].nodes[0];
        assert_eq!(node.may_trap, !kinds.is_empty());
        assert_eq!(
            node.trap_sites.iter().map(|t| t.kind).collect::<Vec<_>>(),
            kinds
        );
        assert!(node
            .trap_sites
            .iter()
            .all(|t| t.guest_rip == GUEST_SNIPPET_BASE));
    }
}

#[test]
fn reject_short_memory_operands_and_mid_instruction_calls() {
    for bytes in [
        &[0xc7, 0x44, 0x24, 0xf0, 0][..],
        &[0x48, 0x8b, 4],
        &[0x48, 0x8b, 5, 0, 0],
        &[0x66, 0x89],
        &[0x0f, 0xaf, 0x84, 0x24],
        &[0x8f, 0x0b],
        &[0xff, 0x23],
        &[0x66, 0xf7, 0x33],
        &[0x67, 0x48, 0x8b, 3],
    ] {
        assert!(decode(bytes).is_err(), "{bytes:x?}");
    }
    assert_eq!(
        lift(&[0xe8, 0xfd, 255, 255, 255, 0xc3], ALL).unwrap_err(),
        DecodeError::InvalidTarget { offset: 0 }
    );
}

#[test]
fn distinct_extension_destinations() {
    for (prefix, dest_bits) in [(&[0x66][..], 16), (&[], 32), (&[0x48], 64)] {
        for (opcode, signed) in [(0xb6, false), (0xbe, true)] {
            let op = extra(&[prefix, &[15, opcode, 3]].concat());
            assert_eq!(op.bits, 8);
            assert_eq!(op.action, Action::Extend { signed, dest_bits });
        }
    }
}

#[test]
fn rex_w_does_not_change_byte_shift_mask() {
    // tests/mre/w1-2-61-false.txt
    let e = extra(&[0x48, 0xc0, 0x23, 32]);
    assert_eq!(e.action, Action::Shift(Shift::Shl, Some(0)));
}
