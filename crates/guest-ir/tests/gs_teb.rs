use guest_ir::{
    decode::{file_instruction, FileOp},
    flags::ALL,
    *,
};

#[test]
fn decode_gs_teb_and_tls_forms() {
    // mov rax, qword ptr gs:[0x30] (TEB Self)
    let mov_self = [0x65, 0x48, 0x8b, 0x04, 0x25, 0x30, 0x00, 0x00, 0x00];
    let i = &decode(&mov_self).unwrap()[0];
    assert_eq!(i.len as usize, mov_self.len());
    assert_eq!(i.width, Width::W64);
    assert_eq!(
        i.op,
        Op::Extra(Extra {
            action: Action::Move,
            dst: Operand::Reg(0),
            src: Operand::Mem(Address {
                base: None,
                index: None,
                scale: 0,
                disp: 0x30,
                rip_relative: false,
                seg_gs: true,
            }),
            bits: 64,
        })
    );

    // mov edx, dword ptr gs:[0x68] (LastErrorValue, zero-ext 32-bit)
    let mov_err = [0x65, 0x8b, 0x14, 0x25, 0x68, 0x00, 0x00, 0x00];
    let i = &decode(&mov_err).unwrap()[0];
    assert_eq!(i.width, Width::W32);
    assert_eq!(
        i.op,
        Op::Extra(Extra {
            action: Action::Move,
            dst: Operand::Reg(2),
            src: Operand::Mem(Address {
                base: None,
                index: None,
                scale: 0,
                disp: 0x68,
                rip_relative: false,
                seg_gs: true,
            }),
            bits: 32,
        })
    );

    // mov qword ptr gs:[0x1480], rax (TLS slot 0 store, large disp32)
    let st_tls = [0x65, 0x48, 0x89, 0x04, 0x25, 0x80, 0x14, 0x00, 0x00];
    let i = &decode(&st_tls).unwrap()[0];
    assert_eq!(
        i.op,
        Op::Extra(Extra {
            action: Action::Move,
            dst: Operand::Mem(Address {
                base: None,
                index: None,
                scale: 0,
                disp: 0x1480,
                rip_relative: false,
                seg_gs: true,
            }),
            src: Operand::Reg(0),
            bits: 64,
        })
    );

    // mov rax, qword ptr gs:[rcx*8 + 0x1480] (indexed TLS slot load)
    let idx_tls = [0x65, 0x48, 0x8b, 0x04, 0xcd, 0x80, 0x14, 0x00, 0x00];
    let i = &decode(&idx_tls).unwrap()[0];
    assert_eq!(
        i.op,
        Op::Extra(Extra {
            action: Action::Move,
            dst: Operand::Reg(0),
            src: Operand::Mem(Address {
                base: None,
                index: Some(1),
                scale: 3,
                disp: 0x1480,
                rip_relative: false,
                seg_gs: true,
            }),
            bits: 64,
        })
    );

    // cmp dword ptr gs:[0x68], 127
    let cmp_err = [0x65, 0x83, 0x3c, 0x25, 0x68, 0x00, 0x00, 0x00, 0x7f];
    let i = &decode(&cmp_err).unwrap()[0];
    assert!(matches!(
        i.op,
        Op::Extra(Extra {
            action: Action::Alu(Alu::Cmp),
            dst: Operand::Mem(Address {
                disp: 0x68,
                seg_gs: true,
                ..
            }),
            src: Operand::Imm(127),
            bits: 32,
        })
    ));

    // test dword ptr gs:[0x68], eax
    let test_err = [0x65, 0x85, 0x04, 0x25, 0x68, 0x00, 0x00, 0x00];
    let i = &decode(&test_err).unwrap()[0];
    assert!(matches!(
        i.op,
        Op::Extra(Extra {
            action: Action::Alu(Alu::Test),
            dst: Operand::Mem(Address {
                disp: 0x68,
                seg_gs: true,
                ..
            }),
            src: Operand::Reg(0),
            bits: 32,
        })
    ));

    // file_instruction also accepts gs:
    let (fop, flen) = file_instruction(&mov_self).unwrap();
    assert_eq!(flen as usize, mov_self.len());
    assert!(matches!(fop, FileOp::Normal(_)));
}

#[test]
fn gs_traps_record_gs_base_null_before_memory_access() {
    let mut bytes = vec![0x65, 0x48, 0x8b, 0x04, 0x25, 0x30, 0x00, 0x00, 0x00];
    bytes.push(0xc3);
    let g = lift(&bytes, ALL).unwrap();
    let n = &g.blocks[0].nodes[0];
    assert!(n.may_trap);
    assert_eq!(
        n.trap_sites.iter().map(|t| t.kind).collect::<Vec<_>>(),
        vec![TrapKind::GsBaseNull, TrapKind::Load]
    );
}

#[test]
fn reject_gs_on_non_memory_and_lea() {
    // gs: mov rax, rbx (no memory operand)
    assert!(decode(&[0x65, 0x48, 0x89, 0xd8]).is_err());
    // gs: lea rax, [rbx+8]
    assert!(decode(&[0x65, 0x48, 0x8d, 0x43, 0x08]).is_err());
    // gs: ret
    assert!(decode(&[0x65, 0xc3]).is_err());
}

#[test]
fn byte_register_forms_for_compiled_c() {
    // test al, al; cmp al, 1; mov bl, al; mov al, 1; ret
    let seq = [0x84, 0xc0, 0x3c, 0x01, 0x88, 0xc3, 0xb0, 0x01, 0xc3];
    let insts = decode(&seq).unwrap();
    assert_eq!(insts.len(), 5);
    let g = lift(&seq, ALL).unwrap();
    assert_eq!(g.blocks[0].nodes.len(), 5);
}
