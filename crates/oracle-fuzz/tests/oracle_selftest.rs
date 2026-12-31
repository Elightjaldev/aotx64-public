use oracle_fuzz::*;

#[test]
fn exact_arithmetic_vectors() {
    const MIN: u64 = 1 << 63;
    const MAX: u64 = MIN - 1;
    for (lhs, op, result, bits) in [
        (0, Op::Sub(1), u64::MAX, CF | PF | AF | SF),
        (0, Op::Sub(0), 0, PF | ZF),
        (0xf, Op::Add(1), 0x10, AF),
        (MIN, Op::Sub(1), MAX, PF | AF | OF),
        (MAX, Op::Add(1), MIN, PF | AF | SF | OF),
        (u64::MAX, Op::Add(1), 0, CF | PF | AF | ZF),
        (0x100, Op::Add(0), 0x100, PF),
        (0, Op::Cmp(1), 0, CF | PF | AF | SF),
        (MIN, Op::Cmp(MIN), MIN, PF | ZF),
    ] {
        let mut state = GuestState {
            eflags: TRACKED_FLAGS | 2,
            ..Default::default()
        };
        state.gpr[15] = lhs;
        step(&mut state, 15, op, 4).unwrap();
        assert_eq!(
            (state.gpr[15], state.eflags, state.rip),
            (result, bits | DF | 2, 4),
            "{lhs:#x} {op:?}"
        );
    }
}

#[test]
fn inc_dec_preserve_cf_and_update_overflow() {
    for carry in [0, CF] {
        for (lhs, op, expected) in [
            (u64::MAX, Op::Inc, PF | AF | ZF),
            (0, Op::Dec, PF | AF | SF),
            (i64::MAX as u64, Op::Inc, PF | AF | SF | OF),
            (i64::MIN as u64, Op::Dec, PF | AF | OF),
        ] {
            let mut s = GuestState {
                eflags: carry | DF,
                ..Default::default()
            };
            s.gpr[0] = lhs;
            step(&mut s, 0, op, 3).unwrap();
            assert_eq!(s.eflags, carry | DF | expected);
        }
    }
}

#[test]
fn logic_clears_carry_and_overflow() {
    for (op, result, flags) in [
        (Op::Xor(3), 0, PF | ZF),
        (Op::And(1), 1, 0),
        (Op::Or(1 << 63), (1 << 63) | 3, PF | SF),
    ] {
        let mut s = GuestState {
            eflags: TRACKED_FLAGS,
            ..Default::default()
        };
        s.gpr[1] = 3;
        step(&mut s, 1, op, 3).unwrap();
        assert_eq!((s.gpr[1], s.eflags), (result, DF | flags));
        assert_eq!(op.flag_mask(), TRACKED_FLAGS & !AF);
    }
}

#[test]
fn exact_bit_and_byte_names() {
    let expected = GuestState::default();
    for (bit, name) in [
        (CF, "CF"),
        (PF, "PF"),
        (AF, "AF"),
        (ZF, "ZF"),
        (SF, "SF"),
        (OF, "OF"),
        (DF, "DF"),
    ] {
        let actual = GuestState {
            eflags: bit,
            ..Default::default()
        };
        let diff = diff_guest_states(&expected, &actual, TRACKED_FLAGS);
        assert_eq!(
            diff.mismatches,
            [Mismatch {
                field: name.into(),
                expected: 0,
                actual: 1
            }]
        );
        assert!(diff_guest_states(&expected, &actual, TRACKED_FLAGS & !bit).is_empty());
    }
    let mut actual = expected.clone();
    actual.xmm[15][15] = 0xad;
    let diff = diff_guest_states(&expected, &actual, 0);
    assert_eq!(
        diff.mismatches,
        [Mismatch {
            field: "XMM[15][15]".into(),
            expected: 0,
            actual: 0xad
        }]
    );
}

#[test]
fn ordered_state_diff() {
    let expected = GuestState::default();
    let mut actual = GuestState {
        rip: 42,
        eflags: PF | DF,
        mxcsr: 0x1f80,
        ..Default::default()
    };
    actual.gpr[12] = 1;
    actual.xmm[0][7] = 5;
    actual.mem_digest[23] = 9;
    let diff = diff_guest_states(&expected, &actual, TRACKED_FLAGS);
    let fields: Vec<_> = diff.mismatches.iter().map(|m| m.field.as_str()).collect();
    assert_eq!(
        fields,
        [
            "RIP",
            "GPR[12]",
            "XMM[0][7]",
            "PF",
            "DF",
            "MXCSR",
            "mem_digest[23]"
        ]
    );
    assert!(diff_guest_states(&actual, &actual, TRACKED_FLAGS).is_empty());
    println!("oracle-diff: {:?}", diff.mismatches);
}

#[test]
fn mov_trace_and_invalid_operands() {
    let mut s = GuestState {
        rip: u64::MAX - 9,
        eflags: DF | CF | OF,
        ..Default::default()
    };
    let before = s.clone();
    assert_eq!(
        step(&mut s, 16, Op::Inc, 1),
        Err(StepError::InvalidRegister)
    );
    assert_eq!(step(&mut s, 0, Op::Inc, 16), Err(StepError::InvalidLength));
    assert_eq!(s, before);
    step(&mut s, 0, Op::MovImm64(u64::MAX), 10).unwrap();
    assert_eq!((s.rip, s.gpr[0], s.eflags), (0, u64::MAX, before.eflags));
    for op in [
        Op::Add(1),
        Op::Sub(1),
        Op::Cmp(1),
        Op::Xor(7),
        Op::And(63),
        Op::Or(1),
        Op::Inc,
        Op::Dec,
    ] {
        step(&mut s, 0, op, 3).unwrap();
        println!(
            "oracle-step: {op:?} rip={} rax={:#x} eflags={:#x}",
            s.rip, s.gpr[0], s.eflags
        );
    }
}
