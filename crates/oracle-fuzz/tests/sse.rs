use oracle_fuzz::{diff_guest_states, w1_3_cases::*, GuestState, TRACKED_FLAGS};
#[test]
fn oracle_sees_every_xmm_bit_and_mxcsr_field() {
    let base = GuestState::default();
    for bit in 0..2048 {
        let mut changed = base.clone();
        changed.xmm[bit / 128][(bit / 8) % 16] ^= 1 << (bit % 8);
        let diff = diff_guest_states(&base, &changed, TRACKED_FLAGS);
        assert_eq!(diff.mismatches.len(), 1);
        assert_eq!(
            diff.mismatches[0].field,
            format!("XMM[{}][{}]", bit / 128, (bit / 8) % 16)
        );
    }
    for bit in 0..16 {
        let mut changed = base.clone();
        changed.mxcsr ^= 1 << bit;
        assert_eq!(
            diff_guest_states(&base, &changed, TRACKED_FLAGS).mismatches[0].field,
            "MXCSR"
        );
    }
}
#[test]
fn retained_mre_and_seed() {
    let cases = edge_cases();
    for name in [
        "sqrt-neg-denorm",
        "denorm-div-zero",
        "mixed-sqrt",
        "mixed-div",
    ] {
        assert!(cases.iter().any(|c| c.name == name));
    }
    let random = random_cases(5000);
    assert_eq!(random[2554].seed, 0xe8d8eed87cc17eb8);
    assert_eq!(random, random_cases(5000));
}
