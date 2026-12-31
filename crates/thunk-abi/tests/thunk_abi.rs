use thunk_abi::*;

#[test]
fn mixed_win64_positional_vs_aapcs64_independent_counters() {
    use ThunkArgKind::*;
    let sig = ThunkSig {
        args: &[Int32, F64, Int32, F64, Int32, F64],
        ret: ThunkRetKind::F64,
    };
    let plan = plan_win64_to_aapcs64(&sig).unwrap();
    assert_eq!(plan.win64_shadow_bytes, 32);
    assert_eq!(plan.guest_stack_args_bytes, 16);
    assert_eq!(plan.native_stack_args_bytes, 0);
    assert_eq!(plan.ret_win64, Some(Win64Loc::Xmm(0)));
    assert_eq!(plan.ret_aapcs64, Some(Aapcs64Loc::V(0)));
    // Win64 positional: RCX, XMM1, R8, XMM3, [RSP+0x28], [RSP+0x30]
    // AAPCS64 independent: X0, V0, X1, V1, X2, V2
    let expected = [
        (Win64Loc::Gpr(1), Aapcs64Loc::X(0)),
        (Win64Loc::Xmm(1), Aapcs64Loc::V(0)),
        (Win64Loc::Gpr(8), Aapcs64Loc::X(1)),
        (Win64Loc::Xmm(3), Aapcs64Loc::V(1)),
        (Win64Loc::Stack(0x28), Aapcs64Loc::X(2)),
        (Win64Loc::Stack(0x30), Aapcs64Loc::V(2)),
    ];
    for (transfer, (w, a)) in plan.args.iter().zip(expected) {
        assert_eq!((transfer.win64, transfer.aapcs64), (w, a));
    }
    // Win64 callee-saved MUST include RSI (6), RDI (7), and XMM6..XMM15.
    assert!(plan.preserve_guest_gprs.contains(&6));
    assert!(plan.preserve_guest_gprs.contains(&7));
    assert_eq!(
        plan.preserve_guest_xmms,
        [6, 7, 8, 9, 10, 11, 12, 13, 14, 15]
    );
}

#[test]
fn all_standard_winapi_sigs_validate_and_roundtrip_va() {
    let reg = ThunkRegistry::standard_winapi();
    assert!(reg.len() >= 21);
    for entry in reg.entries() {
        let plan = plan_win64_to_aapcs64(&entry.sig).unwrap();
        validate_abi_plan(&plan).unwrap();
        let va = entry.synthetic_va().unwrap();
        assert_eq!(thunk_id_from_va(va), Some(entry.id));
        assert_eq!(reg.lookup_by_va(va), Some(entry));
    }
    assert_eq!(thunk_va(0), None);
    assert_eq!(thunk_id_from_va(0), None);
    assert_eq!(thunk_id_from_va(THUNK_VA_BASE), None);
    assert_eq!(thunk_id_from_va(THUNK_VA_BASE + 17), None);
}

#[test]
fn reverse_callback_plan_enforces_win64_alignment_and_shadow() {
    use ThunkArgKind::*;
    let sig = ThunkSig {
        args: &[Int64, Int64, Int64, Int64, Int64],
        ret: ThunkRetKind::Int64,
    };
    let plan = plan_reverse_callback(&sig).unwrap();
    assert_eq!(plan.expected_entry_rsp_mod16, 8);
    assert_eq!(plan.ret_addr_offset, 0);
    assert_eq!(plan.shadow_offset, 8);
    assert_eq!(plan.stack_arg_base, 0x28);
    assert_eq!((plan.guest_frame_bytes - 8) % 16, 0);
    assert_eq!(plan.args[4].win64, Win64Loc::Stack(0x28));
}

#[test]
fn split_iat_and_get_proc_address_routing() {
    let reg = ThunkRegistry::standard_winapi();
    let mut guest = GuestModule::new("helper.dll", 0x1_8000_0000);
    guest.add_export(Some("guest_exported_mul"), 1, 0x1230);

    let mut iat = SplitIat::new();
    iat.push_import(
        0x1_4000_0000,
        "KERNEL32.DLL",
        ImportSymbol::Name("WriteFile".into()),
        0x4060,
        &reg,
        &[guest.clone()],
    );
    iat.push_import(
        0x1_4000_0000,
        "KernelBase.dll",
        ImportSymbol::Name("GetLastError".into()),
        0x4068,
        &reg,
        &[guest.clone()],
    );
    iat.push_import(
        0x1_4000_0000,
        "HELPER.DLL",
        ImportSymbol::Name("guest_exported_mul".into()),
        0x4070,
        &reg,
        &[guest.clone()],
    );
    iat.push_import(
        0x1_4000_0000,
        "UNKNOWN.DLL",
        ImportSymbol::Name("MissingFn".into()),
        0x4078,
        &reg,
        &[guest.clone()],
    );

    assert_eq!(iat.native_count(), 2);
    assert_eq!(iat.guest_count(), 1);
    assert_eq!(iat.unresolved_count(), 1);

    let wf = iat.get_by_va(0x1_4000_4060).unwrap();
    assert_eq!(
        wf.kind,
        IatEntryKind::NativeThunk {
            thunk_id: thunk_ids::WRITE_FILE
        }
    );
    assert_eq!(wf.target_va, thunk_va(thunk_ids::WRITE_FILE).unwrap());

    let ge = iat.get_by_va(0x1_4000_4070).unwrap();
    assert_eq!(ge.kind, IatEntryKind::GuestExport);
    assert_eq!(ge.target_va, 0x1_8000_1230);

    let miss = iat.get_by_va(0x1_4000_4078).unwrap();
    assert_eq!(miss.kind, IatEntryKind::UnresolvedStub);
    assert_eq!(miss.target_va, 0);

    // GetProcAddress router tests
    let mut last_err = ERROR_SUCCESS;
    let r_native = resolve_proc_address(
        &reg,
        ModuleTarget::NativeSystemDll("KERNEL32.dll"),
        ProcQuery::ByName("WriteFile"),
        &mut last_err,
    );
    assert_eq!(
        r_native,
        ProcAddressResult::NativeThunk {
            thunk_id: thunk_ids::WRITE_FILE,
            target_va: thunk_va(thunk_ids::WRITE_FILE).unwrap()
        }
    );
    assert_eq!(last_err, ERROR_SUCCESS);

    let r_guest = resolve_proc_address(
        &reg,
        ModuleTarget::Guest(&guest),
        ProcQuery::ByName("guest_exported_mul"),
        &mut last_err,
    );
    assert_eq!(
        r_guest,
        ProcAddressResult::GuestExport {
            guest_va: 0x1_8000_1230
        }
    );
    assert_eq!(last_err, ERROR_SUCCESS);

    let r_missing = resolve_proc_address(
        &reg,
        ModuleTarget::NativeSystemDll("kernel32.dll"),
        ProcQuery::ByName("DefinitelyDoesNotExist"),
        &mut last_err,
    );
    assert_eq!(r_missing, ProcAddressResult::NotFound);
    assert_eq!(r_missing.target_va(), 0);
    assert_eq!(last_err, ERROR_PROC_NOT_FOUND);
}

#[test]
fn system_dll_matching_is_case_insensitive_ascii() {
    for name in [
        "kernel32.dll",
        "KERNEL32.DLL",
        "Kernel32",
        "kernelbase.dll",
        "MSVCRT.dll",
        "ucrtbase",
        "NtDll.DLL",
    ] {
        assert!(is_native_system_dll(name), "{name}");
        assert!(native_dll_pseudo_handle(name).is_some(), "{name}");
    }
    assert!(!is_native_system_dll("cli_probe.exe"));
    assert!(!is_native_system_dll("user_custom.dll"));
}
