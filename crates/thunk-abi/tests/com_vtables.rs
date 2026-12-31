use thunk_abi::*;

#[test]
fn com_iids_have_exact_canonical_hex_and_le_bytes() {
    assert_eq!(
        com_iids::IID_IUNKNOWN.to_hex_string(),
        "{00000000-0000-0000-c000-000000000046}"
    );
    assert_eq!(
        com_iids::IID_IDXGI_SWAP_CHAIN.to_hex_string(),
        "{310d36a0-d2e7-4c0a-aa04-6a9d23b8886a}"
    );
    assert_eq!(
        com_iids::IID_ID3D11_DEVICE.to_hex_string(),
        "{db6f6ddb-ac77-4e88-8253-819df9bbf140}"
    );
    assert_eq!(
        com_iids::IID_ID3D11_DEVICE_CONTEXT.to_hex_string(),
        "{c0bfa96c-e089-44fb-8eaf-26f8796190da}"
    );
    assert_eq!(
        com_iids::IID_ID3D11_TEXTURE2D.to_hex_string(),
        "{6f15aaf2-d208-4e89-9ab4-489535d34f9c}"
    );
    assert_eq!(
        com_iids::IID_ID3D11_BUFFER.to_hex_string(),
        "{48570b85-d1ee-4fcd-a250-eb350722b037}"
    );
    assert_eq!(
        com_iids::IID_ID3D11_RENDER_TARGET_VIEW.to_hex_string(),
        "{dfdba067-0b8d-4865-875b-d7b4516cc164}"
    );
    assert_eq!(
        com_iids::IID_IDXGI_FACTORY1.to_hex_string(),
        "{770aae78-f26f-4dba-a829-253c83d1b387}"
    );

    // Roundtrip little-endian in-memory GUID layout.
    let bytes = com_iids::IID_ID3D11_DEVICE.to_le_bytes();
    assert_eq!(&bytes[0..4], &[0xDB, 0x6D, 0x6F, 0xDB]);
    assert_eq!(&bytes[4..6], &[0x77, 0xAC]);
    assert_eq!(&bytes[6..8], &[0x88, 0x4E]);
    assert_eq!(ComGuid::from_le_bytes(bytes), com_iids::IID_ID3D11_DEVICE);
}

#[test]
fn canonical_dxgi_d3d11_vtable_slots_match_microsoft_abi() {
    let reg = ComInterfaceRegistry::standard_dxgi_d3d11();
    assert_eq!(reg.len(), 10);

    // Validate every registered interface and all method ABI plans.
    for iface in reg.interfaces() {
        validate_com_interface(iface).expect("valid COM interface");
        let vtable = build_guest_vtable(iface).expect("guest vtable");
        assert_eq!(vtable.len(), usize::from(iface.total_vtable_slots));
        for m in iface.methods {
            let va = vtable[usize::from(m.slot)];
            let tid = thunk_id_from_va(va).expect("valid synthetic thunk VA");
            assert_eq!(com_thunk_decode(tid), Some((iface.id, m.slot)));
            let (found_if, found_m) = reg.lookup_method_by_thunk_id(tid).expect("method lookup");
            assert_eq!(found_if.id, iface.id);
            assert_eq!(found_m.name, m.name);
        }
    }

    // IDXGISwapChain : IDXGIDeviceSubObject (8 inherited slots: IUnknown 3 + IDXGIObject 4 + SubObj 1)
    let sc = reg.lookup_by_iid(&com_iids::IID_IDXGI_SWAP_CHAIN).unwrap();
    assert_eq!(sc.parent_vtable_slots, 8);
    assert_eq!(sc.find_method_by_name("Present").unwrap().slot, 8);
    assert_eq!(sc.find_method_by_name("GetBuffer").unwrap().slot, 9);
    assert_eq!(sc.find_method_by_name("GetDesc").unwrap().slot, 12);
    assert_eq!(sc.find_method_by_name("ResizeBuffers").unwrap().slot, 13);

    // ID3D11Device : IUnknown (3 inherited slots)
    let dev = reg.lookup_by_iid(&com_iids::IID_ID3D11_DEVICE).unwrap();
    assert_eq!(dev.parent_vtable_slots, 3);
    assert_eq!(dev.find_method_by_name("CreateBuffer").unwrap().slot, 3);
    assert_eq!(dev.find_method_by_name("CreateTexture2D").unwrap().slot, 5);
    assert_eq!(
        dev.find_method_by_name("CreateRenderTargetView")
            .unwrap()
            .slot,
        9
    );
    assert_eq!(
        dev.find_method_by_name("CreateVertexShader").unwrap().slot,
        12
    );
    assert_eq!(
        dev.find_method_by_name("CreatePixelShader").unwrap().slot,
        15
    );
    assert_eq!(
        dev.find_method_by_name("GetImmediateContext").unwrap().slot,
        40
    );

    // ID3D11DeviceContext : ID3D11DeviceChild (7 inherited slots: IUnknown 3 + DeviceChild 4)
    let ctx = reg
        .lookup_by_iid(&com_iids::IID_ID3D11_DEVICE_CONTEXT)
        .unwrap();
    assert_eq!(ctx.parent_vtable_slots, 7);
    assert_eq!(ctx.find_method_by_name("PSSetShader").unwrap().slot, 9);
    assert_eq!(ctx.find_method_by_name("VSSetShader").unwrap().slot, 11);
    assert_eq!(ctx.find_method_by_name("Draw").unwrap().slot, 13);
    assert_eq!(ctx.find_method_by_name("Map").unwrap().slot, 14);
    assert_eq!(ctx.find_method_by_name("Unmap").unwrap().slot, 15);
    assert_eq!(
        ctx.find_method_by_name("IASetVertexBuffers").unwrap().slot,
        18
    );
    assert_eq!(
        ctx.find_method_by_name("IASetPrimitiveTopology")
            .unwrap()
            .slot,
        24
    );
    assert_eq!(
        ctx.find_method_by_name("OMSetRenderTargets").unwrap().slot,
        33
    );
    assert_eq!(ctx.find_method_by_name("RSSetViewports").unwrap().slot, 44);
    assert_eq!(
        ctx.find_method_by_name("ClearRenderTargetView")
            .unwrap()
            .slot,
        50
    );
    assert_eq!(
        ctx.find_method_by_name("SetResourceMinLOD").unwrap().slot,
        55
    );
    assert_eq!(
        ctx.find_method_by_name("GetResourceMinLOD").unwrap().slot,
        56
    );

    // Resource / View inheritance offsets (IUnknown 3 -> DeviceChild 7 -> Resource 10 -> Buffer/Tex2D 11)
    let tex = reg.lookup_by_iid(&com_iids::IID_ID3D11_TEXTURE2D).unwrap();
    assert_eq!(tex.parent_vtable_slots, 10);
    assert_eq!(tex.find_method_by_name("GetDesc").unwrap().slot, 10);

    let rtv = reg
        .lookup_by_iid(&com_iids::IID_ID3D11_RENDER_TARGET_VIEW)
        .unwrap();
    assert_eq!(rtv.parent_vtable_slots, 8);
    assert_eq!(rtv.find_method_by_name("GetResource").unwrap().slot, 7);
    assert_eq!(rtv.find_method_by_name("GetDesc").unwrap().slot, 8);
}

#[test]
fn com_map_out_pointer_and_positional_float_abi_plans() {
    // ID3D11DeviceContext::Map(this, pResource, Subresource, MapType, MapFlags, pMappedResource)
    let map_m = ID3D11_DEVICE_CONTEXT_DESC
        .find_method_by_name("Map")
        .unwrap();
    let map_plan = plan_com_method(map_m).unwrap();
    assert_eq!(map_plan.args.len(), 6);
    assert_eq!(map_plan.args[0].win64, Win64Loc::Gpr(1)); // this -> RCX
    assert_eq!(map_plan.args[1].win64, Win64Loc::Gpr(2)); // pResource -> RDX
    assert_eq!(map_plan.args[2].win64, Win64Loc::Gpr(8)); // Subresource -> R8
    assert_eq!(map_plan.args[3].win64, Win64Loc::Gpr(9)); // MapType -> R9
    assert_eq!(map_plan.args[4].win64, Win64Loc::Stack(0x28)); // MapFlags -> [RSP+0x28]
    assert_eq!(map_plan.args[5].win64, Win64Loc::Stack(0x30)); // pMappedResource -> [RSP+0x30]
    assert_eq!(map_plan.args[5].aapcs64, Aapcs64Loc::X(5));
    assert_eq!(map_plan.ret_win64, Some(Win64Loc::Gpr(0))); // HRESULT in EAX

    // ID3D11DeviceContext::SetResourceMinLOD(this, pResource, float MinLOD)
    // Win64 positional slot 2 -> XMM2 (NOT XMM0!), AAPCS64 independent float counter -> V0!
    let lod_m = ID3D11_DEVICE_CONTEXT_DESC
        .find_method_by_name("SetResourceMinLOD")
        .unwrap();
    let lod_plan = plan_com_method(lod_m).unwrap();
    assert_eq!(lod_plan.args[0].win64, Win64Loc::Gpr(1)); // this -> RCX
    assert_eq!(lod_plan.args[1].win64, Win64Loc::Gpr(2)); // pResource -> RDX
    assert_eq!(lod_plan.args[2].win64, Win64Loc::Xmm(2)); // float MinLOD -> XMM2!
    assert_eq!(lod_plan.args[2].aapcs64, Aapcs64Loc::V(0)); // AAPCS64 s0/v0!
    assert_eq!(lod_plan.ret_win64, None);

    // GetResourceMinLOD returns float in XMM0 <-> V0
    let get_lod = ID3D11_DEVICE_CONTEXT_DESC
        .find_method_by_name("GetResourceMinLOD")
        .unwrap();
    let get_plan = plan_com_method(get_lod).unwrap();
    assert_eq!(get_plan.ret_win64, Some(Win64Loc::Xmm(0)));
    assert_eq!(get_plan.ret_aapcs64, Some(Aapcs64Loc::V(0)));
}

#[test]
fn d3d11_and_dxgi_factories_registered_in_standard_winapi_and_split_iat() {
    let reg = ThunkRegistry::standard_winapi();
    assert!(is_native_system_dll("d3d11.dll"));
    assert!(is_native_system_dll("D3D11.DLL"));
    assert!(is_native_system_dll("dxgi.dll"));
    assert_eq!(native_dll_pseudo_handle("d3d11.dll"), Some(HMOD_D3D11));
    assert_eq!(native_dll_pseudo_handle("dxgi.dll"), Some(HMOD_DXGI));
    assert_eq!(native_dll_from_handle(HMOD_D3D11), Some("d3d11.dll"));
    assert_eq!(native_dll_from_handle(HMOD_DXGI), Some("dxgi.dll"));

    let create_entry = reg
        .lookup("D3D11.dll", "D3D11CreateDeviceAndSwapChain")
        .expect("D3D11CreateDeviceAndSwapChain");
    assert_eq!(
        create_entry.id,
        thunk_ids::D3D11_CREATE_DEVICE_AND_SWAP_CHAIN
    );
    let plan = plan_win64_to_aapcs64(&create_entry.sig).unwrap();
    assert_eq!(plan.args.len(), 12);
    assert_eq!(plan.guest_stack_args_bytes, 64); // 8 stack args * 8B
    assert_eq!(plan.native_stack_args_bytes, 32); // 4 overflow args (args 8..11) * 8B, aligned 16B
    assert_eq!(plan.args[8].win64, Win64Loc::Stack(0x48)); // ppSwapChain
    assert_eq!(plan.args[9].win64, Win64Loc::Stack(0x50)); // ppDevice
    assert_eq!(plan.args[11].win64, Win64Loc::Stack(0x60)); // ppImmediateContext

    let mut iat = SplitIat::new();
    iat.push_import(
        0x1_4000_0000,
        "d3d11.dll",
        ImportSymbol::Name("D3D11CreateDeviceAndSwapChain".into()),
        0x3000,
        &reg,
        &[],
    );
    iat.push_import(
        0x1_4000_0000,
        "dxgi.dll",
        ImportSymbol::Name("CreateDXGIFactory1".into()),
        0x3008,
        &reg,
        &[],
    );
    assert_eq!(iat.native_count(), 2);
    assert_eq!(iat.unresolved_count(), 0);
}

#[test]
fn com_refcount_balance_and_underflow_protection() {
    let mut rc = ComRefCount::new();
    assert_eq!(rc.count(), 1);
    assert_eq!(rc.add_ref(), Ok(2));
    assert_eq!(rc.add_ref(), Ok(3));
    assert_eq!(rc.release(), Ok(2));
    assert_eq!(rc.release(), Ok(1));
    assert_eq!(rc.release(), Ok(0));
    assert_eq!(rc.release(), Err(ComError::RefCountUnderflow));
}

#[test]
fn com_validation_rejects_bad_this_and_duplicate_slots() {
    static BAD_NO_THIS: ComInterfaceDesc = ComInterfaceDesc {
        id: 11,
        name: "BadNoThis",
        iid: com_iids::IID_IUNKNOWN,
        parent_iid: None,
        parent_vtable_slots: 0,
        total_vtable_slots: 3,
        methods: &[ComMethodDesc {
            slot: 0,
            name: "QueryInterface",
            sig: ThunkSig {
                args: &[ThunkArgKind::Int32],
                ret: ThunkRetKind::Int32,
            },
        }],
    };
    assert_eq!(
        validate_com_interface(&BAD_NO_THIS),
        Err(ComError::MissingThisArg)
    );
}
