package dev.aotx64.launcher;

import java.io.File;
import java.io.IOException;
import java.math.BigInteger;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/** Standalone pure-JVM tests for W16-HODLL-PRO launcher changes. */
public final class W16JvmTest {
    static { System.setProperty("aotx.jvm.test", "1"); }
    private static int sChecks = 0;

    private static void check(boolean cond, String msg) {
        sChecks++;
        if (!cond) throw new AssertionError("FAIL W16: " + msg);
    }

    public static void main(String[] args) throws Exception {
        run();
    }

    static void run() throws Exception {
        testAutoProfileLookup();
        testFirstDiscoveryApplyOnceAndIsolation();
        testCpuEngineSanitizationAndPersistence();
        testCpuPackVerification();
        testParseCpuEnginesJson();
        testDcacheExecSettingsAndOverrides();
        testSafeOneWayCpuPackImport();
        testRealStagingPackIfPresent();
        System.out.println("PASS W16JvmTest (" + sChecks + " checks, 0 failures)");
    }

    private static void testAutoProfileLookup() {
        ExeAutoProfiles.Profile tld1 = ExeAutoProfiles.lookup("tld.exe");
        ExeAutoProfiles.Profile tld2 = ExeAutoProfiles.lookup("C:\\Games\\TheLongDark\\TLD.EXE");
        ExeAutoProfiles.Profile tld3 = ExeAutoProfiles.lookup("/storage/emulated/0/games/TheLongDark/tld_dx11.exe");
        check(tld1 != null && "tld".equals(tld1.id) && "Unity".equals(tld1.engineHint), "tld lookup");
        check(tld2 == tld1 && tld3 == tld1, "tld case-insensitive & path separators");
        check(tld1.jitMode == 0 && tld1.numCompilerThreads > 0 && tld1.maxFrameLatency > 0
                && tld1.wineEsync && "aotx64".equals(tld1.cpuEngine), "tld recommendations");
        check(tld1.dxvkConfSnippet().contains("dxvk.numCompilerThreads")
                && tld1.dxvkConfSnippet().contains("dxgi.maxFrameLatency"), "tld dxvk.conf snippet");

        ExeAutoProfiles.Profile lush1 = ExeAutoProfiles.lookup("LushfoilSim-Win64-Shipping.exe");
        ExeAutoProfiles.Profile lush2 = ExeAutoProfiles.lookup("/games/Lushfoil/lushfoil_demo.exe");
        check(lush1 != null && "lushfoil".equals(lush1.id) && "UE5".equals(lush1.engineHint), "lushfoil lookup");
        check(lush2 == lush1, "lushfoil wildcard");

        ExeAutoProfiles.Profile ue5 = ExeAutoProfiles.lookup("/games/Demo/MyGame-Win64-Shipping.exe");
        check(ue5 != null && "ue5_shipping".equals(ue5.id) && "UE5".equals(ue5.engineHint), "ue5 shipping hint");

        ExeAutoProfiles.Profile mafia1 = ExeAutoProfiles.lookup("mafia2.exe");
        ExeAutoProfiles.Profile mafia2 = ExeAutoProfiles.lookup("/games/Mafia/MAFIA_CLASSIC.EXE");
        check(mafia1 != null && "mafia2".equals(mafia1.id) && "DX9".equals(mafia1.engineHint), "mafia2 lookup");
        check(mafia2 == mafia1 && "aotx64".equals(mafia1.cpuEngine), "mafia wildcard");

        check(ExeAutoProfiles.lookup("unknown_game.exe") == null, "unknown exe");
        check(ExeAutoProfiles.lookup("") == null && ExeAutoProfiles.lookup(null) == null, "empty/null exe");
        check(ExeAutoProfiles.lookup("tld.txt") == null, "non-exe rejected");
    }

    private static void testFirstDiscoveryApplyOnceAndIsolation() {
        Map<String, Object> prefs = new HashMap<>();
        String tldExe = "/games/TheLongDark/tld.exe";
        String mafiaExe = "/games/Mafia2/mafia2.exe";
        String otherExe = "/games/Other/random.exe";

        PlaySettings tldFirst = PlaySettings.loadWithAutoProfile(prefs, tldExe);
        check(tldFirst.autoProfileApplied && "tld".equals(tldFirst.autoProfileId), "tld auto applied");
        check(tldFirst.values[PlaySettings.SIZE] == 1 && tldFirst.values[PlaySettings.SCALE] == 1
                && tldFirst.values[PlaySettings.JIT] == 0, "tld presets applied");
        check(tldFirst.dxvkCompilerThreads == 3 && tldFirst.dxvkMaxFrameLatency == 1
                && tldFirst.wineEsync && "aotx64".equals(tldFirst.effectiveCpuEngine()), "tld dxvk/esync/cpu");

        GameLibraryStore.GameProfile gp = new GameLibraryStore.GameProfile();
        gp.id = "tld";
        tldFirst.apply(gp);
        check(gp.args.contains("960") && gp.envKv.contains("DXVK_CONFIG=dxvk.numCompilerThreads = 3; dxgi.maxFrameLatency = 1"),
                "tld apply profile env/args: " + gp.envKv);

        // Simulate manual user edits and reload.
        String tldPfx = PlaySettings.exePrefix(tldExe);
        prefs.put(tldPfx + PlaySettings.KEYS[PlaySettings.SIZE], 0);
        prefs.put(tldPfx + PlaySettings.KEYS[PlaySettings.JIT], 1);
        prefs.put(tldPfx + PlaySettings.KEY_CPU_ENGINE, "box64ec.dll");
        prefs.put(tldPfx + PlaySettings.KEY_DXVK_THREADS, 2);
        PlaySettings tldReload = PlaySettings.loadWithAutoProfile(prefs, tldExe);
        check(tldReload.values[PlaySettings.SIZE] == 0 && tldReload.values[PlaySettings.JIT] == 1
                && "box64ec.dll".equals(tldReload.effectiveCpuEngine()) && tldReload.dxvkCompilerThreads == 2,
                "manual edits survive reload");

        // Pre-W16 existing manual edits (no autoProfileApplied flag) must not be overwritten.
        String preW16Exe = "/games/OldInstall/tld.exe";
        prefs.put(PlaySettings.exePrefix(preW16Exe) + PlaySettings.KEYS[PlaySettings.SIZE], 2);
        PlaySettings preW16 = PlaySettings.loadWithAutoProfile(prefs, preW16Exe);
        check(preW16.values[PlaySettings.SIZE] == 2 && preW16.autoProfileApplied
                && preW16.autoProfileId.isEmpty(), "pre-W16 manual prefs preserved");

        // Different EXEs are completely isolated.
        PlaySettings mafia = PlaySettings.loadWithAutoProfile(prefs, mafiaExe);
        check("mafia2".equals(mafia.autoProfileId) && "aotx64".equals(mafia.effectiveCpuEngine())
                && mafia.values[PlaySettings.JIT] == 0 && mafia.values[PlaySettings.SCALE] == 0,
                "mafia profile isolated from tld");
        PlaySettings other = PlaySettings.loadWithAutoProfile(prefs, otherExe);
        check(other.autoProfileApplied && other.autoProfileId.isEmpty()
                && "aotx64".equals(other.effectiveCpuEngine()) && other.dxvkConfigValue().isEmpty(),
                "unknown exe untouched & isolated");
    }

    private static void testCpuEngineSanitizationAndPersistence() {
        String[] valid = { "aotx64", "libarm64ecfex.dll", "libwow64fex.dll", "box64ec.dll", "wowbox64.dll", "BOX64EC.DLL" };
        for (String v : valid) {
            check(PlaySettings.isValidCpuEngine(v), "valid engine: " + v);
            check(v.toLowerCase(Locale.ROOT).equals(PlaySettings.sanitizeCpuEngine(v)), "canonical engine: " + v);
        }
        String[] invalid = {
            null, "", "   ", "../box64ec.dll", "sub/box64ec.dll", "a\\box64ec.dll",
            "box64ec.dll\0", "ntdll.dll", "kernel32.dll", "aotx64ec.dll", "wow64cpu.dll", "fexcore"
        };
        for (String bad : invalid) {
            check(!PlaySettings.isValidCpuEngine(bad), "invalid rejected: " + bad);
            check("aotx64".equals(PlaySettings.sanitizeCpuEngine(bad)), "fallback to aotx64: " + bad);
        }

        Map<String, Object> prefs = new HashMap<>();
        prefs.put("exe:/g1/cpu_engine", "libarm64ecfex.dll");
        prefs.put("exe:/g2/cpu_engine", "../../evil.dll");
        prefs.put("exe:/g3/cpu_engine", "ntdll.dll");
        PlaySettings p1 = new PlaySettings(prefs, "/g1");
        PlaySettings p2 = new PlaySettings(prefs, "/g2");
        PlaySettings p3 = new PlaySettings(prefs, "/g3");
        check("libarm64ecfex.dll".equals(p1.effectiveCpuEngine()), "valid persisted cpuEngine");
        check("aotx64".equals(p2.effectiveCpuEngine()), "traversal falls back to aotx64");
        check("aotx64".equals(p3.effectiveCpuEngine()), "stock dll falls back to aotx64");
    }

    private static void testCpuPackVerification() throws Exception {
        Path tmp = Files.createTempDirectory("aotx_w16_cpu_");
        try {
            Path cpuDir = Files.createDirectory(tmp.resolve("cpu"));
            // Missing enabled.sha256 -> built-in only
            check(LauncherBridge.listVerifiedCpuEngines(cpuDir.toFile()).size() == 1, "missing manifest -> aotx64 only");

            byte[] arm64Dll = buildPe(0xAA64, 0x020B, false);
            byte[] arm64ecNative = buildPe(0xA641, 0x020B, false);
            byte[] arm64ecChpe = buildPe(0x8664, 0x020B, true);
            byte[] plainAmd64 = buildPe(0x8664, 0x020B, false);
            byte[] plainX86 = buildPe(0x014C, 0x010B, false);

            Files.write(cpuDir.resolve("wowbox64.dll"), arm64Dll);
            Files.write(cpuDir.resolve("libarm64ecfex.dll"), arm64ecNative);
            Files.write(cpuDir.resolve("box64ec.dll"), arm64ecChpe);
            Files.write(cpuDir.resolve("libwow64fex.dll"), plainAmd64); // invalid: plain AMD64 without CHPE
            Files.write(cpuDir.resolve("ntdll.dll"), arm64Dll);         // invalid: disallowed stock DLL

            Path outside = Files.write(tmp.resolve("outside.dll"), arm64Dll);
            Files.createSymbolicLink(cpuDir.resolve("wow64.dll"), outside);

            StringBuilder manifest = new StringBuilder();
            manifest.append(sha256(arm64Dll)).append("  wowbox64.dll\n");
            manifest.append(sha256(arm64ecNative)).append("  libarm64ecfex.dll\n");
            manifest.append(sha256(arm64ecChpe)).append("  box64ec.dll\n");
            manifest.append(sha256(plainAmd64)).append("  libwow64fex.dll\n");
            manifest.append(sha256(arm64Dll)).append("  ntdll.dll\n");
            manifest.append(sha256(plainX86)).append("  ../escape.dll\n");
            Files.write(cpuDir.resolve("enabled.sha256"), manifest.toString().getBytes(StandardCharsets.UTF_8));

            List<LauncherBridge.CpuEngineEntry> entries = LauncherBridge.listVerifiedCpuEngines(cpuDir.toFile());
            check(entries.size() == 4, "expected aotx64 + 3 verified DLLs, got " + entries.size());
            check("aotx64".equals(entries.get(0).id) && entries.get(0).label.contains("Встроенный"), "default first");
            check(containsId(entries, "wowbox64.dll"), "ARM64 wowbox64 accepted");
            check(containsId(entries, "libarm64ecfex.dll"), "ARM64EC 0xA641 accepted");
            check(containsId(entries, "box64ec.dll"), "ARM64EC CHPE 0x8664 accepted");
            check(!containsId(entries, "libwow64fex.dll"), "plain AMD64 rejected");
            check(!containsId(entries, "ntdll.dll"), "stock ntdll rejected");

            // Tamper box64ec.dll -> must be rejected now
            byte[] tampered = arm64ecChpe.clone();
            tampered[tampered.length - 1] ^= 0x55;
            Files.write(cpuDir.resolve("box64ec.dll"), tampered);
            entries = LauncherBridge.listVerifiedCpuEngines(cpuDir.toFile());
            check(!containsId(entries, "box64ec.dll") && entries.size() == 3, "tampered dll rejected");

            // Remove wowbox64.dll from enabled.sha256 -> must be rejected
            String reduced = sha256(arm64ecNative) + "  libarm64ecfex.dll\n";
            Files.write(cpuDir.resolve("enabled.sha256"), reduced.getBytes(StandardCharsets.UTF_8));
            entries = LauncherBridge.listVerifiedCpuEngines(cpuDir.toFile());
            check(entries.size() == 2 && containsId(entries, "libarm64ecfex.dll"), "unlisted dll rejected");
        } finally {
            deleteTree(tmp.toFile());
        }
    }

    private static void testParseCpuEnginesJson() {
        String json = "["
                + "{\"id\":\"aotx64\",\"label\":\"aotx64 (Встроенный)\",\"verified\":true},"
                + "{\"id\":\"box64ec.dll\",\"label\":\"Box64 EC\",\"verified\":true},"
                + "{\"id\":\"wowbox64.dll\",\"label\":\"Unverified\",\"verified\":false},"
                + "{\"id\":\"../evil.dll\",\"label\":\"Evil\",\"verified\":true},"
                + "{\"id\":\"ntdll.dll\",\"label\":\"Stock\",\"verified\":true}"
                + "]";
        List<LauncherBridge.CpuEngineEntry> parsed = LauncherBridge.parseCpuEnginesJson(json);
        check(parsed.size() == 2 && "aotx64".equals(parsed.get(0).id)
                && "box64ec.dll".equals(parsed.get(1).id), "parseCpuEnginesJson filtering");
        check(LauncherBridge.parseCpuEnginesJson("not-json").size() == 1, "malformed json -> aotx64 fallback");
    }

    private static void testDcacheExecSettingsAndOverrides() {
        Map<String, Object> prefs = new HashMap<>();
        PlaySettings fastDefault = new PlaySettings(prefs, "/games/TheLongDark/tld.exe");
        check(fastDefault.isGameFast() && fastDefault.dcacheExec && fastDefault.effectiveDcacheExec(),
                "Game Fast defaults dcacheExec=true");

        prefs.put("exe:/games/TheLongDark/tld.exe/dcacheExec", Boolean.FALSE);
        PlaySettings fastOff = new PlaySettings(prefs, "/games/TheLongDark/tld.exe");
        check(fastOff.isGameFast() && !fastOff.dcacheExec && !fastOff.effectiveDcacheExec(),
                "per-exe dcacheExec=false disables dcache in Game Fast");

        // Isolated per EXE
        PlaySettings other = new PlaySettings(prefs, "/games/Lushfoil/lushfoil.exe");
        check(other.isGameFast() && other.effectiveDcacheExec(), "other exe remains dcacheExec=true");

        // Strict mode MUST force effectiveDcacheExec() == false even if dcacheExec=true
        prefs.put("exe:/games/StrictGame/game.exe/jit", 1);
        prefs.put("exe:/games/StrictGame/game.exe/dcacheExec", Boolean.TRUE);
        PlaySettings strict = new PlaySettings(prefs, "/games/StrictGame/game.exe");
        check(!strict.isGameFast() && strict.dcacheExec && !strict.effectiveDcacheExec(),
                "Strict mode strictly disables effectiveDcacheExec");

        // Intent launch overrides (am start contract)
        PlaySettings ov = new PlaySettings(new HashMap<>(), "/games/TheLongDark/tld.exe");
        ov.applyLaunchOverrides(1, 0, 1, Boolean.TRUE, "box64ec.dll", LauncherBridge.HUD_STRIP);
        check(ov.width() == 960 && ov.height() == 540 && ov.values[PlaySettings.SCALE] == 0, "size/scale override");
        check(!ov.isGameFast() && !ov.effectiveDcacheExec(), "Strict override forces effectiveDcacheExec=false");
        check("box64ec.dll".equals(ov.effectiveCpuEngine()), "valid cpu_engine override");
        check(ov.hud() == LauncherBridge.HUD_STRIP, "HUD_STRIP override");

        ov.applyLaunchOverrides(null, null, 0, Boolean.FALSE, "../evil.dll", LauncherBridge.HUD_ENGINEER);
        check(ov.isGameFast() && !ov.effectiveDcacheExec(), "Game Fast + dcache=false override");
        check("aotx64".equals(ov.effectiveCpuEngine()), "traversal cpu_engine sanitized to aotx64");
        check(ov.hud() == LauncherBridge.HUD_ENGINEER, "HUD_ENGINEER override");

        ov.applyLaunchOverrides(null, null, 0, Boolean.TRUE, null, LauncherBridge.HUD_OFF);
        check(ov.effectiveDcacheExec() && ov.hud() == LauncherBridge.HUD_OFF, "Game Fast + dcache=true + HUD_OFF");
    }

    private static void testSafeOneWayCpuPackImport() throws Exception {
        Path tmp = Files.createTempDirectory("aotx_w16_import_");
        try {
            File extCpu = tmp.resolve("ext/cpu").toFile();
            File privParent = tmp.resolve("private/compat_packs").toFile();
            File privCpu = new File(privParent, "cpu");

            // 1. Absent external directory -> STATUS_ABSENT, private dir untouched
            LauncherBridge.CpuPackImportResult rAbsent = LauncherBridge.importCpuPackDir(extCpu, privCpu);
            check(rAbsent.status == LauncherBridge.CpuPackImportResult.STATUS_ABSENT, "absent dir -> ABSENT");
            check(!privCpu.exists(), "absent dir does not create private dir");

            // 2. Existing external directory without enabled.sha256 -> STATUS_REJECTED
            check(extCpu.mkdirs(), "mkdir ext/cpu");
            LauncherBridge.CpuPackImportResult rNoMan = LauncherBridge.importCpuPackDir(extCpu, privCpu);
            check(rNoMan.status == LauncherBridge.CpuPackImportResult.STATUS_REJECTED
                    && "manifest_missing".equals(rNoMan.reason), "missing manifest rejected: " + rNoMan.reason);

            // 3. Valid import (box64ec.dll CHPE + wowbox64.dll ARM64)
            byte[] box64V1 = buildPe(0x8664, 0x020B, true);
            byte[] wow64V1 = buildPe(0xAA64, 0x020B, false);
            Files.write(extCpu.toPath().resolve("box64ec.dll"), box64V1);
            Files.write(extCpu.toPath().resolve("wowbox64.dll"), wow64V1);
            String manV1 = sha256(box64V1) + "  box64ec.dll\n" + sha256(wow64V1) + "  wowbox64.dll\n";
            Files.write(extCpu.toPath().resolve("enabled.sha256"), manV1.getBytes(StandardCharsets.UTF_8));

            LauncherBridge.CpuPackImportResult rOk = LauncherBridge.importCpuPackDir(extCpu, privCpu);
            check(rOk.status == LauncherBridge.CpuPackImportResult.STATUS_IMPORTED && rOk.dllCount == 2,
                    "valid import succeeded: " + rOk.statusName() + "/" + rOk.reason);
            List<LauncherBridge.CpuEngineEntry> verified = LauncherBridge.listVerifiedCpuEngines(privCpu);
            check(verified.size() == 3 && containsId(verified, "box64ec.dll") && containsId(verified, "wowbox64.dll"),
                    "private cpu pack verified after import");
            File[] leftover = privParent.listFiles((d, n) -> n.startsWith(".cpu_stage_") || n.startsWith(".cpu_backup_"));
            check(leftover == null || leftover.length == 0, "no leftover staging/backup dirs");

            // 4. Idempotent re-import -> STATUS_UP_TO_DATE
            LauncherBridge.CpuPackImportResult rIdem = LauncherBridge.importCpuPackDir(extCpu, privCpu);
            check(rIdem.status == LauncherBridge.CpuPackImportResult.STATUS_UP_TO_DATE && rIdem.dllCount == 2,
                    "idempotent import -> UP_TO_DATE: " + rIdem.statusName() + "/" + rIdem.reason);

            // 5. Bad SHA-256 rejection -> REJECTED AND private pack preserved untouched!
            byte[] badBytes = box64V1.clone();
            badBytes[badBytes.length - 1] ^= 0x7F;
            Files.write(extCpu.toPath().resolve("box64ec.dll"), badBytes);
            LauncherBridge.CpuPackImportResult rBadSha = LauncherBridge.importCpuPackDir(extCpu, privCpu);
            check(rBadSha.status == LauncherBridge.CpuPackImportResult.STATUS_REJECTED
                    && rBadSha.reason.startsWith("sha256_mismatch"), "bad sha256 rejected: " + rBadSha.reason);
            // Verify private copy was NOT corrupted
            List<LauncherBridge.CpuEngineEntry> stillOk = LauncherBridge.listVerifiedCpuEngines(privCpu);
            check(stillOk.size() == 3 && containsId(stillOk, "box64ec.dll") && containsId(stillOk, "wowbox64.dll"),
                    "existing private pack preserved after bad sha256 rejection");

            // 6. Path traversal rejection (.., subdir, absolute path, backslash)
            Files.write(extCpu.toPath().resolve("box64ec.dll"), box64V1);
            String[] badManifests = {
                sha256(box64V1) + "  ../box64ec.dll\n",
                sha256(box64V1) + "  sub/box64ec.dll\n",
                sha256(box64V1) + "  /tmp/box64ec.dll\n",
                sha256(box64V1) + "  a\\box64ec.dll\n",
                sha256(box64V1) + "  box64ec.dll\n" + sha256(wow64V1) + "  ../escape.dll\n"
            };
            for (String bm : badManifests) {
                Files.write(extCpu.toPath().resolve("enabled.sha256"), bm.getBytes(StandardCharsets.UTF_8));
                LauncherBridge.CpuPackImportResult rTrav = LauncherBridge.importCpuPackDir(extCpu, privCpu);
                check(rTrav.status == LauncherBridge.CpuPackImportResult.STATUS_REJECTED
                        && "path_traversal".equals(rTrav.reason), "traversal rejected: " + bm.trim() + " -> " + rTrav.reason);
            }

            // 7. Malformed manifest / disallowed DLL / duplicate entry rejection
            String[] malformed = {
                "not-a-valid-line\n",
                sha256(box64V1) + " box64ec.dll\n", // single space
                sha256(box64V1) + "  ntdll.dll\n",  // stock DLL
                sha256(box64V1) + "  box64ec.dll\n" + sha256(box64V1) + "  box64ec.dll\n", // duplicate
                "\n   \n"
            };
            for (String mf : malformed) {
                Files.write(extCpu.toPath().resolve("enabled.sha256"), mf.getBytes(StandardCharsets.UTF_8));
                LauncherBridge.CpuPackImportResult rMf = LauncherBridge.importCpuPackDir(extCpu, privCpu);
                check(rMf.status == LauncherBridge.CpuPackImportResult.STATUS_REJECTED,
                        "malformed/disallowed manifest rejected: " + rMf.reason);
            }

            // 8. Symlink rejection (DLL symlink, manifest symlink, dir symlink)
            Path outsideDll = Files.write(tmp.resolve("outside_box64.dll"), box64V1);
            Files.deleteIfExists(extCpu.toPath().resolve("box64ec.dll"));
            Files.createSymbolicLink(extCpu.toPath().resolve("box64ec.dll"), outsideDll);
            Files.write(extCpu.toPath().resolve("enabled.sha256"), (sha256(box64V1) + "  box64ec.dll\n").getBytes(StandardCharsets.UTF_8));
            LauncherBridge.CpuPackImportResult rSymDll = LauncherBridge.importCpuPackDir(extCpu, privCpu);
            check(rSymDll.status == LauncherBridge.CpuPackImportResult.STATUS_REJECTED
                    && rSymDll.reason.startsWith("dll_symlink"), "dll symlink rejected: " + rSymDll.reason);
            Files.delete(extCpu.toPath().resolve("box64ec.dll"));
            Files.write(extCpu.toPath().resolve("box64ec.dll"), box64V1);

            Path outsideMan = Files.write(tmp.resolve("outside.sha256"), (sha256(box64V1) + "  box64ec.dll\n").getBytes(StandardCharsets.UTF_8));
            Files.delete(extCpu.toPath().resolve("enabled.sha256"));
            Files.createSymbolicLink(extCpu.toPath().resolve("enabled.sha256"), outsideMan);
            LauncherBridge.CpuPackImportResult rSymMan = LauncherBridge.importCpuPackDir(extCpu, privCpu);
            check(rSymMan.status == LauncherBridge.CpuPackImportResult.STATUS_REJECTED
                    && "manifest_symlink".equals(rSymMan.reason), "manifest symlink rejected: " + rSymMan.reason);
            Files.delete(extCpu.toPath().resolve("enabled.sha256"));

            Path symDir = Files.createSymbolicLink(tmp.resolve("ext_sym_cpu"), extCpu.toPath());
            LauncherBridge.CpuPackImportResult rSymDir = LauncherBridge.importCpuPackDir(symDir.toFile(), privCpu);
            check(rSymDir.status == LauncherBridge.CpuPackImportResult.STATUS_REJECTED
                    && "src_dir_symlink".equals(rSymDir.reason), "src dir symlink rejected: " + rSymDir.reason);

            // 9. Bad PeMachine header rejection (plain AMD64 without CHPE, plain i386, non-PE garbage)
            byte[][] badPes = {
                buildPe(0x8664, 0x020B, false),
                buildPe(0x014C, 0x010B, false),
                new byte[256]
            };
            for (byte[] bp : badPes) {
                Files.write(extCpu.toPath().resolve("box64ec.dll"), bp);
                Files.write(extCpu.toPath().resolve("enabled.sha256"),
                        (sha256(bp) + "  box64ec.dll\n").getBytes(StandardCharsets.UTF_8));
                LauncherBridge.CpuPackImportResult rBadPe = LauncherBridge.importCpuPackDir(extCpu, privCpu);
                check(rBadPe.status == LauncherBridge.CpuPackImportResult.STATUS_REJECTED
                        && rBadPe.reason.startsWith("invalid_pe_machine"), "bad PE machine rejected: " + rBadPe.reason);
            }

            // 10. Atomic overwrite with updated valid pack (single updated DLL removes stale wowbox64.dll)
            byte[] box64V2 = buildPe(0x8664, 0x020B, true);
            box64V2[box64V2.length - 1] = (byte) 0x42; // still valid PE, different SHA-256
            Files.write(extCpu.toPath().resolve("box64ec.dll"), box64V2);
            Files.deleteIfExists(extCpu.toPath().resolve("wowbox64.dll"));
            Files.write(extCpu.toPath().resolve("enabled.sha256"),
                    (sha256(box64V2) + "  box64ec.dll\n").getBytes(StandardCharsets.UTF_8));
            LauncherBridge.CpuPackImportResult rUpd = LauncherBridge.importCpuPackDir(extCpu, privCpu);
            check(rUpd.status == LauncherBridge.CpuPackImportResult.STATUS_IMPORTED && rUpd.dllCount == 1,
                    "atomic overwrite succeeded: " + rUpd.statusName() + "/" + rUpd.reason);
            List<LauncherBridge.CpuEngineEntry> updated = LauncherBridge.listVerifiedCpuEngines(privCpu);
            check(updated.size() == 2 && containsId(updated, "box64ec.dll") && !containsId(updated, "wowbox64.dll"),
                    "stale wowbox64.dll removed on atomic overwrite");
            check(!new File(privCpu, "wowbox64.dll").exists(), "stale dll physically deleted");
            leftover = privParent.listFiles((d, n) -> n.startsWith(".cpu_stage_") || n.startsWith(".cpu_backup_"));
            check(leftover == null || leftover.length == 0, "no leftover dirs after atomic overwrite");
        } finally {
            deleteTree(tmp.toFile());
        }
    }

    private static void testRealStagingPackIfPresent() throws Exception {
        File staging = new File(System.getProperty("user.home"), "aotx64_staging/w16_hodll");
        if (!new File(staging, "enabled.sha256").isFile()) {
            System.out.println("SKIP real staging pack (not present): " + staging);
            return;
        }
        List<LauncherBridge.CpuEngineEntry> entries = LauncherBridge.listVerifiedCpuEngines(staging);
        check(containsId(entries, "box64ec.dll"), "real staging box64ec.dll verified");
        check(containsId(entries, "wowbox64.dll"), "real staging wowbox64.dll verified");

        // Also test one-way import of the real staging pack into a temp private directory
        Path tmp = Files.createTempDirectory("aotx_w16_real_import_");
        try {
            File privCpu = tmp.resolve("compat_packs/cpu").toFile();
            LauncherBridge.CpuPackImportResult r1 = LauncherBridge.importCpuPackDir(staging, privCpu);
            check(r1.status == LauncherBridge.CpuPackImportResult.STATUS_IMPORTED && r1.dllCount == 2,
                    "real staging pack imported: " + r1.statusName() + "/" + r1.reason);
            LauncherBridge.CpuPackImportResult r2 = LauncherBridge.importCpuPackDir(staging, privCpu);
            check(r2.status == LauncherBridge.CpuPackImportResult.STATUS_UP_TO_DATE && r2.dllCount == 2,
                    "real staging pack idempotent: " + r2.statusName() + "/" + r2.reason);
            List<LauncherBridge.CpuEngineEntry> imported = LauncherBridge.listVerifiedCpuEngines(privCpu);
            check(imported.size() == 3 && containsId(imported, "box64ec.dll") && containsId(imported, "wowbox64.dll"),
                    "real staging pack verified in private dir");
        } finally {
            deleteTree(tmp.toFile());
        }
        System.out.println("PASS real staging pack verified + imported: " + entries.size() + " engines");
    }

    private static boolean containsId(List<LauncherBridge.CpuEngineEntry> list, String id) {
        for (LauncherBridge.CpuEngineEntry e : list) if (id.equals(e.id)) return true;
        return false;
    }

    private static byte[] buildPe(int machine, int optMagic, boolean withChpe) {
        byte[] pe = new byte[0x400];
        ByteBuffer b = ByteBuffer.wrap(pe).order(ByteOrder.LITTLE_ENDIAN);
        int lfanew = 0x80;
        int optOff = lfanew + 24;
        int optSize = 0xF0;
        int secOff = optOff + optSize;
        b.putShort(0, (short) 0x5A4D);
        b.putInt(0x3C, lfanew);
        b.putInt(lfanew, 0x00004550); // "PE\0\0"
        b.putShort(lfanew + 4, (short) machine);
        b.putShort(lfanew + 6, (short) 1);
        b.putShort(lfanew + 20, (short) optSize);
        b.putShort(optOff, (short) optMagic);
        b.putInt(optOff + 108, 16); // NumberOfRvaAndSizes
        // One section mapped at RVA 0x1000, raw offset 0x200, size 0x200
        b.putInt(secOff + 8, 0x200);
        b.putInt(secOff + 12, 0x1000);
        b.putInt(secOff + 16, 0x200);
        b.putInt(secOff + 20, 0x200);
        if (withChpe) {
            b.putInt(optOff + 192, 0x1000); // DataDirectory[10] LoadConfig RVA
            b.putInt(optOff + 196, 0x138);  // LoadConfig Size
            b.putInt(0x200, 0x138);         // IMAGE_LOAD_CONFIG_DIRECTORY64.Size
            b.putLong(0x200 + 0xC8, 0x180001200L); // CHPEMetadataPointer != 0
        }
        return pe;
    }

    private static String sha256(byte[] data) throws Exception {
        MessageDigest md = MessageDigest.getInstance("SHA-256");
        return String.format(Locale.ROOT, "%064x", new BigInteger(1, md.digest(data)));
    }

    private static void deleteTree(File f) {
        if (f == null || !f.exists()) return;
        File[] ch = f.listFiles();
        if (ch != null) for (File c : ch) deleteTree(c);
        f.delete();
    }
}
