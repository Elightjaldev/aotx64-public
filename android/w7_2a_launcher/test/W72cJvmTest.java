package dev.aotx64.launcher;

import static android.view.KeyEvent.*;
import android.view.MotionEvent;
import java.io.File;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.util.*;

/** Pure-JVM regression suite for W7-2c (zero external test jars, runs under OpenJDK 11+). */
public final class W72cJvmTest {
    static { System.setProperty("aotx.jvm.test", "1"); }
    private static int sChecks = 0;
    private static void check(boolean cond, String msg) { sChecks++; if (!cond) throw new AssertionError("FAIL: " + msg); }
    private interface IoAction { void run() throws IOException; }
    private static void checkThrowsIo(IoAction a, String msg) { boolean ok = false; try { a.run(); } catch (IOException e) { ok = true; } check(ok, msg); }

    public static void main(String[] args) throws Exception {
        W9JvmTest.run();
        W10JvmTest.run();
        W11JvmTest.run();
        Path tmpRoot = Files.createTempDirectory("aotx_w72c_jvm_test_");
        try {
            testInstalled(tmpRoot); testWinInput();
            testPeIconExtractor(tmpRoot); testGameLibraryStore(tmpRoot);
            testFilterEnvAndCanonicalPaths(tmpRoot); testTouchOverlayJsonAndFiles(tmpRoot); testPerfHudCsv();
            System.out.println("PASS W72cJvmTest (" + sChecks + " checks, 0 failures)");
        } finally { deleteTree(tmpRoot.toFile()); }
    }

    private static void testInstalled(Path tmp) throws IOException {
        Path library = Files.createDirectory(tmp.resolve("shared"));
        File root = library.toFile();
        Path unity = library.resolve("TheLongDark/tld.exe");
        Path ue = library.resolve("Lushfoil Photography Sim/LushfoilSim/Binaries/Win64/LushfoilSim-Win64-Shipping.exe");
        Files.createDirectories(unity.getParent()); Files.createDirectories(ue.getParent());
        Files.write(library.resolve("Lushfoil Photography Sim/LushfoilSim.exe"), new byte[]{1});
        check(GameLibraryStore.installed(root, "lushfoil") == null, "ignore stub");
        Files.write(unity, new byte[]{1}); Files.write(ue, new byte[]{2});
        GameLibraryStore.GameProfile a = GameLibraryStore.installed(root, "tld");
        GameLibraryStore.GameProfile b = GameLibraryStore.installed(root, "lushfoil");
        check(a != null && a.cwd.equals(unity.getParent().toString()) && a.args.startsWith("-force-d3d11"), "TLD preset");
        check(b != null && b.exePath.equals(ue.toString()) && b.args.equals("-dx11 -windowed -ResX=960 -ResY=540"), "UE shipping preset");
        check(GameLibraryStore.installed(null, "tld") == null && GameLibraryStore.installed(root, unity.toString()) == null, "no path intent");
        Path alias = Files.createSymbolicLink(tmp.resolve("root-alias"), library);
        check(GameLibraryStore.installed(alias.toFile(), "tld") == null, "no symlink root");
        Files.delete(alias); Files.delete(unity); Files.createSymbolicLink(unity, ue);
        check(GameLibraryStore.installed(root, "tld") == null, "no alias within root");
        Files.delete(unity);
        checkThrowsIo(() -> LauncherBridge.validateCanonicalInRoot(root, library + "/../shared/tld.exe", ".exe"), "reject traversal");
    }

    private static void testWinInput() {
        int[][] keys = {
            {KEYCODE_W, 0x57, 0x11}, {KEYCODE_A, 0x41, 0x1e}, {KEYCODE_Z, 0x5a, 0x2c},
            {KEYCODE_0, 0x30, 0x0b}, {KEYCODE_F12, 0x7b, 0x58}, {KEYCODE_SLASH, 0xbf, 0x35},
            {KEYCODE_DEL, 8, 0x0e}, {KEYCODE_FORWARD_DEL, 0x2e, 0xe053}, {KEYCODE_DPAD_UP, 0x26, 0xe048},
            {KEYCODE_CTRL_LEFT, 0xa2, 0x1d}, {KEYCODE_CTRL_RIGHT, 0xa3, 0xe01d}, {KEYCODE_ALT_RIGHT, 0xa5, 0xe038},
            {KEYCODE_SHIFT_RIGHT, 0xa1, 0x36}, {KEYCODE_ENTER, 13, 0x1c}, {KEYCODE_NUMPAD_ENTER, 13, 0xe01c},
            {KEYCODE_NUMPAD_DIVIDE, 0x6f, 0xe035}, {KEYCODE_BACK, 0, 0}, {KEYCODE_VOLUME_UP, 0, 0},
            {KEYCODE_VOLUME_DOWN, 0, 0}, {KEYCODE_VOLUME_MUTE, 0, 0}, {KEYCODE_BUTTON_A, 0, 0}, {-1, 0, 0}
        };
        for (int[] k : keys) check(LauncherBridge.androidVk(k[0]) == k[1] && LauncherBridge.androidScan(k[0]) == k[2],
                "Android key to Win32 VK/scan: " + k[0]);
        check(LauncherBridge.winScan(0x11) == 0x1d && LauncherBridge.winScan('S') == 0x1f
                && LauncherBridge.winScan(0x1b) == 1 && LauncherBridge.winScan(0x10) == 0x2a, "overlay keys");

        GameSurfaceActivity.HardwareMouse m = new GameSurfaceActivity.HardwareMouse();
        check(m.update(MotionEvent.ACTION_DOWN, MotionEvent.BUTTON_SECONDARY, 92, 48, 0, false)
                && m.buttons == 2 && m.x == 92 && m.y == 48, "direct right button");
        check(!m.update(MotionEvent.ACTION_BUTTON_PRESS, 2, 92, 48, 0, false), "no duplicate press");
        check(m.update(MotionEvent.ACTION_BUTTON_PRESS, 6, 92, 48, 0, false) && m.buttons == 6, "middle chord");
        check(m.update(MotionEvent.ACTION_SCROLL, 6, 92, 48, -1, false) && m.wheel == -120 && m.buttons == 6, "wheel");
        check(m.update(MotionEvent.ACTION_BUTTON_RELEASE, 0, 92, 48, 0, false) && m.buttons == 0
                && !m.update(MotionEvent.ACTION_UP, 0, 92, 48, 0, false), "single release");
        check(m.update(MotionEvent.ACTION_HOVER_MOVE, 0, 95, 46, 0, true) && m.x == 3 && m.y == -2, "relative movement");
        check(m.update(MotionEvent.ACTION_DOWN, 1, 95, 46, 0, true) && m.buttons == 1 && m.x == 0 && m.y == 0, "relative click");
        check(m.update(MotionEvent.ACTION_CANCEL, 1, 0, 0, 0, true) && m.buttons == 0, "cancel releases");
    }

    private static void testPeIconExtractor(Path tmpRoot) throws IOException {
        byte[] pngPayload = { (byte) 0x89, 'P', 'N', 'G', 0x0D, 0x0A, 0x1A, 0x0A, 1, 2, 3, 4 };
        byte[] dibSmall = new byte[48]; dibSmall[0] = 40; dibSmall[4] = 16; dibSmall[8] = 32; dibSmall[14] = 8;
        byte[] pe64 = buildSyntheticPe(true, new int[][]{ { 16, 16, 8, 101 }, { 64, 64, 32, 102 } }, new byte[][]{ dibSmall, pngPayload });
        check(Arrays.equals(PeIconExtractor.extractBestIconBytes(pe64), pngPayload), "PE32+ picks 64x64 32bpp PNG");
        File peFile = tmpRoot.resolve("sample64.exe").toFile(); Files.write(peFile.toPath(), pe64);
        check(Arrays.equals(PeIconExtractor.extractBestIconFromFile(peFile), pngPayload), "extractBestIconFromFile PNG");
        try (java.io.RandomAccessFile padded = new java.io.RandomAccessFile(peFile, "rw")) { padded.setLength(154L << 20); }
        check(Arrays.equals(PeIconExtractor.extractBestIconFromFile(peFile), pngPayload), "W13 large PE must keep its icon");
        byte[] dib32 = new byte[64]; dib32[0] = 40; dib32[4] = 32; dib32[8] = 64; dib32[12] = 1; dib32[14] = 32; dib32[63] = 0x5A;
        byte[] ico = PeIconExtractor.extractBestIconBytes(buildSyntheticPe(false, new int[][]{ { 32, 32, 32, 7 } }, new byte[][]{ dib32 }));
        check(ico != null && ico.length == 22 + dib32.length && ico[2] == 1 && ico[4] == 1 && ico[6] == 32 && ico[18] == 22, "PE32 DIB->ICO");
        check(Arrays.equals(Arrays.copyOfRange(ico, 22, ico.length), dib32), "ICO DIB payload intact");
        check(PeIconExtractor.extractBestIconBytes(null) == null && PeIconExtractor.extractBestIconBytes(new byte[0]) == null, "null/empty PE");
        check(PeIconExtractor.extractBestIconBytes("NOT_A_PE_FILE".getBytes(StandardCharsets.US_ASCII)) == null, "non-PE");
        byte[] badLf = Arrays.copyOf(pe64, pe64.length); putU32(badLf, 0x3C, 0x7FFFFF00);
        check(PeIconExtractor.extractBestIconBytes(badLf) == null && PeIconExtractor.extractBestIconBytes(Arrays.copyOf(pe64, 180)) == null, "OOB/trunc PE");
        byte[] badSec = Arrays.copyOf(pe64, pe64.length); putU16(badSec, 0x86, 500);
        byte[] badRsrc = Arrays.copyOf(pe64, pe64.length); putU32(badRsrc, 0x80 + 24 + 112 + 16, 0x7FFF0000);
        check(PeIconExtractor.extractBestIconBytes(badSec) == null && PeIconExtractor.extractBestIconBytes(badRsrc) == null, "bad sec/rsrc RVA");
    }

    private static void testGameLibraryStore(Path tmpRoot) {
        File storeFile = tmpRoot.resolve("library.json").toFile();
        GameLibraryStore store = new GameLibraryStore(storeFile);
        check(store.upsertGame(GameLibraryStore.GameProfile.createDefault(
                LauncherBridge.PRESET_DX11_WINDOW_PROBE, "DX11 Window Probe", "/preset/dx11_window_probe.exe", true)), "upsert builtIn");
        GameLibraryStore.GameProfile g = store.addGame("Test RPG", "/games/rpg/rpg.exe");
        check(g != null && store.listGames().size() == 2 && g.formatBadges().contains("720p") && g.formatBadges().contains("LRCPC2"), "addGame");
        g.cwd = "/games/rpg"; g.args = "-windowed"; g.envKv = "DXVK_ASYNC=1"; g.renderPreset = LauncherBridge.RENDER_900P;
        g.aspectMode = LauncherBridge.ASPECT_16_10; g.fpsLimit = 60; g.upscaleMode = LauncherBridge.UPSCALE_NIS; g.tsoMode = LauncherBridge.TSO_BARRIER;
        g.sharpness = 0.75f; g.fastFp = true; g.pdataStackOpt = false; g.enablePgo = false; g.audioSafe = true; g.audioBufMult = 4;
        g.stickFloating = false; g.sensX = 1.6f; g.sensY = 1.25f; g.deadzone = 0.22f; g.hudMode = LauncherBridge.HUD_ENGINEER;
        check(store.upsertGame(g) && g.formatBadges().contains("900p") && g.formatBadges().contains("60fps"), "upsert edited");
        GameLibraryStore.GameProfile cloned = store.cloneGame(g.id), reset = store.resetGame(g.id);
        check(cloned != null && !cloned.id.equals(g.id) && cloned.name.endsWith("(Copy)") && cloned.fpsLimit == 60 && !cloned.builtIn, "cloneGame");
        check(reset != null && reset.id.equals(g.id) && reset.fpsLimit == 0 && reset.tsoMode == LauncherBridge.TSO_LRCPC2, "resetGame");
        GameLibraryStore.GlobalSettings gs = store.getGlobalSettings();
        gs.driverPolicy = LauncherBridge.DRIVER_TURNIP_PREFERRED; gs.driverPath = "/drivers/turnip.so"; gs.audioSafe = true;
        gs.audioBufMult = 2; gs.defaultHudMode = LauncherBridge.HUD_DETAILED; gs.defaultHudAlpha = 40; gs.hapticsEnabled = false; gs.useExternalGamesDir = true;
        check(store.saveGlobalSettings(gs) && !new File(storeFile.getPath() + ".tmp").exists(), "saveGlobalSettings atomic");
        GameLibraryStore reloaded = new GameLibraryStore(storeFile);
        GameLibraryStore.GameProfile rc = reloaded.findById(cloned.id); GameLibraryStore.GlobalSettings rgs = reloaded.getGlobalSettings();
        check(reloaded.listGames().size() == 3 && rc != null && rc.aspectMode == LauncherBridge.ASPECT_16_10 && rc.audioBufMult == 4, "reload profile");
        check(rgs.driverPolicy == LauncherBridge.DRIVER_TURNIP_PREFERRED && rgs.audioBufMult == 2 && rgs.defaultHudAlpha == 40 && !rgs.hapticsEnabled && rgs.useExternalGamesDir, "reload global");
        check(!reloaded.removeGame(LauncherBridge.PRESET_DX11_WINDOW_PROBE) && reloaded.removeGame(cloned.id) && reloaded.findById(cloned.id) == null, "remove rules");
    }

    private static void testFilterEnvAndCanonicalPaths(Path tmpRoot) throws IOException {
        String raw = "# comment\n\nLD_PRELOAD=/evil.so\nLD_LIBRARY_PATH=/x\nLD_AUDIT=/a\nld_debug=1\nWINEPREFIX=/tmp/p\n"
                + "AOTX_HODLL64=/x\nHODLL64=/y\nPATH=/bin\nVK_ICD_FILENAMES=/icd\nANDROID_ROOT=/sys\n123BAD=1\nNO_EQUALS\nBAD=val\u0007ctrl\nDXVK_ASYNC=1\nGAME_MODE=fast\nMY_OPT=a=b\n";
        List<String> rej = new ArrayList<>();
        String filtered = LauncherBridge.filterEnvKv(raw, rej);
        check("DXVK_ASYNC=1\nGAME_MODE=fast\nMY_OPT=a=b".equals(filtered), "filterEnvKv output: " + filtered);
        check(rej.size() == 13 && rej.contains("LD_PRELOAD") && rej.contains("LD_LIBRARY_PATH") && rej.contains("LD_AUDIT")
                && rej.contains("WINEPREFIX") && rej.contains("AOTX_HODLL64") && rej.contains("HODLL64"), "filterEnvKv rejected: " + rej);
        rej.clear();
        String dxvk = "DXVK_HUD=fps,devinfo\nDXVK_CONFIG=dxgi.maxFrameRate = 60";
        String overrides = "vK_LoAdEr_DeBuG=all\nVK_INSTANCE_LAYERS=x\nWiNeDeBuG=+all\nwine=x\nWINE_NEW=x\n";
        check(dxvk.equals(LauncherBridge.filterEnvKv(overrides + dxvk, rej)) && rej.size() == 5,
                "case insensitive Vulkan and Wine prefixes; preserve DXVK");
        Path root = Files.createDirectories(tmpRoot.resolve("games_root"));
        Path okExe = Files.write(Files.createDirectories(root.resolve("sub/dir")).resolve("demo.exe"), new byte[]{ 'M', 'Z' });
        check(LauncherBridge.validateCanonicalInRoot(root.toFile(), okExe.toString(), ".exe").equals(okExe.toFile().getCanonicalPath()), "nested canonical");
        checkThrowsIo(() -> LauncherBridge.validateCanonicalInRoot(root.toFile(), root + "/../escape.exe", ".exe"), "reject ..");
        checkThrowsIo(() -> LauncherBridge.validateCanonicalInRoot(root.toFile(), okExe.toString(), ".so"), "reject wrong suffix");
        Path sym = Files.createSymbolicLink(root.resolve("link.exe"), Files.write(tmpRoot.resolve("outside.exe"), new byte[]{ 'M', 'Z' }));
        checkThrowsIo(() -> LauncherBridge.validateCanonicalInRoot(root.toFile(), sym.toString(), ".exe"), "reject symlink escape");
        check("bad_name_.so".equals(LauncherBridge.sanitizeFilename("../../bad name?.so", "drv.so", ".so")), "sanitizeFilename");
    }

    private static void testTouchOverlayJsonAndFiles(Path tmpRoot) {
        TouchOverlayView.LayoutSpec spec = new TouchOverlayView.LayoutSpec();
        spec.name = "fps_pro"; spec.preset = LauncherBridge.INPUT_PRESET_PC_FPS; spec.floatingStick = true; spec.sprintThreshold = 0.90f;
        TouchOverlayView.LayoutItem c = new TouchOverlayView.LayoutItem(), rad = new TouchOverlayView.LayoutItem();
        c.id = "c1"; c.label = "Save"; c.kind = "combo"; c.cx = 0.85f; c.cy = 0.25f; c.scale = 1.2f; c.alpha = 0.8f;
        c.code = 0x53; c.modMask = TouchOverlayView.MOD_CTRL | TouchOverlayView.MOD_SHIFT; c.toggle = true;
        rad.id = "rad1"; rad.label = "1-6"; rad.kind = "radial"; rad.cx = 0.78f; rad.cy = 0.50f;
        spec.items.add(c); spec.items.add(rad);
        TouchOverlayView.LayoutSpec dec = TouchOverlayView.layoutFromJson(TouchOverlayView.layoutToJson(spec));
        check(dec != null && "fps_pro".equals(dec.name) && dec.floatingStick && Math.abs(dec.sprintThreshold - 0.90f) < 0.01f, "layout JSON header");
        check(dec.items.size() == 2 && dec.items.get(0).modMask == c.modMask && dec.items.get(0).toggle && "radial".equals(dec.items.get(1).kind), "layout JSON items");
        File profDir = tmpRoot.resolve("profiles").toFile();
        check(TouchOverlayView.saveLayoutAtomic(profDir, spec) && !new File(profDir, "fps_pro.json.tmp").exists(), "saveLayoutAtomic");
        TouchOverlayView.LayoutSpec loaded = TouchOverlayView.loadLayoutSafe(profDir, "fps_pro");
        check(loaded != null && loaded.items.size() == 2 && loaded.items.get(0).code == 0x53, "loadLayoutSafe");
        for (String bad : new String[]{ "../evil", "sub/a", "a\\b", ".hidden", "" }) {
            TouchOverlayView.LayoutSpec b = new TouchOverlayView.LayoutSpec(); b.name = bad;
            check(!TouchOverlayView.saveLayoutAtomic(profDir, b) && TouchOverlayView.loadLayoutSafe(profDir, bad) == null, "reject traversal: " + bad);
        }
    }

    private static void testPerfHudCsv() {
        String[] hcols = PerfHudView.formatCsvHeader().split(",");
        check(hcols.length == 19 && "ts_ms".equals(hcols[0]) && "swapchain_recreates".equals(hcols[16])
                && "jit_hits".equals(hcols[17]) && "jit_blocks_compiled".equals(hcols[18]), "CSV header 19 cols");
        float[] f = new float[LauncherBridge.MET_F_LEN_EX]; int[] iv = new int[LauncherBridge.MET_I_LEN_EX];
        f[LauncherBridge.MET_F_FPS] = 59.8f; f[LauncherBridge.MET_F_LOW1] = 48.2f; f[LauncherBridge.MET_F_LOW01] = 41.5f;
        f[LauncherBridge.MET_F_P50] = 16.67f; f[LauncherBridge.MET_F_P99] = 21.34f; f[LauncherBridge.MET_F_AVG] = 16.72f;
        f[LauncherBridge.MET_F_THERMAL] = 0.42f; f[LauncherBridge.MET_F_RSS_MB] = 312.5f; f[LauncherBridge.MET_F_AOT_PCT] = 97.4f;
        iv[LauncherBridge.MET_I_STAGE1_STEPS] = 12; iv[LauncherBridge.MET_I_UPSCALE] = 2; iv[LauncherBridge.MET_I_ASPECT] = 3;
        iv[LauncherBridge.MET_I_JIT_HITS] = 420; iv[LauncherBridge.MET_I_JIT_BLOCKS] = 17;
        StringBuilder sb = new StringBuilder(); PerfHudView.formatCsvRow(sb, 1700000000L, f, iv, 4.35f, 38.6f);
        String[] rcols = sb.toString().split(",");
        check(rcols.length == hcols.length && "1700000000".equals(rcols[0]) && "59.8".equals(rcols[1])
                && "4.35".equals(rcols[8]) && "38.6".equals(rcols[9]) && "12".equals(rcols[12]) && "0".equals(rcols[16])
                && "420".equals(rcols[17]) && "17".equals(rcols[18]), "CSV extended row: " + sb);
        sb.setLength(0); PerfHudView.formatCsvRow(sb, 100L, new float[LauncherBridge.MET_F_LEN], new int[LauncherBridge.MET_I_LEN], Float.NaN, -1f);
        check(sb.toString().split(",").length == hcols.length, "CSV legacy/NaN row");
    }

    private static byte[] buildSyntheticPe(boolean pe32Plus, int[][] entries, byte[][] payloads) {
        int rsrcRaw = 0x200, rsrcRva = 0x2000, pos = rsrcRaw;
        byte[] pe = new byte[4096]; pe[0] = 'M'; pe[1] = 'Z'; putU32(pe, 0x3C, 0x80); pe[0x80] = 'P'; pe[0x81] = 'E';
        int optSz = pe32Plus ? 240 : 224, optOff = 0x80 + 24, secOff = optOff + optSz, dirOff = optOff + (pe32Plus ? 112 : 96);
        putU16(pe, 0x80 + 6, 1); putU16(pe, 0x80 + 20, optSz); putU16(pe, optOff, pe32Plus ? 0x20B : 0x10B);
        putU32(pe, dirOff - 4, 16); putU32(pe, dirOff + 16, rsrcRva); putU32(pe, dirOff + 20, 0x800);
        putU32(pe, secOff + 12, rsrcRva); putU32(pe, secOff + 16, 0x800); putU32(pe, secOff + 20, rsrcRaw);
        int dIcoType = 32, dGrpType = dIcoType + 16 + entries.length * 8, dGrpLang = dGrpType + 24, deGrp = dGrpLang + 24;
        int dIcoLang0 = deGrp + 16, deIco0 = dIcoLang0 + entries.length * 24, grpDataRel = deIco0 + entries.length * 16;
        putDir(pe, pos, new int[]{ 3, 14 }, new int[]{ 0x80000000 | dIcoType, 0x80000000 | dGrpType });
        int[] icoIds = new int[entries.length], icoSub = new int[entries.length];
        for (int i = 0; i < entries.length; i++) {
            icoIds[i] = entries[i][3]; icoSub[i] = 0x80000000 | (dIcoLang0 + i * 24);
            putDir(pe, pos + dIcoLang0 + i * 24, new int[]{ 1033 }, new int[]{ deIco0 + i * 16 });
        }
        putDir(pe, pos + dIcoType, icoIds, icoSub); putDir(pe, pos + dGrpType, new int[]{ 1 }, new int[]{ 0x80000000 | dGrpLang });
        putDir(pe, pos + dGrpLang, new int[]{ 1033 }, new int[]{ deGrp });
        int grpBytes = 6 + entries.length * 14, payRel = grpDataRel + grpBytes;
        putU32(pe, pos + deGrp, rsrcRva + grpDataRel); putU32(pe, pos + deGrp + 4, grpBytes);
        putU16(pe, pos + grpDataRel + 2, 1); putU16(pe, pos + grpDataRel + 4, entries.length);
        for (int i = 0; i < entries.length; i++) {
            int eo = pos + grpDataRel + 6 + i * 14; pe[eo] = (byte) entries[i][0]; pe[eo + 1] = (byte) entries[i][1];
            putU16(pe, eo + 4, 1); putU16(pe, eo + 6, entries[i][2]); putU32(pe, eo + 8, payloads[i].length); putU16(pe, eo + 12, entries[i][3]);
            putU32(pe, pos + deIco0 + i * 16, rsrcRva + payRel); putU32(pe, pos + deIco0 + i * 16 + 4, payloads[i].length);
            System.arraycopy(payloads[i], 0, pe, pos + payRel, payloads[i].length); payRel += payloads[i].length;
        }
        return pe;
    }
    private static void putDir(byte[] b, int o, int[] ids, int[] offs) { putU16(b, o + 14, ids.length); for (int i = 0; i < ids.length; i++) { putU32(b, o + 16 + i * 8, ids[i]); putU32(b, o + 20 + i * 8, offs[i]); } }
    private static void putU16(byte[] b, int o, int v) { b[o] = (byte) v; b[o + 1] = (byte) (v >>> 8); }
    private static void putU32(byte[] b, int o, int v) { b[o] = (byte) v; b[o + 1] = (byte) (v >>> 8); b[o + 2] = (byte) (v >>> 16); b[o + 3] = (byte) (v >>> 24); }
    private static void deleteTree(File f) { if (f == null || !f.exists()) return; File[] ch = f.listFiles(); if (ch != null) for (File c : ch) deleteTree(c); f.delete(); }
}
