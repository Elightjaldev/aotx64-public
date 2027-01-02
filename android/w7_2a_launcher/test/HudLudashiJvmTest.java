package dev.aotx64.launcher;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;

/** Pure-JVM regression suite for W15-HUD-LUDASHI (HUD64, HUDXY, Ludashi tokens, zero-GC). */
public final class HudLudashiJvmTest {
    static { System.setProperty("aotx.jvm.test", "1"); }
    private static int sChecks = 0;

    private static void check(boolean cond, String msg) {
        sChecks++;
        if (!cond) throw new AssertionError("FAIL HudLudashi: " + msg);
    }

    public static void main(String[] args) throws Exception {
        testHud64CompactAndCsv();
        testHudXyMatrix();
        testSparklineMathAndColors();
        testUnavailableSensorsHidden();
        testGpuSysfsAndFallback();
        testBatteryWattsNormalization();
        testPaletteThermalAndMigration();
        testPureJavaZeroAllocAndNoAndroidX();
        System.out.println("PASS HudLudashiJvmTest (" + sChecks + " checks, 0 failures)");
    }

    private static String compact(long v) {
        StringBuilder sb = new StringBuilder();
        HudTelemetryMath.appendCompactCount(sb, v);
        return sb.toString();
    }

    private static void testHud64CompactAndCsv() {
        check("0".equals(compact(-5L)), "negative clamps to 0");
        check("0".equals(compact(0L)), "0");
        check("999".equals(compact(999L)), "999");
        check("1.4K".equals(compact(1_400L)), "1.4K");
        check("8.2K".equals(compact(8_200L)), "8.2K");
        check("125K".equals(compact(125_000L)), "125K");
        check("2.3M".equals(compact(2_300_000L)), "2.3M");
        check("2.5B".equals(compact(2_500_000_000L)), "2.5B");
        check("10.0B".equals(compact(10_000_000_000L)), "10.0B");
        check("31.2B".equals(compact(31_162_439_291L)), "31.2B");
        check("1.2T".equals(compact(1_200_000_000_000L)), "1.2T");

        float[] f = new float[LauncherBridge.MET_F_LEN_64];
        f[LauncherBridge.MET_F_FPS] = 31.4f;
        f[LauncherBridge.MET_F_CPU_FRAME_MS] = 24f;
        f[LauncherBridge.MET_F_GPU_FRAME_MS] = 19f;
        int[] iv = new int[LauncherBridge.MET_I_LEN_64];
        iv[LauncherBridge.MET_I_JIT_HITS] = (int) 2_500_000_000L; /* wraps negative if treated as signed int */
        iv[LauncherBridge.MET_I_CPU_ENGINE] = LauncherBridge.ENGINE_AOTX64;
        iv[LauncherBridge.MET_I_RENDER_BACKEND] = LauncherBridge.BACKEND_DXVK;
        iv[LauncherBridge.MET_I_JIT_FAST] = 1;
        long[] lv = new long[LauncherBridge.MET_L_LEN];
        lv[LauncherBridge.MET_L_JIT_HITS] = 31_162_439_291L;          /* > INT32_MAX (LM.log value) */
        lv[LauncherBridge.MET_L_JIT_BLOCKS] = 2_500_000_000L;         /* > INT32_MAX */
        lv[LauncherBridge.MET_L_STAGE1_STEPS] = 10_000_000_000L;      /* > INT32_MAX */
        lv[LauncherBridge.MET_L_SWAPCHAIN_RECREATES] = 2_500_000_000L;/* > INT32_MAX */
        lv[LauncherBridge.MET_L_DCACHE_HITS] = 1_400L;
        lv[LauncherBridge.MET_L_EC_EXITS] = 8_200L;
        lv[LauncherBridge.MET_L_AHB_STAGED] = 2L;
        lv[LauncherBridge.MET_L_AAUDIO_XRUNS] = 3L;
        StringBuilder sb = new StringBuilder();
        PerfHudView.formatCsvRow(sb, 1700000001L, f, iv, lv, 6.50f, 40.0f);
        String[] cols = sb.toString().split(",");
        check(cols.length == 19, "CSV 19 cols");
        check("10000000000".equals(cols[12]), "CSV full 64-bit stage1_steps: " + cols[12]);
        check("2500000000".equals(cols[16]), "CSV full 64-bit swapchain_recreates: " + cols[16]);
        check("31162439291".equals(cols[17]), "CSV full 64-bit jit_hits: " + cols[17]);
        check("2500000000".equals(cols[18]), "CSV full 64-bit jit_blocks: " + cols[18]);

        sb.setLength(0);
        PerfHudView.formatCsvRow(sb, 1700000002L, f, iv, null, 6.50f, 40.0f);
        String[] ucols = sb.toString().split(",");
        check("2500000000".equals(ucols[17]), "CSV unsigned widening fallback: " + ucols[17]);

        HudTelemetryMath.formatProLine(sb, "JIT·FAST", 0L, 1_400L, 8_200L, 24f, 19f, 2_400_000L, 0L);
        check("JIT·FAST | AHB 0 | DC 1.4K | C-EX 8.2K | CPU 24ms | GPU 19ms | P7 2.4G | AA 0".equals(sb.toString()),
                "PRO exact format: " + sb);
        HudTelemetryMath.formatProLine(sb, "JIT·FAST", 2L, 2_500_000_000L, 10_000_000_000L, 24f, 19f, 2_400_000L, 3L);
        check(sb.toString().contains("DC 2.5B") && sb.toString().contains("C-EX 10.0B")
                && sb.toString().contains("AHB 2") && sb.toString().contains("AA 3"),
                "PRO >2^31 format: " + sb);
    }

    private static void testHudXyMatrix() {
        /* 4 real screens at density=3.0 (dp units): 16:9, 18:9, 20:9, 21:9 */
        float[][] screens = {
            { 640f, 360f }, /* 1920x1080 */
            { 720f, 360f }, /* 2160x1080 */
            { 800f, 360f }, /* 2400x1080 */
            { 840f, 360f }, /* 2520x1080 */
        };
        float[][] modeTierW = {
            { 120f },                               /* MINI */
            { 390f, 280f, 210f, 120f },             /* LUDASHI */
            { 390f, 330f, 260f, 190f },             /* PRO */
        };
        float[][] modeTierH = {
            { 22f },                                /* MINI */
            { 22f, 22f, 22f, 22f },                 /* LUDASHI */
            { 35.5f, 35.5f, 35.5f, 35.5f },         /* PRO */
        };
        String[] modeNames = { "MINI", "LUDASHI", "PRO" };
        int[] anchors = {
            HudLayoutSolver.ANCHOR_TOP_LEFT,
            HudLayoutSolver.ANCHOR_TOP_CENTER,
            HudLayoutSolver.ANCHOR_TOP_RIGHT
        };
        HudLayoutSolver solver = new HudLayoutSolver();
        HudLayoutSolver.Result res = new HudLayoutSolver.Result();
        float[] obs = new float[HudLayoutSolver.MAX_OBSTACLES * 4];
        PadState.Touch pad = new PadState.Touch();
        int cases = 0;

        for (float[] sc : screens) {
            float sw = sc[0], sh = sc[1];
            pad.resize(Math.round(sw), Math.round(sh));
            for (int cutoutKind = 0; cutoutKind < 3; cutoutKind++) {
                float inL = 0f, inT = 0f, inR = 0f, inB = 0f;
                int n = 0;
                if (cutoutKind == 1) { /* left hole-punch / notch */
                    inL = 36f;
                    obs[n * 4] = 0f; obs[n * 4 + 1] = 0f; obs[n * 4 + 2] = 36f; obs[n * 4 + 3] = sh; n++;
                } else if (cutoutKind == 2) { /* top centered notch */
                    inT = 28f;
                    float cx = sw * 0.5f;
                    obs[n * 4] = cx - 65f; obs[n * 4 + 1] = 0f; obs[n * 4 + 2] = cx + 65f; obs[n * 4 + 3] = 28f; n++;
                }
                /* Real VirtualGamepadView 17 control rects */
                n += pad.exportControlRects(obs, n);
                /* ≡ menu button top-right */
                obs[n * 4] = sw - inR - 46f; obs[n * 4 + 1] = inT + 6f;
                obs[n * 4 + 2] = sw - inR - 6f;  obs[n * 4 + 3] = inT + 38f; n++;

                for (int m = 0; m < 3; m++) {
                    for (int a : anchors) {
                        solver.solve(sw, sh, inL, inT, inR, inB, 6f, 2f, a,
                                modeTierW[m], modeTierH[m], null, modeTierW[m].length, obs, n, res);
                        float ov = HudLayoutSolver.totalOverlapArea(res.x, res.y, res.w, res.h, obs, n);
                        check(res.placed && res.w > 0f && res.h > 0f,
                                "placed " + sw + "x" + sh + " c=" + cutoutKind + " " + modeNames[m] + " a=" + a);
                        check(ov == 0f,
                                "overlap=" + ov + " at " + sw + "x" + sh + " c=" + cutoutKind + " " + modeNames[m] + " a=" + a
                                        + " box=(" + res.x + "," + res.y + "," + res.w + "," + res.h + ")");
                        check(res.x >= inL && res.y >= inT && res.x + res.w <= sw - inR && res.y + res.h <= sh - inB,
                                "inside safe bounds " + sw + "x" + sh);
                        cases++;
                    }
                }
            }
            /* TouchOverlayView XBOX preset shoulder buttons (LT/LB/RB/RT at 14%-22%) */
            int tn = 0;
            obs[tn * 4] = sw * 0.02f; obs[tn * 4 + 1] = sh * 0.14f; obs[tn * 4 + 2] = sw * 0.17f; obs[tn * 4 + 3] = sh * 0.22f; tn++;
            obs[tn * 4] = sw * 0.83f; obs[tn * 4 + 1] = sh * 0.14f; obs[tn * 4 + 2] = sw * 0.98f; obs[tn * 4 + 3] = sh * 0.22f; tn++;
            obs[tn * 4] = sw - 46f;   obs[tn * 4 + 1] = 6f;         obs[tn * 4 + 2] = sw - 6f;    obs[tn * 4 + 3] = 38f; tn++;
            solver.solve(sw, sh, 0f, 0f, 0f, 0f, 6f, 2f, HudLayoutSolver.ANCHOR_TOP_CENTER,
                    modeTierW[2], modeTierH[2], null, modeTierW[2].length, obs, tn, res);
            check(res.placed && HudLayoutSolver.totalOverlapArea(res.x, res.y, res.w, res.h, obs, tn) == 0f,
                    "TouchOverlay XBOX 0 overlap at " + sw + "x" + sh);
        }
        check(cases == 108, "108 HUDXY matrix cases verified");
        check(HudLayoutSolver.snapAnchor(80f, 800f) == HudLayoutSolver.ANCHOR_TOP_LEFT, "snap left");
        check(HudLayoutSolver.snapAnchor(400f, 800f) == HudLayoutSolver.ANCHOR_TOP_CENTER, "snap center");
        check(HudLayoutSolver.snapAnchor(750f, 800f) == HudLayoutSolver.ANCHOR_TOP_RIGHT, "snap right");
        System.out.println("PASS HUDXY matrix: " + cases + "/108 cases + 4 TouchOverlay XBOX = 0.0 dp overlap");
    }

    private static void testSparklineMathAndColors() {
        check(Math.abs(HudTelemetryMath.sparkNormY(-5f) - 1f) < 1e-5f, "clamp <0");
        check(Math.abs(HudTelemetryMath.sparkNormY(0f) - 1f) < 1e-5f, "0ms bottom");
        check(Math.abs(HudTelemetryMath.sparkNormY(25f) - 0.5f) < 1e-5f, "25ms mid");
        check(Math.abs(HudTelemetryMath.sparkNormY(33.3f) - (1f - 33.3f / 50f)) < 1e-4f, "33.3ms ref");
        check(Math.abs(HudTelemetryMath.sparkNormY(50f) - 0f) < 1e-5f, "50ms top");
        check(Math.abs(HudTelemetryMath.sparkNormY(120f) - 0f) < 1e-5f, "clamp >50");
        check(Math.abs(HudTelemetryMath.sparkNormY(Float.NaN) - 1f) < 1e-5f, "NaN -> bottom");

        check(HudTelemetryMath.sparkColor(16.6f) == 0xFF4ADE80, "<=18ms green");
        check(HudTelemetryMath.sparkColor(18.0f) == 0xFF4ADE80, "18ms green");
        check(HudTelemetryMath.sparkColor(24.0f) == 0xFFFBBF24, "18-35ms yellow");
        check(HudTelemetryMath.sparkColor(35.0f) == 0xFFFBBF24, "35ms yellow");
        check(HudTelemetryMath.sparkColor(35.1f) == 0xFFF87171, ">35ms red");

        float[] ring = new float[HudTelemetryMath.SPARK_CAP];
        int head = 0, cnt = 0;
        for (int i = 0; i < 75; i++) {
            cnt = HudTelemetryMath.ringPush(ring, head, cnt, i);
            head = (head + 1) % HudTelemetryMath.SPARK_CAP;
        }
        check(cnt == 60 && head == 15 && ring[14] == 74f, "60-frame ring wrap");
    }

    private static void testUnavailableSensorsHidden() {
        StringBuilder sb = new StringBuilder();
        HudTelemetryMath.formatLudashiLine(sb, HudTelemetryMath.MODE_LUDASHI, HudTelemetryMath.F_ALL,
                31f, 32f, "DXVK", -1, -1, -1f, -1, -1f, -1f);
        String l1 = sb.toString();
        check("FPS 31 | DXVK".equals(l1), "unavailable sensors stripped cleanly: " + l1);
        check(!l1.contains("N/A") && !l1.contains("n/a") && !l1.contains("| |") && !l1.endsWith("|"), "no dead separators");

        HudTelemetryMath.formatProLine(sb, "JIT·FAST", -1L, -1L, 8_200L, -1f, -1f, -1L, -1L);
        String l2 = sb.toString();
        check("JIT·FAST | C-EX 8.2K".equals(l2), "PRO unavailable stripped cleanly: " + l2);
        check(!l2.contains("N/A") && !l2.contains("| |") && !l2.endsWith("|"), "PRO no dead separators");

        HudTelemetryMath.formatLudashiLine(sb, HudTelemetryMath.MODE_LUDASHI, HudTelemetryMath.F_ALL,
                31f, 32f, "DXVK", 83, 55, 68f, 77, 6.5f, 40f);
        check("FPS 31 | DXVK | GPU 83% | CPU 55% 68°C | RAM 77% | PWR 6.5W | BAT 40°C".equals(sb.toString()),
                "Full Ludashi format: " + sb);
    }

    private static int parseGpu(String s, boolean expectPair) {
        byte[] b = s.getBytes(StandardCharsets.UTF_8);
        return HudTelemetryMath.parseGpuBusySysfs(b, b.length, expectPair);
    }

    private static void testGpuSysfsAndFallback() {
        /* 1. Valid Adreno 810 kgsl gpubusy (<busy_us> <total_us> window) & gpu_busy_percentage */
        check(parseGpu("  106330 1014406\n", true) == 10, "RMX5051 gpubusy 106330/1014406 -> 10%");
        check(parseGpu("  107084 1011084\n", true) == 11, "RMX5051 gpubusy 107084/1011084 -> 11%");
        check(parseGpu("  850000 1000000\n", true) == 85, "gpubusy 85%");
        check(parseGpu("       0       0\n", true) == 0, "gpubusy idle 0 0 -> 0%");
        check(parseGpu(" 1000000 1000000\n", true) == 100, "gpubusy 100%");
        check(parseGpu(" 1250000 1000000\n", true) == 100, "gpubusy >100% clamps to 100");
        check(parseGpu(" 42 %\n", false) == 42, "gpu_busy_percentage with % -> 42");
        check(parseGpu("42%\n", false) == 42, "gpu_busy_percentage compact % -> 42");
        check(parseGpu("0 %\n", false) == 0, "gpu_busy_percentage 0%");
        check(parseGpu("100\n", false) == 100, "gpu_busy_percentage 100");
        check(parseGpu("135 %\n", false) == 100, "gpu_busy_percentage >100% clamps to 100");
        check(parseGpu("  106330 1014406\n", false) == 10, "auto-detect pair when expectPair=false");

        /* Truncated / malformed / negative / overflow sysfs */
        check(parseGpu("  106330\n", true) == -1, "gpubusy single number rejected");
        check(parseGpu("0\n", true) == -1, "gpubusy single 0 rejected");
        check(parseGpu("  106330       0\n", true) == -1, "gpubusy busy>0 total==0 rejected");
        check(parseGpu("-50 1000\n", true) == -1, "gpubusy negative busy rejected");
        check(parseGpu("50 -1000\n", true) == -1, "gpubusy negative total rejected");
        check(parseGpu("-5 %\n", false) == -1, "gpu_busy_percentage negative rejected");
        check(parseGpu("106330 1014406 999\n", true) == -1, "gpubusy trailing token rejected");
        check(parseGpu("abc\n", false) == -1, "non-numeric sysfs rejected");
        check(parseGpu("   \n", false) == -1, "whitespace-only sysfs rejected");
        check(HudTelemetryMath.parseGpuBusySysfs(null, 0, true) == -1, "null buf rejected");
        check(parseGpu("99999999999999999999 100000000000000000000\n", true) == -1, "uint64 overflow rejected");
        check(parseGpu("5000000000000000000 8000000000000000000\n", true) == 63, "large long ratio avoids busy*100 overflow");
        check(HudTelemetryMath.computeGpuBusyRatioPct(-1L, 1000L) == -1, "ratio negative busy -> -1");
        check(HudTelemetryMath.computeGpuBusyRatioPct(100L, -1L) == -1, "ratio negative total -> -1");
        check(HudTelemetryMath.computeGpuBusyRatioPct(Long.MAX_VALUE / 2L, Long.MAX_VALUE) == 50, "ratio Long.MAX_VALUE safe");

        /* 2. SELinux-blocked sysfs (-1) -> native gpu_busy_ms / frame_ms fallback */
        check(HudTelemetryMath.resolveGpuPct(-1, 12.0f, 16.0f) == 75, "fallback 12/16ms -> 75%");
        check(HudTelemetryMath.resolveGpuPct(-1, 0.0f, 16.6f) == 0, "fallback measured 0ms/16.6ms -> 0%");
        check(HudTelemetryMath.resolveGpuPct(-1, 22.5f, 16.6f) == 100, "fallback >100% clamps to 100%");
        check(HudTelemetryMath.resolveGpuPct(83, 12.0f, 16.0f) == 83, "valid sysfs takes precedence over fallback");
        check(HudTelemetryMath.resolveGpuPct(120, 12.0f, 16.0f) == 100, "sysfs >100% clamped");

        /* 3. Edge cases: frame_ms == 0, negative, NaN/Inf, extreme float ratio */
        check(HudTelemetryMath.computeGpuPctFromTiming(10f, 0f) == -1, "frame_ms == 0 -> -1");
        check(HudTelemetryMath.computeGpuPctFromTiming(10f, -16f) == -1, "frame_ms < 0 -> -1");
        check(HudTelemetryMath.computeGpuPctFromTiming(-1f, 16.6f) == -1, "gpu_busy_ms < 0 -> -1");
        check(HudTelemetryMath.computeGpuPctFromTiming(Float.NaN, 16.6f) == -1, "NaN gpu_busy_ms -> -1");
        check(HudTelemetryMath.computeGpuPctFromTiming(10f, Float.NaN) == -1, "NaN frame_ms -> -1");
        check(HudTelemetryMath.computeGpuPctFromTiming(Float.POSITIVE_INFINITY, 16.6f) == -1, "Inf gpu_busy_ms -> -1");
        check(HudTelemetryMath.computeGpuPctFromTiming(10f, Float.POSITIVE_INFINITY) == -1, "Inf frame_ms -> -1");
        check(HudTelemetryMath.computeGpuPctFromTiming(Float.MAX_VALUE, Float.MIN_VALUE) == 100, "extreme float ratio clamps to 100");

        /* 4. Both sysfs AND native GPU timing unavailable -> GPU segment cleanly hidden (never GPU 0%) */
        int hiddenGpu = HudTelemetryMath.resolveGpuPct(-1, -1f, 16.6f);
        check(hiddenGpu == -1, "both unavailable -> -1");
        StringBuilder sb = new StringBuilder();
        HudTelemetryMath.formatLudashiLine(sb, HudTelemetryMath.MODE_LUDASHI, HudTelemetryMath.F_ALL,
                60f, 16.6f, "DXVK", hiddenGpu, -1, -1f, 52, 4.2f, 38f);
        String hiddenLine = sb.toString();
        check("FPS 60 | DXVK | RAM 52% | PWR 4.2W | BAT 38°C".equals(hiddenLine),
                "GPU hidden cleanly when both unavailable: " + hiddenLine);
        check(!hiddenLine.contains("GPU") && !hiddenLine.contains("0%") && !hiddenLine.contains("| |"),
                "no misleading GPU 0% or dead separator: " + hiddenLine);

        /* Verify fallback GPU % renders cleanly in Ludashi line */
        int fbGpu = HudTelemetryMath.resolveGpuPct(-1, 13.3f, 16.6f);
        check(fbGpu == 80, "fallback 13.3/16.6 -> 80%");
        HudTelemetryMath.formatLudashiLine(sb, HudTelemetryMath.MODE_LUDASHI, HudTelemetryMath.F_ALL,
                60f, 16.6f, "DXVK", fbGpu, -1, -1f, 52, 4.2f, 38f);
        check("FPS 60 | DXVK | GPU 80% | RAM 52% | PWR 4.2W | BAT 38°C".equals(sb.toString()),
                "Fallback GPU renders cleanly: " + sb);
    }

    private static void testBatteryWattsNormalization() {
        check(Math.abs(HudTelemetryMath.computeWatts(1_500_000, 4000) - 6.0f) < 0.01f, "+uA");
        check(Math.abs(HudTelemetryMath.computeWatts(-1_500_000, 4000) - 6.0f) < 0.01f, "-uA (Realme)");
        check(Math.abs(HudTelemetryMath.computeWatts(1_500, 4000) - 6.0f) < 0.01f, "+mA");
        check(Math.abs(HudTelemetryMath.computeWatts(-1_500, 4000) - 6.0f) < 0.01f, "-mA");
        check(HudTelemetryMath.computeWatts(Integer.MIN_VALUE, 4000) < 0f, "INT_MIN invalid");
        check(HudTelemetryMath.computeWatts(0, 4000) < 0f, "0 invalid");
        check(HudTelemetryMath.computeWatts(1_500_000, 0) < 0f, "0mV invalid");
        check(HudTelemetryMath.computeRamPct(10_000L, 2_300L) == 77, "RAM 77%");
        check(HudTelemetryMath.computeRamPct(0L, 0L) == -1, "RAM 0 total -> -1");
    }

    private static void testPaletteThermalAndMigration() {
        check(HudTelemetryMath.fpsColor(30f) == 0xFF4ADE80, "FPS 30 green");
        check(HudTelemetryMath.fpsColor(25f) == 0xFFFBBF24, "FPS 25 yellow");
        check(HudTelemetryMath.fpsColor(19.9f) == 0xFFF87171, "FPS <20 red");
        check(HudTelemetryMath.tempColor(39f, 0) == 0xFFFF8A65, "normal temp");
        check(HudTelemetryMath.tempColor(42f, 0) == 0xFFEF4444, ">=42C red");
        check(HudTelemetryMath.tempColor(38f, 3) == 0xFFEF4444, "SEVERE thermal red");
        check(HudTelemetryMath.alertColor(0L, HudTelemetryMath.COL_PRO_VAL) == 0xFFE2E8F0, "normal AHB/AA");
        check(HudTelemetryMath.alertColor(1L, HudTelemetryMath.COL_PRO_VAL) == 0xFFFF6B4A, "alert AHB/AA");
        check(HudTelemetryMath.bridgeToMode(0) == HudTelemetryMath.MODE_OFF, "0->OFF");
        check(HudTelemetryMath.bridgeToMode(1) == HudTelemetryMath.MODE_MINI, "1->MINI");
        check(HudTelemetryMath.bridgeToMode(2) == HudTelemetryMath.MODE_LUDASHI, "2->LUDASHI");
        check(HudTelemetryMath.bridgeToMode(3) == HudTelemetryMath.MODE_LUDASHI, "legacy 3->LUDASHI");
        check(HudTelemetryMath.bridgeToMode(4) == HudTelemetryMath.MODE_PRO, "legacy 4->PRO");
        check(PlaySettings.migrateHudMode(3) == LauncherBridge.HUD_STRIP, "PlaySettings migrate 3->2");
    }

    private static void testPureJavaZeroAllocAndNoAndroidX() throws IOException {
        Path root = Paths.get("android/w7_2a_launcher/src/dev/aotx64/launcher");
        if (!Files.isDirectory(root)) return;
        for (String pure : new String[]{ "HudLayoutSolver.java", "HudTelemetryMath.java" }) {
            String s = new String(Files.readAllBytes(root.resolve(pure)), StandardCharsets.UTF_8);
            check(!s.contains("import android."), pure + " must not import android.*");
        }
        for (String f : new String[]{
            "HudLayoutSolver.java", "HudTelemetryMath.java", "PerfHudView.java",
            "PlaySettings.java", "InGameDrawerView.java", "GameSurfaceActivity.java",
            "VirtualGamepadView.java", "PadState.java", "TouchOverlayView.java"
        }) {
            String s = new String(Files.readAllBytes(root.resolve(f)), StandardCharsets.UTF_8);
            check(!s.contains("androidx.") && !s.contains("com.google.android.material"),
                    f + " must have zero AndroidX/Material");
        }
        String hud = new String(Files.readAllBytes(root.resolve("PerfHudView.java")), StandardCharsets.UTF_8);
        int start = hud.indexOf("protected void onDraw(Canvas c)");
        int end = hud.indexOf("private void drawSparkline(");
        check(start > 0 && end > start, "located onDraw()");
        String body = hud.substring(start, end);
        check(!body.contains("new ") && !body.contains("String.format")
                && !body.contains("valueOf(") && !body.contains(".toString()"),
                "onDraw() must be zero-allocation");
    }
}
