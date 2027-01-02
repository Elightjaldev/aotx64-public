package dev.aotx64.launcher;

import android.content.Context;
import android.content.Intent;
import android.content.res.AssetManager;
import android.os.Bundle;
import android.util.Log;
import android.view.Surface;
import static android.view.KeyEvent.*;

import java.io.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.zip.ZipEntry;
import java.util.zip.ZipInputStream;

/** Pure-SDK JNI bridge and shared contract for the aotx64 Android launcher. */
public final class LauncherBridge {

    public static final String LOG_TAG = "AOTX_W7_2A";
    public static final String EXTRA_PRESET = "aotx.preset";
    public static final String PRESET_DX11_WINDOW_PROBE = "dx11_window_probe";
    public static final String PRESET_WINE_EXPLORER = "wine_explorer";
    public static final String EXTRA_EXE_PATH = "aotx.exe_path";
    public static final String EXTRA_AOT_PATH = "aotx.aot_path";
    public static final String EXTRA_ENABLE_PGO = "aotx.pgo";
    public static final String EXTRA_ENABLE_LRCPC2 = "aotx.lrcpc2";
    public static final String EXTRA_ENABLE_FAST_FP = "aotx.fast_fp";
    public static final String EXTRA_ENABLE_PIN_TOPOLOGY = "aotx.pin_topology";
    public static final String EXTRA_ENABLE_ADPF = "aotx.adpf";
    public static final String EXTRA_RENDER_720P = "aotx.render_720p";
    public static final String EXTRA_SHOW_HUD = "aotx.hud";
    public static final String EXTRA_AUTO_FINISH = "aotx.auto_finish";
    public static final String EXTRA_TEST_RESIZE = "aotx.test_resize";
    public static final String EXTRA_TEST_WIDTH = "aotx.test_width";
    public static final String EXTRA_TEST_HEIGHT = "aotx.test_height";
    public static final String EXTRA_TEST_STOP = "aotx.test_stop";
    public static final String ACTION_CONTROL = "dev.aotx64.launcher.ACTION_CONTROL";
    public static final String EXTRA_UPSCALE_MODE = "aotx.upscale_mode";
    public static final String EXTRA_SHARPNESS = "aotx.sharpness";
    public static final String EXTRA_RENDER_PRESET = "aotx.render_preset";
    public static final String EXTRA_DRIVER_POLICY = "aotx.driver_policy";
    public static final String EXTRA_DRIVER_PATH = "aotx.driver_path", EXTRA_INPUT_PRESET = "aotx.input_preset";
    public static final String EXTRA_LAUNCH_MODE = "aotx.launch_mode", EXTRA_GAME_ID = "aotx.game_id", EXTRA_GAME_NAME = "aotx.game_name";
    public static final String EXTRA_CWD = "aotx.cwd", EXTRA_ARGS = "aotx.args", EXTRA_ENV_KV = "aotx.env_kv";
    public static final String EXTRA_FPS_LIMIT = "aotx.fps_limit", EXTRA_ASPECT_MODE = "aotx.aspect_mode", EXTRA_TSO_MODE = "aotx.tso_mode";
    public static final String EXTRA_PDATA_OPT = "aotx.pdata_opt", EXTRA_AUDIO_SAFE = "aotx.audio_safe", EXTRA_AUDIO_BUF_MULT = "aotx.audio_buf_mult";
    public static final String EXTRA_STICK_FLOATING = "aotx.stick_floating", EXTRA_SENS_X = "aotx.sens_x", EXTRA_SENS_Y = "aotx.sens_y";
    public static final String EXTRA_DEADZONE = "aotx.deadzone", EXTRA_HUD_MODE = "aotx.hud_mode", EXTRA_HUD_ALPHA = "aotx.hud_alpha";
    public static final String EXTRA_PROFILE_NAME = "aotx.profile_name", EXTRA_HAPTICS = "aotx.haptics";
    public static final String EXTRA_DCACHE_EXEC = "aotx.dcache_exec", EXTRA_CPU_ENGINE = "aotx.cpu_engine";
    public static final String EXTRA_SIZE_PRESET = "aotx.size", EXTRA_JIT_MODE = "aotx.jit", EXTRA_SCALE_MODE = "aotx.scale";
    public static final String RESULT_EXIT_CODE = "aotx.res_exit_code", RESULT_GAME_NAME = "aotx.res_game_name";
    public static final String RESULT_EARLY_CRASH = "aotx.res_early_crash", RESULT_LOG_TAIL = "aotx.res_log_tail";
    public static final int LAUNCH_MODE_GAME = 0, LAUNCH_MODE_EXPLORER = 1, LAUNCH_MODE_WINECFG = 2, LAUNCH_MODE_TASKMGR = 3;
    public static final int ASPECT_FIT = 0, ASPECT_FILL = 1, ASPECT_16_9 = 2, ASPECT_16_10 = 3, ASPECT_4_3 = 4, ASPECT_NATIVE = 5;
    public static final int TSO_OFF = 0, TSO_LRCPC2 = 1, TSO_BARRIER = 2;
    public static final int HUD_OFF = 0, HUD_PILL = 1, HUD_STRIP = 2, HUD_DETAILED = 3, HUD_ENGINEER = 4;

    public static final int UPSCALE_OFF = 0, UPSCALE_SGSR1 = 1, UPSCALE_SGSR1_HQ = 2, UPSCALE_NIS = 3, UPSCALE_INTEGER = 4;
    public static final int RENDER_NATIVE = 0, RENDER_540P = 1, RENDER_720P = 2, RENDER_900P = 3, RENDER_1080P = 4;
    public static final int DRIVER_AUTO = 0, DRIVER_SYSTEM = 1, DRIVER_TURNIP_PREFERRED = 2;
    public static final int INPUT_PRESET_EXPLORER = 0, INPUT_PRESET_XBOX = 1, INPUT_PRESET_PC_FPS = 2, INPUT_PRESET_PC_RTS = 3;
    public static final int MOUSE_DIRECT = 0, MOUSE_TRACKPAD = 1, MOUSE_FPS_RAW = 2;
    public static final int XINPUT_DPAD_UP = 0x0001, XINPUT_DPAD_DOWN = 0x0002, XINPUT_DPAD_LEFT = 0x0004, XINPUT_DPAD_RIGHT = 0x0008;
    public static final int XINPUT_START = 0x0010, XINPUT_BACK = 0x0020, XINPUT_LTHUMB = 0x0040, XINPUT_RTHUMB = 0x0080;
    public static final int XINPUT_LB = 0x0100, XINPUT_RB = 0x0200, XINPUT_A = 0x1000, XINPUT_B = 0x2000, XINPUT_X = 0x4000, XINPUT_Y = 0x8000;
    public static final int MET_F_LEN = 8, MET_I_LEN = 72;
    public static final int MET_F_LEN_EX = 14, MET_I_LEN_EX = 86;
    public static final int MET_F_FPS = 0, MET_F_LOW1 = 1, MET_F_LOW01 = 2, MET_F_P50 = 3, MET_F_P99 = 4, MET_F_AVG = 5, MET_F_THERMAL = 6, MET_F_UP_P50 = 7;
    public static final int MET_F_RSS_MB = 8, MET_F_AOT_PCT = 9, MET_F_STAGE1_RATE = 10, MET_F_SRC_W = 11, MET_F_SRC_H = 12, MET_F_DST_W = 13;
    public static final int MET_I_CPU0 = 0, MET_I_CPU1 = 1, MET_I_CPU2 = 2, MET_I_UPSCALE = 3, MET_I_DRIVER = 4, MET_I_AUDIO = 5, MET_I_PRESET = 6, MET_I_GRAPH_N = 7, MET_I_GRAPH_OFF = 8;
    public static final int MET_I_DST_H = 72, MET_I_ASPECT = 73, MET_I_WX_TOTAL = 74, MET_I_FLAGS_MASK = 75, MET_I_AOT_HITS = 76, MET_I_STAGE1_STEPS = 77;
    public static final int MET_I_RUNNING = 78, MET_I_EXIT_CODE = 79, MET_I_FRAMES = 80, MET_I_SWAPCHAIN_RECREATES = 81, MET_I_AUDIO_BUF_MULT = 82, MET_I_LAUNCH_MODE = 83;
    public static final int MET_I_JIT_HITS = 84, MET_I_JIT_BLOCKS = 85;
    public static final int MET_F_LEN_64 = 16, MET_I_LEN_64 = 90, MET_L_LEN = 13;
    public static final int MET_F_CPU_FRAME_MS = 14, MET_F_GPU_FRAME_MS = 15;
    public static final int MET_I_CPU_ENGINE = 86, MET_I_RENDER_BACKEND = 87, MET_I_AHB_ACTIVE = 88, MET_I_JIT_FAST = 89;
    public static final int ENGINE_AOTX64 = 0, ENGINE_FEX = 1, ENGINE_BOX64 = 2;
    public static final int BACKEND_UNKNOWN = 0, BACKEND_DXVK = 1, BACKEND_D3D9 = 2, BACKEND_VK = 3;
    public static final int MET_L_AOT_HITS = 0, MET_L_STAGE1_STEPS = 1, MET_L_FRAMES = 2, MET_L_SWAPCHAIN_RECREATES = 3;
    public static final int MET_L_JIT_HITS = 4, MET_L_JIT_BLOCKS = 5, MET_L_DCACHE_HITS = 6, MET_L_DCACHE_LOAD_HITS = 7;
    public static final int MET_L_EC_EXITS = 8, MET_L_AHB_STAGED = 9, MET_L_AAUDIO_XRUNS = 10, MET_L_BTCPU_SIM_CALLS = 11, MET_L_AHB_FRAMES = 12;

    private static final String MARKER_FILENAME = ".assets_marker_v1";
    private static final int IO_BUF_SIZE = 65536;
    private static final Set<String> BLOCKED_ENV_EXACT = new HashSet<>(Arrays.asList(
            "HODLL64",
            "PATH", "HOME", "TMPDIR", "TEMP", "TMP", "SHELL", "IFS", "ENV", "BASH_ENV", "GCONV_PATH",
            "HOSTALIASES", "LOCALDOMAIN", "RES_OPTIONS"));
    private static final String[] BLOCKED_ENV_PREFIXES = { "LD_", "DYLD_", "AOTX_", "XDG_", "MALLOC_", "ANDROID_", "VK_", "WINE" };
    private static volatile boolean sEnvInitialized = false;

    static {
        if (System.getProperty("aotx.jvm.test") == null) {
            try { System.loadLibrary("aotx_launcher_jni"); }
            catch (UnsatisfiedLinkError e) {
                if ("Dalvik".equalsIgnoreCase(System.getProperty("java.vm.name"))) throw e;
            }
        }
    }

    // Android key codes are not Win32 VKs; Android hardware scans are not PC set 1.
    // Keep E0 in the high byte for the native consumer, including keypad Enter.
    private static final int[] ANDROID_VK = new int[KEYCODE_NUMPAD_EQUALS + 1];
    private static final int[] WIN_SCAN = new int[256];
    private static void bind(int key, int vk, int scan) {
        ANDROID_VK[key] = vk;
        WIN_SCAN[vk] = scan;
    }
    static {
        int[] letters = {0x1e,0x30,0x2e,0x20,0x12,0x21,0x22,0x23,0x17,0x24,0x25,0x26,0x32,
                         0x31,0x18,0x19,0x10,0x13,0x1f,0x14,0x16,0x2f,0x11,0x2d,0x15,0x2c};
        for (int i = 0; i < 26; i++) bind(KEYCODE_A + i, 'A' + i, letters[i]);
        int[] keypad = {0x52,0x4f,0x50,0x51,0x4b,0x4c,0x4d,0x47,0x48,0x49};
        for (int i = 0; i < 10; i++) {
            bind(KEYCODE_0 + i, '0' + i, i == 0 ? 0x0b : i + 1);
            bind(KEYCODE_NUMPAD_0 + i, 0x60 + i, keypad[i]);
        }
        for (int i = 0; i < 12; i++) bind(KEYCODE_F1 + i, 0x70 + i, i < 10 ? 0x3b + i : 0x57 + i - 10);
        bind(KEYCODE_ESCAPE, 0x1b, 0x01); bind(KEYCODE_TAB, 0x09, 0x0f);
        bind(KEYCODE_DEL, 0x08, 0x0e); bind(KEYCODE_FORWARD_DEL, 0x2e, 0xe053);
        bind(KEYCODE_ENTER, 0x0d, 0x1c); bind(KEYCODE_SPACE, 0x20, 0x39);
        bind(KEYCODE_SHIFT_LEFT, 0xa0, 0x2a); bind(KEYCODE_SHIFT_RIGHT, 0xa1, 0x36);
        bind(KEYCODE_CTRL_LEFT, 0xa2, 0x1d); bind(KEYCODE_CTRL_RIGHT, 0xa3, 0xe01d);
        bind(KEYCODE_ALT_LEFT, 0xa4, 0x38); bind(KEYCODE_ALT_RIGHT, 0xa5, 0xe038);
        bind(KEYCODE_META_LEFT, 0x5b, 0xe05b); bind(KEYCODE_META_RIGHT, 0x5c, 0xe05c);
        bind(KEYCODE_CAPS_LOCK, 0x14, 0x3a); bind(KEYCODE_MENU, 0x5d, 0xe05d);
        bind(KEYCODE_DPAD_LEFT, 0x25, 0xe04b); bind(KEYCODE_DPAD_RIGHT, 0x27, 0xe04d);
        bind(KEYCODE_DPAD_UP, 0x26, 0xe048); bind(KEYCODE_DPAD_DOWN, 0x28, 0xe050);
        bind(KEYCODE_MOVE_HOME, 0x24, 0xe047); bind(KEYCODE_MOVE_END, 0x23, 0xe04f);
        bind(KEYCODE_PAGE_UP, 0x21, 0xe049); bind(KEYCODE_PAGE_DOWN, 0x22, 0xe051);
        bind(KEYCODE_INSERT, 0x2d, 0xe052); bind(KEYCODE_SYSRQ, 0x2c, 0xe037);
        bind(KEYCODE_SCROLL_LOCK, 0x91, 0x46); bind(KEYCODE_NUM_LOCK, 0x90, 0xe045);
        bind(KEYCODE_NUMPAD_MULTIPLY, 0x6a, 0x37); bind(KEYCODE_NUMPAD_DIVIDE, 0x6f, 0xe035);
        bind(KEYCODE_NUMPAD_SUBTRACT, 0x6d, 0x4a); bind(KEYCODE_NUMPAD_ADD, 0x6b, 0x4e);
        bind(KEYCODE_NUMPAD_DOT, 0x6e, 0x53); ANDROID_VK[KEYCODE_NUMPAD_ENTER] = 0x0d;
        bind(KEYCODE_MINUS, 0xbd, 0x0c); bind(KEYCODE_EQUALS, 0xbb, 0x0d);
        bind(KEYCODE_LEFT_BRACKET, 0xdb, 0x1a); bind(KEYCODE_RIGHT_BRACKET, 0xdd, 0x1b);
        bind(KEYCODE_SEMICOLON, 0xba, 0x27); bind(KEYCODE_APOSTROPHE, 0xde, 0x28);
        bind(KEYCODE_GRAVE, 0xc0, 0x29); bind(KEYCODE_BACKSLASH, 0xdc, 0x2b);
        bind(KEYCODE_COMMA, 0xbc, 0x33); bind(KEYCODE_PERIOD, 0xbe, 0x34);
        bind(KEYCODE_SLASH, 0xbf, 0x35);
        // Overlay combos use generic Shift, Ctrl and Alt.
        for (int i = 0; i < 3; i++) WIN_SCAN[0x10 + i] = WIN_SCAN[0xa0 + i * 2];
    }
    static int androidVk(int key) { return key >= 0 && key < ANDROID_VK.length ? ANDROID_VK[key] : 0; }
    static int winScan(int vk) { return vk >= 0 && vk < WIN_SCAN.length ? WIN_SCAN[vk] : 0; }
    static int androidScan(int key) { return key == KEYCODE_NUMPAD_ENTER ? 0xe01c : winScan(androidVk(key)); }

    private LauncherBridge() {}

    public static native int nativeInitEnv(String filesDir, String cacheDir, String nativeLibDir);
    static native int nativeFinishImport(String dir, String tmp, String name, long size);
    public static native int nativeStartSession(
            String exePath, String aotPath, boolean enablePgo, boolean enableLrcpc2,
            boolean enableFastFp, boolean enablePinTopology, boolean enableAdpf,
            int renderWidth, int renderHeight);
    public static native void nativeStopSession();
    public static native int nativeSetSurface(Surface surface, int width, int height, int gameHz);
    public static native int nativeOnSurfaceChanged(Surface surface, int width, int height);
    public static native void nativeOnSurfaceDestroyed();
    public static native void nativeOnPause();
    public static native void nativeOnResume();
    public static native String nativeGetTelemetryJson();
    public static native long nativeGetCacheSizeBytes(String cacheDir);
    public static native int nativeClearAotCache(String cacheDir);
    public static native String nativeGetRuntimeInfoJson();
    public static native int nativeSetUpscalerConfig(int mode, float sharpness, int renderPreset);
    public static native int nativeConfigureVulkanDriver(int policy, String customDriverPath);
    public static native int nativeRunDriverFallbackSelfTest(String filesDir);
    public static native int nativeIpcSelfTest();
    public static native int nativeAudioSelfTest();
    public static native int nativeSendMouseEvent(int mode, float xOrDx, float yOrDy, int buttonsMask, int wheelDelta, boolean isRelative);
    public static native int nativeSendKeyEvent(int winVk, int scanCode, boolean pressed);
    public static native int nativeSendGamepadState(int slot, boolean connected, int buttonsMask, int leftTrigger, int rightTrigger, int thumbLx, int thumbLy, int thumbRx, int thumbRy, boolean isPhysical);
    public static native int nativeSetInputPreset(int preset, int mouseMode, float sensX, float sensY, float deadzone, boolean rmbToggle);
    public static native int nativeGetMetricsSnapshot(float[] outFloats, int[] outInts);
    public static native int nativeGetMetricsSnapshot64(float[] outFloats, int[] outInts, long[] outLongs);
    private static native int nativeSetDriveD(Context app);
    public static native int nativeStartSessionEx(
            int launchMode, String exePath, String aotPath, String cwd, String args, String envKv,
            boolean enablePgo, int tsoMode, boolean enableFastFp, boolean pdataStackOpt,
            boolean enablePinTopology, boolean enableAdpf, int renderWidth, int renderHeight,
            int fpsLimit, int aspectMode, boolean audioSafe, int audioBufMult);
    public static native int nativeSetAspectMode(int aspectMode);
    static native void nativePlaySettings(boolean interactive,int volume);
    static native int nativePlayStatus(boolean report);
    public static native int nativeSetAudioConfig(boolean safeMode, int bufMult);
    public static native String nativeGetLastStderrTail(int maxLines);
    public static native String nativeListAotCacheJson(String cacheDir);
    static native int nativeFinishImportAny(String dir, String tmp, String name, long size, String requiredExt);
    public static native String nativeListCpuEnginesJson(String filesDir);
    public static native int nativeSetCpuEngine(String engine);
    public static native int nativeSetDcacheExec(boolean enabled);

    private static File canonDir(File dir) {
        if (dir == null) return null;
        try { return dir.getCanonicalFile(); } catch (IOException ignored) { return dir; }
    }

    public static File getPresetDir(Context ctx) { return new File(canonDir(ctx.getFilesDir()), "preset"); }
    public static File getPresetExeFile(Context ctx) { return new File(getPresetDir(ctx), "dx11_window_probe.exe"); }
    public static File getPresetPgoAotFile(Context ctx) { return new File(getPresetDir(ctx), "dx11_window_probe.pgo.aot"); }
    public static File getPresetBaseAotFile(Context ctx) { return new File(getPresetDir(ctx), "dx11_window_probe.aot"); }
    public static File getGamesDir(Context ctx) { return new File(canonDir(ctx.getFilesDir()), "games"); }
    public static File getDriversDir(Context ctx) { return new File(canonDir(ctx.getFilesDir()), "drivers"); }
    public static File getProfilesDir(Context ctx) { return new File(canonDir(ctx.getFilesDir()), "profiles"); }
    public static File getBenchmarksDir(Context ctx) { return new File(canonDir(ctx.getFilesDir()), "benchmarks"); }

    public static File getExternalGamesDir(Context ctx) {
        if (ctx == null) return null;
        try {
            File d = ctx.getExternalFilesDir("games");
            if (d != null && !d.isDirectory()) d.mkdirs();
            return (d != null && d.isDirectory()) ? canonDir(d) : null;
        } catch (RuntimeException ignored) { return null; }
    }

    static final String SHARED_GAMES = "/storage/emulated/0/games";

    static boolean sharedGranted() {
        return android.os.Build.VERSION.SDK_INT >= 30 && android.os.Environment.isExternalStorageManager();
    }

    static File sharedGames() {
        File root = new File(SHARED_GAMES);
        try {
            if (sharedGranted() && root.equals(root.getCanonicalFile()) && root.isDirectory()
                    && root.canRead() && root.canExecute()) return root;
        } catch (IOException | SecurityException ignored) { }
        return null;
    }

    // Called by JNI with the application Context, not a path from the launch request.
    private static String appGamesPath(Context app) {
        File dir = getExternalGamesDir(app);
        return dir == null ? "" : dir.getAbsolutePath();
    }

    static File getEffectiveGamesDir(Context ctx) {
        File shared = sharedGames();
        return shared != null ? shared : getGamesDir(ctx);
    }

    public static synchronized int ensureEnvInitialized(Context ctx) {
        Context app = ctx.getApplicationContext();
        try {
            ensurePresetExtracted(app);
            if (!sEnvInitialized) stagePacks(app);
            importExternalCpuPack(app);
        } catch (IOException e) {
            Log.e(LOG_TAG, "Asset extraction failed", e);
            return -1;
        }
        if (sEnvInitialized) return nativeSetDriveD(app);
        String libDir = app.getApplicationInfo().nativeLibraryDir;
        int rc;
        try {
            rc = nativeInitEnv(app.getFilesDir().getCanonicalPath(), app.getCacheDir().getCanonicalPath(),
                    libDir != null ? libDir : "");
        } catch (IOException e) { Log.e(LOG_TAG, "Invalid private roots", e); return -1; }
        if (rc == 0) { sEnvInitialized = true; return nativeSetDriveD(app); }
        else Log.e(LOG_TAG, "nativeInitEnv failed rc=" + rc);
        return rc;
    }

    /** Idempotently extracts assets/preset/*, optional wine/dxvk trees, and assets/wine_runtime.zip. */
    public static synchronized boolean ensurePresetExtracted(Context ctx) throws IOException {
        Context app = ctx.getApplicationContext();
        File filesDir = app.getFilesDir(), presetDir = getPresetDir(app);
        mkdirsOrThrow(filesDir);
        mkdirsOrThrow(presetDir);
        mkdirsOrThrow(getGamesDir(app));
        mkdirsOrThrow(getDriversDir(app));
        mkdirsOrThrow(getProfilesDir(app));
        mkdirsOrThrow(getBenchmarksDir(app));
        mkdirsOrThrow(new File(app.getCacheDir(), "aot_cache"));

        AssetManager am = app.getAssets();
        String fingerprint = computeApkFingerprint(app);
        File marker = new File(filesDir, MARKER_FILENAME);
        boolean hasWineZip = assetExists(am, "wine_runtime.zip");
        if (marker.isFile() && fingerprint.equals(readSmallText(marker))) {
            boolean presetOk = !assetExists(am, "preset/dx11_window_probe.exe") || getPresetExeFile(app).isFile();
            boolean wineOk = !hasWineZip || new File(filesDir, "wine").isDirectory();
            if (presetOk && wineOk) return getPresetExeFile(app).isFile();
        }

        extractAssetTree(am, "preset", presetDir);
        extractAssetTree(am, "wine", new File(filesDir, "wine"));
        extractAssetTree(am, "dxvk", new File(filesDir, "dxvk"));
        if (hasWineZip) extractZipAsset(am, "wine_runtime.zip", filesDir);

        // W10 used Wine's d3d9 etc. Do not let stale managed copies win on update.
        if (hasWineZip && new File(filesDir,"w11-backend").isFile()) {
            for (String dll:new String[]{"d3d8.dll","d3d9.dll","d3d10core.dll","d3d11.dll","dxgi.dll"}) {
                File src=new File(filesDir,"dxvk/"+dll);
                try (FileInputStream in=new FileInputStream(src)) {
                    copyStreamAtomically(in,new File(filesDir,"wine/lib/wine/aarch64-windows/"+dll));
                }
            }
        }
        writeSmallText(marker, fingerprint);
        return getPresetExeFile(app).isFile();
    }

    private static String computeApkFingerprint(Context ctx) {
        String src = ctx.getApplicationInfo().sourceDir;
        if (src != null && !src.isEmpty()) {
            File apk = new File(src);
            if (apk.isFile()) return apk.lastModified() + ":" + apk.length();
        }
        return "0.7.2a";
    }

    private static boolean assetExists(AssetManager am, String path) {
        try (InputStream in = am.open(path)) { return in != null; }
        catch (IOException ignored) { return false; }
    }

    private static void extractAssetTree(AssetManager am, String assetPath, File dstDir) throws IOException {
        String[] children = am.list(assetPath);
        if (children == null || children.length == 0) return;
        mkdirsOrThrow(dstDir);
        for (String name : children) {
            if (name == null || name.isEmpty() || ".".equals(name) || "..".equals(name)) continue;
            String childAsset = assetPath + "/" + name;
            File childDst = new File(dstDir, name);
            String[] grand = am.list(childAsset);
            if (grand != null && grand.length > 0) extractAssetTree(am, childAsset, childDst);
            else try (InputStream in = am.open(childAsset)) { copyStreamAtomically(in, childDst); }
        }
    }

    private static void extractZipAsset(AssetManager am, String assetName, File dstRoot) throws IOException {
        String rootCanonical = dstRoot.getCanonicalPath() + File.separator;
        byte[] buf = new byte[IO_BUF_SIZE];
        try (ZipInputStream zis = new ZipInputStream(new BufferedInputStream(am.open(assetName), IO_BUF_SIZE))) {
            ZipEntry entry;
            while ((entry = zis.getNextEntry()) != null) {
                String rel = sanitizeRelPath(entry.getName());
                if (rel == null) { zis.closeEntry(); continue; }
                File out = new File(dstRoot, rel);
                if (!out.getCanonicalPath().startsWith(rootCanonical)) {
                    throw new IOException("Zip entry escapes root: " + rel);
                }
                if (entry.isDirectory()) {
                    mkdirsOrThrow(out);
                } else {
                    if (out.getParentFile() != null) mkdirsOrThrow(out.getParentFile());
                    File tmp = new File(out.getPath() + ".tmp");
                    try (OutputStream os = new BufferedOutputStream(new FileOutputStream(tmp), IO_BUF_SIZE)) {
                        int n;
                        while ((n = zis.read(buf)) > 0) os.write(buf, 0, n);
                    } catch (IOException e) { tmp.delete(); throw e; }
                    replaceFile(tmp, out);
                }
                zis.closeEntry();
            }
        }
    }

    private static String sanitizeRelPath(String raw) {
        if (raw == null) return null;
        String s = raw.replace('\\', '/');
        while (s.startsWith("/")) s = s.substring(1);
        while (s.startsWith("./")) s = s.substring(2);
        if (s.isEmpty() || ".".equals(s)) return null;
        for (String p : s.split("/")) if ("..".equals(p)) return null;
        return s;
    }

    static String radar(Context ctx, String path, int code, String tail) {
        String arch = path == null ? "" : PeMachine.badge(new File(path));
        if (arch.isEmpty()) arch = "?";
        boolean x86 = arch.startsWith("x86");
        String backend = x86 && "wined3d".equals(readSmallText(new File(ctx.getFilesDir(), "w11-backend")))
                ? "WineD3D (D3D9)" : "DXVK";
        String summary = CompatRadar.describe(tail, x86 ? "x86 WoW64" : arch, backend, code);
        try {
            String json = new org.json.JSONObject().put("architecture", arch).put("graphics", backend)
                    .put("exit_code", code).put("summary", summary).toString();
            copyStreamAtomically(new ByteArrayInputStream(json.getBytes(StandardCharsets.UTF_8)),
                    new File(ctx.getFilesDir(), "compat_radar.json"));
        } catch (IOException | org.json.JSONException e) { Log.w(LOG_TAG, "Radar", e); }
        return summary;
    }

    // Only PE add-ons, never an ELF search directory. Opt in by pinning each
    // file in compat_packs/{x64,x86}/enabled.sha256 (sha256, two spaces, name).
    private static void stagePacks(Context context) throws IOException {
        File root = context.getExternalFilesDir("compat_packs");
        for (String arch : new String[]{"x86", "x64"}) {
            File out = new File(context.getFilesDir(), "w11-packs/"+
                    (arch.equals("x86") ? "i386-windows" : "aarch64-windows"));
            File[] old = out.listFiles();
            if (old!=null) for (File f:old) if (!f.delete()) throw new IOException("Stale PE pack");
            if (root==null) continue;
            File dir=new File(root,arch), list=new File(dir,"enabled.sha256");
            if (!list.isFile() || !list.equals(list.getCanonicalFile()) || list.length()>4096) continue;
            for (String line:readSmallText(list).split("\n")) {
                if (!line.matches("[a-f0-9]{64}  [a-z0-9_-]{1,60}\\.dll")) continue;
                String name=line.substring(66);
                // No replacement of Wine, W9 drivers, DXVK or the translation DLLs.
                String rel=arch.equals("x86")?"wine/x86/lib/wine/i386-windows/":"wine/lib/wine/aarch64-windows/";
                if (new File(context.getFilesDir(),rel+name).exists() || name.startsWith("aotx") ||
                        name.startsWith("api-ms-") || name.startsWith("ext-ms-")) continue;
                File dll=new File(dir,name), dst=new File(out,name);
                if (!dll.equals(dll.getCanonicalFile()) || !dll.isFile() || dll.length()>64L*1024*1024) continue;
                try (FileInputStream in=new FileInputStream(dll)) {
                    java.security.MessageDigest md=java.security.MessageDigest.getInstance("SHA-256");
                    copyStreamAtomically(new java.security.DigestInputStream(in,md),dst);
                    String hash=String.format(Locale.ROOT,"%064x",new java.math.BigInteger(1,md.digest()));
                    if (!line.startsWith(hash) || !PeMachine.badge(dst).startsWith(arch)) throw new IOException("Pack mismatch");
                } catch (IOException | java.security.NoSuchAlgorithmException e) {
                    if (dst.exists() && !dst.delete()) throw new IOException("Invalid PE pack",e);
                    Log.w(LOG_TAG,"Rejected PE pack: "+name,e);
                }
            }
        }
    }

    /** Metadata entry for a verified CPU translation engine selectable in the launcher. */
    static final class CpuEngineEntry {
        final String id;
        final String label;
        CpuEngineEntry(String id, String label) { this.id = id; this.label = label; }
    }

    static List<CpuEngineEntry> parseCpuEnginesJson(String json) {
        List<CpuEngineEntry> out = new ArrayList<>();
        out.add(new CpuEngineEntry(PlaySettings.DEFAULT_CPU_ENGINE, "aotx64 (Встроенный)"));
        if (json == null || json.trim().isEmpty()) return out;
        Set<String> seen = new HashSet<>();
        seen.add(PlaySettings.DEFAULT_CPU_ENGINE);
        try {
            org.json.JSONArray arr = new org.json.JSONArray(json);
            for (int i = 0; i < arr.length(); i++) {
                org.json.JSONObject o = arr.optJSONObject(i);
                if (o == null || !o.optBoolean("verified", false)) continue;
                String id = o.optString("id", "").trim().toLowerCase(Locale.ROOT);
                if (!PlaySettings.isValidCpuEngine(id) || !seen.add(id)) continue;
                String label = o.optString("label", id).trim();
                out.add(new CpuEngineEntry(id, label.isEmpty() ? id : label));
            }
        } catch (org.json.JSONException ignored) {}
        return out;
    }

    static String cpuEngineLabel(String id) {
        if ("libarm64ecfex.dll".equals(id)) return "FEXCore ARM64EC (libarm64ecfex.dll)";
        if ("libwow64fex.dll".equals(id)) return "FEXCore WoW64 (libwow64fex.dll)";
        if ("box64ec.dll".equals(id)) return "Box64 ARM64EC (box64ec.dll)";
        if ("wowbox64.dll".equals(id)) return "Box64 WoW64 (wowbox64.dll)";
        return "aotx64 (Встроенный)";
    }

    private static int readU16Le(RandomAccessFile raf, long off) throws IOException {
        raf.seek(off);
        return Short.toUnsignedInt(Short.reverseBytes(raf.readShort()));
    }

    private static long readU32Le(RandomAccessFile raf, long off) throws IOException {
        raf.seek(off);
        return Integer.toUnsignedLong(Integer.reverseBytes(raf.readInt()));
    }

    private static long readU64Le(RandomAccessFile raf, long off) throws IOException {
        raf.seek(off);
        return Long.reverseBytes(raf.readLong());
    }

    private static long rvaToFileOffset(RandomAccessFile raf, long secOff, int numSections, long rva, long need) throws IOException {
        if (numSections <= 0 || numSections > 96) return -1L;
        long fileLen = raf.length();
        for (int i = 0; i < numSections; i++) {
            long sh = secOff + i * 40L;
            if (sh + 40L > fileLen) return -1L;
            long vSize = readU32Le(raf, sh + 8L);
            long vAddr = readU32Le(raf, sh + 12L);
            long rawSize = readU32Le(raf, sh + 16L);
            long rawPtr = readU32Le(raf, sh + 20L);
            long span = Math.max(vSize, rawSize);
            if (rva < vAddr || rva - vAddr >= span) continue;
            long rel = rva - vAddr;
            if (rel + need > rawSize || rawPtr + rel + need > fileLen) return -1L;
            return rawPtr + rel;
        }
        return -1L;
    }

    private static boolean hasValidArm64PeHeader(File dll) {
        try (RandomAccessFile raf = new RandomAccessFile(dll, "r")) {
            long len = raf.length();
            if (len < 0x80 || readU16Le(raf, 0) != 0x5a4d) return false;
            long lfanew = readU32Le(raf, 0x3c);
            if (lfanew < 64 || lfanew > len - 26) return false;
            raf.seek(lfanew);
            if (raf.readInt() != 0x50450000) return false;
            int machine = readU16Le(raf, lfanew + 4);
            int numSections = readU16Le(raf, lfanew + 6);
            int optSize = readU16Le(raf, lfanew + 20);
            long optOff = lfanew + 24;
            if (optSize < 2 || optOff + optSize > len) return false;
            int magic = readU16Le(raf, optOff);
            if (magic != 0x020b) return false;
            if (machine == 0xAA64 || machine == 0xA641 || machine == 0xA64E) return true;
            // llvm-mingw/MSVC ARM64EC DLLs use AMD64 machine (0x8664) with non-zero CHPEMetadataPointer in LoadConfig64.
            if (machine == 0x8664 && optSize >= 200) {
                long numDirs = readU32Le(raf, optOff + 108);
                if (numDirs < 11) return false;
                long lcRva = readU32Le(raf, optOff + 192);
                long lcSize = readU32Le(raf, optOff + 196);
                if (lcRva == 0 || lcSize < 0xD0) return false;
                long lcOff = rvaToFileOffset(raf, optOff + optSize, numSections, lcRva, 0xD0);
                if (lcOff < 0) return false;
                long structSize = readU32Le(raf, lcOff);
                long chpePtr = readU64Le(raf, lcOff + 0xC8);
                return structSize >= 0xD0 && chpePtr != 0L;
            }
            return false;
        } catch (IOException | SecurityException ignored) { return false; }
    }

    /**
     * Lists built-in {@code aotx64} plus verified external CPU DLLs in {@code cpuPackDir}
     * matching {@code enabled.sha256}, the strict allowlist, and ARM64/ARM64EC/ARM64X PE32+ headers.
     */
    static List<CpuEngineEntry> listVerifiedCpuEngines(File cpuPackDir) {
        List<CpuEngineEntry> out = new ArrayList<>();
        out.add(new CpuEngineEntry(PlaySettings.DEFAULT_CPU_ENGINE, cpuEngineLabel(PlaySettings.DEFAULT_CPU_ENGINE)));
        if (cpuPackDir == null) return out;
        try {
            File dirCanon = cpuPackDir.getCanonicalFile();
            if (!dirCanon.isDirectory() || !cpuPackDir.equals(dirCanon)) return out;
            File list = new File(dirCanon, "enabled.sha256");
            if (!list.isFile() || Files.isSymbolicLink(list.toPath())
                    || !list.equals(list.getCanonicalFile()) || list.length() > 4096) return out;
            Set<String> seen = new HashSet<>();
            seen.add(PlaySettings.DEFAULT_CPU_ENGINE);
            String text = readSmallText(list);
            for (String rawLine : text.split("\n")) {
                String line = rawLine.endsWith("\r") ? rawLine.substring(0, rawLine.length() - 1) : rawLine;
                if (!line.matches("[a-f0-9]{64}  [a-z0-9._-]{1,60}\\.dll")) continue;
                String expectedHash = line.substring(0, 64);
                String name = line.substring(66);
                if (PlaySettings.DEFAULT_CPU_ENGINE.equals(name) || !PlaySettings.isValidCpuEngine(name) || seen.contains(name)) continue;
                File dll = new File(dirCanon, name);
                if (!dll.isFile() || Files.isSymbolicLink(dll.toPath())
                        || !dll.equals(dll.getCanonicalFile()) || dll.length() <= 0 || dll.length() > 64L * 1024 * 1024) continue;
                if (!hasValidArm64PeHeader(dll)) continue;
                if (!expectedHash.equals(sha256Hex(dll))) continue;
                seen.add(name);
                out.add(new CpuEngineEntry(name, cpuEngineLabel(name)));
            }
        } catch (IOException | SecurityException ignored) {}
        return out;
    }

    /** Outcome of safe one-way external CPU compat pack import into private storage (OS-08). */
    static final class CpuPackImportResult {
        static final int STATUS_ABSENT = 0;
        static final int STATUS_IMPORTED = 1;
        static final int STATUS_UP_TO_DATE = 2;
        static final int STATUS_REJECTED = 3;

        final int status;
        final int dllCount;
        final String reason;
        final List<String> importedDlls;

        CpuPackImportResult(int status, int dllCount, String reason, List<String> importedDlls) {
            this.status = status;
            this.dllCount = dllCount;
            this.reason = reason != null ? reason : "";
            this.importedDlls = Collections.unmodifiableList(new ArrayList<>(importedDlls));
        }

        String statusName() {
            switch (status) {
                case STATUS_ABSENT: return "absent";
                case STATUS_IMPORTED: return "imported";
                case STATUS_UP_TO_DATE: return "verified_unchanged";
                default: return "rejected";
            }
        }
    }

    private static final long MAX_CPU_PACK_DLL_BYTES = 64L * 1024L * 1024L;
    private static final int MAX_CPU_PACK_MANIFEST_BYTES = 4096;

    /**
     * Safe one-way import of verified CPU emulator DLLs from external
     * {@code compat_packs_import/cpu/} into private {@code filesDir/compat_packs/cpu/}.
     * Preserves OS-08: Wine/JNI never executes or loads DLLs from external storage.
     */
    static synchronized CpuPackImportResult importExternalCpuPack(Context ctx) {
        if (ctx == null) {
            return new CpuPackImportResult(CpuPackImportResult.STATUS_ABSENT, 0, "null_context", Collections.emptyList());
        }
        File extBase = null;
        try { extBase = ctx.getExternalFilesDir("compat_packs_import"); }
        catch (RuntimeException ignored) {}
        if (extBase == null) {
            CpuPackImportResult res = new CpuPackImportResult(
                    CpuPackImportResult.STATUS_ABSENT, 0, "external_storage_unavailable", Collections.emptyList());
            logCpuPackImport(res);
            return res;
        }
        File extBaseCanon = canonDir(extBase);
        File extCpu = new File(extBaseCanon, "cpu");
        File filesRoot = canonDir(ctx.getFilesDir());
        if (filesRoot == null) {
            CpuPackImportResult res = new CpuPackImportResult(
                    CpuPackImportResult.STATUS_REJECTED, 0, "private_files_dir_invalid", Collections.emptyList());
            logCpuPackImport(res);
            return res;
        }
        File internalCpu = new File(filesRoot, "compat_packs/cpu");
        CpuPackImportResult res = importCpuPackDir(extCpu, internalCpu);
        logCpuPackImport(res);
        return res;
    }

    private static void logCpuPackImport(CpuPackImportResult res) {
        if (res == null || System.getProperty("aotx.jvm.test") != null) return;
        String msg = "cpu_pack_import status=" + res.statusName()
                + " dlls=" + res.dllCount + " reason=" + res.reason
                + (res.importedDlls.isEmpty() ? "" : " files=" + res.importedDlls);
        if (res.status == CpuPackImportResult.STATUS_REJECTED) Log.w(LOG_TAG, msg);
        else Log.i(LOG_TAG, msg);
    }

    static synchronized CpuPackImportResult importCpuPackDir(File externalCpuDir, File internalCpuDir) {
        if (externalCpuDir == null) {
            return new CpuPackImportResult(CpuPackImportResult.STATUS_ABSENT, 0, "null_src", Collections.emptyList());
        }
        try {
            if (Files.isSymbolicLink(externalCpuDir.toPath())) {
                return new CpuPackImportResult(CpuPackImportResult.STATUS_REJECTED, 0, "src_dir_symlink", Collections.emptyList());
            }
            if (!externalCpuDir.exists()) {
                return new CpuPackImportResult(CpuPackImportResult.STATUS_ABSENT, 0, "no_import_dir", Collections.emptyList());
            }
            if (!externalCpuDir.isDirectory()) {
                return new CpuPackImportResult(CpuPackImportResult.STATUS_REJECTED, 0, "src_not_directory", Collections.emptyList());
            }
            File srcCanon = externalCpuDir.getCanonicalFile();
            if (!externalCpuDir.getAbsoluteFile().equals(srcCanon)) {
                return new CpuPackImportResult(CpuPackImportResult.STATUS_REJECTED, 0, "src_dir_non_canonical", Collections.emptyList());
            }
            if (internalCpuDir == null || internalCpuDir.getParentFile() == null) {
                return new CpuPackImportResult(CpuPackImportResult.STATUS_REJECTED, 0, "invalid_dst", Collections.emptyList());
            }
            File dstParent = internalCpuDir.getParentFile();
            if (Files.isSymbolicLink(dstParent.toPath()) || Files.isSymbolicLink(internalCpuDir.toPath())) {
                return new CpuPackImportResult(CpuPackImportResult.STATUS_REJECTED, 0, "dst_symlink_rejected", Collections.emptyList());
            }

            File manifest = new File(srcCanon, "enabled.sha256");
            if (Files.isSymbolicLink(manifest.toPath())) {
                return new CpuPackImportResult(CpuPackImportResult.STATUS_REJECTED, 0, "manifest_symlink", Collections.emptyList());
            }
            if (!manifest.exists()) {
                return new CpuPackImportResult(CpuPackImportResult.STATUS_REJECTED, 0, "manifest_missing", Collections.emptyList());
            }
            if (!manifest.isFile() || !manifest.equals(manifest.getCanonicalFile())) {
                return new CpuPackImportResult(CpuPackImportResult.STATUS_REJECTED, 0, "manifest_invalid_file", Collections.emptyList());
            }
            long mLen = manifest.length();
            if (mLen <= 0L || mLen > MAX_CPU_PACK_MANIFEST_BYTES) {
                return new CpuPackImportResult(CpuPackImportResult.STATUS_REJECTED, 0, "manifest_size_invalid", Collections.emptyList());
            }
            String rawManifest = readBoundedUtf8(manifest, MAX_CPU_PACK_MANIFEST_BYTES);
            if (rawManifest == null) {
                return new CpuPackImportResult(CpuPackImportResult.STATUS_REJECTED, 0, "manifest_read_failed", Collections.emptyList());
            }
            if (rawManifest.indexOf('\0') >= 0) {
                return new CpuPackImportResult(CpuPackImportResult.STATUS_REJECTED, 0, "manifest_nul_byte", Collections.emptyList());
            }

            Map<String, String> entries = new LinkedHashMap<>();
            String[] lines = rawManifest.split("\n", -1);
            for (String rawLine : lines) {
                String line = rawLine.endsWith("\r") ? rawLine.substring(0, rawLine.length() - 1) : rawLine;
                if (line.isEmpty()) continue;
                if (line.length() < 67 || line.charAt(64) != ' ' || line.charAt(65) != ' ') {
                    return new CpuPackImportResult(CpuPackImportResult.STATUS_REJECTED, 0, "malformed_manifest", Collections.emptyList());
                }
                String expectedHash = line.substring(0, 64);
                String name = line.substring(66);
                if (name.contains("..") || name.indexOf('/') >= 0 || name.indexOf('\\') >= 0
                        || name.indexOf(':') >= 0 || name.startsWith(".")) {
                    return new CpuPackImportResult(CpuPackImportResult.STATUS_REJECTED, 0, "path_traversal", Collections.emptyList());
                }
                if (!expectedHash.matches("[a-f0-9]{64}")) {
                    return new CpuPackImportResult(CpuPackImportResult.STATUS_REJECTED, 0, "malformed_sha256", Collections.emptyList());
                }
                if (!name.matches("[a-z0-9._-]{1,60}\\.dll")) {
                    return new CpuPackImportResult(CpuPackImportResult.STATUS_REJECTED, 0, "malformed_filename", Collections.emptyList());
                }
                if (PlaySettings.DEFAULT_CPU_ENGINE.equals(name) || !PlaySettings.isValidCpuEngine(name)) {
                    return new CpuPackImportResult(CpuPackImportResult.STATUS_REJECTED, 0, "disallowed_dll:" + name, Collections.emptyList());
                }
                if (entries.containsKey(name)) {
                    return new CpuPackImportResult(CpuPackImportResult.STATUS_REJECTED, 0, "duplicate_entry:" + name, Collections.emptyList());
                }
                entries.put(name, expectedHash);
            }
            if (entries.isEmpty()) {
                return new CpuPackImportResult(CpuPackImportResult.STATUS_REJECTED, 0, "empty_manifest", Collections.emptyList());
            }

            String srcPrefix = srcCanon.getPath().endsWith(File.separator)
                    ? srcCanon.getPath() : (srcCanon.getPath() + File.separator);
            StringBuilder normSb = new StringBuilder();
            for (Map.Entry<String, String> entry : entries.entrySet()) {
                String name = entry.getKey();
                String expectedHash = entry.getValue();
                File srcDll = new File(srcCanon, name);
                if (Files.isSymbolicLink(srcDll.toPath())) {
                    return new CpuPackImportResult(CpuPackImportResult.STATUS_REJECTED, 0, "dll_symlink:" + name, Collections.emptyList());
                }
                if (!srcDll.exists()) {
                    return new CpuPackImportResult(CpuPackImportResult.STATUS_REJECTED, 0, "dll_missing:" + name, Collections.emptyList());
                }
                if (!srcDll.isFile()) {
                    return new CpuPackImportResult(CpuPackImportResult.STATUS_REJECTED, 0, "dll_not_file:" + name, Collections.emptyList());
                }
                File srcDllCanon = srcDll.getCanonicalFile();
                if (!srcDllCanon.equals(srcDll) || !srcDllCanon.getPath().startsWith(srcPrefix)) {
                    return new CpuPackImportResult(CpuPackImportResult.STATUS_REJECTED, 0, "dll_path_escape:" + name, Collections.emptyList());
                }
                long srcLen = srcDll.length();
                if (srcLen < 90L || srcLen > MAX_CPU_PACK_DLL_BYTES) {
                    return new CpuPackImportResult(CpuPackImportResult.STATUS_REJECTED, 0, "dll_size_invalid:" + name, Collections.emptyList());
                }
                normSb.append(expectedHash).append("  ").append(name).append('\n');
            }
            String normalizedManifest = normSb.toString();

            // Fast idempotent path: verify source hashes/PEs first; if private dir already matches identically, skip flash writes.
            if (isPrivateCpuPackIdentical(internalCpuDir, entries, normalizedManifest)) {
                for (Map.Entry<String, String> entry : entries.entrySet()) {
                    String name = entry.getKey();
                    File srcDll = new File(srcCanon, name);
                    if (!entry.getValue().equals(sha256Hex(srcDll))) {
                        return new CpuPackImportResult(CpuPackImportResult.STATUS_REJECTED, 0, "sha256_mismatch:" + name, Collections.emptyList());
                    }
                    if (!hasValidArm64PeHeader(srcDll)) {
                        return new CpuPackImportResult(CpuPackImportResult.STATUS_REJECTED, 0, "invalid_pe_machine:" + name, Collections.emptyList());
                    }
                }
                List<String> names = new ArrayList<>(entries.keySet());
                return new CpuPackImportResult(CpuPackImportResult.STATUS_UP_TO_DATE, names.size(), "verified_unchanged", names);
            }

            mkdirsOrThrow(dstParent);
            setPrivateDirPerms(dstParent);
            File dstParentCanon = dstParent.getCanonicalFile();
            if (!dstParent.getAbsoluteFile().equals(dstParentCanon)) {
                return new CpuPackImportResult(CpuPackImportResult.STATUS_REJECTED, 0, "dst_non_canonical", Collections.emptyList());
            }
            cleanupStaleCpuImportDirs(dstParentCanon);

            File stageDir = Files.createTempDirectory(dstParentCanon.toPath(), ".cpu_stage_").toFile();
            setPrivateDirPerms(stageDir);
            boolean committed = false;
            try {
                for (Map.Entry<String, String> entry : entries.entrySet()) {
                    String name = entry.getKey();
                    String expectedHash = entry.getValue();
                    File srcDll = new File(srcCanon, name);
                    if (Files.isSymbolicLink(srcDll.toPath()) || !srcDll.isFile() || !srcDll.equals(srcDll.getCanonicalFile())) {
                        return new CpuPackImportResult(CpuPackImportResult.STATUS_REJECTED, 0, "dll_toctou:" + name, Collections.emptyList());
                    }
                    File stagedDll = new File(stageDir, name);
                    String actualHash = copyAndSha256Bounded(srcDll, stagedDll, MAX_CPU_PACK_DLL_BYTES);
                    if (actualHash == null) {
                        return new CpuPackImportResult(CpuPackImportResult.STATUS_REJECTED, 0, "dll_copy_failed:" + name, Collections.emptyList());
                    }
                    setPrivateFilePerms(stagedDll);
                    if (!expectedHash.equals(actualHash)) {
                        return new CpuPackImportResult(CpuPackImportResult.STATUS_REJECTED, 0, "sha256_mismatch:" + name, Collections.emptyList());
                    }
                    if (!hasValidArm64PeHeader(stagedDll)) {
                        return new CpuPackImportResult(CpuPackImportResult.STATUS_REJECTED, 0, "invalid_pe_machine:" + name, Collections.emptyList());
                    }
                }
                File stagedManifest = new File(stageDir, "enabled.sha256");
                try (FileOutputStream fos = new FileOutputStream(stagedManifest)) {
                    fos.write(normalizedManifest.getBytes(StandardCharsets.UTF_8));
                    fos.flush();
                    try { fos.getFD().sync(); } catch (IOException ignored) {}
                }
                setPrivateFilePerms(stagedManifest);

                if (!internalCpuDir.exists()) {
                    if (!stageDir.renameTo(internalCpuDir)) {
                        return new CpuPackImportResult(CpuPackImportResult.STATUS_REJECTED, 0, "atomic_rename_failed", Collections.emptyList());
                    }
                    committed = true;
                } else {
                    File backupDir = new File(dstParentCanon, ".cpu_backup_" + System.nanoTime());
                    deleteTreeQuiet(backupDir);
                    if (!internalCpuDir.renameTo(backupDir)) {
                        return new CpuPackImportResult(CpuPackImportResult.STATUS_REJECTED, 0, "atomic_backup_failed", Collections.emptyList());
                    }
                    if (!stageDir.renameTo(internalCpuDir)) {
                        backupDir.renameTo(internalCpuDir);
                        return new CpuPackImportResult(CpuPackImportResult.STATUS_REJECTED, 0, "atomic_swap_failed", Collections.emptyList());
                    }
                    committed = true;
                    deleteTreeQuiet(backupDir);
                }
                setPrivateDirPerms(internalCpuDir);
                List<String> names = new ArrayList<>(entries.keySet());
                return new CpuPackImportResult(CpuPackImportResult.STATUS_IMPORTED, names.size(), "ok", names);
            } finally {
                if (!committed) deleteTreeQuiet(stageDir);
            }
        } catch (IOException | SecurityException e) {
            return new CpuPackImportResult(CpuPackImportResult.STATUS_REJECTED, 0, "io_error:" + e.getMessage(), Collections.emptyList());
        }
    }

    private static boolean isPrivateCpuPackIdentical(File internalCpuDir, Map<String, String> entries, String expectedManifest) {
        try {
            if (internalCpuDir == null || Files.isSymbolicLink(internalCpuDir.toPath()) || !internalCpuDir.isDirectory()) return false;
            File canon = internalCpuDir.getCanonicalFile();
            if (!internalCpuDir.getAbsoluteFile().equals(canon)) return false;
            File manifest = new File(canon, "enabled.sha256");
            if (Files.isSymbolicLink(manifest.toPath()) || !manifest.isFile() || !manifest.equals(manifest.getCanonicalFile())) return false;
            String curManifest = readBoundedUtf8(manifest, MAX_CPU_PACK_MANIFEST_BYTES);
            if (!expectedManifest.equals(curManifest)) return false;
            File[] children = canon.listFiles();
            if (children == null || children.length != entries.size() + 1) return false;
            for (Map.Entry<String, String> e : entries.entrySet()) {
                File dll = new File(canon, e.getKey());
                if (Files.isSymbolicLink(dll.toPath()) || !dll.isFile() || !dll.equals(dll.getCanonicalFile())) return false;
                if (!hasValidArm64PeHeader(dll) || !e.getValue().equals(sha256Hex(dll))) return false;
            }
            return true;
        } catch (IOException | SecurityException ignored) {
            return false;
        }
    }

    private static String readBoundedUtf8(File file, int maxBytes) {
        try (FileInputStream fis = new FileInputStream(file)) {
            ByteArrayOutputStream bos = new ByteArrayOutputStream();
            byte[] buf = new byte[1024];
            int n;
            while ((n = fis.read(buf)) > 0) {
                if (bos.size() + n > maxBytes) return null;
                bos.write(buf, 0, n);
            }
            return new String(bos.toByteArray(), StandardCharsets.UTF_8);
        } catch (IOException ignored) {
            return null;
        }
    }

    private static String copyAndSha256Bounded(File src, File dst, long maxBytes) {
        try (FileInputStream in = new FileInputStream(src);
             FileOutputStream fos = new FileOutputStream(dst)) {
            java.security.MessageDigest md = java.security.MessageDigest.getInstance("SHA-256");
            byte[] buf = new byte[IO_BUF_SIZE];
            long total = 0L;
            int n;
            while ((n = in.read(buf)) > 0) {
                total += n;
                if (total > maxBytes) return null;
                md.update(buf, 0, n);
                fos.write(buf, 0, n);
            }
            if (total < 90L) return null;
            fos.flush();
            try { fos.getFD().sync(); } catch (IOException ignored) {}
            return String.format(Locale.ROOT, "%064x", new java.math.BigInteger(1, md.digest()));
        } catch (IOException | java.security.NoSuchAlgorithmException ignored) {
            return null;
        }
    }

    private static void setPrivateDirPerms(File dir) {
        if (dir == null) return;
        dir.setReadable(false, false);
        dir.setWritable(false, false);
        dir.setExecutable(false, false);
        dir.setReadable(true, true);
        dir.setWritable(true, true);
        dir.setExecutable(true, true);
    }

    private static void setPrivateFilePerms(File file) {
        if (file == null) return;
        file.setReadable(false, false);
        file.setWritable(false, false);
        file.setExecutable(false, false);
        file.setReadable(true, true);
        file.setWritable(true, true);
    }

    private static void cleanupStaleCpuImportDirs(File parent) {
        File[] children = parent.listFiles();
        if (children == null) return;
        for (File f : children) {
            String n = f.getName();
            if (n.startsWith(".cpu_stage_") || n.startsWith(".cpu_backup_")) {
                deleteTreeQuiet(f);
            }
        }
    }

    private static void deleteTreeQuiet(File f) {
        if (f == null || !f.exists() && !Files.isSymbolicLink(f.toPath())) return;
        if (!Files.isSymbolicLink(f.toPath()) && f.isDirectory()) {
            File[] ch = f.listFiles();
            if (ch != null) for (File c : ch) deleteTreeQuiet(c);
        }
        f.delete();
    }

    static List<CpuEngineEntry> discoverCpuEngines(Context ctx) {
        if (ctx != null) {
            importExternalCpuPack(ctx);
            try {
                String filesDir = ctx.getFilesDir().getCanonicalPath();
                String json = nativeListCpuEnginesJson(filesDir);
                List<CpuEngineEntry> nativeList = parseCpuEnginesJson(json);
                if (nativeList.size() > 1) return nativeList;
            } catch (IOException | UnsatisfiedLinkError ignored) {}
            File internalPack = new File(ctx.getFilesDir(), "compat_packs/cpu");
            try { internalPack = new File(ctx.getFilesDir().getCanonicalFile(), "compat_packs/cpu"); }
            catch (IOException ignored) {}
            return listVerifiedCpuEngines(internalPack);
        }
        return listVerifiedCpuEngines(null);
    }

    private static String sha256Hex(File file) {
        try (FileInputStream in = new FileInputStream(file)) {
            java.security.MessageDigest md = java.security.MessageDigest.getInstance("SHA-256");
            byte[] buf = new byte[IO_BUF_SIZE];
            int n;
            while ((n = in.read(buf)) > 0) md.update(buf, 0, n);
            return String.format(Locale.ROOT, "%064x", new java.math.BigInteger(1, md.digest()));
        } catch (IOException | java.security.NoSuchAlgorithmException ignored) { return ""; }
    }

    private static void copyStreamAtomically(InputStream in, File dst) throws IOException {
        if (dst.getParentFile() != null) mkdirsOrThrow(dst.getParentFile());
        File tmp = new File(dst.getPath() + ".tmp");
        byte[] buf = new byte[IO_BUF_SIZE];
        try (OutputStream out = new BufferedOutputStream(new FileOutputStream(tmp), IO_BUF_SIZE)) {
            int n;
            while ((n = in.read(buf)) > 0) out.write(buf, 0, n);
        } catch (IOException e) { tmp.delete(); throw e; }
        replaceFile(tmp, dst);
    }

    private static void replaceFile(File tmp, File dst) throws IOException {
        if (dst.exists() && !dst.delete()) Log.w(LOG_TAG, "Could not delete: " + dst);
        if (!tmp.renameTo(dst)) { tmp.delete(); throw new IOException("Rename failed: " + dst); }
    }

    private static void mkdirsOrThrow(File dir) throws IOException {
        if (!dir.isDirectory() && !dir.mkdirs() && !dir.isDirectory()) {
            throw new IOException("Failed to create dir: " + dir);
        }
    }

    private static String readSmallText(File file) {
        try (FileInputStream fis = new FileInputStream(file)) {
            byte[] data = new byte[(int) Math.min(file.length(), 4096)];
            int n = fis.read(data);
            return n > 0 ? new String(data, 0, n, StandardCharsets.UTF_8).trim() : "";
        } catch (IOException ignored) { return ""; }
    }

    private static void writeSmallText(File file, String text) throws IOException {
        File tmp = new File(file.getPath() + ".tmp");
        try (FileOutputStream fos = new FileOutputStream(tmp)) {
            fos.write(text.getBytes(StandardCharsets.UTF_8));
        } catch (IOException e) { tmp.delete(); throw e; }
        replaceFile(tmp, file);
    }

    @SuppressWarnings("deprecation")
    public static boolean getBoolExtra(Intent intent, String key, boolean defVal) {
        Bundle b = intent != null ? intent.getExtras() : null;
        if (b == null || !b.containsKey(key)) return defVal;
        Object raw = b.get(key);
        if (raw instanceof Boolean) return (Boolean) raw;
        if (raw instanceof Number) return ((Number) raw).longValue() != 0L;
        if (raw instanceof String) {
            String s = ((String) raw).trim().toLowerCase(Locale.US);
            if ("true".equals(s) || "1".equals(s) || "yes".equals(s)) return true;
            if ("false".equals(s) || "0".equals(s) || "no".equals(s)) return false;
        }
        return defVal;
    }

    @SuppressWarnings("deprecation")
    public static int getIntExtra(Intent intent, String key, int defVal) {
        Bundle b = intent != null ? intent.getExtras() : null;
        if (b == null || !b.containsKey(key)) return defVal;
        Object raw = b.get(key);
        if (raw instanceof Number) return ((Number) raw).intValue();
        if (raw instanceof String) {
            try { return Integer.parseInt(((String) raw).trim()); }
            catch (NumberFormatException ignored) { return defVal; }
        }
        return defVal;
    }

    @SuppressWarnings("deprecation")
    public static float getFloatExtra(Intent intent, String key, float defVal) {
        Bundle b = intent != null ? intent.getExtras() : null;
        if (b == null || !b.containsKey(key)) return defVal;
        Object raw = b.get(key);
        if (raw instanceof Number) return ((Number) raw).floatValue();
        if (raw instanceof String) {
            try { return Float.parseFloat(((String) raw).trim()); }
            catch (NumberFormatException ignored) { return defVal; }
        }
        return defVal;
    }

    static File privateDir(Context ctx, String subdir) throws IOException {
        File root = ctx.getFilesDir().getCanonicalFile();
        File dir = new File(root, subdir);
        if (!dir.equals(dir.getCanonicalFile()) || !dir.isDirectory()) throw new IOException("Invalid " + subdir);
        return dir;
    }

    static String privateFile(Context ctx, String path, String dir, String suffix) throws IOException {
        File f = new File(path), canonical = f.getCanonicalFile();
        File expected = new File(privateDir(ctx, dir), f.getName());
        if (!f.isAbsolute() || path.contains("..") || !canonical.equals(expected) ||
            !f.getName().toLowerCase(Locale.US).endsWith(suffix)) throw new IOException("Invalid path for " + dir + suffix);
        if (!canonical.isFile()) throw new IOException("Missing " + dir + suffix);
        return canonical.getPath();
    }

    static String findValidatedTurnipDriver(Context ctx, String requested) {
        try {
            if (requested != null && !requested.isEmpty()) return privateFile(ctx, requested, "drivers", ".so");
            File[] list = privateDir(ctx, "drivers").listFiles((d, n) -> n != null && n.toLowerCase(Locale.US).endsWith(".so"));
            if (list != null && list.length > 0) {
                java.util.Arrays.sort(list, (a, b) -> a.getName().compareToIgnoreCase(b.getName()));
                for (File f : list) {
                    try { return privateFile(ctx, f.getAbsolutePath(), "drivers", ".so"); }
                    catch (IOException ignored) {}
                }
            }
        } catch (IOException ignored) {}
        return "";
    }

    public static String validateCanonicalInRoot(File rootDir, String path, String requiredSuffix) throws IOException {
        if (rootDir == null || path == null || path.isEmpty() || path.indexOf('\0') >= 0 || path.contains("..")) throw new IOException("Invalid path");
        File f = new File(path);
        if (!f.isAbsolute()) throw new IOException("Relative path rejected");
        String rp = rootDir.getCanonicalFile().getPath();
        String rootPrefix = rp.endsWith(File.separator) ? rp : (rp + File.separator);
        File canon = f.getCanonicalFile();
        if (!canon.exists() && Files.isSymbolicLink(f.toPath())) throw new IOException("Dangling symlink");
        String cp = canon.getPath();
        if (!rootDir.getAbsolutePath().equals(rp) || !path.equals(cp) || !cp.startsWith(rootPrefix)) throw new IOException("Path escapes root");
        if (requiredSuffix != null && !requiredSuffix.isEmpty()
                && !canon.getName().toLowerCase(Locale.US).endsWith(requiredSuffix.toLowerCase(Locale.US))) {
            throw new IOException("Wrong suffix: " + requiredSuffix);
        }
        return cp;
    }

    public static String validateCanonicalGameExe(Context ctx, String path) throws IOException {
        for (File r : new File[]{ getPresetDir(ctx), getGamesDir(ctx), getExternalGamesDir(ctx), sharedGames() }) {
            if (r == null || !r.isDirectory()) continue;
            try { String c = validateCanonicalInRoot(r, path, ".exe"); if (new File(c).isFile() && new File(c).length() > 0) return c; } catch (IOException ignored) {}
        }
        throw new IOException("Invalid game exe path");
    }

    public static String validateCanonicalGameDir(Context ctx, String path) throws IOException {
        if (path == null || path.isEmpty() || path.indexOf('\0') >= 0 || path.contains("..")) throw new IOException("Invalid game dir");
        File f = new File(path);
        if (!f.isAbsolute()) throw new IOException("Relative dir rejected");
        File canon = f.getCanonicalFile();
        if (!canon.isDirectory() || !path.equals(canon.getPath())) throw new IOException("Not a directory");
        String cp = canon.getPath();
        for (File r : new File[]{ getPresetDir(ctx), getGamesDir(ctx), getExternalGamesDir(ctx), sharedGames() }) {
            if (r == null || !r.isDirectory()) continue;
            String rp = r.getCanonicalFile().getPath();
            if (!r.getAbsolutePath().equals(rp)) continue;
            if (cp.equals(rp) || cp.startsWith(rp.endsWith(File.separator) ? rp : rp + File.separator)) return cp;
        }
        throw new IOException("Game dir escapes allowed roots");
    }

    public static String sanitizeFilename(String rawName, String fallback, String requiredExt) {
        String def = (fallback == null || fallback.isEmpty()) ? "file" : fallback;
        String base = rawName == null ? "" : rawName.trim();
        int slash = Math.max(base.lastIndexOf('/'), base.lastIndexOf('\\'));
        if (slash >= 0) base = base.substring(slash + 1);
        StringBuilder sb = new StringBuilder(base.length());
        for (int i = 0; i < base.length(); i++) {
            char c = base.charAt(i);
            boolean ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-';
            sb.append(ok ? c : '_');
        }
        String cleaned = sb.toString();
        while (cleaned.contains("..")) cleaned = cleaned.replace("..", "_");
        while (cleaned.startsWith(".")) cleaned = cleaned.substring(1);
        if (cleaned.length() > 96) cleaned = cleaned.substring(0, 96);
        if (cleaned.isEmpty()) cleaned = def;
        return (requiredExt != null && !requiredExt.isEmpty() && !cleaned.toLowerCase(Locale.US).endsWith(requiredExt.toLowerCase(Locale.US)))
                ? (cleaned + requiredExt) : cleaned;
    }

    public static String sanitizeExeFilename(String rawName) { return sanitizeFilename(rawName, "game.exe", ".exe"); }

    public static String filterEnvKv(String raw, List<String> rejectedOut) {
        if (raw == null || raw.isEmpty()) return "";
        StringBuilder out = new StringBuilder(raw.length());
        for (int start = 0, n = raw.length(); start <= n; ) {
            int nl = raw.indexOf('\n', start);
            String line = nl < 0 ? raw.substring(start) : raw.substring(start, nl);
            start = nl < 0 ? n + 1 : nl + 1;
            if (line.endsWith("\r")) line = line.substring(0, line.length() - 1);
            String trimmed = line.trim();
            if (trimmed.isEmpty() || trimmed.startsWith("#")) continue;
            boolean badCtrl = false;
            for (int i = 0; i < line.length(); i++) if (line.charAt(i) < 0x20 || line.charAt(i) == 0x7F) { badCtrl = true; break; }
            int eq = line.indexOf('=');
            if (badCtrl || eq <= 0) { if (rejectedOut != null) rejectedOut.add(trimmed); continue; }
            String key = line.substring(0, eq), val = line.substring(eq + 1);
            if (!isValidEnvKey(key) || val.length() > 1024 || isBlockedEnvKey(key)) {
                if (rejectedOut != null) rejectedOut.add(key.isEmpty() ? trimmed : key);
                continue;
            }
            if (out.length() > 0) out.append('\n');
            out.append(key).append('=').append(val);
        }
        return out.toString();
    }

    private static boolean isValidEnvKey(String k) {
        if (k.isEmpty() || k.length() > 64) return false;
        char c0 = k.charAt(0);
        if (!((c0 >= 'A' && c0 <= 'Z') || (c0 >= 'a' && c0 <= 'z') || c0 == '_')) return false;
        for (int i = 1; i < k.length(); i++) {
            char c = k.charAt(i);
            if (!((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_')) return false;
        }
        return true;
    }

    private static boolean isBlockedEnvKey(String k) {
        String up = k.toUpperCase(Locale.US);
        if (BLOCKED_ENV_EXACT.contains(up)) return true;
        for (String p : BLOCKED_ENV_PREFIXES) if (up.startsWith(p)) return true;
        return false;
    }

    public static String formatBytes(long bytes) {
        if (bytes < 0L) return "n/a";
        if (bytes < 1024L) return bytes + " B";
        if (bytes < 1024L * 1024L) return String.format(Locale.US, "%.1f KB", bytes / 1024.0);
        if (bytes < 1024L * 1024L * 1024L) return String.format(Locale.US, "%.2f MB", bytes / (1024.0 * 1024.0));
        return String.format(Locale.US, "%.2f GB", bytes / (1024.0 * 1024.0 * 1024.0));
    }
}
