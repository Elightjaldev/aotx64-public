package dev.aotx64.launcher;

import android.app.ActivityManager;
import android.content.Context;
import android.content.Intent;
import android.content.IntentFilter;
import android.graphics.Canvas;
import android.graphics.DashPathEffect;
import android.graphics.Insets;
import android.graphics.Paint;
import android.graphics.RectF;
import android.graphics.Typeface;
import android.os.BatteryManager;
import android.os.Build;
import android.os.PowerManager;
import android.os.SystemClock;
import android.util.DisplayMetrics;
import android.util.TypedValue;
import android.view.DisplayCutout;
import android.view.MotionEvent;
import android.view.View;
import android.view.WindowInsets;
import java.io.BufferedWriter;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.OutputStreamWriter;
import java.nio.charset.StandardCharsets;

/** Zero-GC Winlator Ludashi style 4-mode Canvas HUD (OFF/MINI/LUDASHI/PRO) with 64-bit counters & HUDXY solver. */
public final class PerfHudView extends View {
    public interface ModeChangeListener { void onHudModeChanged(int newBridgeMode); }
    public interface AnchorChangeListener { void onHudAnchorChanged(int newAnchor); }
    public interface ObstacleProvider { int fillObstacles(float[] outLtrb, int offset); }
    public interface FastPollCallback { void onHudFastPoll(); }

    private static final long FAST_TICK_MS = 180L;
    private static final long SLOW_TICK_MS = 1000L;
    private static final int MAX_SEGS = 10;

    private static final String[] CPU_TEMP_PATHS = {
        "/sys/class/thermal/thermal_zone0/temp",
        "/sys/class/thermal/thermal_zone1/temp",
        "/sys/devices/virtual/thermal/thermal_zone0/temp"
    };
    private static final String[] GPU_BUSY_PATHS = {
        "/sys/class/kgsl/kgsl-3d0/gpu_busy_percentage",
        "/sys/class/kgsl/kgsl-3d0/gpubusy"
    };
    private static final String[] P7_FREQ_PATHS = {
        "/sys/devices/system/cpu/cpu7/cpufreq/scaling_cur_freq",
        "/sys/devices/system/cpu/cpu6/cpufreq/scaling_cur_freq"
    };

    private final float mDp;
    private final Paint mBgP = new Paint(Paint.ANTI_ALIAS_FLAG);
    private final Paint mStrokeP = new Paint(Paint.ANTI_ALIAS_FLAG);
    private final Paint mDivP = new Paint();
    private final Paint mL1LblP = new Paint(Paint.ANTI_ALIAS_FLAG);
    private final Paint mL1ValP = new Paint(Paint.ANTI_ALIAS_FLAG);
    private final Paint mL2LblP = new Paint(Paint.ANTI_ALIAS_FLAG);
    private final Paint mL2ValP = new Paint(Paint.ANTI_ALIAS_FLAG);
    private final Paint mSparkP = new Paint(Paint.ANTI_ALIAS_FLAG);
    private final Paint mSparkRefP = new Paint();
    private final RectF mBox = new RectF();
    private final StringBuilder mSb = new StringBuilder(128);
    private final StringBuilder mCsvSb = new StringBuilder(256);
    private final byte[] mSysfsBuf = new byte[96];

    /* Pre-allocated token segments for zero-alloc onDraw() */
    private final char[][] mL1Lbl = new char[MAX_SEGS][16];
    private final int[] mL1LblLen = new int[MAX_SEGS], mL1LblCol = new int[MAX_SEGS];
    private final char[][] mL1Val = new char[MAX_SEGS][20];
    private final int[] mL1ValLen = new int[MAX_SEGS], mL1ValCol = new int[MAX_SEGS];
    private final float[] mL1LblW = new float[MAX_SEGS], mL1ValW = new float[MAX_SEGS];
    private int mL1SegCount = 0;

    private final char[][] mL2Lbl = new char[MAX_SEGS][16];
    private final int[] mL2LblLen = new int[MAX_SEGS], mL2LblCol = new int[MAX_SEGS];
    private final char[][] mL2Val = new char[MAX_SEGS][20];
    private final int[] mL2ValLen = new int[MAX_SEGS], mL2ValCol = new int[MAX_SEGS];
    private final float[] mL2LblW = new float[MAX_SEGS], mL2ValW = new float[MAX_SEGS];
    private int mL2SegCount = 0;

    /* 60-frame frametime ring buffer (no allocation on update or draw) */
    private final float[] mSparkRing = new float[HudTelemetryMath.SPARK_CAP];
    private int mSparkHead = 0, mSparkCount = 0;

    /* Pre-allocated HUDXY solver & obstacle scratch buffers */
    private final HudLayoutSolver mSolver = new HudLayoutSolver();
    private final HudLayoutSolver.Result mSolved = new HudLayoutSolver.Result();
    private final float[] mObstacles = new float[HudLayoutSolver.MAX_OBSTACLES * 4];
    private final float[] mCutoutRects = new float[16 * 4];
    private int mCutoutCount = 0;
    private final float[] mTierW = new float[4];
    private final float[] mTierH = new float[4];
    private final boolean[] mTierWrap = new boolean[4];

    private final IntentFilter mBattFilter = new IntentFilter(Intent.ACTION_BATTERY_CHANGED);
    private final BatteryManager mBattMgr;
    private final PowerManager mPowerMgr;
    private final ActivityManager mActMgr;
    private final ActivityManager.MemoryInfo mMemInfo = new ActivityManager.MemoryInfo();
    private final Object mCsvLock = new Object();

    /* Mode, placement & insets */
    private int mUiMode = HudTelemetryMath.MODE_LUDASHI;
    private int mBridgeMode = HudTelemetryMath.modeToBridge(HudTelemetryMath.MODE_LUDASHI);
    private int mAnchor = HudLayoutSolver.ANCHOR_TOP_CENTER;
    private int mBgAlphaPct = 72; /* #B8 = 184/255 ≈ 72% */
    private int mInsetL, mInsetT, mInsetR, mInsetB;
    private float mPosX, mPosY, mBoxW, mBoxH, mLine1W, mLine2W, mSparkSlotW, mSparkSlotH;
    private float mDownX, mDownY, mStartX, mStartY;
    private boolean mHaptics = true, mDragging, mTouchActive, mTickersActive;

    /* Telemetry state (64-bit counters; negative means unavailable) */
    private float mFps, mCurMs, mFrameMs, mCpuMs = -1f, mGpuMs = -1f;
    private float mWatts = -1f, mBatTempC = -1f, mCpuTempC = -1f;
    private int mGpuPct = -1, mSysfsGpuPct = -1, mCpuPct = -1, mRamPct = -1, mThermalStatus = -1;
    private long mP7Khz = -1L, mAhbStaged = -1L, mDcacheHits = -1L, mCExits = -1L, mAaXruns = -1L;
    private long mJitHits, mJitBlocks, mStage1Steps, mWxTotal, mSwapRec;
    private String mRenderTag = "DXVK", mEngineTag = "JIT·FAST", mGameLabel = "DX11";

    /* Sysfs paths & silent permanent disable flags (zero logcat spam on EACCES/ENOENT) */
    private String mCpuTempPath, mGpuBusyPath, mP7FreqPath;
    private boolean mCpuTempDead, mGpuBusyDead, mGpuBusyIsPair, mP7FreqDead;
    private boolean mSysfsProbed;

    private String mCsvPath;
    private FileOutputStream mCsvFos;
    private BufferedWriter mCsvWriter;
    private ModeChangeListener mModeListener;
    private AnchorChangeListener mAnchorListener;
    private ObstacleProvider mObstacleProvider;
    private FastPollCallback mFastPollCallback;

    private final Runnable mFastTick = new Runnable() {
        @Override public void run() {
            if (mUiMode == HudTelemetryMath.MODE_OFF || !mTickersActive) return;
            if (mFastPollCallback != null) mFastPollCallback.onHudFastPoll();
            postDelayed(this, FAST_TICK_MS);
        }
    };

    private final Runnable mSlowTick = new Runnable() {
        @Override public void run() {
            if (mUiMode == HudTelemetryMath.MODE_OFF || !mTickersActive) return;
            readSlowSensors();
            rebuildSegmentsAndSolve(getWidth(), getHeight());
            invalidate();
            postDelayed(this, SLOW_TICK_MS);
        }
    };

    public PerfHudView(Context ctx) {
        super(ctx);
        DisplayMetrics dm = ctx.getResources().getDisplayMetrics();
        mDp = dm.density;
        mBattMgr = (BatteryManager) ctx.getSystemService(Context.BATTERY_SERVICE);
        mPowerMgr = (PowerManager) ctx.getSystemService(Context.POWER_SERVICE);
        mActMgr = (ActivityManager) ctx.getSystemService(Context.ACTIVITY_SERVICE);

        mBgP.setStyle(Paint.Style.FILL);
        mStrokeP.setStyle(Paint.Style.STROKE);
        mStrokeP.setStrokeWidth(mDp);
        mStrokeP.setColor(HudTelemetryMath.COL_STROKE);
        mDivP.setColor(HudTelemetryMath.COL_DIVIDER);
        mDivP.setStrokeWidth(mDp);

        Typeface boldTf = Typeface.create(Typeface.SANS_SERIF, Typeface.BOLD);
        Typeface semiTf = Typeface.create("sans-serif-medium", Typeface.NORMAL);
        setupTextPaint(mL1LblP, boldTf, TypedValue.applyDimension(TypedValue.COMPLEX_UNIT_SP, 10.5f, dm));
        setupTextPaint(mL1ValP, boldTf, TypedValue.applyDimension(TypedValue.COMPLEX_UNIT_SP, 10.5f, dm));
        setupTextPaint(mL2LblP, semiTf, TypedValue.applyDimension(TypedValue.COMPLEX_UNIT_SP, 9.0f, dm));
        setupTextPaint(mL2ValP, semiTf, TypedValue.applyDimension(TypedValue.COMPLEX_UNIT_SP, 9.0f, dm));

        mSparkP.setStyle(Paint.Style.STROKE);
        mSparkP.setStrokeWidth(1.25f * mDp);
        mSparkP.setStrokeCap(Paint.Cap.ROUND);
        mSparkP.setStrokeJoin(Paint.Join.ROUND);

        mSparkRefP.setStyle(Paint.Style.STROKE);
        mSparkRefP.setStrokeWidth(0.8f * mDp);
        mSparkRefP.setColor(HudTelemetryMath.COL_SPARK_REF);
        mSparkRefP.setPathEffect(new DashPathEffect(new float[]{ 2.5f * mDp, 2.5f * mDp }, 0f));

        applyBgOpacity();
        rebuildSegmentsAndSolve(0, 0);
    }

    private void setupTextPaint(Paint p, Typeface tf, float px) {
        p.setTypeface(tf);
        p.setTextSize(px);
        p.setFontFeatureSettings("tnum");
        p.setShadowLayer(mDp, 0f, 0.5f * mDp, HudTelemetryMath.COL_SHADOW);
    }

    private void applyBgOpacity() {
        int a = mBgAlphaPct == 72 ? 0xB8 : Math.max(0, Math.min(255, Math.round(mBgAlphaPct * 255f / 100f)));
        mBgP.setColor((a << 24) | (HudTelemetryMath.COL_BG & 0x00FFFFFF));
    }

    public void setHudMode(int bridgeMode) {
        mUiMode = HudTelemetryMath.bridgeToMode(bridgeMode);
        mBridgeMode = HudTelemetryMath.modeToBridge(mUiMode);
        boolean active = mUiMode != HudTelemetryMath.MODE_OFF;
        setVisibility(active ? View.VISIBLE : View.GONE);
        if (!active) {
            stopTickers();
        } else if (isAttachedToWindow() && mTickersActive) {
            startTickers();
        }
        rebuildSegmentsAndSolve(getWidth(), getHeight());
        requestLayout();
        invalidate();
    }

    public int getHudMode() { return mBridgeMode; }
    public int getUiHudMode() { return mUiMode; }

    public void setAnchor(int anchor) {
        mAnchor = HudLayoutSolver.clampAnchor(anchor);
        rebuildSegmentsAndSolve(getWidth(), getHeight());
        invalidate();
    }
    public int getAnchor() { return mAnchor; }

    public void setBgOpacityPercent(int pct) {
        mBgAlphaPct = Math.max(0, Math.min(85, pct));
        applyBgOpacity();
        invalidate();
    }
    public int getBgOpacityPercent() { return mBgAlphaPct; }
    public void setHapticsEnabled(boolean enabled) { mHaptics = enabled; }
    public void setGameLabel(String label) { mGameLabel = (label == null || label.isEmpty()) ? "DX11" : label; }
    public void setModeChangeListener(ModeChangeListener l) { mModeListener = l; }
    public void setAnchorChangeListener(AnchorChangeListener l) { mAnchorListener = l; }
    public void setObstacleProvider(ObstacleProvider p) { mObstacleProvider = p; relayout(); }
    public void setFastPollCallback(FastPollCallback cb) { mFastPollCallback = cb; }

    public void setEngineAndRenderTags(String engineTag, String renderTag) {
        if (engineTag != null && !engineTag.isEmpty()) mEngineTag = engineTag;
        if (renderTag != null && !renderTag.isEmpty()) mRenderTag = renderTag;
    }

    public void setTickersActive(boolean active) {
        mTickersActive = active;
        if (active && mUiMode != HudTelemetryMath.MODE_OFF) startTickers();
        else stopTickers();
    }

    private void startTickers() {
        removeCallbacks(mFastTick);
        removeCallbacks(mSlowTick);
        if (mUiMode == HudTelemetryMath.MODE_OFF) return;
        readSlowSensors();
        post(mFastTick);
        postDelayed(mSlowTick, SLOW_TICK_MS);
    }

    private void stopTickers() {
        removeCallbacks(mFastTick);
        removeCallbacks(mSlowTick);
    }

    public void relayout() {
        rebuildSegmentsAndSolve(getWidth(), getHeight());
        invalidate();
    }

    public void getBoxRect(float[] outLtrb) {
        if (outLtrb != null && outLtrb.length >= 4) {
            outLtrb[0] = mBox.left; outLtrb[1] = mBox.top; outLtrb[2] = mBox.right; outLtrb[3] = mBox.bottom;
        }
    }

    /** Legacy snapshot entry point (delegates to 64-bit path with unsigned-widened longs). */
    public void updateFromSnapshot(float[] f, int[] iv, long nowMs) {
        updateFromSnapshot64(f, iv, null, nowMs);
    }

    /** 64-bit snapshot update entry point (eliminates INT32_MAX truncation/sign-wrap). */
    public void updateFromSnapshot64(float[] f, int[] iv, long[] lv, long nowMs) {
        if (mUiMode == HudTelemetryMath.MODE_OFF) return;
        if (f != null && f.length >= LauncherBridge.MET_F_LEN) {
            mFps = f[LauncherBridge.MET_F_FPS];
            float p50 = f[LauncherBridge.MET_F_P50];
            float avg = f[LauncherBridge.MET_F_AVG];
            mCurMs = avg > 0f ? avg : (p50 > 0f ? p50 : (mFps > 0.1f ? 1000f / mFps : 0f));
            mFrameMs = mCurMs;
            if (f.length >= LauncherBridge.MET_F_LEN_64) {
                mCpuMs = f[LauncherBridge.MET_F_CPU_FRAME_MS];
                mGpuMs = f[LauncherBridge.MET_F_GPU_FRAME_MS];
            }
        }
        if (iv != null && iv.length >= LauncherBridge.MET_I_LEN) {
            int gn = Math.max(0, Math.min(64, iv[LauncherBridge.MET_I_GRAPH_N]));
            if (gn > 0) {
                int start = gn > HudTelemetryMath.SPARK_CAP ? (gn - HudTelemetryMath.SPARK_CAP) : 0;
                mSparkHead = 0;
                mSparkCount = 0;
                for (int i = start; i < gn; i++) {
                    float ms = iv[LauncherBridge.MET_I_GRAPH_OFF + i] * 0.1f;
                    mSparkCount = HudTelemetryMath.ringPush(mSparkRing, mSparkHead, mSparkCount, ms);
                    mSparkHead = (mSparkHead + 1) % HudTelemetryMath.SPARK_CAP;
                }
                int last = (mSparkHead + HudTelemetryMath.SPARK_CAP - 1) % HudTelemetryMath.SPARK_CAP;
                if (mSparkRing[last] > 0f) mCurMs = mSparkRing[last];
            } else if (mCurMs > 0f) {
                mSparkCount = HudTelemetryMath.ringPush(mSparkRing, mSparkHead, mSparkCount, mCurMs);
                mSparkHead = (mSparkHead + 1) % HudTelemetryMath.SPARK_CAP;
            }
            if (iv.length >= LauncherBridge.MET_I_LEN_EX) {
                mWxTotal = Integer.toUnsignedLong(iv[LauncherBridge.MET_I_WX_TOTAL]);
                mSwapRec = Integer.toUnsignedLong(iv[LauncherBridge.MET_I_SWAPCHAIN_RECREATES]);
                mStage1Steps = Integer.toUnsignedLong(iv[LauncherBridge.MET_I_STAGE1_STEPS]);
                mJitHits = Integer.toUnsignedLong(iv[LauncherBridge.MET_I_JIT_HITS]);
                mJitBlocks = Integer.toUnsignedLong(iv[LauncherBridge.MET_I_JIT_BLOCKS]);
                mCExits = mStage1Steps;
                mDcacheHits = -1L;
                int c2 = iv[LauncherBridge.MET_I_CPU2];
                if (c2 > 0) mP7Khz = c2;
            }
            if (iv.length >= LauncherBridge.MET_I_LEN_64) {
                int eng = iv[LauncherBridge.MET_I_CPU_ENGINE];
                boolean fast = iv[LauncherBridge.MET_I_JIT_FAST] != 0;
                mEngineTag = eng == LauncherBridge.ENGINE_FEX ? "FEX"
                           : eng == LauncherBridge.ENGINE_BOX64 ? "BOX"
                           : (fast ? "JIT·FAST" : "JIT·STR");
                int bk = iv[LauncherBridge.MET_I_RENDER_BACKEND];
                mRenderTag = bk == LauncherBridge.BACKEND_DXVK ? "DXVK"
                           : bk == LauncherBridge.BACKEND_D3D9 ? "D3D9"
                           : bk == LauncherBridge.BACKEND_VK ? "VK"
                           : "";
            }
        }
        if (lv != null && lv.length >= LauncherBridge.MET_L_LEN) {
            mStage1Steps = Math.max(0L, lv[LauncherBridge.MET_L_STAGE1_STEPS]);
            mSwapRec = Math.max(0L, lv[LauncherBridge.MET_L_SWAPCHAIN_RECREATES]);
            mJitHits = Math.max(0L, lv[LauncherBridge.MET_L_JIT_HITS]);
            mJitBlocks = Math.max(0L, lv[LauncherBridge.MET_L_JIT_BLOCKS]);
            mDcacheHits = lv[LauncherBridge.MET_L_DCACHE_HITS];
            mCExits = lv[LauncherBridge.MET_L_EC_EXITS];
            mAhbStaged = lv[LauncherBridge.MET_L_AHB_STAGED];
            mAaXruns = lv[LauncherBridge.MET_L_AAUDIO_XRUNS];
        }
        mGpuPct = HudTelemetryMath.resolveGpuPct(mSysfsGpuPct, mGpuMs, mFrameMs > 0f ? mFrameMs : mCurMs);
        writeCsvSampleIfActive(nowMs, f, iv, lv);
        rebuildSegmentsAndSolve(getWidth(), getHeight());
        invalidate();
    }

    public void setProTelemetry(long ahbStaged, long dcacheHits, long cExits,
                                float cpuMs, float gpuMs, long p7Khz, long aaXruns) {
        mAhbStaged = ahbStaged;
        mDcacheHits = dcacheHits;
        mCExits = cExits;
        mCpuMs = cpuMs;
        mGpuMs = gpuMs;
        if (p7Khz > 0L) mP7Khz = p7Khz;
        mAaXruns = aaXruns;
        mGpuPct = HudTelemetryMath.resolveGpuPct(mSysfsGpuPct, mGpuMs, mFrameMs > 0f ? mFrameMs : mCurMs);
    }

    private void readSlowSensors() {
        try {
            Intent bi = getContext().registerReceiver(null, mBattFilter);
            int mv = bi != null ? bi.getIntExtra(BatteryManager.EXTRA_VOLTAGE, -1) : -1;
            int t10 = bi != null ? bi.getIntExtra(BatteryManager.EXTRA_TEMPERATURE, -1) : -1;
            mBatTempC = t10 > 0 ? t10 * 0.1f : -1f;
            int cur = mBattMgr != null ? mBattMgr.getIntProperty(BatteryManager.BATTERY_PROPERTY_CURRENT_NOW) : Integer.MIN_VALUE;
            mWatts = HudTelemetryMath.computeWatts(cur, mv);
        } catch (RuntimeException ignored) {
            mWatts = -1f; mBatTempC = -1f;
        }
        if (Build.VERSION.SDK_INT >= 29 && mPowerMgr != null) {
            try { mThermalStatus = mPowerMgr.getCurrentThermalStatus(); }
            catch (RuntimeException ignored) { mThermalStatus = -1; }
        }
        if (mActMgr != null) {
            try {
                mActMgr.getMemoryInfo(mMemInfo);
                mRamPct = HudTelemetryMath.computeRamPct(mMemInfo.totalMem, mMemInfo.availMem);
            } catch (RuntimeException ignored) { mRamPct = -1; }
        }
        if (!mSysfsProbed) {
            mSysfsProbed = true;
            mCpuTempPath = probeFirstReadable(CPU_TEMP_PATHS);
            if (mCpuTempPath == null) mCpuTempDead = true;
            mGpuBusyPath = probeFirstReadableGpu(GPU_BUSY_PATHS);
            if (mGpuBusyPath == null) mGpuBusyDead = true;
            else mGpuBusyIsPair = mGpuBusyPath.endsWith("/gpubusy");
            mP7FreqPath = probeFirstReadable(P7_FREQ_PATHS);
            if (mP7FreqPath == null) mP7FreqDead = true;
        }
        if (!mCpuTempDead) {
            long raw = readSysfsLong(mCpuTempPath);
            if (raw == Long.MIN_VALUE) mCpuTempDead = true;
            else mCpuTempC = raw > 1000L ? raw / 1000f : (float) raw;
        }
        if (!mGpuBusyDead) {
            int n = readSysfsBytes(mGpuBusyPath);
            if (n < 0) {
                mGpuBusyDead = true;
                mSysfsGpuPct = -1;
            } else {
                mSysfsGpuPct = HudTelemetryMath.parseGpuBusySysfs(mSysfsBuf, n, mGpuBusyIsPair);
            }
        } else {
            mSysfsGpuPct = -1;
        }
        mGpuPct = HudTelemetryMath.resolveGpuPct(mSysfsGpuPct, mGpuMs, mFrameMs > 0f ? mFrameMs : mCurMs);
        if (!mP7FreqDead) {
            long raw = readSysfsLong(mP7FreqPath);
            if (raw == Long.MIN_VALUE) mP7FreqDead = true;
            else if (raw > 0L) mP7Khz = raw;
        }
    }

    private String probeFirstReadable(String[] paths) {
        for (int i = 0; i < paths.length; i++) {
            if (readSysfsLong(paths[i]) != Long.MIN_VALUE) return paths[i];
        }
        return null;
    }

    private String probeFirstReadableGpu(String[] paths) {
        for (int i = 0; i < paths.length; i++) {
            String p = paths[i];
            int n = readSysfsBytes(p);
            if (n > 0 && HudTelemetryMath.parseGpuBusySysfs(mSysfsBuf, n, p.endsWith("/gpubusy")) >= 0) {
                return p;
            }
        }
        return null;
    }

    private int readSysfsBytes(String path) {
        if (path == null) return -1;
        FileInputStream fis = null;
        try {
            fis = new FileInputStream(path);
            int n = fis.read(mSysfsBuf);
            return n > 0 ? n : -1;
        } catch (IOException | SecurityException ignored) {
            return -1;
        } finally {
            if (fis != null) { try { fis.close(); } catch (IOException ignored) {} }
        }
    }

    private long readSysfsLong(String path) {
        int n = readSysfsBytes(path);
        if (n <= 0) return Long.MIN_VALUE;
        long val = 0L;
        boolean sawDigit = false;
        for (int i = 0; i < n; i++) {
            byte b = mSysfsBuf[i];
            if (b >= '0' && b <= '9') {
                int d = b - '0';
                if (val > (Long.MAX_VALUE - d) / 10L) return Long.MIN_VALUE;
                val = val * 10L + d;
                sawDigit = true;
            } else if (sawDigit) {
                break;
            } else if (b != ' ' && b != '\t') {
                return Long.MIN_VALUE;
            }
        }
        return sawDigit ? val : Long.MIN_VALUE;
    }

    /* ---- CSV recording (full 64-bit decimal counters) ---- */
    public String startCsvRecording(Context ctx, String gameName) {
        synchronized (mCsvLock) {
            stopCsvRecordingLocked();
            try {
                File dir = LauncherBridge.getBenchmarksDir(ctx);
                if (!dir.isDirectory() && !dir.mkdirs() && !dir.isDirectory()) return null;
                String base = LauncherBridge.sanitizeFilename(gameName != null ? gameName : mGameLabel, "bench", "");
                if (base.endsWith(".exe") || base.endsWith(".csv")) base = base.substring(0, base.length() - 4);
                String canon = LauncherBridge.validateCanonicalInRoot(dir, new File(dir, base + "_" + System.currentTimeMillis() + ".csv").getAbsolutePath(), ".csv");
                mCsvFos = new FileOutputStream(canon);
                mCsvWriter = new BufferedWriter(new OutputStreamWriter(mCsvFos, StandardCharsets.UTF_8), 4096);
                mCsvWriter.write(formatCsvHeader()); mCsvWriter.newLine(); mCsvWriter.flush();
                mCsvPath = canon; return canon;
            } catch (IOException ignored) { stopCsvRecordingLocked(); return null; }
        }
    }
    public String stopCsvRecording() { synchronized (mCsvLock) { return stopCsvRecordingLocked(); } }
    public boolean isCsvRecording() { synchronized (mCsvLock) { return mCsvWriter != null; } }

    private String stopCsvRecordingLocked() {
        String p = mCsvPath;
        if (mCsvWriter != null) {
            try { mCsvWriter.flush(); } catch (IOException ignored) {}
            try { if (mCsvFos != null) mCsvFos.getFD().sync(); } catch (IOException ignored) {}
            try { mCsvWriter.close(); } catch (IOException ignored) {}
        }
        mCsvWriter = null; mCsvFos = null; mCsvPath = null; return p;
    }

    private void writeCsvSampleIfActive(long nowMs, float[] f, int[] iv, long[] lv) {
        synchronized (mCsvLock) {
            if (mCsvWriter == null) return;
            mCsvSb.setLength(0);
            formatCsvRow(mCsvSb, nowMs, f, iv, lv, mWatts, mBatTempC);
            try { mCsvWriter.append(mCsvSb).append('\n'); mCsvWriter.flush(); }
            catch (IOException ignored) { stopCsvRecordingLocked(); }
        }
    }

    public static String formatCsvHeader() {
        return "ts_ms,fps,low_1pct,low_01pct,p50_ms,p99_ms,avg_ms,thermal_headroom,watts,temp_c,rss_mb,aot_pct,stage1_steps,wx_total,upscaler,aspect,swapchain_recreates,jit_hits,jit_blocks_compiled";
    }

    public static void formatCsvRow(StringBuilder sb, long tsMs, float[] f, int[] iv, float watts, float tempC) {
        formatCsvRow(sb, tsMs, f, iv, null, watts, tempC);
    }

    public static void formatCsvRow(StringBuilder sb, long tsMs, float[] f, int[] iv, long[] lv, float watts, float tempC) {
        boolean hasL = lv != null && lv.length >= LauncherBridge.MET_L_LEN;
        long s1 = hasL ? lv[LauncherBridge.MET_L_STAGE1_STEPS] : getU32(iv, LauncherBridge.MET_I_STAGE1_STEPS);
        long sw = hasL ? lv[LauncherBridge.MET_L_SWAPCHAIN_RECREATES] : getU32(iv, LauncherBridge.MET_I_SWAPCHAIN_RECREATES);
        long jh = hasL ? lv[LauncherBridge.MET_L_JIT_HITS] : getU32(iv, LauncherBridge.MET_I_JIT_HITS);
        long jb = hasL ? lv[LauncherBridge.MET_L_JIT_BLOCKS] : getU32(iv, LauncherBridge.MET_I_JIT_BLOCKS);
        sb.append(tsMs).append(','); HudTelemetryMath.appendFixed1(sb, getF(f, LauncherBridge.MET_F_FPS, 0f));
        sb.append(','); HudTelemetryMath.appendFixed1(sb, getF(f, LauncherBridge.MET_F_LOW1, 0f));
        sb.append(','); HudTelemetryMath.appendFixed1(sb, getF(f, LauncherBridge.MET_F_LOW01, 0f));
        sb.append(','); HudTelemetryMath.appendFixed2(sb, getF(f, LauncherBridge.MET_F_P50, 0f));
        sb.append(','); HudTelemetryMath.appendFixed2(sb, getF(f, LauncherBridge.MET_F_P99, 0f));
        sb.append(','); HudTelemetryMath.appendFixed2(sb, getF(f, LauncherBridge.MET_F_AVG, 0f));
        sb.append(','); HudTelemetryMath.appendFixed2(sb, getF(f, LauncherBridge.MET_F_THERMAL, -1f));
        sb.append(','); HudTelemetryMath.appendFixed2(sb, watts);
        sb.append(','); HudTelemetryMath.appendFixed1(sb, tempC);
        sb.append(','); HudTelemetryMath.appendFixed1(sb, getF(f, LauncherBridge.MET_F_RSS_MB, 0f));
        sb.append(','); HudTelemetryMath.appendFixed1(sb, getF(f, LauncherBridge.MET_F_AOT_PCT, -1f));
        sb.append(','); HudTelemetryMath.appendLong(sb, s1);
        sb.append(',').append(getU32(iv, LauncherBridge.MET_I_WX_TOTAL));
        sb.append(',').append(getI(iv, LauncherBridge.MET_I_UPSCALE, 0));
        sb.append(',').append(getI(iv, LauncherBridge.MET_I_ASPECT, 0));
        sb.append(','); HudTelemetryMath.appendLong(sb, sw);
        sb.append(','); HudTelemetryMath.appendLong(sb, jh);
        sb.append(','); HudTelemetryMath.appendLong(sb, jb);
    }

    private static float getF(float[] a, int i, float d) { return (a != null && i < a.length) ? a[i] : d; }
    private static int getI(int[] a, int i, int d) { return (a != null && i < a.length) ? a[i] : d; }
    private static long getU32(int[] a, int i) { return (a != null && i < a.length) ? Integer.toUnsignedLong(a[i]) : 0L; }

    /* ---- Zero-GC segment builders & HUDXY solving ---- */
    private void pushSeg(boolean line1, String lbl, int lblCol, int valCol) {
        int idx = line1 ? mL1SegCount : mL2SegCount;
        if (idx >= MAX_SEGS) return;
        char[] lb = line1 ? mL1Lbl[idx] : mL2Lbl[idx];
        char[] vb = line1 ? mL1Val[idx] : mL2Val[idx];
        int ln = Math.min(lbl.length(), lb.length);
        lbl.getChars(0, ln, lb, 0);
        int vn = Math.min(mSb.length(), vb.length);
        mSb.getChars(0, vn, vb, 0);
        Paint lp = line1 ? mL1LblP : mL2LblP;
        Paint vp = line1 ? mL1ValP : mL2ValP;
        if (line1) {
            mL1LblLen[idx] = ln; mL1LblCol[idx] = lblCol; mL1LblW[idx] = ln > 0 ? lp.measureText(lb, 0, ln) : 0f;
            mL1ValLen[idx] = vn; mL1ValCol[idx] = valCol; mL1ValW[idx] = vn > 0 ? vp.measureText(vb, 0, vn) : 0f;
            mL1SegCount = idx + 1;
        } else {
            mL2LblLen[idx] = ln; mL2LblCol[idx] = lblCol; mL2LblW[idx] = ln > 0 ? lp.measureText(lb, 0, ln) : 0f;
            mL2ValLen[idx] = vn; mL2ValCol[idx] = valCol; mL2ValW[idx] = vn > 0 ? vp.measureText(vb, 0, vn) : 0f;
            mL2SegCount = idx + 1;
        }
    }

    private void buildSegmentsForMask(int fieldMask) {
        mL1SegCount = 0;
        mL2SegCount = 0;
        if (mUiMode == HudTelemetryMath.MODE_OFF) return;

        mSparkSlotW = (mUiMode == HudTelemetryMath.MODE_MINI ? 44f : 48f) * mDp;
        mSparkSlotH = 14f * mDp;

        if (mUiMode == HudTelemetryMath.MODE_MINI) {
            mSb.setLength(0);
            mSb.append(Math.max(0, Math.round(Float.isFinite(mFps) ? mFps : 0f)));
            pushSeg(true, "FPS ", HudTelemetryMath.fpsColor(mFps), HudTelemetryMath.COL_VAL);
            mSb.setLength(0);
            HudTelemetryMath.appendFixed1(mSb, Math.max(0f, mCurMs));
            mSb.append("ms");
            pushSeg(true, "", HudTelemetryMath.COL_VAL, HudTelemetryMath.COL_VAL);
            return;
        }

        mSb.setLength(0);
        mSb.append(Math.max(0, Math.round(Float.isFinite(mFps) ? mFps : 0f)));
        pushSeg(true, "FPS ", HudTelemetryMath.fpsColor(mFps), HudTelemetryMath.COL_VAL);

        if ((fieldMask & HudTelemetryMath.F_RENDER) != 0 && mRenderTag != null && !mRenderTag.isEmpty()) {
            mSb.setLength(0);
            pushSeg(true, mRenderTag, HudTelemetryMath.COL_RENDER, HudTelemetryMath.COL_VAL);
        }
        if ((fieldMask & HudTelemetryMath.F_GPU) != 0 && mGpuPct >= 0) {
            mSb.setLength(0);
            mSb.append(Math.min(100, mGpuPct)).append('%');
            pushSeg(true, "GPU ", HudTelemetryMath.COL_GPU, HudTelemetryMath.COL_VAL);
        }
        if ((fieldMask & HudTelemetryMath.F_CPU) != 0 && (mCpuPct >= 0 || mCpuTempC > 0f)) {
            mSb.setLength(0);
            if (mCpuPct >= 0) mSb.append(Math.min(100, mCpuPct)).append('%');
            if (mCpuTempC > 0f) {
                if (mSb.length() > 0) mSb.append(' ');
                mSb.append(Math.round(mCpuTempC)).append('°').append('C');
            }
            pushSeg(true, "CPU ", HudTelemetryMath.COL_CPU, HudTelemetryMath.COL_VAL);
        }
        if ((fieldMask & HudTelemetryMath.F_RAM) != 0 && mRamPct >= 0) {
            mSb.setLength(0);
            mSb.append(Math.min(100, mRamPct)).append('%');
            pushSeg(true, "RAM ", HudTelemetryMath.COL_RAM, HudTelemetryMath.COL_VAL);
        }
        if ((fieldMask & HudTelemetryMath.F_PWR) != 0 && mWatts > 0f) {
            mSb.setLength(0);
            HudTelemetryMath.appendFixed1(mSb, mWatts);
            mSb.append('W');
            pushSeg(true, "PWR ", HudTelemetryMath.COL_PWR, HudTelemetryMath.COL_VAL);
        }
        if ((fieldMask & HudTelemetryMath.F_BAT) != 0 && mBatTempC > 0f) {
            mSb.setLength(0);
            mSb.append(Math.round(mBatTempC)).append('°').append('C');
            pushSeg(true, "BAT ", HudTelemetryMath.tempColor(mBatTempC, mThermalStatus), HudTelemetryMath.COL_VAL);
        }

        if (mUiMode == HudTelemetryMath.MODE_PRO) {
            if (mEngineTag != null && !mEngineTag.isEmpty()) {
                mSb.setLength(0);
                pushSeg(false, mEngineTag, HudTelemetryMath.COL_PRO_LBL, HudTelemetryMath.COL_PRO_VAL);
            }
            if (mAhbStaged >= 0L) {
                mSb.setLength(0); HudTelemetryMath.appendCompactCount(mSb, mAhbStaged);
                pushSeg(false, "AHB ", HudTelemetryMath.COL_PRO_LBL, HudTelemetryMath.alertColor(mAhbStaged, HudTelemetryMath.COL_PRO_VAL));
            }
            if (mDcacheHits >= 0L) {
                mSb.setLength(0); HudTelemetryMath.appendCompactCount(mSb, mDcacheHits);
                pushSeg(false, "DC ", HudTelemetryMath.COL_PRO_LBL, HudTelemetryMath.COL_PRO_VAL);
            }
            if (mCExits >= 0L) {
                mSb.setLength(0); HudTelemetryMath.appendCompactCount(mSb, mCExits);
                pushSeg(false, "C-EX ", HudTelemetryMath.COL_PRO_LBL, HudTelemetryMath.COL_PRO_VAL);
            }
            if (mCpuMs > 0f) {
                mSb.setLength(0); mSb.append(Math.round(mCpuMs)).append("ms");
                pushSeg(false, "CPU ", HudTelemetryMath.COL_PRO_LBL, HudTelemetryMath.COL_PRO_VAL);
            }
            if (mGpuMs > 0f) {
                mSb.setLength(0); mSb.append(Math.round(mGpuMs)).append("ms");
                pushSeg(false, "GPU ", HudTelemetryMath.COL_PRO_LBL, HudTelemetryMath.COL_PRO_VAL);
            }
            if (mP7Khz > 0L) {
                mSb.setLength(0); HudTelemetryMath.appendFreqGhz(mSb, mP7Khz);
                pushSeg(false, "P7 ", HudTelemetryMath.COL_PRO_LBL, HudTelemetryMath.COL_PRO_VAL);
            }
            if (mAaXruns >= 0L) {
                mSb.setLength(0); mSb.append(mAaXruns);
                pushSeg(false, "AA ", HudTelemetryMath.COL_PRO_LBL, HudTelemetryMath.alertColor(mAaXruns, HudTelemetryMath.COL_PRO_VAL));
            }
        }
    }

    private float measureLineWidth(boolean line1) {
        int cnt = line1 ? mL1SegCount : mL2SegCount;
        if (cnt == 0) return 0f;
        float[] lw = line1 ? mL1LblW : mL2LblW;
        float[] vw = line1 ? mL1ValW : mL2ValW;
        float divSpan = 10f * mDp;
        float sum = 0f;
        for (int i = 0; i < cnt; i++) {
            if (i > 0) sum += divSpan;
            sum += lw[i] + vw[i];
            if (line1 && i == 0) sum += 6f * mDp + mSparkSlotW;
        }
        return sum;
    }

    private void rebuildSegmentsAndSolve(int vw, int vh) {
        if (mUiMode == HudTelemetryMath.MODE_OFF) {
            mBoxW = 0f; mBoxH = 0f; mBox.setEmpty();
            return;
        }
        float hPad = 8f * mDp, vPad = 4f * mDp;
        int[] masks = (mUiMode == HudTelemetryMath.MODE_MINI)
                ? new int[]{ HudTelemetryMath.F_ALL }
                : new int[]{
                    HudTelemetryMath.F_ALL,
                    HudTelemetryMath.F_RENDER | HudTelemetryMath.F_GPU | HudTelemetryMath.F_CPU | HudTelemetryMath.F_RAM,
                    HudTelemetryMath.F_RENDER | HudTelemetryMath.F_GPU | HudTelemetryMath.F_CPU,
                    HudTelemetryMath.F_RENDER
                };
        float l1H = 14f * mDp;
        float l2H = 11.5f * mDp;
        for (int i = 0; i < masks.length; i++) {
            buildSegmentsForMask(masks[i]);
            float w1 = measureLineWidth(true);
            float w2 = mUiMode == HudTelemetryMath.MODE_PRO ? measureLineWidth(false) : 0f;
            mTierW[i] = Math.max(w1, w2) + hPad * 2f;
            mTierH[i] = vPad * 2f + l1H + (w2 > 0f ? (2f * mDp + l2H) : 0f);
            mTierWrap[i] = w2 > 0f;
        }
        if (vw <= 0 || vh <= 0) {
            buildSegmentsForMask(masks[0]);
            mLine1W = measureLineWidth(true);
            mLine2W = mUiMode == HudTelemetryMath.MODE_PRO ? measureLineWidth(false) : 0f;
            mBoxW = mTierW[0]; mBoxH = mTierH[0];
            return;
        }
        int nObs = 0;
        for (int i = 0; i < mCutoutCount && nObs < HudLayoutSolver.MAX_OBSTACLES; i++) {
            int src = i * 4, dst = nObs * 4;
            mObstacles[dst] = mCutoutRects[src]; mObstacles[dst + 1] = mCutoutRects[src + 1];
            mObstacles[dst + 2] = mCutoutRects[src + 2]; mObstacles[dst + 3] = mCutoutRects[src + 3];
            nObs++;
        }
        if (mObstacleProvider != null) {
            nObs += mObstacleProvider.fillObstacles(mObstacles, nObs);
        }
        mSolver.solve(vw, vh, mInsetL, mInsetT, mInsetR, mInsetB, 6f * mDp, 2f * mDp,
                mAnchor, mTierW, mTierH, mTierWrap, masks.length, mObstacles, nObs, mSolved);
        int chosen = Math.max(0, Math.min(masks.length - 1, mSolved.detailLevel));
        buildSegmentsForMask(masks[chosen]);
        mLine1W = measureLineWidth(true);
        mLine2W = mUiMode == HudTelemetryMath.MODE_PRO ? measureLineWidth(false) : 0f;
        mBoxW = mSolved.w > 0f ? mSolved.w : mTierW[chosen];
        mBoxH = mSolved.h > 0f ? mSolved.h : mTierH[chosen];
        if (!mDragging) {
            mPosX = mSolved.x;
            mPosY = mSolved.y;
        }
        mBox.set(mPosX, mPosY, mPosX + mBoxW, mPosY + mBoxH);
    }

    @Override @SuppressWarnings("deprecation")
    public WindowInsets onApplyWindowInsets(WindowInsets insets) {
        mCutoutCount = 0;
        if (insets != null) {
            if (Build.VERSION.SDK_INT >= 30) {
                Insets s = insets.getInsets(WindowInsets.Type.statusBars() | WindowInsets.Type.displayCutout());
                mInsetL = s.left; mInsetT = s.top; mInsetR = s.right; mInsetB = s.bottom;
            } else {
                DisplayCutout dc = insets.getDisplayCutout();
                mInsetL = dc != null ? dc.getSafeInsetLeft() : 0;
                mInsetT = Math.max(insets.getSystemWindowInsetTop(), dc != null ? dc.getSafeInsetTop() : 0);
                mInsetR = dc != null ? dc.getSafeInsetRight() : 0;
                mInsetB = dc != null ? dc.getSafeInsetBottom() : 0;
            }
            if (Build.VERSION.SDK_INT >= 28) {
                DisplayCutout dc = insets.getDisplayCutout();
                if (dc != null) {
                    for (android.graphics.Rect r : dc.getBoundingRects()) {
                        if (r != null && mCutoutCount < 16) {
                            int k = mCutoutCount * 4;
                            mCutoutRects[k] = r.left; mCutoutRects[k + 1] = r.top;
                            mCutoutRects[k + 2] = r.right; mCutoutRects[k + 3] = r.bottom;
                            mCutoutCount++;
                        }
                    }
                }
            }
            rebuildSegmentsAndSolve(getWidth(), getHeight());
            invalidate();
        }
        return super.onApplyWindowInsets(insets);
    }

    @Override protected void onSizeChanged(int w, int h, int ow, int oh) {
        super.onSizeChanged(w, h, ow, oh);
        rebuildSegmentsAndSolve(w, h);
    }

    @Override protected void onMeasure(int wSpec, int hSpec) {
        int wm = MeasureSpec.getMode(wSpec), hm = MeasureSpec.getMode(hSpec);
        int ws = MeasureSpec.getSize(wSpec), hs = MeasureSpec.getSize(hSpec);
        int mw = wm == MeasureSpec.EXACTLY ? ws : Math.round(mBoxW);
        int mh = hm == MeasureSpec.EXACTLY ? hs : Math.round(mBoxH);
        setMeasuredDimension(resolveSize(mw, wSpec), resolveSize(mh, hSpec));
    }

    /* Strictly zero-allocation onDraw(): no new, no String.format, no autoboxing. */
    @Override protected void onDraw(Canvas c) {
        if (mUiMode == HudTelemetryMath.MODE_OFF || mBoxW <= 0f || mBoxH <= 0f) return;
        float rad = 7f * mDp;
        mBox.set(mPosX, mPosY, mPosX + mBoxW, mPosY + mBoxH);
        c.drawRoundRect(mBox, rad, rad, mBgP);
        c.drawRoundRect(mBox, rad, rad, mStrokeP);

        float hPad = 8f * mDp, vPad = 4f * mDp;
        float l1H = 14f * mDp;
        float x = mPosX + hPad;
        float l1Base = mPosY + vPad + l1H * 0.5f - (mL1ValP.ascent() + mL1ValP.descent()) * 0.5f;
        float divHalf = 5f * mDp;
        float divMid = mPosY + vPad + l1H * 0.5f;

        for (int i = 0; i < mL1SegCount; i++) {
            if (i > 0) {
                float dx = x + divHalf;
                c.drawLine(dx, divMid - 4.5f * mDp, dx, divMid + 4.5f * mDp, mDivP);
                x += 10f * mDp;
            }
            if (mL1LblLen[i] > 0) {
                mL1LblP.setColor(mL1LblCol[i]);
                c.drawText(mL1Lbl[i], 0, mL1LblLen[i], x, l1Base, mL1LblP);
                x += mL1LblW[i];
            }
            if (mL1ValLen[i] > 0) {
                mL1ValP.setColor(mL1ValCol[i]);
                c.drawText(mL1Val[i], 0, mL1ValLen[i], x, l1Base, mL1ValP);
                x += mL1ValW[i];
            }
            if (i == 0) {
                x += 6f * mDp;
                drawSparkline(c, x, mPosY + vPad + (l1H - mSparkSlotH) * 0.5f, mSparkSlotW, mSparkSlotH);
                x += mSparkSlotW;
            }
        }

        if (mUiMode == HudTelemetryMath.MODE_PRO && mL2SegCount > 0) {
            float l2Top = mPosY + vPad + l1H + 2f * mDp;
            float l2H = 11.5f * mDp;
            float l2Base = l2Top + l2H * 0.5f - (mL2ValP.ascent() + mL2ValP.descent()) * 0.5f;
            float l2Mid = l2Top + l2H * 0.5f;
            float x2 = mPosX + hPad;
            for (int i = 0; i < mL2SegCount; i++) {
                if (i > 0) {
                    float dx = x2 + divHalf;
                    c.drawLine(dx, l2Mid - 3.5f * mDp, dx, l2Mid + 3.5f * mDp, mDivP);
                    x2 += 10f * mDp;
                }
                if (mL2LblLen[i] > 0) {
                    mL2LblP.setColor(mL2LblCol[i]);
                    c.drawText(mL2Lbl[i], 0, mL2LblLen[i], x2, l2Base, mL2LblP);
                    x2 += mL2LblW[i];
                }
                if (mL2ValLen[i] > 0) {
                    mL2ValP.setColor(mL2ValCol[i]);
                    c.drawText(mL2Val[i], 0, mL2ValLen[i], x2, l2Base, mL2ValP);
                    x2 += mL2ValW[i];
                }
            }
        }
    }

    private void drawSparkline(Canvas c, float x, float y, float w, float h) {
        float refY = y + h * HudTelemetryMath.sparkNormY(HudTelemetryMath.SPARK_REF_MS);
        c.drawLine(x, refY, x + w, refY, mSparkRefP);
        if (mSparkCount < 2) return;
        int n = mSparkCount;
        int cap = HudTelemetryMath.SPARK_CAP;
        int start = (mSparkHead - n + cap) % cap;
        float dx = w / (n - 1);
        float px = x;
        float pv = mSparkRing[start];
        float py = y + h * HudTelemetryMath.sparkNormY(pv);
        for (int i = 1; i < n; i++) {
            float cv = mSparkRing[(start + i) % cap];
            float cx = x + i * dx;
            float cy = y + h * HudTelemetryMath.sparkNormY(cv);
            mSparkP.setColor(HudTelemetryMath.sparkColor(cv > pv ? cv : pv));
            c.drawLine(px, py, cx, cy, mSparkP);
            px = cx; py = cy; pv = cv;
        }
    }

    @Override public boolean performClick() { return super.performClick(); }

    @Override public boolean onTouchEvent(MotionEvent e) {
        if (mUiMode == HudTelemetryMath.MODE_OFF) return false;
        int act = e.getActionMasked();
        if (act == MotionEvent.ACTION_DOWN) {
            if (!mBox.contains(e.getX(), e.getY())) return false;
            mTouchActive = true; mDragging = false;
            mDownX = e.getRawX(); mDownY = e.getRawY();
            mStartX = mPosX; mStartY = mPosY;
            return true;
        }
        if (!mTouchActive) return false;
        if (act == MotionEvent.ACTION_MOVE) {
            float dx = e.getRawX() - mDownX, dy = e.getRawY() - mDownY;
            if (!mDragging && Math.hypot(dx, dy) > 8f * mDp) mDragging = true;
            if (mDragging) {
                float maxX = Math.max(mInsetL, getWidth() - mInsetR - mBoxW);
                float maxY = Math.max(mInsetT, getHeight() - mInsetB - mBoxH);
                mPosX = Math.max(mInsetL, Math.min(maxX, mStartX + dx));
                mPosY = Math.max(mInsetT, Math.min(maxY, mStartY + dy));
                invalidate();
            }
            return true;
        }
        if (act == MotionEvent.ACTION_UP) {
            if (mDragging) {
                mDragging = false;
                int snapped = HudLayoutSolver.snapAnchor(mPosX + mBoxW * 0.5f, getWidth());
                mAnchor = snapped;
                rebuildSegmentsAndSolve(getWidth(), getHeight());
                invalidate();
                if (mAnchorListener != null) mAnchorListener.onHudAnchorChanged(snapped);
            } else {
                performClick();
                int nextUi = (mUiMode + 1) % 4;
                int nextBridge = HudTelemetryMath.modeToBridge(nextUi);
                setHudMode(nextBridge);
                if (mModeListener != null) mModeListener.onHudModeChanged(nextBridge);
            }
        } else {
            mDragging = false;
            rebuildSegmentsAndSolve(getWidth(), getHeight());
            invalidate();
        }
        mTouchActive = false;
        return true;
    }

    @Override protected void onAttachedToWindow() {
        super.onAttachedToWindow();
        if (mTickersActive && mUiMode != HudTelemetryMath.MODE_OFF) startTickers();
    }

    @Override protected void onDetachedFromWindow() {
        stopTickers();
        stopCsvRecording();
        super.onDetachedFromWindow();
    }
}
