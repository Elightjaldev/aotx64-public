package dev.aotx64.launcher;

import android.content.*;
import android.graphics.*;
import android.os.BatteryManager;
import android.os.Build;
import android.view.*;
import java.io.*;
import java.nio.charset.StandardCharsets;

/** Zero-allocation 5-mode Canvas telemetry HUD with BatteryManager power/temp and CSV export. */
public final class PerfHudView extends View {
    public interface ModeChangeListener { void onHudModeChanged(int newMode); }
    private static final String[] UP_S = { "Off", "SGSR1", "SGSR-HQ", "NIS", "Int" };
    private static final String[] DRV_S = { "Sys", "Turnip", "CPU" }, AUD_S = { "Off", "Virt", "AAud", "AA-LL" };
    private static final int COL_TEXT = 0xFFE6EDF3, COL_MUTED = 0xFF8B949E, COL_ACC = 0xFF38BDF8;
    private static final int COL_OK = 0xFF3FB950, COL_WARN = 0xFFD29922, COL_ERR = 0xFFF85149;

    private final float mDp;
    private final Paint mBgP = new Paint(Paint.ANTI_ALIAS_FLAG), mBorderP = new Paint(Paint.ANTI_ALIAS_FLAG);
    private final Paint mTextP = new Paint(Paint.ANTI_ALIAS_FLAG), mBigP = new Paint(Paint.ANTI_ALIAS_FLAG);
    private final Paint mBadgeP = new Paint(Paint.ANTI_ALIAS_FLAG), mLineP = new Paint(Paint.ANTI_ALIAS_FLAG);
    private final Paint mRef16P = new Paint(), mRef33P = new Paint();
    private final RectF mBox = new RectF(), mBadgeR = new RectF();
    private final StringBuilder mSb = new StringBuilder(192), mCsvSb = new StringBuilder(224);
    private final char[][] mLines = new char[8][128];
    private final int[] mLineLen = new int[8], mLineCol = new int[8];
    private final float[] mHist = new float[64], mGraphPts = new float[256];
    private final IntentFilter mBattFilter = new IntentFilter(Intent.ACTION_BATTERY_CHANGED);
    private final BatteryManager mBattMgr;
    private final Object mCsvLock = new Object();

    private int mMode = LauncherBridge.HUD_PILL, mBgAlphaPct = 65, mInsetL, mInsetT, mInsetR, mInsetB, mHistN, mPrevStage1 = -1;
    private int mCpu0, mCpu1, mCpu2, mUpIdx, mDrvIdx, mAudIdx, mDstH, mWxTotal, mFlagsMask, mStage1Steps, mSwapRec, mJitHits, mJitBlocks;
    private boolean mHaptics = true, mLocked, mStage1Spike, mPosInit, mTouchActive, mDragging, mLongFired;
    private float mFps, mLow1, mLow01, mP50, mP99, mThermal, mRssMb, mAotPct = -1f, mSrcW, mSrcH, mDstW;
    private float mWatts = -1f, mTempC = -1f, mPosX, mPosY, mDownX, mDownY, mStartX, mStartY, mBoxW, mBoxH;
    private long mLastBattMs, mLastGraphMs, mLastTextMs;
    private String mGameLabel = "DX11", mCsvPath;
    private FileOutputStream mCsvFos;
    private BufferedWriter mCsvWriter;
    private ModeChangeListener mModeListener;

    private final Runnable mLongPressRun = () -> {
        if (!mTouchActive || mDragging) return;
        mLongFired = true; mLocked = !mLocked;
        if (mHaptics) performHapticFeedback(HapticFeedbackConstants.LONG_PRESS);
        rebuildLines(); invalidate();
    };

    public PerfHudView(Context ctx) {
        super(ctx);
        mDp = ctx.getResources().getDisplayMetrics().density;
        mBattMgr = (BatteryManager) ctx.getSystemService(Context.BATTERY_SERVICE);
        mBgP.setStyle(Paint.Style.FILL); mBorderP.setStyle(Paint.Style.STROKE); mBorderP.setStrokeWidth(mDp);
        mTextP.setTypeface(Typeface.MONOSPACE); mTextP.setTextSize(10.5f * mDp); mTextP.setColor(COL_TEXT);
        mBigP.setTypeface(Typeface.create(Typeface.MONOSPACE, Typeface.BOLD)); mBigP.setTextSize(15f * mDp); mBigP.setColor(COL_TEXT);
        mBadgeP.setStyle(Paint.Style.FILL); mLineP.setStyle(Paint.Style.STROKE); mLineP.setStrokeWidth(1.5f * mDp); mLineP.setColor(COL_ACC);
        mRef16P.setColor(0x663FB950); mRef16P.setStrokeWidth(mDp); mRef33P.setColor(0x66D29922); mRef33P.setStrokeWidth(mDp);
        applyBgOpacity(); rebuildLines();
    }

    public void setHudMode(int mode) {
        mMode = Math.max(LauncherBridge.HUD_OFF, Math.min(LauncherBridge.HUD_ENGINEER, mode));
        setVisibility(mMode == LauncherBridge.HUD_OFF ? View.GONE : View.VISIBLE);
        computeBoxSize(getWidth()); clampPos(getWidth(), getHeight()); rebuildLines(); requestLayout(); invalidate();
    }
    public int getHudMode() { return mMode; }
    public void setBgOpacityPercent(int pct) { mBgAlphaPct = Math.max(0, Math.min(85, pct)); applyBgOpacity(); invalidate(); }
    public int getBgOpacityPercent() { return mBgAlphaPct; }
    public void setHapticsEnabled(boolean enabled) { mHaptics = enabled; }
    public void setGameLabel(String label) { mGameLabel = (label == null || label.isEmpty()) ? "DX11" : label; }
    public void setPositionLocked(boolean locked) { mLocked = locked; rebuildLines(); invalidate(); }
    public boolean isPositionLocked() { return mLocked; }
    public void setModeChangeListener(ModeChangeListener l) { mModeListener = l; }

    private void applyBgOpacity() {
        int a = Math.round(mBgAlphaPct * 255f / 100f), shCol = mBgAlphaPct < 30 ? 0xF0000000 : 0;
        float shR = mBgAlphaPct < 30 ? 3f * mDp : 0f, shDy = mBgAlphaPct < 30 ? 1.2f * mDp : 0f;
        mBgP.setColor((a << 24) | 0x000D0F12); mBorderP.setColor((Math.max(a, 0x30) << 24) | 0x002A313D);
        mTextP.setShadowLayer(shR, 0f, shDy, shCol); mBigP.setShadowLayer(shR, 0f, shDy, shCol);
    }

    public void updateFromSnapshot(float[] f, int[] iv, long nowMs) {
        if (f != null && f.length >= LauncherBridge.MET_F_LEN) {
            mFps = f[LauncherBridge.MET_F_FPS]; mLow1 = f[LauncherBridge.MET_F_LOW1]; mLow01 = f[LauncherBridge.MET_F_LOW01];
            mP50 = f[LauncherBridge.MET_F_P50]; mP99 = f[LauncherBridge.MET_F_P99]; mThermal = f[LauncherBridge.MET_F_THERMAL];
            if (f.length >= LauncherBridge.MET_F_LEN_EX) {
                mRssMb = f[LauncherBridge.MET_F_RSS_MB]; mAotPct = f[LauncherBridge.MET_F_AOT_PCT];
                mSrcW = f[LauncherBridge.MET_F_SRC_W]; mSrcH = f[LauncherBridge.MET_F_SRC_H]; mDstW = f[LauncherBridge.MET_F_DST_W];
            }
        }
        if (iv != null && iv.length >= LauncherBridge.MET_I_LEN) {
            mCpu0 = iv[LauncherBridge.MET_I_CPU0]; mCpu1 = iv[LauncherBridge.MET_I_CPU1]; mCpu2 = iv[LauncherBridge.MET_I_CPU2];
            mUpIdx = iv[LauncherBridge.MET_I_UPSCALE]; mDrvIdx = iv[LauncherBridge.MET_I_DRIVER]; mAudIdx = iv[LauncherBridge.MET_I_AUDIO];
            if (iv.length >= LauncherBridge.MET_I_LEN_EX) {
                mDstH = iv[LauncherBridge.MET_I_DST_H]; mWxTotal = iv[LauncherBridge.MET_I_WX_TOTAL];
                mFlagsMask = iv[LauncherBridge.MET_I_FLAGS_MASK]; mSwapRec = iv[LauncherBridge.MET_I_SWAPCHAIN_RECREATES];
                int s1 = iv[LauncherBridge.MET_I_STAGE1_STEPS];
                mStage1Spike = (mPrevStage1 >= 0 && s1 > mPrevStage1); mPrevStage1 = s1; mStage1Steps = s1;
                mJitHits = iv[LauncherBridge.MET_I_JIT_HITS];
                mJitBlocks = iv[LauncherBridge.MET_I_JIT_BLOCKS];
            }
        }
        if (nowMs - mLastBattMs >= 1000L) { mLastBattMs = nowMs; readBatteryTelemetry(); }
        boolean needDraw = false;
        if (nowMs - mLastGraphMs >= 250L) {
            mLastGraphMs = nowMs;
            if (iv != null && iv.length >= LauncherBridge.MET_I_LEN) {
                mHistN = Math.max(0, Math.min(64, iv[LauncherBridge.MET_I_GRAPH_N]));
                for (int i = 0; i < mHistN; i++) mHist[i] = iv[LauncherBridge.MET_I_GRAPH_OFF + i] * 0.1f;
            }
            writeCsvSampleIfActive(nowMs, f, iv); needDraw = true;
        }
        if (nowMs - mLastTextMs >= 500L) { mLastTextMs = nowMs; rebuildLines(); needDraw = true; }
        if (needDraw && mMode != LauncherBridge.HUD_OFF) invalidate();
    }

    private void readBatteryTelemetry() {
        try {
            Intent bi = getContext().registerReceiver(null, mBattFilter);
            int mv = bi != null ? bi.getIntExtra(BatteryManager.EXTRA_VOLTAGE, -1) : -1;
            int t10 = bi != null ? bi.getIntExtra(BatteryManager.EXTRA_TEMPERATURE, -1) : -1;
            mTempC = t10 > 0 ? t10 * 0.1f : -1f;
            int cur = mBattMgr != null ? mBattMgr.getIntProperty(BatteryManager.BATTERY_PROPERTY_CURRENT_NOW) : Integer.MIN_VALUE;
            if (cur != Integer.MIN_VALUE && cur != 0 && mv > 0) {
                float absC = Math.abs((float) cur);
                mWatts = (absC > 10000f ? (absC / 1_000_000f) : (absC / 1_000f)) * (mv / 1_000f);
            } else mWatts = -1f;
        } catch (RuntimeException ignored) { mWatts = -1f; mTempC = -1f; }
    }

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
                mCsvPath = canon; rebuildLines(); invalidate(); return canon;
            } catch (IOException ignored) { stopCsvRecordingLocked(); return null; }
        }
    }
    public String stopCsvRecording() { synchronized (mCsvLock) { String p = stopCsvRecordingLocked(); rebuildLines(); invalidate(); return p; } }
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

    private void writeCsvSampleIfActive(long nowMs, float[] f, int[] iv) {
        synchronized (mCsvLock) {
            if (mCsvWriter == null) return;
            mCsvSb.setLength(0); formatCsvRow(mCsvSb, nowMs, f, iv, mWatts, mTempC);
            try { mCsvWriter.append(mCsvSb).append('\n'); mCsvWriter.flush(); } catch (IOException ignored) { stopCsvRecordingLocked(); }
        }
    }

    public static String formatCsvHeader() {
        return "ts_ms,fps,low_1pct,low_01pct,p50_ms,p99_ms,avg_ms,thermal_headroom,watts,temp_c,rss_mb,aot_pct,stage1_steps,wx_total,upscaler,aspect,swapchain_recreates,jit_hits,jit_blocks_compiled";
    }

    public static void formatCsvRow(StringBuilder sb, long tsMs, float[] f, int[] iv, float watts, float tempC) {
        sb.append(tsMs).append(','); appendF1(sb, getF(f, LauncherBridge.MET_F_FPS, 0f));
        sb.append(','); appendF1(sb, getF(f, LauncherBridge.MET_F_LOW1, 0f)); sb.append(','); appendF1(sb, getF(f, LauncherBridge.MET_F_LOW01, 0f));
        sb.append(','); appendF2(sb, getF(f, LauncherBridge.MET_F_P50, 0f)); sb.append(','); appendF2(sb, getF(f, LauncherBridge.MET_F_P99, 0f));
        sb.append(','); appendF2(sb, getF(f, LauncherBridge.MET_F_AVG, 0f)); sb.append(','); appendF2(sb, getF(f, LauncherBridge.MET_F_THERMAL, -1f));
        sb.append(','); appendF2(sb, watts); sb.append(','); appendF1(sb, tempC);
        sb.append(','); appendF1(sb, getF(f, LauncherBridge.MET_F_RSS_MB, 0f)); sb.append(','); appendF1(sb, getF(f, LauncherBridge.MET_F_AOT_PCT, -1f));
        sb.append(',').append(getI(iv, LauncherBridge.MET_I_STAGE1_STEPS, 0)).append(',').append(getI(iv, LauncherBridge.MET_I_WX_TOTAL, 0))
          .append(',').append(getI(iv, LauncherBridge.MET_I_UPSCALE, 0)).append(',').append(getI(iv, LauncherBridge.MET_I_ASPECT, 0))
          .append(',').append(getI(iv, LauncherBridge.MET_I_SWAPCHAIN_RECREATES, 0))
          .append(',').append(getI(iv, LauncherBridge.MET_I_JIT_HITS, 0))
          .append(',').append(getI(iv, LauncherBridge.MET_I_JIT_BLOCKS, 0));
    }

    private static float getF(float[] a, int i, float d) { return (a != null && i < a.length) ? a[i] : d; }
    private static int getI(int[] a, int i, int d) { return (a != null && i < a.length) ? a[i] : d; }
    private static void appendF1(StringBuilder sb, float v) {
        if (!Float.isFinite(v)) { sb.append("0.0"); return; }
        int t = Math.round(v * 10f); if (t < 0) { sb.append('-'); t = -t; }
        sb.append(t / 10).append('.').append(t % 10);
    }
    private static void appendF2(StringBuilder sb, float v) {
        if (!Float.isFinite(v)) { sb.append("0.00"); return; }
        int t = Math.round(v * 100f); if (t < 0) { sb.append('-'); t = -t; }
        int fr = t % 100; sb.append(t / 100).append('.'); if (fr < 10) sb.append('0'); sb.append(fr);
    }
    private void commitLine(int idx, int color) {
        int n = Math.min(mSb.length(), mLines[idx].length);
        mSb.getChars(0, n, mLines[idx], 0); mLineLen[idx] = n; mLineCol[idx] = color;
    }

    private void rebuildLines() {
        boolean low1Bad = mFps > 1f && mLow1 < 0.5f * mFps, thmBad = mThermal > 0.85f, rec = isCsvRecording();
        int fpsCol = low1Bad ? COL_ERR : COL_TEXT;
        String up = (mUpIdx >= 0 && mUpIdx < UP_S.length) ? UP_S[mUpIdx] : "Off";
        String drv = (mDrvIdx >= 0 && mDrvIdx < DRV_S.length) ? DRV_S[mDrvIdx] : "Sys";
        String aud = (mAudIdx >= 0 && mAudIdx < AUD_S.length) ? AUD_S[mAudIdx] : "Off";
        mSb.setLength(0);
        if (mMode == LauncherBridge.HUD_PILL) {
            appendF1(mSb, mFps); commitLine(0, COL_TEXT);
            mSb.setLength(0); mSb.append("↓1% "); appendF1(mSb, mLow1);
            if (mLocked) mSb.append(" L"); if (rec) mSb.append(" ●");
            commitLine(1, low1Bad ? COL_ERR : COL_MUTED); return;
        }
        if (mMode == LauncherBridge.HUD_STRIP) {
            appendF1(mSb, mFps); mSb.append(" ("); appendF1(mSb, mLow1); mSb.append(") · "); appendF1(mSb, mP50); mSb.append("ms"); commitLine(0, fpsCol);
            mSb.setLength(0); if (mSrcH > 0) mSb.append(Math.round(mSrcH)).append("p→").append(up); else mSb.append(up);
            if (mWatts >= 0f) { mSb.append(" · "); appendF1(mSb, mWatts); mSb.append('W'); }
            if (mTempC >= 0f) { mSb.append(' '); appendF1(mSb, mTempC); mSb.append("°C"); }
            if (mRssMb > 0f) mSb.append(" · ").append(Math.round(mRssMb)).append("M");
            if (mAotPct >= 0f) mSb.append(" · AOT ").append(Math.round(mAotPct)).append('%');
            if (mLocked) mSb.append(" [L]"); if (rec) mSb.append(" [CSV]");
            commitLine(1, thmBad ? COL_ERR : COL_MUTED); return;
        }
        mSb.append("FPS "); appendF1(mSb, mFps); mSb.append(" | 1% "); appendF1(mSb, mLow1); mSb.append(" | .1% "); appendF1(mSb, mLow01);
        if (mLocked) mSb.append(" [L]"); if (rec) mSb.append(" [CSV]"); commitLine(0, fpsCol);
        mSb.setLength(0); mSb.append("p50 "); appendF1(mSb, mP50); mSb.append("ms  p99 "); appendF1(mSb, mP99); mSb.append("ms"); commitLine(1, COL_TEXT);
        mSb.setLength(0);
        if (mWatts >= 0f) { appendF1(mSb, mWatts); mSb.append("W "); } else mSb.append("W:n/a ");
        if (mTempC >= 0f) { appendF1(mSb, mTempC); mSb.append("°C "); } else mSb.append("T:n/a ");
        mSb.append("Thm "); if (mThermal >= 0f) appendF2(mSb, mThermal); else mSb.append("n/a");
        commitLine(2, thmBad ? COL_ERR : (mThermal > 0.70f ? COL_WARN : COL_TEXT));
        mSb.setLength(0); mSb.append("RSS ").append(Math.round(mRssMb)).append("MB · ").append(drv).append(" · ").append(up).append(" · ").append(aud); commitLine(3, COL_MUTED);
        mSb.setLength(0); mSb.append("AOT "); if (mAotPct >= 0f) mSb.append(Math.round(mAotPct)).append('%'); else mSb.append("n/a");
        mSb.append(" · JIT ").append(mJitHits).append('/').append(mJitBlocks).append(" · Stg1 ").append(mStage1Steps);
        commitLine(4, mStage1Spike ? COL_WARN : COL_TEXT);
        mSb.setLength(0);
        if ((mFlagsMask & 1) != 0) mSb.append("LRCPC2 "); if ((mFlagsMask & 2) != 0) mSb.append("PGO ");
        if ((mFlagsMask & 4) != 0) mSb.append("FastFP "); if ((mFlagsMask & 8) != 0) mSb.append("ADPF ");
        mSb.append("W^X=").append(mWxTotal).append(" sw=").append(mSwapRec); commitLine(5, mWxTotal > 0 ? COL_ERR : COL_OK);
        mSb.setLength(0); mSb.append("CPU E:").append(mCpu0 / 1000).append(" P:").append(mCpu1 / 1000).append(" Pr:").append(mCpu2 / 1000).append(" MHz"); commitLine(6, COL_MUTED);
    }

    private void computeBoxSize(int availW) {
        if (mMode == LauncherBridge.HUD_OFF) { mBoxW = 0f; mBoxH = 0f; }
        else if (mMode == LauncherBridge.HUD_PILL) { mBoxW = 166f * mDp; mBoxH = 34f * mDp; }
        else if (mMode == LauncherBridge.HUD_STRIP) { mBoxW = Math.min(availW > 0 ? Math.max(260f * mDp, availW - mInsetL - mInsetR - 16f * mDp) : 420f * mDp, 560f * mDp); mBoxH = 22f * mDp; }
        else if (mMode == LauncherBridge.HUD_DETAILED) { mBoxW = 256f * mDp; mBoxH = 136f * mDp; }
        else { mBoxW = 282f * mDp; mBoxH = 182f * mDp; }
    }

    private void clampPos(int vw, int vh) {
        if (vw <= 0 || vh <= 0) return;
        float pad = 6f * mDp, minX = mInsetL + pad, minY = mInsetT + pad;
        if (!mPosInit || mMode == LauncherBridge.HUD_STRIP) { mPosX = minX; mPosY = minY; mPosInit = true; return; }
        mPosX = Math.max(minX, Math.min(Math.max(minX, vw - mInsetR - pad - mBoxW), mPosX));
        mPosY = Math.max(minY, Math.min(Math.max(minY, vh - mInsetB - pad - mBoxH), mPosY));
    }

    @Override @SuppressWarnings("deprecation")
    public WindowInsets onApplyWindowInsets(WindowInsets insets) {
        if (insets != null) {
            if (Build.VERSION.SDK_INT >= 30) {
                Insets s = insets.getInsets(WindowInsets.Type.statusBars() | WindowInsets.Type.displayCutout());
                mInsetL = s.left; mInsetT = s.top; mInsetR = s.right; mInsetB = s.bottom;
            } else {
                DisplayCutout dc = insets.getDisplayCutout();
                mInsetL = dc != null ? dc.getSafeInsetLeft() : 0; mInsetT = Math.max(insets.getSystemWindowInsetTop(), dc != null ? dc.getSafeInsetTop() : 0);
                mInsetR = dc != null ? dc.getSafeInsetRight() : 0; mInsetB = dc != null ? dc.getSafeInsetBottom() : 0;
            }
            computeBoxSize(getWidth()); clampPos(getWidth(), getHeight()); invalidate();
        }
        return super.onApplyWindowInsets(insets);
    }

    @Override protected void onMeasure(int wSpec, int hSpec) { computeBoxSize(MeasureSpec.getSize(wSpec)); setMeasuredDimension(resolveSize(Math.round(mBoxW), wSpec), resolveSize(Math.round(mBoxH), hSpec)); }
    @Override protected void onSizeChanged(int w, int h, int ow, int oh) { super.onSizeChanged(w, h, ow, oh); computeBoxSize(w); clampPos(w, h); }

    @Override protected void onDraw(Canvas c) {
        if (mMode == LauncherBridge.HUD_OFF || mBoxW <= 0f) return;
        boolean ov = getWidth() > mBoxW + 16f * mDp;
        float bx = ov ? mPosX : 0f, by = ov ? mPosY : 0f, bw = ov ? mBoxW : getWidth(), bh = ov ? mBoxH : getHeight();
        mBox.set(bx, by, bx + bw, by + bh);
        float rad = (mMode == LauncherBridge.HUD_STRIP ? 6f : 10f) * mDp, px = bx + 8f * mDp;
        c.drawRoundRect(mBox, rad, rad, mBgP); c.drawRoundRect(mBox, rad, rad, mBorderP);
        if (mMode == LauncherBridge.HUD_PILL) {
            float cy = by + bh * 0.5f + 5f * mDp;
            mBigP.setColor(mLineCol[0]); c.drawText(mLines[0], 0, mLineLen[0], px, cy, mBigP);
            mTextP.setColor(mLineCol[1]); c.drawText(mLines[1], 0, mLineLen[1], px + 46f * mDp, cy - mDp, mTextP);
            mBadgeR.set(bx + bw - 42f * mDp, by + 6f * mDp, bx + bw - 6f * mDp, by + bh - 6f * mDp);
            mBadgeP.setColor(0x3338BDF8); c.drawRoundRect(mBadgeR, 5f * mDp, 5f * mDp, mBadgeP);
            mTextP.setColor(COL_ACC); c.drawText("DX11", mBadgeR.left + 5f * mDp, cy - mDp, mTextP); return;
        }
        if (mMode == LauncherBridge.HUD_STRIP) {
            float ty = by + bh * 0.5f + 3.5f * mDp, gx = px + 136f * mDp, gw = 44f * mDp;
            mTextP.setColor(mLineCol[0]); c.drawText(mLines[0], 0, mLineLen[0], px, ty, mTextP);
            drawGraph(c, gx, by + 3f * mDp, gw, bh - 6f * mDp, false);
            mTextP.setColor(mLineCol[1]); c.drawText(mLines[1], 0, mLineLen[1], gx + gw + 8f * mDp, ty, mTextP); return;
        }
        mTextP.setColor(mLineCol[0]); c.drawText(mLines[0], 0, mLineLen[0], px, by + 14f * mDp, mTextP);
        drawGraph(c, px, by + 20f * mDp, bw - 16f * mDp, 44f * mDp, true);
        for (int i = 1, end = (mMode == LauncherBridge.HUD_ENGINEER) ? 7 : 4; i < end; i++) {
            mTextP.setColor(mLineCol[i]); c.drawText(mLines[i], 0, mLineLen[i], px, by + (64f + i * 14f) * mDp, mTextP);
        }
    }

    private void drawGraph(Canvas c, float x, float y, float w, float h, boolean refs) {
        if (refs) { c.drawLine(x, y + h * (1f - 16.6f / 50f), x + w, y + h * (1f - 16.6f / 50f), mRef16P); c.drawLine(x, y + h * (1f - 33.3f / 50f), x + w, y + h * (1f - 33.3f / 50f), mRef33P); }
        if (mHistN < 2) return;
        int segs = Math.min(mHistN - 1, 63), k = 0; float dx = w / Math.max(1, segs);
        for (int i = 0; i < segs; i++) {
            float v0 = Math.max(0f, Math.min(50f, mHist[i])), v1 = Math.max(0f, Math.min(50f, mHist[i + 1]));
            mGraphPts[k++] = x + i * dx; mGraphPts[k++] = y + h * (1f - v0 / 50f);
            mGraphPts[k++] = x + (i + 1) * dx; mGraphPts[k++] = y + h * (1f - v1 / 50f);
        }
        mLineP.setColor((mFps > 1f && mLow1 < 0.5f * mFps) ? COL_ERR : COL_ACC);
        c.drawLines(mGraphPts, 0, k, mLineP);
    }

    @Override public boolean performClick() { return super.performClick(); }
    @Override public boolean onTouchEvent(MotionEvent e) {
        if (mMode == LauncherBridge.HUD_OFF) return false;
        int act = e.getActionMasked(); boolean ov = getWidth() > mBoxW + 16f * mDp;
        if (act == MotionEvent.ACTION_DOWN) {
            if (ov && !mBox.contains(e.getX(), e.getY())) return false;
            mTouchActive = true; mDragging = false; mLongFired = false; mDownX = e.getRawX(); mDownY = e.getRawY();
            mStartX = ov ? mPosX : getTranslationX(); mStartY = ov ? mPosY : getTranslationY();
            removeCallbacks(mLongPressRun); postDelayed(mLongPressRun, 480L); return true;
        }
        if (!mTouchActive) return false;
        if (act == MotionEvent.ACTION_MOVE) {
            float dx = e.getRawX() - mDownX, dy = e.getRawY() - mDownY;
            if (Math.hypot(dx, dy) > 8f * mDp) {
                removeCallbacks(mLongPressRun);
                if (!mLocked && !mLongFired && mMode != LauncherBridge.HUD_STRIP) {
                    mDragging = true;
                    if (ov) { mPosX = mStartX + dx; mPosY = mStartY + dy; clampPos(getWidth(), getHeight()); invalidate(); }
                    else { setTranslationX(mStartX + dx); setTranslationY(mStartY + dy); }
                }
            }
            return true;
        }
        removeCallbacks(mLongPressRun);
        if (act == MotionEvent.ACTION_UP && !mDragging && !mLongFired) {
            performClick(); int next = (mMode + 1) % 5; setHudMode(next);
            if (mModeListener != null) mModeListener.onHudModeChanged(next);
        }
        mTouchActive = false; return true;
    }
    @Override protected void onDetachedFromWindow() { removeCallbacks(mLongPressRun); stopCsvRecording(); super.onDetachedFromWindow(); }
}
