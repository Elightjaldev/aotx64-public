package dev.aotx64.launcher;

import android.content.Context;
import android.graphics.*;
import android.view.*;
import org.json.*;
import java.io.*;
import java.nio.charset.StandardCharsets;
import java.util.*;

/** Pure-Canvas multi-touch overlay with floating stick, radial wheel, combos, and visual editor. */
public final class TouchOverlayView extends View {

    public static final int MOD_CTRL = 1, MOD_SHIFT = 2, MOD_ALT = 4;
    public static final class LayoutItem { public String id, label, kind; public float cx, cy, scale = 1f, alpha = 1f; public int code, modMask; public boolean toggle; }
    public static final class LayoutSpec { public String name; public int preset; public boolean floatingStick; public float sprintThreshold = 0.85f; public final List<LayoutItem> items = new ArrayList<>(); }

    public interface Listener {
        void onMouseEvent(int mode, float xOrDx, float yOrDy, int buttonsMask, int wheelDelta, boolean isRelative);
        void onKeyEvent(int winVk, int scanCode, boolean pressed);
        void onGamepadState(int buttonsMask, int lt, int rt, int lx, int ly, int rx, int ry);
        void onToggleKeyboard();
        void onCycleMouseMode();
        void onRmbStateChanged(boolean active);
        default void onEditModeChanged(boolean editing) {}
        default void onLayoutSaved(String name, boolean ok) {}
    }

    private static final int MAX_BTNS = 20, MAX_PTRS = 10, K_NONE = 0, K_ZONE = 1, K_LSTICK = 2, K_RSTICK = 3, K_BTN = 4, K_RADIAL = 5;
    private static final int B_KEY = 1, B_GP = 2, B_GP_LT = 3, B_GP_RT = 4, B_LMB = 5, B_RMB = 6, B_KBD = 7, B_MODE = 8, B_LMB_AIM = 9, B_RADIAL = 10;
    private static final int SEL_NONE = -1, SEL_LSTICK = -2, SEL_RSTICK = -3, INS_COUNT = 9;
    private static final int[] WASD_VKS = { 0x57, 0x41, 0x53, 0x44, 0x10 };
    private static final String[] MODE_LABELS = { "Dir", "Trk", "FPS" }, RADIAL_LABELS = { "1", "2", "3", "4", "5", "6" };

    private final Paint mFill = new Paint(Paint.ANTI_ALIAS_FLAG), mActive = new Paint(Paint.ANTI_ALIAS_FLAG);
    private final Paint mStroke = new Paint(Paint.ANTI_ALIAS_FLAG), mText = new Paint(Paint.ANTI_ALIAS_FLAG);
    private final Paint mGridPaint = new Paint(), mSelPaint = new Paint(Paint.ANTI_ALIAS_FLAG);
    private final Paint mBarBg = new Paint(Paint.ANTI_ALIAS_FLAG), mChipBg = new Paint(Paint.ANTI_ALIAS_FLAG);
    private final RectF[] mBtnRect = new RectF[MAX_BTNS], mInsRects = new RectF[INS_COUNT];
    private final RectF mRadialOval = new RectF(), mBarRect = new RectF();
    private final String[] mBtnLabel = new String[MAX_BTNS], mBtnId = new String[MAX_BTNS], mInsLabels = new String[INS_COUNT];
    private final int[] mBtnType = new int[MAX_BTNS], mBtnCode = new int[MAX_BTNS], mBtnModMask = new int[MAX_BTNS];
    private final float[] mBtnScale = new float[MAX_BTNS], mBtnAlpha = new float[MAX_BTNS], mBtnBaseW = new float[MAX_BTNS], mBtnBaseH = new float[MAX_BTNS];
    private final boolean[] mBtnDown = new boolean[MAX_BTNS], mBtnToggle = new boolean[MAX_BTNS], mBtnLatched = new boolean[MAX_BTNS];
    private final int[] mPid = new int[MAX_PTRS], mPKind = new int[MAX_PTRS], mPIdx = new int[MAX_PTRS];
    private final float[] mPX = new float[MAX_PTRS], mPY = new float[MAX_PTRS], mPSx = new float[MAX_PTRS], mPSy = new float[MAX_PTRS];
    private final long[] mPDownMs = new long[MAX_PTRS];
    private boolean mHasLStick, mHasRStick, mRmbToggle, mRmbLatched, mTwoFinger, mTwoMoved, mSuppressTap;
    private boolean mFloatingStick, mHapticsEnabled = true, mEditMode, mEditDrag, mRadialActive;
    private float mLsHomeCx, mLsHomeCy, mLsCx, mLsCy, mLsR, mLsKx, mLsKy, mLsScale = 1f, mLsAlpha = 1f;
    private float mRsCx, mRsCy, mRsR, mRsKx, mRsKy, mRsScale = 1f, mRsAlpha = 1f;
    private float mPinchPrevDist, mTwoPrevY, mSprintThreshold = 0.85f, mDensity = 2f, mRadialCx, mRadialCy, mRadialR, mDragOffX, mDragOffY;
    private long mTwoDownMs;
    private int mBtnCount = 0, mPreset = 0, mMouseMode = 0, mMouseBtns = 0, mGpBtns = 0, mGpLt = 0, mGpRt = 0, mStickKeyMask = 0;
    private int mRadialSel = -1, mEditSel = SEL_NONE, mGridDp = 8;
    private String mProfileName = "custom";
    private LayoutSpec mCustomSpec;
    private Listener mListener;
    private boolean mControlsVisible = true;

    public TouchOverlayView(Context ctx) {
        super(ctx);
        mDensity = ctx.getResources().getDisplayMetrics().density; mRadialR = 76f * mDensity;
        for (int i = 0; i < MAX_BTNS; i++) { mBtnRect[i] = new RectF(); mBtnScale[i] = 1f; mBtnAlpha[i] = 1f; }
        for (int i = 0; i < INS_COUNT; i++) mInsRects[i] = new RectF();
        for (int i = 0; i < MAX_PTRS; i++) mPid[i] = -1;
        mFill.setColor(0x33161B22); mFill.setStyle(Paint.Style.FILL); mActive.setColor(0x6638BDF8); mActive.setStyle(Paint.Style.FILL);
        mStroke.setColor(0x668B949E); mStroke.setStyle(Paint.Style.STROKE); mStroke.setStrokeWidth(2f);
        mText.setColor(0xCCE6EDF3); mText.setTextAlign(Paint.Align.CENTER); mText.setTextSize(11f * mDensity);
        mGridPaint.setColor(0x2838BDF8); mGridPaint.setStrokeWidth(1f);
        mSelPaint.setColor(0xFF38BDF8); mSelPaint.setStyle(Paint.Style.STROKE); mSelPaint.setStrokeWidth(2.5f * mDensity);
        mBarBg.setColor(0xE6161A20); mBarBg.setStyle(Paint.Style.FILL); mChipBg.setColor(0xFF21262D); mChipBg.setStyle(Paint.Style.FILL);
    }

    public void setListener(Listener l) { mListener = l; }
    // Keep one gesture path for the desktop even when the controls are hidden.
    void setControlsVisible(boolean visible) {
        if (!visible) releaseAll();
        mControlsVisible = visible;
        invalidate();
    }
    public void setRmbToggle(boolean toggle) { mRmbToggle = toggle; if (!toggle && mRmbLatched) setRmbActive(false); }
    public void setFloatingStick(boolean f) { mFloatingStick = f; if (!f) { mLsCx = mLsHomeCx; mLsCy = mLsHomeCy; } invalidate(); }
    public boolean isFloatingStick() { return mFloatingStick; }
    public void setSprintThreshold(float thr) { mSprintThreshold = Math.max(0.80f, Math.min(0.95f, thr)); }
    public float getSprintThreshold() { return mSprintThreshold; }
    public void setHapticsEnabled(boolean e) { mHapticsEnabled = e; } public boolean isHapticsEnabled() { return mHapticsEnabled; }
    public void setProfileName(String n) { if (n != null && !n.trim().isEmpty()) mProfileName = n.trim(); } public boolean isEditMode() { return mEditMode; }
    public void setEditMode(boolean edit) { releaseAll(); mEditMode = edit; mEditDrag = false; if (edit && mEditSel == SEL_NONE) mEditSel = mBtnCount > 0 ? 0 : (mHasLStick ? SEL_LSTICK : (mHasRStick ? SEL_RSTICK : SEL_NONE)); invalidate(); if (mListener != null) mListener.onEditModeChanged(edit); }
    public void setPreset(int p, int mm) { releaseAll(); mCustomSpec = null; mPreset = (p >= 0 && p <= 3) ? p : 0; mMouseMode = (mm >= 0 && mm <= 2) ? mm : 0; rebuildLayout(getWidth(), getHeight()); invalidate(); }
    public void applyLayoutSpec(LayoutSpec spec) { if (spec == null) return; releaseAll(); mCustomSpec = spec; if (spec.name != null && !spec.name.trim().isEmpty()) mProfileName = spec.name.trim(); mPreset = (spec.preset >= 0 && spec.preset <= 3) ? spec.preset : mPreset; mFloatingStick = spec.floatingStick; setSprintThreshold(spec.sprintThreshold > 0f ? spec.sprintThreshold : 0.85f); rebuildLayout(getWidth(), getHeight()); invalidate(); }
    public boolean loadCustomProfile(File profilesDir, String name) { LayoutSpec s = loadLayoutSafe(profilesDir, name); if (s == null) return false; applyLayoutSpec(s); return true; }
    public int exportControlRects(float[] outLtrb, int offset) {
        if (!mControlsVisible || getVisibility() != View.VISIBLE || outLtrb == null) return 0;
        int n = 0;
        if (mHasLStick && (offset + n + 1) * 4 <= outLtrb.length) {
            float rad = mLsR * mLsScale;
            int k = (offset + n) * 4;
            outLtrb[k] = mLsHomeCx - rad; outLtrb[k + 1] = mLsHomeCy - rad;
            outLtrb[k + 2] = mLsHomeCx + rad; outLtrb[k + 3] = mLsHomeCy + rad;
            n++;
        }
        if (mHasRStick && (offset + n + 1) * 4 <= outLtrb.length) {
            float rad = mRsR * mRsScale;
            int k = (offset + n) * 4;
            outLtrb[k] = mRsCx - rad; outLtrb[k + 1] = mRsCy - rad;
            outLtrb[k + 2] = mRsCx + rad; outLtrb[k + 3] = mRsCy + rad;
            n++;
        }
        for (int i = 0; i < mBtnCount && (offset + n + 1) * 4 <= outLtrb.length; i++) {
            RectF r = mBtnRect[i];
            int k = (offset + n) * 4;
            outLtrb[k] = r.left; outLtrb[k + 1] = r.top; outLtrb[k + 2] = r.right; outLtrb[k + 3] = r.bottom;
            n++;
        }
        return n;
    }
    public List<Rect> getSideStickExclusionRects() {
        List<Rect> out = new ArrayList<>(2); int w = getWidth(), h = getHeight(); if (w <= 0 || h <= 0) return out;
        if (!mControlsVisible) return out;
        int maxH = Math.round(196f * mDensity), edgeW = Math.min(w, Math.round(48f * mDensity));
        if (mHasLStick) {
            int half = Math.min(maxH / 2, Math.max(Math.round(40f * mDensity), Math.round(mLsR * mLsScale * 1.15f)));
            int top = Math.max(0, Math.min(h - half * 2, Math.round(mLsHomeCy) - half));
            out.add(new Rect(0, top, edgeW, Math.min(h, top + Math.min(maxH, half * 2))));
        }
        int rCy = mHasRStick ? Math.round(mRsCy) : Math.round(h * 0.65f), rHalf = Math.min(maxH / 2, mHasRStick ? Math.round(mRsR * mRsScale * 1.15f) : Math.round(72f * mDensity));
        int rTop = Math.max(0, Math.min(h - rHalf * 2, rCy - rHalf));
        out.add(new Rect(Math.max(0, w - edgeW), rTop, w, Math.min(h, rTop + Math.min(maxH, rHalf * 2))));
        return out;
    }

    public void releaseAll() {
        for (int i = 0; i < MAX_PTRS; i++) { mPid[i] = -1; mPKind[i] = K_NONE; mPIdx[i] = -1; }
        for (int i = 0; i < mBtnCount; i++) {
            boolean was = mBtnDown[i] || mBtnLatched[i]; mBtnDown[i] = false; mBtnLatched[i] = false;
            if (was && mBtnType[i] == B_KEY) emitComboKey(mBtnCode[i], mBtnModMask[i], false);
        }
        if (mStickKeyMask != 0) updateWasd(0);
        if (mMouseBtns != 0 || mRmbLatched) {
            mMouseBtns = 0; mRmbLatched = false;
            if (mListener != null) mListener.onRmbStateChanged(false);
            emitMouse(mMouseMode, 0f, 0f, 0, 0, true);
        }
        if (mGpBtns != 0 || mGpLt != 0 || mGpRt != 0 || mLsKx != 0f || mLsKy != 0f || mRsKx != 0f || mRsKy != 0f) {
            mGpBtns = 0; mGpLt = 0; mGpRt = 0; mLsKx = 0f; mLsKy = 0f; mRsKx = 0f; mRsKy = 0f; emitGamepad();
        }
        mLsCx = mLsHomeCx; mLsCy = mLsHomeCy; mRadialActive = false; mRadialSel = -1;
        mTwoFinger = false; mSuppressTap = false; invalidate();
    }

    @Override protected void onSizeChanged(int w, int h, int ow, int oh) { super.onSizeChanged(w, h, ow, oh); rebuildLayout(w, h); }

    private void addBtn(String label, int type, int code, float l, float t, float r, float b) {
        addBtnEx("b" + mBtnCount, label, type, code, 0, false, 1f, 1f, l, t, r, b);
    }
    private void addBtnEx(String id, String label, int type, int code, int modMask, boolean toggle, float sc, float al, float l, float t, float r, float b) {
        if (mBtnCount >= MAX_BTNS) return;
        int i = mBtnCount++;
        mBtnId[i] = (id != null && !id.isEmpty()) ? id : ("b" + i); mBtnLabel[i] = label != null ? label : "";
        mBtnType[i] = type; mBtnCode[i] = code; mBtnModMask[i] = modMask; mBtnToggle[i] = toggle;
        mBtnDown[i] = false; mBtnLatched[i] = false; mBtnScale[i] = clampScale(sc); mBtnAlpha[i] = clampAlpha(al);
        mBtnBaseW[i] = Math.max(24f, r - l); mBtnBaseH[i] = Math.max(24f, b - t);
        float cx = (l + r) * 0.5f, cy = (t + b) * 0.5f, hw = mBtnBaseW[i] * mBtnScale[i] * 0.5f, hh = mBtnBaseH[i] * mBtnScale[i] * 0.5f;
        mBtnRect[i].set(cx - hw, cy - hh, cx + hw, cy + hh);
    }

    private void addDiamond(float cx, float cy, float s, String[] lbl, int[] codes) {
        addBtn(lbl[0], B_GP, codes[0], cx - s * 0.5f, cy - s * 1.4f, cx + s * 0.5f, cy - s * 0.4f);
        addBtn(lbl[1], B_GP, codes[1], cx - s * 0.5f, cy + s * 0.4f, cx + s * 0.5f, cy + s * 1.4f);
        addBtn(lbl[2], B_GP, codes[2], cx - s * 1.4f, cy - s * 0.5f, cx - s * 0.4f, cy + s * 0.5f);
        addBtn(lbl[3], B_GP, codes[3], cx + s * 0.4f, cy - s * 0.5f, cx + s * 1.4f, cy + s * 0.5f);
    }

    private void rebuildLayout(int iw, int ih) {
        mBtnCount = 0; mHasLStick = false; mHasRStick = false; mLsScale = mLsAlpha = mRsScale = mRsAlpha = 1f;
        if (iw <= 0 || ih <= 0) return;
        float w = iw, h = ih, rL = Math.min(w * 0.095f, h * 0.18f), rS = Math.min(w * 0.08f, h * 0.15f);
        if (mCustomSpec != null && !mCustomSpec.items.isEmpty()) {
            for (LayoutItem it : mCustomSpec.items) {
                if (it == null || it.kind == null) continue;
                float cx = it.cx * w, cy = it.cy * h;
                if ("lstick".equals(it.kind)) { mHasLStick = true; mLsHomeCx = mLsCx = cx; mLsHomeCy = mLsCy = cy; mLsR = rL; mLsScale = clampScale(it.scale); mLsAlpha = clampAlpha(it.alpha); }
                else if ("rstick".equals(it.kind)) { mHasRStick = true; mRsCx = cx; mRsCy = cy; mRsR = rS; mRsScale = clampScale(it.scale); mRsAlpha = clampAlpha(it.alpha); }
                else {
                    int bt = kindToBtnType(it.kind);
                    float bw = (bt == B_LMB_AIM) ? w * 0.13f : w * 0.10f, bh = (bt == B_LMB_AIM) ? h * 0.18f : h * 0.11f;
                    addBtnEx(it.id, it.label, bt, it.code, it.modMask, it.toggle, it.scale, it.alpha, cx - bw * 0.5f, cy - bh * 0.5f, cx + bw * 0.5f, cy + bh * 0.5f);
                }
            }
            return;
        }
        if (mPreset == LauncherBridge.INPUT_PRESET_EXPLORER) {
            String[] lb = { "LMB", "RMB", "Kbd", "Esc", "M:" + MODE_LABELS[mMouseMode] };
            int[] tp = { B_LMB, B_RMB, B_KBD, B_KEY, B_MODE }, cd = { 1, 2, 0, 0x1B, 0 };
            for (int i = 0; i < lb.length; i++) addBtn(lb[i], tp[i], cd[i], w * (0.19f + i * 0.125f), h * 0.87f, w * (0.30f + i * 0.125f), h * 0.98f);
        } else if (mPreset == LauncherBridge.INPUT_PRESET_XBOX) {
            mHasLStick = true; mLsHomeCx = mLsCx = w * 0.13f; mLsHomeCy = mLsCy = h * 0.74f; mLsR = rL;
            mHasRStick = true; mRsCx = w * 0.74f; mRsCy = h * 0.78f; mRsR = rS;
            float ds = Math.min(w * 0.048f, h * 0.09f);
            addDiamond(w * 0.095f, h * 0.36f, ds, new String[]{"U", "D", "L", "R"}, new int[]{
                    LauncherBridge.XINPUT_DPAD_UP, LauncherBridge.XINPUT_DPAD_DOWN, LauncherBridge.XINPUT_DPAD_LEFT, LauncherBridge.XINPUT_DPAD_RIGHT});
            addDiamond(w * 0.90f, h * 0.56f, ds, new String[]{"Y", "A", "X", "B"}, new int[]{
                    LauncherBridge.XINPUT_Y, LauncherBridge.XINPUT_A, LauncherBridge.XINPUT_X, LauncherBridge.XINPUT_B});
            addBtn("LT", B_GP_LT, 0, w * 0.02f, h * 0.14f, w * 0.09f, h * 0.22f);
            addBtn("LB", B_GP, LauncherBridge.XINPUT_LB, w * 0.10f, h * 0.14f, w * 0.17f, h * 0.22f);
            addBtn("RB", B_GP, LauncherBridge.XINPUT_RB, w * 0.83f, h * 0.14f, w * 0.90f, h * 0.22f);
            addBtn("RT", B_GP_RT, 0, w * 0.91f, h * 0.14f, w * 0.98f, h * 0.22f);
            addBtn("Back", B_GP, LauncherBridge.XINPUT_BACK, w * 0.37f, h * 0.89f, w * 0.47f, h * 0.98f);
            addBtn("Start", B_GP, LauncherBridge.XINPUT_START, w * 0.53f, h * 0.89f, w * 0.63f, h * 0.98f);
        } else if (mPreset == LauncherBridge.INPUT_PRESET_PC_FPS) {
            mHasLStick = true; mLsHomeCx = mLsCx = w * 0.13f; mLsHomeCy = mLsCy = h * 0.72f; mLsR = rL;
            addBtn("FIRE", B_LMB_AIM, 1, w * 0.83f, h * 0.55f, w * 0.97f, h * 0.76f);
            addBtn("ADS", B_RMB, 2, w * 0.84f, h * 0.36f, w * 0.97f, h * 0.52f);
            addBtn("Space", B_KEY, 0x20, w * 0.84f, h * 0.80f, w * 0.97f, h * 0.96f);
            addBtn("Ctrl", B_KEY, 0x11, w * 0.02f, h * 0.88f, w * 0.12f, h * 0.98f);
            addBtn("E", B_KEY, 0x45, w * 0.84f, h * 0.21f, w * 0.90f, h * 0.33f);
            addBtn("R", B_KEY, 0x52, w * 0.91f, h * 0.21f, w * 0.97f, h * 0.33f);
            addBtn("Esc", B_KEY, 0x1B, w * 0.02f, h * 0.18f, w * 0.10f, h * 0.28f);
            addBtnEx("combo_save", "^S", B_KEY, 0x53, MOD_CTRL, false, 1f, 1f, w * 0.11f, h * 0.18f, w * 0.19f, h * 0.28f);
            addBtn("1-6", B_RADIAL, 0, w * 0.72f, h * 0.80f, w * 0.82f, h * 0.96f);
        } else {
            String[] lbl = { "Shift", "Ctrl", "Space", "Tab", "F5", "F9" };
            int[] vks = { 0x10, 0x11, 0x20, 0x09, 0x74, 0x78 };
            for (int i = 0; i < lbl.length; i++) addBtn(lbl[i], B_KEY, vks[i], w * 0.89f, h * (0.16f + i * 0.131f), w * 0.985f, h * (0.275f + i * 0.131f));
            addBtnEx("combo_save", "^S", B_KEY, 0x53, MOD_CTRL, false, 1f, 1f, w * 0.79f, h * 0.82f, w * 0.88f, h * 0.94f);
            addBtn("1-6", B_RADIAL, 0, w * 0.69f, h * 0.82f, w * 0.78f, h * 0.94f);
        }
    }

    @Override
    protected void onDraw(Canvas c) {
        if (!mControlsVisible) return;
        if (mEditMode) {
            float step = Math.max(8f, mGridDp * mDensity), gw = getWidth(), gh = getHeight();
            for (float x = step; x < gw; x += step) c.drawLine(x, 0f, x, gh, mGridPaint);
            for (float y = step; y < gh; y += step) c.drawLine(0f, y, gw, y, mGridPaint);
        }
        if (mHasLStick) drawStick(c, mEditMode ? mLsHomeCx : mLsCx, mEditMode ? mLsHomeCy : mLsCy, mLsR * mLsScale, mLsKx, mLsKy,
                mPreset == LauncherBridge.INPUT_PRESET_PC_FPS ? "WASD" : "LS", mLsAlpha, mEditMode && mEditSel == SEL_LSTICK);
        if (mHasRStick) drawStick(c, mRsCx, mRsCy, mRsR * mRsScale, mRsKx, mRsKy, "RS", mRsAlpha, mEditMode && mEditSel == SEL_RSTICK);
        float tyOff = (mText.descent() + mText.ascent()) * 0.5f;
        for (int i = 0; i < mBtnCount; i++) {
            RectF r = mBtnRect[i];
            boolean on = mBtnDown[i] || mBtnLatched[i] || (mBtnType[i] == B_RMB && mRmbLatched);
            applyAlpha(mBtnAlpha[i]);
            c.drawRoundRect(r, 12f, 12f, on ? mActive : mFill);
            c.drawRoundRect(r, 12f, 12f, (mEditMode && mEditSel == i) ? mSelPaint : mStroke);
            c.drawText(mBtnLabel[i], r.centerX(), r.centerY() - tyOff, mText);
        }
        applyAlpha(1f);
        if (mRadialActive) drawRadialWheel(c, tyOff);
        if (mEditMode) drawInspectorBar(c, tyOff);
    }

    private void applyAlpha(float a) {
        float k = clampAlpha(a);
        mFill.setAlpha(Math.round(0x40 * k)); mActive.setAlpha(Math.round(0x88 * k));
        mStroke.setAlpha(Math.round(0x88 * k)); mText.setAlpha(Math.round(0xDD * k));
    }
    private void drawStick(Canvas c, float cx, float cy, float rad, float kx, float ky, String tag, float alpha, boolean sel) {
        applyAlpha(alpha); c.drawCircle(cx, cy, rad, mFill); c.drawCircle(cx, cy, rad, sel ? mSelPaint : mStroke);
        c.drawCircle(cx + kx * rad * 0.65f, cy + ky * rad * 0.65f, rad * 0.36f, (kx != 0f || ky != 0f) ? mActive : mStroke);
        c.drawText(tag, cx, cy - rad - 6f, mText);
    }
    private void drawRadialWheel(Canvas c, float tyOff) {
        float r = mRadialR; mRadialOval.set(mRadialCx - r, mRadialCy - r, mRadialCx + r, mRadialCy + r);
        c.drawCircle(mRadialCx, mRadialCy, r, mBarBg);
        if (mRadialSel >= 0 && mRadialSel < 6) c.drawArc(mRadialOval, -120f + mRadialSel * 60f, 60f, true, mActive);
        c.drawCircle(mRadialCx, mRadialCy, r, mSelPaint); c.drawCircle(mRadialCx, mRadialCy, r * 0.28f, mChipBg);
        for (int i = 0; i < 6; i++) {
            double rad = Math.toRadians(-120.0 + i * 60.0), mid = Math.toRadians(-90.0 + i * 60.0);
            c.drawLine(mRadialCx + (float) Math.cos(rad) * r * 0.28f, mRadialCy + (float) Math.sin(rad) * r * 0.28f, mRadialCx + (float) Math.cos(rad) * r, mRadialCy + (float) Math.sin(rad) * r, mStroke);
            c.drawText(RADIAL_LABELS[i], mRadialCx + (float) Math.cos(mid) * r * 0.64f, mRadialCy + (float) Math.sin(mid) * r * 0.64f - tyOff, mText);
        }
    }
    private void drawInspectorBar(Canvas c, float tyOff) {
        float w = getWidth(), h = getHeight(), bh = 40f * mDensity, pad = 8f * mDensity;
        float selCy = (mEditSel == SEL_LSTICK) ? mLsHomeCy : (mEditSel == SEL_RSTICK ? mRsCy : (mEditSel >= 0 && mEditSel < mBtnCount ? mBtnRect[mEditSel].centerY() : h * 0.6f));
        float top = (selCy >= h * 0.5f) ? pad : (h - bh - pad), bw = Math.min(w - pad * 2f, 640f * mDensity), left = (w - bw) * 0.5f;
        float tagW = Math.min(96f * mDensity, bw * 0.17f), gap = 4f * mDensity, chipW = (bw - tagW - gap * (INS_COUNT + 1)) / INS_COUNT;
        mBarRect.set(left, top, left + bw, top + bh);
        c.drawRoundRect(mBarRect, 10f * mDensity, 10f * mDensity, mBarBg); c.drawRoundRect(mBarRect, 10f * mDensity, 10f * mDensity, mSelPaint);
        String selTag = (mEditSel == SEL_LSTICK) ? "LStick" : (mEditSel == SEL_RSTICK ? "RStick" : (mEditSel >= 0 && mEditSel < mBtnCount ? mBtnLabel[mEditSel] : "None"));
        c.drawText(selTag, left + tagW * 0.5f, mBarRect.centerY() - tyOff, mText);
        boolean isBtn = mEditSel >= 0 && mEditSel < mBtnCount;
        mInsLabels[0] = "G:" + mGridDp; mInsLabels[1] = "S-"; mInsLabels[2] = "S+"; mInsLabels[3] = "A-"; mInsLabels[4] = "A+";
        mInsLabels[5] = (isBtn && mBtnToggle[mEditSel]) ? "Tgl" : "Hold"; mInsLabels[6] = "Reset"; mInsLabels[7] = "Save"; mInsLabels[8] = "Done";
        for (int i = 0; i < INS_COUNT; i++) {
            float cl = left + tagW + gap + i * (chipW + gap);
            mInsRects[i].set(cl, top + 5f * mDensity, cl + chipW, top + bh - 5f * mDensity);
            c.drawRoundRect(mInsRects[i], 6f * mDensity, 6f * mDensity, ((i == 5 && isBtn && mBtnToggle[mEditSel]) || i >= 7) ? mActive : mChipBg);
            c.drawText(mInsLabels[i], mInsRects[i].centerX(), mInsRects[i].centerY() - tyOff, mText);
        }
    }

    @Override public boolean performClick() { return super.performClick(); }

    @Override
    public boolean onTouchEvent(MotionEvent e) {
        int count = e.getPointerCount();
        if (count <= 0) return true;
        if (mEditMode) { handleEditTouch(e); invalidate(); return true; }
        int action = e.getActionMasked(), idx = e.getActionIndex();
        if (action == MotionEvent.ACTION_CANCEL) { releaseAll(); return true; }
        if (action == MotionEvent.ACTION_DOWN || action == MotionEvent.ACTION_POINTER_DOWN) {
            if (idx >= 0 && idx < count) handleDown(e.getPointerId(idx), e.getX(idx), e.getY(idx), e.getEventTime());
            if (action == MotionEvent.ACTION_DOWN) performClick();
        } else if (action == MotionEvent.ACTION_MOVE) handleMove(e, count);
        else if ((action == MotionEvent.ACTION_UP || action == MotionEvent.ACTION_POINTER_UP) && idx >= 0 && idx < count)
            handleUp(e.getPointerId(idx), e.getEventTime());
        invalidate();
        return true;
    }

    private void handleEditTouch(MotionEvent e) {
        int a = e.getActionMasked(); float x = e.getX(), y = e.getY();
        if (a == MotionEvent.ACTION_DOWN) {
            performClick();
            for (int i = 0; i < INS_COUNT; i++) if (mInsRects[i].contains(x, y)) { runInspectorAction(i); return; }
            for (int i = mBtnCount - 1; i >= 0; i--) if (mBtnRect[i].contains(x, y)) { mEditSel = i; mEditDrag = true; mDragOffX = x - mBtnRect[i].centerX(); mDragOffY = y - mBtnRect[i].centerY(); doHaptic(); return; }
            if (mHasLStick && Math.hypot(x - mLsHomeCx, y - mLsHomeCy) <= mLsR * mLsScale * 1.2f) { mEditSel = SEL_LSTICK; mEditDrag = true; mDragOffX = x - mLsHomeCx; mDragOffY = y - mLsHomeCy; doHaptic(); return; }
            if (mHasRStick && Math.hypot(x - mRsCx, y - mRsCy) <= mRsR * mRsScale * 1.2f) { mEditSel = SEL_RSTICK; mEditDrag = true; mDragOffX = x - mRsCx; mDragOffY = y - mRsCy; doHaptic(); }
        } else if (a == MotionEvent.ACTION_MOVE && mEditDrag) {
            float step = Math.max(8f, mGridDp * mDensity), nx = Math.max(16f, Math.min(getWidth() - 16f, Math.round((x - mDragOffX) / step) * step));
            float ny = Math.max(16f, Math.min(getHeight() - 16f, Math.round((y - mDragOffY) / step) * step));
            if (mEditSel == SEL_LSTICK) { mLsHomeCx = mLsCx = nx; mLsHomeCy = mLsCy = ny; }
            else if (mEditSel == SEL_RSTICK) { mRsCx = nx; mRsCy = ny; }
            else if (mEditSel >= 0 && mEditSel < mBtnCount) { float hw = mBtnRect[mEditSel].width() * 0.5f, hh = mBtnRect[mEditSel].height() * 0.5f; mBtnRect[mEditSel].set(nx - hw, ny - hh, nx + hw, ny + hh); }
        } else if (a == MotionEvent.ACTION_UP || a == MotionEvent.ACTION_CANCEL) mEditDrag = false;
    }

    private void runInspectorAction(int idx) {
        doHaptic();
        if (idx == 0) { mGridDp = (mGridDp == 8) ? 16 : 8; return; }
        if (idx == 1 || idx == 2) {
            float d = idx == 2 ? 0.1f : -0.1f;
            if (mEditSel == SEL_LSTICK) mLsScale = clampScale(mLsScale + d);
            else if (mEditSel == SEL_RSTICK) mRsScale = clampScale(mRsScale + d);
            else if (mEditSel >= 0 && mEditSel < mBtnCount) {
                mBtnScale[mEditSel] = clampScale(mBtnScale[mEditSel] + d);
                float cx = mBtnRect[mEditSel].centerX(), cy = mBtnRect[mEditSel].centerY(), hw = mBtnBaseW[mEditSel] * mBtnScale[mEditSel] * 0.5f, hh = mBtnBaseH[mEditSel] * mBtnScale[mEditSel] * 0.5f;
                mBtnRect[mEditSel].set(cx - hw, cy - hh, cx + hw, cy + hh);
            }
        } else if (idx == 3 || idx == 4) {
            float d = idx == 4 ? 0.1f : -0.1f;
            if (mEditSel == SEL_LSTICK) mLsAlpha = clampAlpha(mLsAlpha + d); else if (mEditSel == SEL_RSTICK) mRsAlpha = clampAlpha(mRsAlpha + d); else if (mEditSel >= 0 && mEditSel < mBtnCount) mBtnAlpha[mEditSel] = clampAlpha(mBtnAlpha[mEditSel] + d);
        } else if (idx == 5 && mEditSel >= 0 && mEditSel < mBtnCount) mBtnToggle[mEditSel] = !mBtnToggle[mEditSel];
        else if (idx == 6) { mCustomSpec = null; rebuildLayout(getWidth(), getHeight()); }
        else if (idx == 7) {
            LayoutSpec spec = exportLayoutSpec(mProfileName); boolean ok = saveLayoutAtomic(LauncherBridge.getProfilesDir(getContext()), spec);
            if (ok) mCustomSpec = spec; if (mListener != null) mListener.onLayoutSaved(mProfileName, ok);
        } else if (idx == 8) setEditMode(false);
    }

    private void doHaptic() { if (mHapticsEnabled) performHapticFeedback(HapticFeedbackConstants.KEYBOARD_TAP); }
    private int findSlot(int pid) { for (int i = 0; i < MAX_PTRS; i++) if (mPid[i] == pid) return i; return -1; }
    private int allocSlot(int pid) { for (int i = 0; i < MAX_PTRS; i++) if (mPid[i] < 0) { mPid[i] = pid; return i; } return -1; }

    private void handleDown(int pid, float x, float y, long now) {
        int s = allocSlot(pid); if (s < 0) return;
        mPX[s] = mPSx[s] = x; mPY[s] = mPSy[s] = y; mPDownMs[s] = now; mPIdx[s] = -1;
        for (int i = 0; mControlsVisible && i < mBtnCount; i++) if (mBtnRect[i].contains(x, y)) {
            if (mBtnType[i] == B_RADIAL) {
                mPKind[s] = K_RADIAL; mPIdx[s] = i; mBtnDown[i] = true; mRadialActive = true; mRadialSel = -1;
                mRadialCx = Math.max(mRadialR, Math.min(getWidth() - mRadialR, x));
                mRadialCy = Math.max(mRadialR, Math.min(getHeight() - mRadialR, y));
                doHaptic(); return;
            }
            mPKind[s] = K_BTN; mPIdx[s] = i; doHaptic(); onBtnPress(i, true); return;
        }
        float lsRad = mLsR * mLsScale, rsRad = mRsR * mRsScale;
        if (mControlsVisible && mHasLStick && !hasPointerKind(K_LSTICK)) {
            if (mFloatingStick && x < getWidth() * 0.45f && y > getHeight() * 0.22f) {
                mPKind[s] = K_LSTICK; mLsCx = Math.max(lsRad, Math.min(getWidth() * 0.48f, x));
                mLsCy = Math.max(lsRad, Math.min(getHeight() - lsRad, y)); updateStick(true, x, y); return;
            } else if (!mFloatingStick && Math.hypot(x - mLsCx, y - mLsCy) <= lsRad * 1.25f) { mPKind[s] = K_LSTICK; updateStick(true, x, y); return; }
        }
        if (mControlsVisible && mHasRStick && Math.hypot(x - mRsCx, y - mRsCy) <= rsRad * 1.25f) { mPKind[s] = K_RSTICK; updateStick(false, x, y); return; }
        mPKind[s] = K_ZONE;
        int zc = countZonePtrs();
        if (zc == 2) {
            mTwoFinger = true; mTwoMoved = false; mSuppressTap = true; mTwoDownMs = now;
            mPinchPrevDist = zonePairMetric(true); mTwoPrevY = zonePairMetric(false);
        } else if (zc == 1 && mMouseMode == LauncherBridge.MOUSE_DIRECT && mPreset != LauncherBridge.INPUT_PRESET_PC_FPS) {
            mMouseBtns |= 1; emitMouse(LauncherBridge.MOUSE_DIRECT, x, y, mMouseBtns, 0, false);
        }
    }

    private void handleMove(MotionEvent e, int count) {
        for (int i = 0; i < count; i++) {
            int s = findSlot(e.getPointerId(i)); if (s < 0) continue;
            float nx = e.getX(i), ny = e.getY(i), dx = nx - mPX[s], dy = ny - mPY[s]; mPX[s] = nx; mPY[s] = ny;
            if (mPKind[s] == K_LSTICK) updateStick(true, nx, ny);
            else if (mPKind[s] == K_RSTICK) updateStick(false, nx, ny);
            else if (mPKind[s] == K_RADIAL) updateRadial(nx, ny);
            else if (mPKind[s] == K_BTN && mPIdx[s] >= 0 && mBtnType[mPIdx[s]] == B_LMB_AIM)
                emitMouse(LauncherBridge.MOUSE_FPS_RAW, dx, dy, mMouseBtns, 0, true);
            else if (mPKind[s] == K_ZONE && !mTwoFinger) {
                if (mPreset == LauncherBridge.INPUT_PRESET_PC_FPS || mMouseMode == LauncherBridge.MOUSE_FPS_RAW)
                    emitMouse(LauncherBridge.MOUSE_FPS_RAW, dx, dy, mMouseBtns, 0, true);
                else if (mMouseMode == LauncherBridge.MOUSE_TRACKPAD) emitMouse(LauncherBridge.MOUSE_TRACKPAD, dx, dy, mMouseBtns, 0, true);
                else emitMouse(LauncherBridge.MOUSE_DIRECT, nx, ny, mMouseBtns, 0, false);
            }
        }
        if (mTwoFinger && countZonePtrs() >= 2) {
            float dist = zonePairMetric(true), midY = zonePairMetric(false), dd = dist - mPinchPrevDist, dy = midY - mTwoPrevY;
            if (Math.abs(dd) > 4f || Math.abs(dy) > 4f) mTwoMoved = true;
            if (mPreset == LauncherBridge.INPUT_PRESET_PC_RTS && Math.abs(dd) >= 6f) { emitMouse(mMouseMode, 0f, 0f, mMouseBtns, (int) (dd * 0.6f), true); mPinchPrevDist = dist; }
            else if (mMouseMode == LauncherBridge.MOUSE_TRACKPAD && Math.abs(dy) >= 6f) { emitMouse(LauncherBridge.MOUSE_TRACKPAD, 0f, 0f, mMouseBtns, (int) (dy * 0.8f), true); mTwoPrevY = midY; }
        }
    }

    private void handleUp(int pid, long now) {
        int s = findSlot(pid); if (s < 0) return;
        int kind = mPKind[s], bIdx = mPIdx[s];
        float dist = (float) Math.hypot(mPX[s] - mPSx[s], mPY[s] - mPSy[s]); long dur = now - mPDownMs[s];
        mPid[s] = -1; mPKind[s] = K_NONE; mPIdx[s] = -1;
        if (kind == K_BTN && bIdx >= 0) onBtnPress(bIdx, false);
        else if (kind == K_RADIAL) {
            if (bIdx >= 0 && bIdx < mBtnCount) mBtnDown[bIdx] = false;
            if (mRadialActive && mRadialSel >= 0 && mRadialSel < 6) { int vk = 0x31 + mRadialSel; emitKey(vk, true); emitKey(vk, false); doHaptic(); }
            mRadialActive = false; mRadialSel = -1;
        } else if (kind == K_LSTICK) {
            mLsKx = 0f; mLsKy = 0f; if (mFloatingStick) { mLsCx = mLsHomeCx; mLsCy = mLsHomeCy; }
            if (mPreset == LauncherBridge.INPUT_PRESET_PC_FPS) updateWasd(0); else emitGamepad();
        } else if (kind == K_RSTICK) { mRsKx = 0f; mRsKy = 0f; emitGamepad(); }
        else if (kind == K_ZONE) {
            if (mTwoFinger) { if (!mTwoMoved && (now - mTwoDownMs) < 280L) tapClick(2); if (countZonePtrs() < 2) mTwoFinger = false; }
            else if (!mSuppressTap && mMouseMode == LauncherBridge.MOUSE_TRACKPAD && dur < 240L && dist < 24f) tapClick(1);
            else if (mMouseMode == LauncherBridge.MOUSE_DIRECT && mPreset != LauncherBridge.INPUT_PRESET_PC_FPS) { mMouseBtns &= ~1; emitMouse(LauncherBridge.MOUSE_DIRECT, mPX[s], mPY[s], mMouseBtns, 0, false); }
            if (countZonePtrs() == 0) mSuppressTap = false;
        }
    }

    private void updateRadial(float x, float y) {
        float dx = x - mRadialCx, dy = y - mRadialCy;
        int next = (Math.hypot(dx, dy) >= mRadialR * 0.28f) ? (((int) (((Math.toDegrees(Math.atan2(dy, dx)) + 480.0) % 360.0) / 60.0)) % 6) : -1;
        if (next != mRadialSel) { mRadialSel = next; if (next >= 0) doHaptic(); }
    }

    private void tapClick(int btnBit) {
        if ((mMouseBtns & btnBit) != 0) return;
        emitMouse(LauncherBridge.MOUSE_TRACKPAD, 0f, 0f, mMouseBtns | btnBit, 0, true);
        emitMouse(LauncherBridge.MOUSE_TRACKPAD, 0f, 0f, mMouseBtns & ~btnBit, 0, true);
    }

    private void onBtnPress(int i, boolean down) {
        mBtnDown[i] = down; int t = mBtnType[i], c = mBtnCode[i];
        if (t == B_KBD) { if (down && mListener != null) mListener.onToggleKeyboard(); return; }
        if (t == B_MODE) { if (down && mListener != null) mListener.onCycleMouseMode(); return; }
        boolean eff = down;
        if (mBtnToggle[i] && t != B_RMB) { if (!down) return; mBtnLatched[i] = !mBtnLatched[i]; eff = mBtnLatched[i]; }
        if (t == B_KEY) emitComboKey(c, mBtnModMask[i], eff);
        else if (t == B_GP) { if (eff) mGpBtns |= c; else mGpBtns &= ~c; emitGamepad(); }
        else if (t == B_GP_LT) { mGpLt = eff ? 255 : 0; emitGamepad(); }
        else if (t == B_GP_RT) { mGpRt = eff ? 255 : 0; emitGamepad(); }
        else if (t == B_LMB || t == B_LMB_AIM) { if (eff) mMouseBtns |= 1; else mMouseBtns &= ~1; emitMouse(t == B_LMB_AIM ? LauncherBridge.MOUSE_FPS_RAW : mMouseMode, 0f, 0f, mMouseBtns, 0, true); }
        else if (t == B_RMB) { if (mRmbToggle || mBtnToggle[i]) { if (down) setRmbActive(!mRmbLatched); } else setRmbActive(down); }
    }

    private void emitComboKey(int vk, int mod, boolean down) {
        if (down) { if ((mod & MOD_CTRL) != 0) emitKey(0x11, true); if ((mod & MOD_SHIFT) != 0) emitKey(0x10, true); if ((mod & MOD_ALT) != 0) emitKey(0x12, true); if (vk != 0) emitKey(vk, true); }
        else { if (vk != 0) emitKey(vk, false); if ((mod & MOD_ALT) != 0) emitKey(0x12, false); if ((mod & MOD_SHIFT) != 0) emitKey(0x10, false); if ((mod & MOD_CTRL) != 0) emitKey(0x11, false); }
    }

    private void setRmbActive(boolean active) {
        mRmbLatched = active; if (active) mMouseBtns |= 2; else mMouseBtns &= ~2;
        if (mListener != null) mListener.onRmbStateChanged(active);
        emitMouse(mPreset == LauncherBridge.INPUT_PRESET_PC_FPS ? LauncherBridge.MOUSE_FPS_RAW : mMouseMode, 0f, 0f, mMouseBtns, 0, true);
    }

    private void updateStick(boolean left, float x, float y) {
        float cx = left ? mLsCx : mRsCx, cy = left ? mLsCy : mRsCy, r = Math.max(1f, left ? mLsR * mLsScale : mRsR * mRsScale);
        float nx = (x - cx) / r, ny = (y - cy) / r, mag = (float) Math.hypot(nx, ny);
        if (mag > 1f) { nx /= mag; ny /= mag; }
        if (left) {
            mLsKx = nx; mLsKy = ny;
            if (mPreset == LauncherBridge.INPUT_PRESET_PC_FPS)
                updateWasd((ny < -0.28f ? 1 : 0) | (nx < -0.28f ? 2 : 0) | (ny > 0.28f ? 4 : 0) | (nx > 0.28f ? 8 : 0) | (mag >= mSprintThreshold ? 16 : 0));
            else emitGamepad();
        } else { mRsKx = nx; mRsKy = ny; emitGamepad(); }
    }

    private void updateWasd(int mask) {
        int diff = mask ^ mStickKeyMask; mStickKeyMask = mask;
        for (int b = 0; b < 5; b++) if ((diff & (1 << b)) != 0) emitKey(WASD_VKS[b], (mask & (1 << b)) != 0);
    }
    private int countZonePtrs() { int n = 0; for (int i = 0; i < MAX_PTRS; i++) if (mPid[i] >= 0 && mPKind[i] == K_ZONE) n++; return n; }
    private boolean hasPointerKind(int k) { for (int i = 0; i < MAX_PTRS; i++) if (mPid[i] >= 0 && mPKind[i] == k) return true; return false; }
    private float zonePairMetric(boolean dist) {
        int a = -1, b = -1;
        for (int i = 0; i < MAX_PTRS; i++) if (mPid[i] >= 0 && mPKind[i] == K_ZONE) { if (a < 0) a = i; else { b = i; break; } }
        return (a >= 0 && b >= 0) ? (dist ? (float) Math.hypot(mPX[b] - mPX[a], mPY[b] - mPY[a]) : (mPY[a] + mPY[b]) * 0.5f) : 0f;
    }
    private static int axis16(float v) { return Math.max(-32768, Math.min(32767, Math.round(v * 32767f))); }
    private static float clampScale(float v) { return Float.isFinite(v) ? Math.max(0.6f, Math.min(1.8f, v)) : 1f; }
    private static float clampAlpha(float v) { return Float.isFinite(v) ? Math.max(0.2f, Math.min(1.0f, v)) : 1f; }
    private static int kindToBtnType(String k) {
        if ("gp".equals(k)) return B_GP; if ("gp_lt".equals(k)) return B_GP_LT; if ("gp_rt".equals(k)) return B_GP_RT;
        if ("lmb".equals(k)) return B_LMB; if ("rmb".equals(k)) return B_RMB; if ("lmb_aim".equals(k)) return B_LMB_AIM;
        if ("kbd".equals(k)) return B_KBD; if ("mode".equals(k)) return B_MODE; if ("radial".equals(k)) return B_RADIAL;
        return B_KEY;
    }
    private static String btnTypeToKind(int t, int mod) {
        if (t == B_GP) return "gp"; if (t == B_GP_LT) return "gp_lt"; if (t == B_GP_RT) return "gp_rt";
        if (t == B_LMB) return "lmb"; if (t == B_RMB) return "rmb"; if (t == B_LMB_AIM) return "lmb_aim";
        if (t == B_KBD) return "kbd"; if (t == B_MODE) return "mode"; if (t == B_RADIAL) return "radial";
        return mod != 0 ? "combo" : "key";
    }
    private void emitMouse(int mode, float x, float y, int b, int w, boolean rel) {
        // Button-only and wheel events must not warp the Direct cursor to (0,0).
        if (rel && mode == LauncherBridge.MOUSE_DIRECT) mode = LauncherBridge.MOUSE_TRACKPAD;
        if (mListener != null) mListener.onMouseEvent(mode, x, y, b, w, rel);
    }
    private void emitKey(int vk, boolean down) { if (mListener != null) mListener.onKeyEvent(vk, LauncherBridge.winScan(vk), down); }
    private void emitGamepad() { if (mListener != null) mListener.onGamepadState(mGpBtns, mGpLt, mGpRt, axis16(mLsKx), axis16(-mLsKy), axis16(mRsKx), axis16(-mRsKy)); }

    public LayoutSpec exportLayoutSpec(String name) {
        LayoutSpec s = new LayoutSpec(); s.name = (name != null && !name.trim().isEmpty()) ? name.trim() : mProfileName;
        s.preset = mPreset; s.floatingStick = mFloatingStick; s.sprintThreshold = mSprintThreshold;
        float w = Math.max(1f, getWidth()), h = Math.max(1f, getHeight());
        if (mHasLStick) { LayoutItem it = new LayoutItem(); it.id = "lstick"; it.label = "LS"; it.kind = "lstick"; it.cx = mLsHomeCx / w; it.cy = mLsHomeCy / h; it.scale = mLsScale; it.alpha = mLsAlpha; s.items.add(it); }
        if (mHasRStick) { LayoutItem it = new LayoutItem(); it.id = "rstick"; it.label = "RS"; it.kind = "rstick"; it.cx = mRsCx / w; it.cy = mRsCy / h; it.scale = mRsScale; it.alpha = mRsAlpha; s.items.add(it); }
        for (int i = 0; i < mBtnCount; i++) {
            LayoutItem it = new LayoutItem(); it.id = mBtnId[i]; it.label = mBtnLabel[i]; it.kind = btnTypeToKind(mBtnType[i], mBtnModMask[i]);
            it.cx = mBtnRect[i].centerX() / w; it.cy = mBtnRect[i].centerY() / h; it.scale = mBtnScale[i]; it.alpha = mBtnAlpha[i]; it.code = mBtnCode[i]; it.modMask = mBtnModMask[i]; it.toggle = mBtnToggle[i]; s.items.add(it);
        }
        return s;
    }
    public static String layoutToJson(LayoutSpec spec) {
        try {
            JSONObject o = new JSONObject(); if (spec == null) return o.toString();
            o.put("name", spec.name != null ? spec.name : "").put("preset", spec.preset).put("floatingStick", spec.floatingStick).put("sprintThreshold", Float.isFinite(spec.sprintThreshold) ? (double) spec.sprintThreshold : 0.85);
            JSONArray arr = new JSONArray();
            for (LayoutItem it : spec.items) if (it != null) arr.put(new JSONObject().put("id", it.id != null ? it.id : "").put("label", it.label != null ? it.label : "").put("kind", it.kind != null ? it.kind : "key").put("cx", Float.isFinite(it.cx) ? (double) it.cx : 0.5).put("cy", Float.isFinite(it.cy) ? (double) it.cy : 0.5).put("scale", Float.isFinite(it.scale) ? (double) it.scale : 1.0).put("alpha", Float.isFinite(it.alpha) ? (double) it.alpha : 1.0).put("code", it.code).put("modMask", it.modMask).put("toggle", it.toggle));
            return o.put("items", arr).toString();
        } catch (Exception e) { return "{}"; }
    }
    public static LayoutSpec layoutFromJson(String json) {
        if (json == null || json.trim().isEmpty()) return null;
        try {
            JSONObject o = new JSONObject(json); LayoutSpec s = new LayoutSpec();
            s.name = o.optString("name", ""); s.preset = o.optInt("preset", 0); s.floatingStick = o.optBoolean("floatingStick", false); s.sprintThreshold = (float) o.optDouble("sprintThreshold", 0.85);
            JSONArray arr = o.optJSONArray("items");
            if (arr != null) for (int i = 0; i < arr.length(); i++) {
                JSONObject j = arr.optJSONObject(i); if (j == null) continue;
                LayoutItem it = new LayoutItem(); it.id = j.optString("id", ""); it.label = j.optString("label", ""); it.kind = j.optString("kind", "key");
                it.cx = (float) j.optDouble("cx", 0.5); it.cy = (float) j.optDouble("cy", 0.5); it.scale = (float) j.optDouble("scale", 1.0);
                it.alpha = (float) j.optDouble("alpha", 1.0); it.code = j.optInt("code", 0); it.modMask = j.optInt("modMask", 0); it.toggle = j.optBoolean("toggle", false); s.items.add(it);
            }
            return s;
        } catch (Exception e) { return null; }
    }
    private static File resolveSafeProfileFile(File dir, String rawName) throws IOException {
        if (dir == null || rawName == null) return null;
        String s = rawName.trim(); if (s.isEmpty() || s.contains("..") || s.indexOf('/') >= 0 || s.indexOf('\\') >= 0 || s.indexOf('\0') >= 0 || s.startsWith(".")) return null;
        for (int i = 0; i < s.length(); i++) { char c = s.charAt(i); if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == '-' || c == '.' || c == ' ')) return null; }
        String fn = s.toLowerCase(Locale.US).endsWith(".json") ? s : (s + ".json"); if (fn.equals(".json") || fn.startsWith(".")) return null;
        File root = dir.getCanonicalFile(), target = new File(root, fn).getCanonicalFile();
        return (root.equals(target.getParentFile()) && target.getPath().startsWith(root.getPath() + File.separator)) ? target : null;
    }
    public static boolean saveLayoutAtomic(File profilesDir, LayoutSpec spec) {
        if (profilesDir == null || spec == null || spec.name == null) return false;
        try {
            if (!profilesDir.isDirectory() && !profilesDir.mkdirs() && !profilesDir.isDirectory()) return false;
            File target = resolveSafeProfileFile(profilesDir, spec.name); if (target == null) return false;
            File tmp = new File(target.getParentFile(), target.getName() + ".tmp");
            try (FileOutputStream fos = new FileOutputStream(tmp)) { fos.write(layoutToJson(spec).getBytes(StandardCharsets.UTF_8)); fos.flush(); try { fos.getFD().sync(); } catch (IOException ignored) {} }
            catch (IOException e) { tmp.delete(); return false; }
            if (tmp.renameTo(target) || (target.exists() && target.delete() && tmp.renameTo(target))) return true;
            tmp.delete(); return false;
        } catch (IOException e) { return false; }
    }
    public static LayoutSpec loadLayoutSafe(File profilesDir, String name) {
        if (profilesDir == null || !profilesDir.isDirectory()) return null;
        try {
            File t = resolveSafeProfileFile(profilesDir, name); if (t == null || !t.isFile() || t.length() > 512 * 1024L) return null;
            byte[] buf = new byte[(int) t.length()];
            try (FileInputStream fis = new FileInputStream(t)) { int o = 0, n; while (o < buf.length && (n = fis.read(buf, o, buf.length - o)) > 0) o += n; return layoutFromJson(new String(buf, 0, o, StandardCharsets.UTF_8)); }
        } catch (IOException e) { return null; }
    }
}
