package dev.aotx64.launcher;

import android.content.Context;
import android.graphics.Color;
import android.graphics.drawable.GradientDrawable;
import android.os.Build;
import android.util.TypedValue;
import android.view.*;
import android.widget.*;
import java.io.File;
import java.util.*;

/** Semi-transparent OLED side drawer (332dp) for live in-game settings without swapchain recreate. */
public final class InGameDrawerView extends FrameLayout {

    public interface Listener {
        void onPresetSelected(int preset); void onCustomProfileSelected(String profileName);
        void onMouseModeSelected(int mouseMode); void onFloatingStickChanged(boolean floating);
        void onTouchVisibleChanged(boolean visible); void onSensitivityChanged(float sensX, float sensY);
        void onGyroModeSelected(int gyroMode); void onShowKeyboard(); void onOpenLayoutEditor();
        void onUpscalerSelected(int mode); void onSharpnessChanged(float sharpness); void onAspectModeSelected(int aspectMode);
        void onHudModeSelected(int hudMode); void onHudAlphaChanged(int alphaPct); void onToggleCsv(); void onExitSavePgo();
        default void onHudAnchorSelected(int anchor) {}
    }

    private static final int COL_PANEL = 0xD90D0F12, COL_CARD = 0xCC161A20, COL_BORDER = 0xFF2A313D;
    private static final int COL_ACCENT = 0xFF38BDF8, COL_ACCENT_BG = 0x4438BDF8, COL_TEXT = 0xFFE6EDF3, COL_MUTED = 0xFF8B949E;
    private static final String[] PRESETS = { "Explorer", "Xbox", "PC FPS", "PC RTS" }, MOUSE_MODES = { "Direct Touch", "Trackpad", "FPS Raw" };
    private static final String[] GYRO_MODES = { "Off", "On", "Aim" }, UPSCALERS = { "Off", "SGSR 1", "SGSR 1 HQ", "NIS", "Integer" };
    private static final String[] ASPECTS = { "Fit", "Fill", "16:9", "16:10", "4:3", "Native" }, HUD_MODES = { "Off", "Mini", "Ludashi", "PRO" };
    private static final String[] HUD_ANCHORS = { "Top-L", "Top-C", "Top-R" };

    private final ScrollView mPanel;
    private final LinearLayout mContent, mCustomProfilesRow;
    private final Button[] mPresetBtns, mMouseBtns, mGyroBtns, mUpscaleBtns, mAspectBtns, mHudBtns, mHudAnchorBtns;
    private final Button mStickBtn, mPadBtn, mCsvBtn;
    private final TextView mSensXLbl, mSensYLbl, mSharpLbl, mAlphaLbl;
    private final SeekBar mSensXBar, mSensYBar, mSharpBar, mAlphaBar;
    private Listener mListener;
    private boolean mOpen, mSyncing, mFloatingStick, mTouchVisible = true;
    private float mSensX = 1f, mSensY = 1f;
    private String mActiveCustomProfile = "";

    public InGameDrawerView(Context ctx) {
        super(ctx);
        setVisibility(View.GONE); setClickable(true); setBackgroundColor(0x55000000); setElevation(dp(8));
        setOnClickListener(v -> setOpen(false));
        mPanel = new ScrollView(ctx); mPanel.setFillViewport(true); mPanel.setClickable(true);
        mPanel.setBackground(makeBg(COL_PANEL, COL_BORDER, 0));
        addView(mPanel, new FrameLayout.LayoutParams(dp(332), ViewGroup.LayoutParams.MATCH_PARENT, Gravity.END));
        mContent = new LinearLayout(ctx); mContent.setOrientation(LinearLayout.VERTICAL);
        mContent.setPadding(dp(12), dp(10), dp(12), dp(16));
        mPanel.addView(mContent, new FrameLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT));

        LinearLayout hdr = new LinearLayout(ctx); hdr.setGravity(Gravity.CENTER_VERTICAL);
        TextView title = new TextView(ctx); title.setText("aotx64 · Меню"); title.setTextColor(COL_TEXT); title.setTextSize(TypedValue.COMPLEX_UNIT_SP, 14);
        hdr.addView(title, wLp(0));
        Button closeBtn = makeChip("✕", false); closeBtn.setOnClickListener(v -> setOpen(false));
        hdr.addView(closeBtn, new LinearLayout.LayoutParams(ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT));
        mContent.addView(hdr);

        addLabel("ВВОД", COL_ACCENT, 10, dp(8));
        mPresetBtns = addChipGrid(PRESETS, 4, idx -> { mActiveCustomProfile = ""; if (!mSyncing && mListener != null) mListener.onPresetSelected(idx); });
        mCustomProfilesRow = new LinearLayout(ctx); mCustomProfilesRow.setVisibility(View.GONE); addRow(mCustomProfilesRow);
        mMouseBtns = addChipGrid(MOUSE_MODES, 3, idx -> { if (!mSyncing && mListener != null) mListener.onMouseModeSelected(idx); });
        mStickBtn = makeChip("Стик: Fixed", false);
        mStickBtn.setOnClickListener(v -> { mFloatingStick = !mFloatingStick; updateToggleBtn(mStickBtn, mFloatingStick ? "Стик: Floating" : "Стик: Fixed", mFloatingStick); if (!mSyncing && mListener != null) mListener.onFloatingStickChanged(mFloatingStick); });
        mPadBtn = makeChip("Оверлей: ON", true);
        mPadBtn.setOnClickListener(v -> { mTouchVisible = !mTouchVisible; updateToggleBtn(mPadBtn, mTouchVisible ? "Оверлей: ON" : "Оверлей: OFF", mTouchVisible); if (!mSyncing && mListener != null) mListener.onTouchVisibleChanged(mTouchVisible); });
        addPairRow(mStickBtn, mPadBtn);

        mSensXLbl = addLabel("Sens X: 1.0x", COL_TEXT, 11, dp(4));
        mSensXBar = addSeekBar(28, 8, p -> { mSensX = 0.2f + p * 0.1f; mSensXLbl.setText(String.format(Locale.US, "Sens X: %.1fx", mSensX)); if (!mSyncing && mListener != null) mListener.onSensitivityChanged(mSensX, mSensY); });
        mSensYLbl = addLabel("Sens Y: 1.0x", COL_TEXT, 11, dp(2));
        mSensYBar = addSeekBar(28, 8, p -> { mSensY = 0.2f + p * 0.1f; mSensYLbl.setText(String.format(Locale.US, "Sens Y: %.1fx", mSensY)); if (!mSyncing && mListener != null) mListener.onSensitivityChanged(mSensX, mSensY); });
        addLabel("Гироскоп", COL_MUTED, 10, dp(4));
        mGyroBtns = addChipGrid(GYRO_MODES, 3, idx -> { if (!mSyncing && mListener != null) mListener.onGyroModeSelected(idx); });
        Button kbdBtn = makeChip("Клавиатура Android", false); kbdBtn.setOnClickListener(v -> { setOpen(false); if (mListener != null) mListener.onShowKeyboard(); });
        Button editBtn = makeChip("Редактор раскладки", true); editBtn.setOnClickListener(v -> { setOpen(false); if (mListener != null) mListener.onOpenLayoutEditor(); });
        addPairRow(kbdBtn, editBtn);

        addLabel("ГРАФИКА", COL_ACCENT, 10, dp(10));
        mUpscaleBtns = addChipGrid(UPSCALERS, 3, idx -> { if (!mSyncing && mListener != null) mListener.onUpscalerSelected(idx); });
        mSharpLbl = addLabel("Резкость: 50%", COL_TEXT, 11, dp(4));
        mSharpBar = addSeekBar(100, 50, p -> { mSharpLbl.setText("Резкость: " + p + "%"); if (!mSyncing && mListener != null) mListener.onSharpnessChanged(p / 100f); });
        addLabel("Aspect Ratio", COL_MUTED, 10, dp(4));
        mAspectBtns = addChipGrid(ASPECTS, 3, idx -> { if (!mSyncing && mListener != null) mListener.onAspectModeSelected(idx); });

        addLabel("HUD И БЕНЧМАРК", COL_ACCENT, 10, dp(10));
        mHudBtns = addChipGrid(HUD_MODES, 4, idx -> { if (!mSyncing && mListener != null) mListener.onHudModeSelected(HudTelemetryMath.modeToBridge(idx)); });
        mHudAnchorBtns = addChipGrid(HUD_ANCHORS, 3, idx -> { if (!mSyncing && mListener != null) mListener.onHudAnchorSelected(idx); });
        mAlphaLbl = addLabel("Прозрачность HUD: 65%", COL_TEXT, 11, dp(4));
        mAlphaBar = addSeekBar(85, 65, p -> { mAlphaLbl.setText("Прозрачность HUD: " + p + "%"); if (!mSyncing && mListener != null) mListener.onHudAlphaChanged(p); });
        mCsvBtn = makeChip("Старт CSV", false); mCsvBtn.setOnClickListener(v -> { if (mListener != null) mListener.onToggleCsv(); }); addRow(mCsvBtn);

        addLabel("СЕССИЯ", COL_ACCENT, 10, dp(10));
        Button exitBtn = makeChip("Выход и сохранение PGO", false);
        exitBtn.setBackground(makeBg(0x99991B1B, 0xFFEF4444, dp(6))); exitBtn.setTextColor(Color.WHITE);
        exitBtn.setOnClickListener(v -> { setOpen(false); if (mListener != null) mListener.onExitSavePgo(); }); addRow(exitBtn);

        setOnApplyWindowInsetsListener((v, insets) -> { if (Build.VERSION.SDK_INT >= 30) { android.graphics.Insets sys = insets.getInsets(WindowInsets.Type.systemBars() | WindowInsets.Type.displayCutout()); mContent.setPadding(dp(12), dp(10) + sys.top, dp(12) + sys.right, dp(16) + sys.bottom); } return insets; });
    }
    public void setListener(Listener l) { mListener = l; }
    public boolean isOpen() { return mOpen; }
    public void toggle() { setOpen(!mOpen); }
    public void setOpen(boolean open) {
        mOpen = open; mPanel.animate().cancel();
        if (open) { refreshCustomProfiles(); if (getVisibility() != View.VISIBLE) { setVisibility(View.VISIBLE); mPanel.setTranslationX(dp(332)); } mPanel.animate().translationX(0f).setDuration(140L).start(); }
        else if (getVisibility() == View.VISIBLE) mPanel.animate().translationX(dp(332)).setDuration(110L).withEndAction(() -> { if (!mOpen) setVisibility(View.GONE); }).start();
    }
    public void syncState(int preset, int mouseMode, boolean floatingStick, boolean touchVisible, float sensX, float sensY,
            int gyroMode, int upscaleMode, float sharpness, int aspectMode, int hudMode, int hudAlpha, boolean csvRecording) {
        syncState(preset, mouseMode, floatingStick, touchVisible, sensX, sensY,
                gyroMode, upscaleMode, sharpness, aspectMode, hudMode, HudLayoutSolver.ANCHOR_TOP_CENTER, hudAlpha, csvRecording);
    }
    public void syncState(int preset, int mouseMode, boolean floatingStick, boolean touchVisible, float sensX, float sensY,
            int gyroMode, int upscaleMode, float sharpness, int aspectMode, int hudMode, int hudAnchor, int hudAlpha, boolean csvRecording) {
        mSyncing = true;
        try {
            setActiveChip(mPresetBtns, preset); setActiveChip(mMouseBtns, mouseMode);
            mFloatingStick = floatingStick; updateToggleBtn(mStickBtn, floatingStick ? "Стик: Floating" : "Стик: Fixed", floatingStick);
            mTouchVisible = touchVisible; updateToggleBtn(mPadBtn, touchVisible ? "Оверлей: ON" : "Оверлей: OFF", touchVisible);
            mSensX = Math.max(0.2f, Math.min(3.0f, sensX)); mSensY = Math.max(0.2f, Math.min(3.0f, sensY));
            mSensXBar.setProgress(Math.round((mSensX - 0.2f) * 10f)); mSensYBar.setProgress(Math.round((mSensY - 0.2f) * 10f));
            mSensXLbl.setText(String.format(Locale.US, "Sens X: %.1fx", mSensX)); mSensYLbl.setText(String.format(Locale.US, "Sens Y: %.1fx", mSensY));
            setActiveChip(mGyroBtns, gyroMode); setActiveChip(mUpscaleBtns, upscaleMode);
            int sp = Math.max(0, Math.min(100, Math.round(sharpness * 100f))); mSharpBar.setProgress(sp); mSharpLbl.setText("Резкость: " + sp + "%");
            setActiveChip(mAspectBtns, aspectMode); setActiveChip(mHudBtns, HudTelemetryMath.bridgeToMode(hudMode));
            setActiveChip(mHudAnchorBtns, HudLayoutSolver.clampAnchor(hudAnchor));
            int ap = Math.max(0, Math.min(85, hudAlpha)); mAlphaBar.setProgress(ap); mAlphaLbl.setText("Прозрачность HUD: " + ap + "%");
            setCsvRecording(csvRecording);
        } finally { mSyncing = false; }
    }
    public void setCsvRecording(boolean rec) {
        mCsvBtn.setText(rec ? "Стоп CSV" : "Старт CSV"); mCsvBtn.setTextColor(rec ? 0xFFFCA5A5 : COL_TEXT);
        mCsvBtn.setBackground(makeBg(rec ? 0x66DC2626 : COL_CARD, rec ? 0xFFEF4444 : COL_BORDER, dp(6)));
    }
    public void refreshCustomProfiles() {
        mCustomProfilesRow.removeAllViews();
        File dir = LauncherBridge.getProfilesDir(getContext());
        File[] files = dir.isDirectory() ? dir.listFiles((d, n) -> n != null && n.toLowerCase(Locale.US).endsWith(".json")) : null;
        if (files == null || files.length == 0) { mCustomProfilesRow.setVisibility(View.GONE); return; }
        Arrays.sort(files, (a, b) -> a.getName().compareToIgnoreCase(b.getName())); mCustomProfilesRow.setVisibility(View.VISIBLE);
        for (int i = 0; i < Math.min(files.length, 4); i++) {
            final String name = files[i].getName().substring(0, files[i].getName().length() - 5);
            Button b = makeChip(name, name.equals(mActiveCustomProfile));
            b.setOnClickListener(v -> { mActiveCustomProfile = name; refreshCustomProfiles(); if (!mSyncing && mListener != null) mListener.onCustomProfileSelected(name); });
            mCustomProfilesRow.addView(b, wLp(i == 0 ? 0 : dp(4)));
        }
    }

    private interface IntConsumer { void accept(int v); }
    private TextView addLabel(String txt, int col, int sp, int topPx) {
        TextView tv = new TextView(getContext()); tv.setText(txt); tv.setTextColor(col); tv.setTextSize(TypedValue.COMPLEX_UNIT_SP, sp);
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        lp.topMargin = topPx; mContent.addView(tv, lp); return tv;
    }
    private SeekBar addSeekBar(int max, int init, IntConsumer onChange) {
        SeekBar sb = new SeekBar(getContext()); sb.setMax(max); sb.setProgress(init);
        sb.setOnSeekBarChangeListener(new SeekBar.OnSeekBarChangeListener() {
            @Override public void onProgressChanged(SeekBar bar, int p, boolean user) { if (user) onChange.accept(p); }
            @Override public void onStartTrackingTouch(SeekBar bar) {} @Override public void onStopTrackingTouch(SeekBar bar) {}
        });
        mContent.addView(sb, new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT)); return sb;
    }
    private Button[] addChipGrid(String[] labels, int cols, IntConsumer onClick) {
        Button[] out = new Button[labels.length]; LinearLayout row = null;
        for (int i = 0; i < labels.length; i++) {
            if (i % cols == 0) { row = new LinearLayout(getContext()); addRow(row); }
            final int idx = i; Button b = makeChip(labels[i], i == 0); b.setOnClickListener(v -> { setActiveChip(out, idx); onClick.accept(idx); });
            row.addView(b, wLp((i % cols) == 0 ? 0 : dp(4))); out[i] = b;
        }
        return out;
    }
    private void addPairRow(View a, View b) { LinearLayout r = new LinearLayout(getContext()); r.addView(a, wLp(0)); r.addView(b, wLp(dp(6))); addRow(r); }
    private void addRow(View v) { LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT); lp.topMargin = dp(4); mContent.addView(v, lp); }
    private Button makeChip(String text, boolean active) {
        Button b = new Button(getContext()); b.setText(text); b.setAllCaps(false); b.setSingleLine(true); b.setStateListAnimator(null);
        b.setTextSize(TypedValue.COMPLEX_UNIT_SP, 11); b.setMinHeight(0); b.setMinimumHeight(0); b.setMinWidth(0); b.setMinimumWidth(0); b.setPadding(dp(6), dp(6), dp(6), dp(6)); styleChip(b, active); return b;
    }
    private void styleChip(Button b, boolean active) { b.setBackground(makeBg(active ? COL_ACCENT_BG : COL_CARD, active ? COL_ACCENT : COL_BORDER, dp(6))); b.setTextColor(active ? COL_ACCENT : COL_TEXT); }
    private void setActiveChip(Button[] btns, int activeIdx) { for (int i = 0; i < btns.length; i++) styleChip(btns[i], i == activeIdx); }
    private void updateToggleBtn(Button b, String label, boolean on) { b.setText(label); styleChip(b, on); }
    private GradientDrawable makeBg(int fill, int stroke, int rad) { GradientDrawable d = new GradientDrawable(); d.setColor(fill); if (rad > 0) d.setCornerRadius(rad); d.setStroke(dp(1), stroke); return d; }
    private LinearLayout.LayoutParams wLp(int leftPx) { LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f); lp.leftMargin = leftPx; return lp; }
    private int dp(int v) { return Math.round(v * getResources().getDisplayMetrics().density); }
}
