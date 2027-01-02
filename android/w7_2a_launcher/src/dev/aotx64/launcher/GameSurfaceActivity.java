package dev.aotx64.launcher;

import android.app.Activity;
import android.app.GameManager;
import android.app.GameState;
import android.content.*;
import android.graphics.Rect;
import android.graphics.drawable.GradientDrawable;
import android.hardware.*;
import android.os.*;
import android.util.*;
import android.view.*;
import android.view.inputmethod.InputMethodManager;
import android.widget.*;
import android.window.OnBackInvokedCallback;
import android.window.OnBackInvokedDispatcher;

import org.json.JSONObject;

import java.io.File;
import java.util.Locale;
import java.util.concurrent.*;

/** Fullscreen SurfaceView host for live Wine/DXVK presentation and telemetry HUD. */
public final class GameSurfaceActivity extends Activity implements SurfaceHolder.Callback, SensorEventListener {

    private static final long EXIT_POLL_MS = 1000L;
    private static final int LOG_EVERY_N_POLLS = 2;

    private final Handler mUiHandler = new Handler(Looper.getMainLooper());
    private static final ExecutorService SESSION = Executors.newSingleThreadExecutor();
    private final Object mSurfaceOpLock = new Object();

    private int gameHz;
    private SurfaceView mSurfaceView;
    private PerfHudView mPerfHud;
    private InGameDrawerView mDrawer;
    private Button mMenuBtn;

    private String mExePath = "", mDriverPath = "", mGameName = "dx11_window_probe", mCwd = "", mArgs = "", mEnvKv = "", mProfileName = "";
    private String mCpuEngine = PlaySettings.DEFAULT_CPU_ENGINE;
    private boolean mEnablePgo = true, mEnableLrcpc2 = false, mEnableFastFp = false, mPdataOpt = true, mDcacheExec = false;
    private boolean mEnablePinTopology = true, mEnableAdpf = true, mRender720p = false, mAudioSafe = false;
    private boolean mShowHud = true, mAutoFinish = false, mStickFloating = false, mHaptics = true, mUserStopped = false, mExitHandled = false;
    private int mLaunchMode = LauncherBridge.LAUNCH_MODE_GAME, mFpsLimit = 0, mAspectMode = LauncherBridge.ASPECT_FIT;
    private int mTsoMode = LauncherBridge.TSO_OFF, mAudioBufMult = 1, mHudMode = LauncherBridge.HUD_STRIP, mHudAlpha = 72;
    private float mSensX = 1f, mSensY = 1f, mDeadzone = 0.25f;
    private long mSessionStartMs = 0L;
    private OnBackInvokedCallback mBackCallback;

    private volatile boolean mSurfaceValid = false, mNativeSurfaceAttached = false;
    private volatile boolean mSessionStarted = false, mDestroyed = false;
    private boolean mResumed = false, mTestResized = false;
    private int mPollCounter = 0;
    private BroadcastReceiver mControlReceiver;
    private TouchOverlayView mTouchOverlay;
    private int mUpscaleMode = 0, mRenderPreset = 0, mDriverPolicy = 0, mInputPreset = 0, mMouseMode = 0, mGyroMode = 0;
    private float mSharpness = 0.5f;
    private boolean mTouchVisible = true, mAimHeld = false;
    private final SparseBooleanArray mHeldKeys = new SparseBooleanArray();
    private final HardwareMouse mMouse = new HardwareMouse();
    private int mCurMouseBtns;
    private PlayInput input;
    private boolean quick, muted;
    private PlaySettings play;
    private FrameLayout panel;
    private TextView pill;
    private Button padToggle,audioToggle,scaleToggle,lookToggle,keysToggle,hudToggle;
    private int reports;
    private Button panelItem(LinearLayout menu,String title,View.OnClickListener action) {
        Button item=makeOverlayBtn(title,0xff222d38);
        item.setTextSize(13); item.setPadding(dp(13),0,dp(13),0); item.setGravity(Gravity.CENTER_VERTICAL|Gravity.START);
        item.setOnClickListener(action);
        LinearLayout.LayoutParams lp=new LinearLayout.LayoutParams(-1,dp(36)); lp.topMargin=dp(4); menu.addView(item,lp);
        return item;
    }
    private void buildPanel(FrameLayout root) {
        pill=new TextView(this); pill.setTextSize(11); pill.setTextColor(0xffacffdf);
        pill.setGravity(Gravity.CENTER); pill.setPadding(dp(11),0,dp(11),0);
        GradientDrawable bg=new GradientDrawable(); bg.setColor(0xcb0e1921); bg.setCornerRadius(dp(15)); pill.setBackground(bg);
        FrameLayout.LayoutParams hud=new FrameLayout.LayoutParams(-2,dp(28),Gravity.TOP|Gravity.CENTER_HORIZONTAL); hud.topMargin=dp(8);
        root.addView(pill,hud); applyHudMode(play.hud());
        panel=new FrameLayout(this); panel.setVisibility(View.GONE); panel.setBackgroundColor(0x67040811);
        panel.setOnClickListener(v->handleMenuBack()); root.addView(panel);
        ScrollView scroll=new ScrollView(this);
        LinearLayout menu=new LinearLayout(this); menu.setOrientation(LinearLayout.VERTICAL);
        bg=new GradientDrawable(); bg.setColor(0xfa111820); bg.setCornerRadius(dp(16)); menu.setBackground(bg);
        menu.setPadding(dp(12),dp(10),dp(12),dp(14)); scroll.addView(menu);
        FrameLayout.LayoutParams pos=new FrameLayout.LayoutParams(dp(274),-2,Gravity.CENTER_VERTICAL|Gravity.END);
        pos.setMargins(0,dp(6),dp(18),dp(6)); panel.addView(scroll,pos);
        panelItem(menu,"‹    Вернуться в игру",v->handleMenuBack()).setTextColor(0xff83ecc0);
        panelItem(menu,"Отправить Esc",v->{handleMenuBack(); sendKey(KeyEvent.KEYCODE_ESCAPE,true);
            mUiHandler.postDelayed(()->sendKey(KeyEvent.KEYCODE_ESCAPE,false),140);});
        hudToggle=panelItem(menu,"",v->{
            int cur=play.values[PlaySettings.HUD];
            int next=cur==1?0:cur==0?3:cur==3?2:1; /* OFF -> MINI -> LUDASHI -> PRO -> OFF */
            play.set(this,PlaySettings.HUD,next); applyHudMode(play.hud()); syncPanel();
        });
        padToggle=panelItem(menu,"",v->{input.mode=input.view.getVisibility()==View.VISIBLE?2:1; input.update(); if (mPerfHud!=null) mPerfHud.relayout(); syncPanel();});
        audioToggle=panelItem(menu,"",v->{muted=!muted; applyVolume(); syncPanel();});
        scaleToggle=panelItem(menu,"",v->{applyUpscaler(mUpscaleMode==0?2:0,mSharpness,mRenderPreset); syncPanel();});
        lookToggle=panelItem(menu,"",v->{input.view.touch.mouse=!input.view.touch.mouse; syncPanel(); input.view.invalidate();});
        keysToggle=panelItem(menu,"",v->{input.keyboard=!input.keyboard; input.update(); syncPanel();});
        panelItem(menu,"Выход из игры",v->exitSavePgo()).setTextColor(0xffffa999);
        syncPanel();
    }
    private void syncPanel() {
        hudToggle.setText("HUD   ·   "+PlaySettings.LABELS[PlaySettings.HUD][play.values[PlaySettings.HUD]]);
        padToggle.setText("Экранный геймпад   ·   "+(input.view.getVisibility()==View.VISIBLE?"Вкл":"Выкл"));
        audioToggle.setText("Звук   ·   "+(muted?"Выкл":"Вкл"));
        scaleToggle.setText("Апскейлер   ·   "+(mUpscaleMode==0?"Bilinear":"SGSR-HQ"));
        lookToggle.setText("Правый стик   ·   "+(input.view.touch.mouse?"Мышь":"R-Stick"));
        keysToggle.setText("Ввод   ·   "+(input.keyboard?"Клавиатура":"XInput"));
    }
    private void applyVolume() { LauncherBridge.nativePlaySettings(quick,muted?0:play.values[PlaySettings.VOLUME]); }
    private void updatePill() {
        if (!mSessionStarted) return;
        int flags=LauncherBridge.nativePlayStatus(++reports%12==1);
        if (pill!=null) pill.setVisibility(View.GONE);
        if (mPerfHud!=null && (flags&1)!=0) {
            mPerfHud.setEngineAndRenderTags(engineTagForHud(), "DXVK");
        }
    }
    private final float[] mMetF = new float[LauncherBridge.MET_F_LEN_64];
    private final int[] mMetI = new int[LauncherBridge.MET_I_LEN_64];
    private final long[] mMetL = new long[LauncherBridge.MET_L_LEN];
    private SensorManager mSensorMgr;
    private Sensor mGyroSensor;
    private boolean mGyroRegistered = false;

    private final Runnable mHudPoller = new Runnable() {
        @Override
        public void run() {
            if (!mResumed || mDestroyed) return;
            if (mHudMode == LauncherBridge.HUD_OFF) updateFastHud();
            updatePill();
            if (mAutoFinish || ((mPollCounter + 1) % LOG_EVERY_N_POLLS == 0)) pollTelemetry(false); else mPollCounter++;
            mUiHandler.postDelayed(this, EXIT_POLL_MS);
        }
    };

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        getWindow().addFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON);
        if (Build.VERSION.SDK_INT >= 28) {
            WindowManager.LayoutParams lp = getWindow().getAttributes();
            lp.layoutInDisplayCutoutMode = WindowManager.LayoutParams.LAYOUT_IN_DISPLAY_CUTOUT_MODE_SHORT_EDGES;
            getWindow().setAttributes(lp);
        }
        parseLaunchIntent(getIntent());
        if (mEnableFastFp && Build.VERSION.SDK_INT >= 30) {
            Display d = getDisplay();
            if (d != null) {
                Display.Mode current = d.getMode(), best = null;
                for (Display.Mode m : d.getSupportedModes()) {
                    if (m.getPhysicalWidth() == current.getPhysicalWidth() && m.getPhysicalHeight() == current.getPhysicalHeight()
                            && m.getRefreshRate() >= 89 && m.getRefreshRate() < 121
                            && (best == null || m.getRefreshRate() > best.getRefreshRate())) best = m;
                }
                gameHz = best == null ? 60 : Math.round(best.getRefreshRate());
                if (best != null) {
                    WindowManager.LayoutParams lp = getWindow().getAttributes();
                    lp.preferredDisplayModeId = best.getModeId();
                    getWindow().setAttributes(lp);
                }
            }
        }
        play=PlaySettings.load(this,mExePath); muted=play.values[PlaySettings.SOUND]!=0;
        quick=getIntent().getBooleanExtra("aotx.play",false);
        if (quick) {
            if (mRenderPreset>=0 && mRenderPreset<PlaySettings.WIDTH.length) play.values[PlaySettings.SIZE]=mRenderPreset;
            play.values[PlaySettings.JIT]=mEnableFastFp?0:1;
            play.dcacheExec=mDcacheExec;
            play.cpuEngine=mCpuEngine;
            play.values[PlaySettings.HUD]=PlaySettings.hudIndexFromBridge(mHudMode);
        }
        boolean probe = new File(LauncherBridge.getPresetDir(this), "x87_probe.exe").getAbsolutePath().equals(mExePath);
        input=new PlayInput(this,probe?1:quick?play.values[PlaySettings.PAD]:2,play.values[PlaySettings.LOOK]!=0);
        if (quick && play.mouse()) {
            input.keyboard=true; input.view.touch.mouse=true; input.mode=1;
        }
        buildSurfaceUi();
        enterImmersiveMode();
        registerControlReceiver();
        if (Build.VERSION.SDK_INT >= 33) {
            mBackCallback = this::handleMenuBack;
            getOnBackInvokedDispatcher().registerOnBackInvokedCallback(OnBackInvokedDispatcher.PRIORITY_DEFAULT, mBackCallback);
        }
        mSensorMgr = (SensorManager) getSystemService(SENSOR_SERVICE);
        if (mSensorMgr != null) mGyroSensor = mSensorMgr.getDefaultSensor(Sensor.TYPE_GYROSCOPE);
    }

    @Override
    protected void onNewIntent(Intent intent) {
        super.onNewIntent(intent);
        setIntent(intent);
        handleControlIntent(intent);
    }

    @Override
    protected void onResume() {
        super.onResume();
        if (Build.VERSION.SDK_INT >= 31) {
            GameManager manager = getSystemService(GameManager.class);
            PowerManager power = getSystemService(PowerManager.class);
            Log.i("AOTX_W7_2A", "GameMode=" + (manager != null ? manager.getGameMode() : -1)
                    + " thermal=" + (power != null ? power.getCurrentThermalStatus() : -1));
        }
        if (mLaunchMode == LauncherBridge.LAUNCH_MODE_GAME) {
            setGameStateSafe(!mSessionStarted, GameState.MODE_GAMEPLAY_UNINTERRUPTIBLE);
        }
        mResumed = true; input.resume();
        enterImmersiveMode();
        SESSION.execute(() -> { if (!mDestroyed) LauncherBridge.nativeOnResume(); });
        if (mPerfHud != null) mPerfHud.setTickersActive(true);
        mUiHandler.removeCallbacks(mHudPoller);
        mUiHandler.post(mHudPoller);
        updateGyroRegistration();
    }

    @Override
    protected void onPause() {
        super.onPause();
        mResumed = false; input.pause();
        releaseInputs();
        unregisterGyro();
        if (mPerfHud != null) mPerfHud.setTickersActive(false);
        mUiHandler.removeCallbacks(mHudPoller);
        setGameStateSafe(false, GameState.MODE_NONE);
        logCurrentTelemetry("pause");
        SESSION.execute(LauncherBridge::nativeOnPause);
    }

    @Override
    protected void onStop() {
        stopCsvIfRecording();
        super.onStop();
    }

    @Override @SuppressWarnings("deprecation")
    public void onBackPressed() { handleMenuBack(); }

    @Override
    protected void onDestroy() {
        mDestroyed = true;
        mResumed = false; input.pause();
        stopCsvIfRecording();
        releaseInputs();
        mUiHandler.removeCallbacksAndMessages(null);
        unregisterGyro();
        unregisterControlReceiver();
        if (Build.VERSION.SDK_INT >= 33 && mBackCallback != null) {
            getOnBackInvokedDispatcher().unregisterOnBackInvokedCallback(mBackCallback);
            mBackCallback = null;
        }
        logCurrentTelemetry("destroy");
        setGameStateSafe(false, GameState.MODE_NONE);

        synchronized (mSurfaceOpLock) {
            mSurfaceValid = false;
            if (mNativeSurfaceAttached) {
                LauncherBridge.nativeOnSurfaceDestroyed();
                mNativeSurfaceAttached = false;
            }
        }
        // A process-wide FIFO serializes teardown with a subsequent Activity without blocking the UI.
        SESSION.execute(() -> {
            LauncherBridge.nativeStopSession();
            LauncherBridge.nativePlayStatus(true);
            Log.i(LauncherBridge.LOG_TAG, "session_stopped");
        });
        super.onDestroy();
    }

    private void parseLaunchIntent(Intent i) {
        if (i == null) return;
        String exe = i.getStringExtra(LauncherBridge.EXTRA_EXE_PATH);
        mExePath = exe != null ? exe : "";
        mEnablePgo = LauncherBridge.getBoolExtra(i, LauncherBridge.EXTRA_ENABLE_PGO, true);
        mEnableLrcpc2 = LauncherBridge.getBoolExtra(i, LauncherBridge.EXTRA_ENABLE_LRCPC2, false);
        mEnableFastFp = LauncherBridge.getBoolExtra(i, LauncherBridge.EXTRA_ENABLE_FAST_FP, false);
        mEnablePinTopology = LauncherBridge.getBoolExtra(i, LauncherBridge.EXTRA_ENABLE_PIN_TOPOLOGY, true);
        mEnableAdpf = LauncherBridge.getBoolExtra(i, LauncherBridge.EXTRA_ENABLE_ADPF, true);
        mRender720p = LauncherBridge.getBoolExtra(i, LauncherBridge.EXTRA_RENDER_720P, false);
        mShowHud = LauncherBridge.getBoolExtra(i, LauncherBridge.EXTRA_SHOW_HUD, true);
        mAutoFinish = LauncherBridge.getBoolExtra(i, LauncherBridge.EXTRA_AUTO_FINISH, false);
        mUpscaleMode = clampIdx(LauncherBridge.getIntExtra(i, LauncherBridge.EXTRA_UPSCALE_MODE, 0), 5);
        mSharpness = Math.max(0f, Math.min(1f, LauncherBridge.getFloatExtra(i, LauncherBridge.EXTRA_SHARPNESS, 0.5f)));
        mRenderPreset = clampIdx(LauncherBridge.getIntExtra(i, LauncherBridge.EXTRA_RENDER_PRESET,
                mRender720p ? LauncherBridge.RENDER_720P : LauncherBridge.RENDER_NATIVE), 5);
        mDriverPolicy = clampIdx(LauncherBridge.getIntExtra(i, LauncherBridge.EXTRA_DRIVER_POLICY, 0), 3);
        mDriverPath = LauncherBridge.findValidatedTurnipDriver(this, i.getStringExtra(LauncherBridge.EXTRA_DRIVER_PATH));
        mInputPreset = clampIdx(LauncherBridge.getIntExtra(i, LauncherBridge.EXTRA_INPUT_PRESET, 0), 4);
        mMouseMode = defaultMouseForPreset(mInputPreset);
        String pr = i.getStringExtra(LauncherBridge.EXTRA_PRESET), gn = i.getStringExtra(LauncherBridge.EXTRA_GAME_NAME);
        mLaunchMode = clampIdx(LauncherBridge.getIntExtra(i, LauncherBridge.EXTRA_LAUNCH_MODE,
                LauncherBridge.PRESET_WINE_EXPLORER.equals(pr) ? LauncherBridge.LAUNCH_MODE_EXPLORER : LauncherBridge.LAUNCH_MODE_GAME), 4);
        mGameName = (gn != null && !gn.trim().isEmpty()) ? gn.trim() : (mLaunchMode == LauncherBridge.LAUNCH_MODE_EXPLORER ? "Wine Explorer"
                : (mExePath.isEmpty() ? LauncherBridge.PRESET_DX11_WINDOW_PROBE : new File(mExePath).getName()));
        mCwd = nonNull(i.getStringExtra(LauncherBridge.EXTRA_CWD)); mArgs = nonNull(i.getStringExtra(LauncherBridge.EXTRA_ARGS));
        mEnvKv = LauncherBridge.filterEnvKv(i.getStringExtra(LauncherBridge.EXTRA_ENV_KV), null); mProfileName = nonNull(i.getStringExtra(LauncherBridge.EXTRA_PROFILE_NAME));
        mFpsLimit = Math.max(0, LauncherBridge.getIntExtra(i, LauncherBridge.EXTRA_FPS_LIMIT, 0));
        mAspectMode = clampIdx(LauncherBridge.getIntExtra(i, LauncherBridge.EXTRA_ASPECT_MODE, LauncherBridge.ASPECT_FIT), 6);
        mTsoMode = clampIdx(LauncherBridge.getIntExtra(i, LauncherBridge.EXTRA_TSO_MODE, mEnableLrcpc2 ? LauncherBridge.TSO_LRCPC2 : LauncherBridge.TSO_OFF), 3);
        mPdataOpt = LauncherBridge.getBoolExtra(i, LauncherBridge.EXTRA_PDATA_OPT, true);
        mDcacheExec = mEnableFastFp && LauncherBridge.getBoolExtra(i, LauncherBridge.EXTRA_DCACHE_EXEC, false);
        mCpuEngine = PlaySettings.sanitizeCpuEngine(i.getStringExtra(LauncherBridge.EXTRA_CPU_ENGINE));
        mAudioSafe = LauncherBridge.getBoolExtra(i, LauncherBridge.EXTRA_AUDIO_SAFE, false);
        mAudioBufMult = LauncherBridge.getIntExtra(i, LauncherBridge.EXTRA_AUDIO_BUF_MULT, 1);
        mStickFloating = LauncherBridge.getBoolExtra(i, LauncherBridge.EXTRA_STICK_FLOATING, false);
        mHaptics = LauncherBridge.getBoolExtra(i, LauncherBridge.EXTRA_HAPTICS, true);
        mSensX = Math.max(0.2f, Math.min(3.0f, LauncherBridge.getFloatExtra(i, LauncherBridge.EXTRA_SENS_X, 1f)));
        mSensY = Math.max(0.2f, Math.min(3.0f, LauncherBridge.getFloatExtra(i, LauncherBridge.EXTRA_SENS_Y, 1f)));
        mDeadzone = Math.max(0.05f, Math.min(0.6f, LauncherBridge.getFloatExtra(i, LauncherBridge.EXTRA_DEADZONE, 0.25f)));
        mHudMode = i.hasExtra(LauncherBridge.EXTRA_HUD_MODE)
                ? PlaySettings.migrateHudMode(LauncherBridge.getIntExtra(i, LauncherBridge.EXTRA_HUD_MODE, LauncherBridge.HUD_STRIP))
                : (mShowHud ? LauncherBridge.HUD_STRIP : LauncherBridge.HUD_OFF);
        mHudAlpha = Math.max(0, Math.min(85, LauncherBridge.getIntExtra(i, LauncherBridge.EXTRA_HUD_ALPHA, 72)));
    }

    private void buildSurfaceUi() {
        FrameLayout root = new FrameLayout(this); root.setBackgroundColor(0xFF000000);
        FrameLayout.LayoutParams full = new FrameLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT);
        mSurfaceView = new SurfaceView(this);
        root.addView(mSurfaceView, new FrameLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT, Gravity.CENTER));
        mSurfaceView.getHolder().addCallback(this);

        mTouchOverlay = new TouchOverlayView(this);
        mTouchOverlay.setPreset(mInputPreset, mMouseMode); mTouchOverlay.setFloatingStick(mStickFloating); mTouchOverlay.setHapticsEnabled(mHaptics);
        if (!mProfileName.isEmpty()) mTouchOverlay.loadCustomProfile(LauncherBridge.getProfilesDir(this), mProfileName);
        mTouchOverlay.setListener(makeTouchListener());
        mTouchOverlay.addOnLayoutChangeListener((v, l, t, r, b, ol, ot, or, ob) -> { updateGestureExclusions(); if (mPerfHud != null) mPerfHud.relayout(); });
        root.addView(mTouchOverlay, full);
        // Let normal hit testing give the drawer, menu and HUD first refusal.
        mTouchOverlay.setOnTouchListener(this::handleMouse);
        mTouchOverlay.setOnGenericMotionListener(this::handleMouse);
        mTouchOverlay.setOnHoverListener(this::handleMouse);

        if (quick) {
            setTouchVisible(false);
            root.addView(input.view,full);
            input.view.addOnLayoutChangeListener((v, l, t, r, b, ol, ot, or, ob) -> { if (mPerfHud != null) mPerfHud.relayout(); });
            input.view.setOnTouchListener(this::handleMouse);
            input.view.setOnGenericMotionListener(this::handleMouse);
            input.view.setOnHoverListener(this::handleMouse);
        }

        mPerfHud = new PerfHudView(this);
        mPerfHud.setGameLabel(mGameName);
        mPerfHud.setEngineAndRenderTags(engineTagForHud(), "DXVK");
        mPerfHud.setAnchor(play != null ? play.hudAnchor : HudLayoutSolver.ANCHOR_TOP_CENTER);
        mPerfHud.setObstacleProvider(this::fillHudObstacles);
        mPerfHud.setFastPollCallback(this::updateFastHud);
        mPerfHud.setHudMode(mHudMode);
        mPerfHud.setBgOpacityPercent(mHudAlpha);
        mPerfHud.setHapticsEnabled(mHaptics);
        mPerfHud.setModeChangeListener(mode -> { mHudMode = mode; mShowHud = mode != LauncherBridge.HUD_OFF; syncDrawer(); });
        mPerfHud.setAnchorChangeListener(anchor -> { if (play != null) play.setHudAnchor(this, anchor); syncDrawer(); });
        root.addView(mPerfHud, full);

        mMenuBtn = makeOverlayBtn("☰", 0x99161A20); mMenuBtn.setTextSize(TypedValue.COMPLEX_UNIT_SP, 15);
        mMenuBtn.setStateListAnimator(null); mMenuBtn.setElevation(0f);
        mMenuBtn.setPadding(dp(11), dp(4), dp(11), dp(4)); mMenuBtn.setOnClickListener(v -> handleMenuBack());
        mMenuBtn.setOnGenericMotionListener((v, e) -> e.isFromSource(InputDevice.SOURCE_MOUSE));
        FrameLayout.LayoutParams mLp = new FrameLayout.LayoutParams(ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT, Gravity.TOP | Gravity.END);
        mLp.setMargins(dp(8), dp(8), dp(8), dp(8)); root.addView(mMenuBtn, mLp);
        mMenuBtn.setOnApplyWindowInsetsListener((v, ins) -> {
            if (Build.VERSION.SDK_INT >= 30) {
                android.graphics.Insets s = ins.getInsets(WindowInsets.Type.statusBars() | WindowInsets.Type.displayCutout());
                FrameLayout.LayoutParams lp = (FrameLayout.LayoutParams) v.getLayoutParams();
                lp.topMargin = dp(8) + s.top; lp.rightMargin = dp(8) + s.right; v.setLayoutParams(lp);
            }
            return ins;
        });

        mDrawer = new InGameDrawerView(this); mDrawer.setListener(makeDrawerListener()); syncDrawer();
        root.addView(mDrawer, full); if (quick) buildPanel(root); setContentView(root);
    }

    @Override
    public void surfaceCreated(SurfaceHolder holder) {
        Surface surface = holder.getSurface();
        Rect frame = holder.getSurfaceFrame();
        int initW = (frame != null && frame.width() > 0) ? frame.width() : mSurfaceView.getWidth();
        int initH = (frame != null && frame.height() > 0) ? frame.height() : mSurfaceView.getHeight();
        if (initW <= 0 || initH <= 0) {
            DisplayMetrics dm = getResources().getDisplayMetrics();
            initW = dm.widthPixels;
            initH = dm.heightPixels;
        }
        final int w = initW, h = initH;
        synchronized (mSurfaceOpLock) { mSurfaceValid = true; }

        SESSION.execute(() -> {
            if (mDestroyed) return;
            int initRc = LauncherBridge.ensureEnvInitialized(this);
            if (initRc != 0) { failStart("init rc=" + initRc, initRc); return; }

            String drvPath = LauncherBridge.findValidatedTurnipDriver(this, mDriverPath);
            LauncherBridge.nativeConfigureVulkanDriver(mDriverPolicy, drvPath);
            LauncherBridge.nativeSetUpscalerConfig(mUpscaleMode, mSharpness, mRenderPreset);
            LauncherBridge.nativeSetAspectMode(mAspectMode);
            LauncherBridge.nativeSetAudioConfig(mAudioSafe, mAudioBufMult);
            synchronized (mSurfaceOpLock) {
                if (!mSurfaceValid || mDestroyed || surface == null || !surface.isValid()) return;
                int surfRc = LauncherBridge.nativeSetSurface(surface, w, h, gameHz);
                if (gameHz > 60 && Build.VERSION.SDK_INT >= 30 && surface.isValid()) {
                    try { surface.setFrameRate(gameHz, Surface.FRAME_RATE_COMPATIBILITY_DEFAULT); }
                    catch (IllegalArgumentException | IllegalStateException ex) { Log.w(LauncherBridge.LOG_TAG, "Surface rate", ex); }
                }
                if (surfRc == 0) mNativeSurfaceAttached = true;
                else { failStart("surface rc=" + surfRc, surfRc); return; }
            }
            if (!mSessionStarted && !mDestroyed) {
                String exe = "", aot = "", cwd = "";
                try {
                    if (mLaunchMode == LauncherBridge.LAUNCH_MODE_GAME) {
                        boolean preset = mExePath.isEmpty();
                        exe = LauncherBridge.validateCanonicalGameExe(this,
                                preset ? LauncherBridge.getPresetExeFile(this).getAbsolutePath() : mExePath);
                        aot = preset ? resolveAotPath() : "";
                        if (!aot.isEmpty()) aot = LauncherBridge.privateFile(this, aot, "preset", ".aot");
                    }
                    if (!mCwd.isEmpty()) cwd = LauncherBridge.validateCanonicalGameDir(this, mCwd);
                } catch (java.io.IOException e) { failStart(e.toString(), -1); return; }
                applyVolume();
                int reqW = quick?play.width():renderPresetW(mRenderPreset), reqH = quick?play.height():renderPresetH(mRenderPreset);
                LauncherBridge.nativeSetInputPreset(mInputPreset, mMouseMode, mSensX, mSensY, mDeadzone, false);
                boolean effectiveDcache = mEnableFastFp && mDcacheExec;
                try { LauncherBridge.nativeSetDcacheExec(effectiveDcache); }
                catch (UnsatisfiedLinkError ignored) {}
                try { LauncherBridge.nativeSetCpuEngine(mCpuEngine); }
                catch (UnsatisfiedLinkError ignored) {}
                mSessionStartMs = SystemClock.elapsedRealtime();
                Log.i(LauncherBridge.LOG_TAG, String.format(Locale.US,
                        "{\"event\":\"start_session\",\"launch_mode\":%d,\"exe\":\"%s\",\"aot\":\"%s\",\"pgo\":%b,"
                                + "\"tso\":%d,\"fast_fp\":%b,\"dcache_exec\":%b,\"cpu_engine\":\"%s\",\"pdata_opt\":%b,\"pin_topology\":%b,\"adpf\":%b,\"req_w\":%d,\"req_h\":%d,\"aspect\":%d,\"fps_limit\":%d}",
                        mLaunchMode, escJson(exe), escJson(aot), mEnablePgo, mTsoMode, mEnableFastFp, effectiveDcache, escJson(mCpuEngine), mPdataOpt,
                        mEnablePinTopology, mEnableAdpf, reqW, reqH, mAspectMode, mFpsLimit));
                int rc = LauncherBridge.nativeStartSessionEx(mLaunchMode, exe, aot, cwd, mArgs, mEnvKv,
                        mEnablePgo, mTsoMode, mEnableFastFp, mPdataOpt, mEnablePinTopology, mEnableAdpf,
                        reqW, reqH, mFpsLimit, mAspectMode, mAudioSafe, mAudioBufMult);
                mSessionStarted = rc == 0;
                if (mSessionStarted) mUiHandler.post(() -> {
                    if (!mDestroyed && mResumed) {
                        input.update();
                        if (mLaunchMode == LauncherBridge.LAUNCH_MODE_GAME) {
                            setGameStateSafe(false, GameState.MODE_GAMEPLAY_UNINTERRUPTIBLE);
                        }
                    }
                });
                if (!mSessionStarted) failStart("start rc=" + rc, rc);
            }
        });
    }

    @Override
    public void surfaceChanged(SurfaceHolder holder, int format, int width, int height) {
        Surface surface = holder.getSurface();
        synchronized (mSurfaceOpLock) { mSurfaceValid = true; }
        SESSION.execute(() -> {
            synchronized (mSurfaceOpLock) {
                if (!mSurfaceValid || mDestroyed || surface == null || !surface.isValid()) return;
                int rc = LauncherBridge.nativeOnSurfaceChanged(surface, width, height);
                if (rc == 0) mNativeSurfaceAttached = true;
                else Log.w(LauncherBridge.LOG_TAG, "nativeOnSurfaceChanged(" + width + "x" + height + ") rc=" + rc);
            }
        });
    }

    @Override
    public void surfaceDestroyed(SurfaceHolder holder) {
        releaseInputs();
        synchronized (mSurfaceOpLock) {
            mSurfaceValid = false;
            if (mNativeSurfaceAttached) {
                LauncherBridge.nativeOnSurfaceDestroyed();
                mNativeSurfaceAttached = false;
            }
        }
    }

    @Override public void onWindowFocusChanged(boolean focused) {
        super.onWindowFocusChanged(focused);
        if (!focused) releaseInputs();
    }

    private void releaseInputs() {
        input.release();
        mAimHeld = false;
        if (mTouchOverlay != null) mTouchOverlay.releaseAll();
        if (mMouse.buttons != 0) LauncherBridge.nativeSendMouseEvent(LauncherBridge.MOUSE_TRACKPAD, 0, 0, 0, 0, true);
        mMouse.buttons = mCurMouseBtns = 0;
        mMouse.lastX = Float.NaN;
        for (int i = 0; i < mHeldKeys.size(); i++) sendKey(mHeldKeys.keyAt(i), false);
        mHeldKeys.clear();
    }

    private void failStart(String error, int rc) {
        Log.e(LauncherBridge.LOG_TAG, "Session failed: " + error);
        runOnUiThread(() -> { if (!mDestroyed) { publishCrashResult(rc != 0 ? rc : -1, true); finish(); } });
    }
    private void publishCrashResult(int exitCode, boolean earlyCrash) {
        String tail = ""; try { String t = LauncherBridge.nativeGetLastStderrTail(32); if (t != null) tail = t; } catch (Throwable ignored) {}
        if (exitCode != 0) {
            String summary = LauncherBridge.radar(this, mExePath, exitCode, tail);
            Log.i(LauncherBridge.LOG_TAG, "Radar: " + summary);
            tail = summary + "\n\n" + tail;
        }
        Intent res = new Intent().putExtra(LauncherBridge.RESULT_EXIT_CODE, exitCode)
                .putExtra(LauncherBridge.RESULT_GAME_NAME, mGameName).putExtra(LauncherBridge.RESULT_EARLY_CRASH, earlyCrash)
                .putExtra(LauncherBridge.RESULT_LOG_TAIL, tail)
                .putExtra(LauncherBridge.EXTRA_EXE_PATH, quick ? mExePath : "");
        setResult(RESULT_OK, res);
    }

    private String resolveAotPath() {
        if (mEnablePgo) {
            File pgo = LauncherBridge.getPresetPgoAotFile(this);
            if (pgo.isFile()) return pgo.getAbsolutePath();
        }
        File base = LauncherBridge.getPresetBaseAotFile(this);
        return base.isFile() ? base.getAbsolutePath() : "";
    }

    private void handleControlIntent(Intent intent) {
        if (intent == null) return;
        if (LauncherBridge.getBoolExtra(intent, LauncherBridge.EXTRA_TEST_STOP, false)) {
            mUserStopped = true;
            finish();
            return;
        }
        boolean doResize = LauncherBridge.getBoolExtra(intent, LauncherBridge.EXTRA_TEST_RESIZE, false);
        int reqW = LauncherBridge.getIntExtra(intent, LauncherBridge.EXTRA_TEST_WIDTH, 0);
        int reqH = LauncherBridge.getIntExtra(intent, LauncherBridge.EXTRA_TEST_HEIGHT, 0);
        if (doResize || (reqW > 0 && reqH > 0)) triggerTestResize(reqW, reqH);
    }

    private void registerControlReceiver() {
        mControlReceiver = new BroadcastReceiver() {
            @Override
            public void onReceive(Context ctx, Intent intent) {
                String cmd = intent != null ? intent.getStringExtra("cmd") : null;
                if ("resize".equalsIgnoreCase(cmd)) {
                    triggerTestResize(LauncherBridge.getIntExtra(intent, "width", 0),
                            LauncherBridge.getIntExtra(intent, "height", 0));
                } else if ("telemetry".equalsIgnoreCase(cmd)) pollTelemetry(true);
                else if ("hud".equalsIgnoreCase(cmd)) applyHudMode(mHudMode == LauncherBridge.HUD_OFF ? LauncherBridge.HUD_STRIP : LauncherBridge.HUD_OFF);
                else if ("hud_off".equalsIgnoreCase(cmd)) applyHudMode(LauncherBridge.HUD_OFF);
                else if ("hud_on".equalsIgnoreCase(cmd)) applyHudMode(mHudMode == LauncherBridge.HUD_OFF ? LauncherBridge.HUD_STRIP : mHudMode);
                else if ("hud_mode".equalsIgnoreCase(cmd)) {
                    applyHudMode(LauncherBridge.getIntExtra(intent, "mode", mHudMode));
                    if (intent.hasExtra("alpha")) applyHudAlpha(LauncherBridge.getIntExtra(intent, "alpha", mHudAlpha));
                    Log.i(LauncherBridge.LOG_TAG, "{\"event\":\"hud_mode\",\"mode\":" + mHudMode + ",\"alpha\":" + mHudAlpha + "}");
                } else if ("drawer".equalsIgnoreCase(cmd)) {
                    boolean open = LauncherBridge.getBoolExtra(intent, "open", mDrawer == null || !mDrawer.isOpen());
                    if (open) releaseInputs();
                    if (mDrawer != null) mDrawer.setOpen(open);
                    Log.i(LauncherBridge.LOG_TAG, "{\"event\":\"drawer\",\"open\":" + open + "}");
                } else if ("aspect".equalsIgnoreCase(cmd)) applyAspectMode(LauncherBridge.getIntExtra(intent, "mode", mAspectMode));
                else if ("csv_start".equalsIgnoreCase(cmd)) startCsvAction();
                else if ("csv_stop".equalsIgnoreCase(cmd)) stopCsvAction();
                else if ("edit_layout".equalsIgnoreCase(cmd)) {
                    boolean open = LauncherBridge.getBoolExtra(intent, "open", mTouchOverlay != null && !mTouchOverlay.isEditMode());
                    if (open && mDrawer != null) { releaseInputs(); mDrawer.setOpen(false); setTouchVisible(true); }
                    if (mTouchOverlay != null) mTouchOverlay.setEditMode(open);
                    Log.i(LauncherBridge.LOG_TAG, "{\"event\":\"edit_layout\",\"open\":" + open + "}");
                } else if ("upscaler".equalsIgnoreCase(cmd)) applyUpscaler(
                        LauncherBridge.getIntExtra(intent, "mode", mUpscaleMode),
                        LauncherBridge.getFloatExtra(intent, "sharpness", mSharpness),
                        LauncherBridge.getIntExtra(intent, "preset", mRenderPreset));
                else if ("driver_selftest".equalsIgnoreCase(cmd)) {
                    String fd = getFilesDir().getAbsolutePath();
                    SESSION.execute(() -> { int rc = LauncherBridge.nativeRunDriverFallbackSelfTest(fd);
                        Log.i(LauncherBridge.LOG_TAG, "{\"event\":\"driver_selftest\",\"rc\":" + rc + ",\"ok\":" + (rc == 0) + "}"); });
                } else if ("audio_selftest".equalsIgnoreCase(cmd)) {
                    SESSION.execute(() -> { int rc = LauncherBridge.nativeAudioSelfTest();
                        Log.i(LauncherBridge.LOG_TAG, "{\"event\":\"audio_selftest\",\"rc\":" + rc + ",\"ok\":" + (rc == 0) + "}"); });
                } else if ("ipc_selftest".equalsIgnoreCase(cmd)) {
                    new Thread(() -> { int rc = LauncherBridge.nativeIpcSelfTest();
                        Log.i(LauncherBridge.LOG_TAG, "{\"event\":\"ipc_selftest\",\"rc\":" + rc + ",\"ok\":" + (rc == 0) + "}"); }, "aotx-ipc-st").start();
                } else if ("input_preset".equalsIgnoreCase(cmd)) applyInputPreset(
                        LauncherBridge.getIntExtra(intent, "preset", mInputPreset),
                        LauncherBridge.getIntExtra(intent, "mouse_mode", -1),
                        LauncherBridge.getFloatExtra(intent, "sens_x", mSensX), LauncherBridge.getFloatExtra(intent, "sens_y", mSensY),
                        LauncherBridge.getFloatExtra(intent, "deadzone", mDeadzone), LauncherBridge.getBoolExtra(intent, "rmb_toggle", false));
                else if ("inject_input".equalsIgnoreCase(cmd)) runInjectInputTest();
                else if ("stop".equalsIgnoreCase(cmd)) exitSavePgo();
            }
        };
        IntentFilter f = new IntentFilter(LauncherBridge.ACTION_CONTROL);
        if (Build.VERSION.SDK_INT >= 33) registerReceiver(mControlReceiver, f, android.Manifest.permission.DUMP, null, Context.RECEIVER_EXPORTED);
        else registerReceiver(mControlReceiver, f, android.Manifest.permission.DUMP, null);
    }

    private void unregisterControlReceiver() {
        if (mControlReceiver != null) {
            try { unregisterReceiver(mControlReceiver); } catch (IllegalArgumentException ignored) {}
            mControlReceiver = null;
        }
    }

    private void triggerTestResize(int reqW, int reqH) {
        if (mSurfaceView == null) return;
        FrameLayout.LayoutParams lp;
        if (reqW > 0 && reqH > 0) {
            mTestResized = true;
            lp = new FrameLayout.LayoutParams(reqW, reqH, Gravity.CENTER);
        } else {
            mTestResized = !mTestResized;
            if (mTestResized) {
                DisplayMetrics dm = getResources().getDisplayMetrics();
                int tw = (dm.widthPixels > 960) ? 800 : Math.max(320, dm.widthPixels * 3 / 4);
                int th = (dm.heightPixels > 640) ? 540 : Math.max(240, dm.heightPixels * 3 / 4);
                lp = new FrameLayout.LayoutParams(tw, th, Gravity.CENTER);
            } else {
                lp = new FrameLayout.LayoutParams(
                        ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT, Gravity.CENTER);
            }
        }
        mSurfaceView.setLayoutParams(lp);
        mSurfaceView.requestLayout();
        Log.i(LauncherBridge.LOG_TAG, String.format(Locale.US,
                "{\"event\":\"test_resize\",\"resized\":%b,\"lp_w\":%d,\"lp_h\":%d}",
                mTestResized, lp.width, lp.height));
    }

    private void applyHudMode(int mode) {
        mHudMode = PlaySettings.migrateHudMode(mode);
        mShowHud = mHudMode != LauncherBridge.HUD_OFF;
        if (pill != null) pill.setVisibility(View.GONE);
        if (mPerfHud != null) mPerfHud.setHudMode(mHudMode);
        syncDrawer();
    }
    private int fillHudObstacles(float[] outLtrb, int offset) {
        int n = 0;
        if (quick && input != null && input.view != null) {
            n += input.view.exportControlRects(outLtrb, offset + n);
        } else if (mTouchOverlay != null) {
            n += mTouchOverlay.exportControlRects(outLtrb, offset + n);
        }
        if (mMenuBtn != null && mMenuBtn.getVisibility() == View.VISIBLE && mMenuBtn.getWidth() > 0 && (offset + n + 1) * 4 <= outLtrb.length) {
            int k = (offset + n) * 4;
            outLtrb[k] = mMenuBtn.getLeft(); outLtrb[k + 1] = mMenuBtn.getTop();
            outLtrb[k + 2] = mMenuBtn.getRight(); outLtrb[k + 3] = mMenuBtn.getBottom();
            n++;
        }
        return n;
    }
    private String engineTagForHud() {
        String eng = !PlaySettings.DEFAULT_CPU_ENGINE.equals(mCpuEngine)
                ? mCpuEngine
                : (play != null ? play.effectiveCpuEngine() : PlaySettings.DEFAULT_CPU_ENGINE);
        if (eng.contains("fex")) return "FEX";
        if (eng.contains("box64")) return "BOX";
        return mEnableFastFp ? "JIT·FAST" : "JIT·STR";
    }
    private void applyHudAlpha(int pct) { mHudAlpha = Math.max(0, Math.min(85, pct)); if (mPerfHud != null) mPerfHud.setBgOpacityPercent(mHudAlpha); syncDrawer(); }
    private void applyAspectMode(int mode) {
        mAspectMode = clampIdx(mode, 6); syncDrawer(); final int fm = mAspectMode;
        SESSION.execute(() -> Log.i(LauncherBridge.LOG_TAG, "{\"event\":\"aspect_cfg\",\"mode\":" + fm + ",\"rc\":" + LauncherBridge.nativeSetAspectMode(fm) + "}"));
    }
    private void startCsvAction() {
        String p = mPerfHud != null ? mPerfHud.startCsvRecording(this, mGameName) : null; syncDrawer();
        Log.i(LauncherBridge.LOG_TAG, "{\"event\":\"csv_export\",\"action\":\"start\",\"path\":\"" + escJson(p) + "\",\"ok\":" + (p != null) + "}");
    }
    private void stopCsvAction() {
        String p = mPerfHud != null ? mPerfHud.stopCsvRecording() : null, hdr = "", smp = "";
        long bytes = 0L; int lines = 0;
        if (p != null) {
            File f = new File(p); bytes = f.length();
            try (java.io.BufferedReader br = new java.io.BufferedReader(new java.io.InputStreamReader(new java.io.FileInputStream(f), java.nio.charset.StandardCharsets.UTF_8))) {
                for (String ln; (ln = br.readLine()) != null; lines++) { if (lines == 0) hdr = ln; else if (lines == 1) smp = ln; }
            } catch (java.io.IOException ignored) {}
        }
        syncDrawer();
        Log.i(LauncherBridge.LOG_TAG, "{\"event\":\"csv_export\",\"action\":\"stop\",\"path\":\"" + escJson(p) + "\",\"ok\":" + (p != null && bytes > 0L)
                + ",\"bytes\":" + bytes + ",\"lines\":" + lines + ",\"header\":\"" + escJson(hdr) + "\",\"sample\":\"" + escJson(smp) + "\"}");
    }
    private void stopCsvIfRecording() { if (mPerfHud != null && mPerfHud.isCsvRecording()) mPerfHud.stopCsvRecording(); }
    private void exitSavePgo() { mUserStopped = true; stopCsvIfRecording(); releaseInputs(); finish(); }
    private void handleMenuBack() {
        releaseInputs();
        if (panel!=null) { syncPanel(); panel.setVisibility(panel.isShown()?View.GONE:View.VISIBLE); return; }
        if (mTouchOverlay != null && mTouchOverlay.isEditMode()) mTouchOverlay.setEditMode(false);
        else if (mDrawer != null) mDrawer.toggle();
    }
    private boolean launcherOwnsInput() {
        return (panel!=null && panel.isShown()) || (mDrawer != null && mDrawer.isOpen()) || (mTouchOverlay != null && mTouchOverlay.isEditMode());
    }
    private void updateGestureExclusions() { if (Build.VERSION.SDK_INT >= 29 && mTouchOverlay != null) mTouchOverlay.setSystemGestureExclusionRects(mTouchOverlay.getSideStickExclusionRects()); }
    private void syncDrawer() {
        int ha = play != null ? play.hudAnchor : HudLayoutSolver.ANCHOR_TOP_CENTER;
        if (mDrawer != null) mDrawer.syncState(mInputPreset, mMouseMode, mStickFloating, mTouchVisible, mSensX, mSensY, mGyroMode, mUpscaleMode, mSharpness, mAspectMode, mHudMode, ha, mHudAlpha, mPerfHud != null && mPerfHud.isCsvRecording());
    }

    private void pollTelemetry(boolean forceLog) {
        String raw;
        try { raw = LauncherBridge.nativeGetTelemetryJson(); }
        catch (Throwable t) { Log.w(LauncherBridge.LOG_TAG, "nativeGetTelemetryJson failed", t); return; }
        if (raw == null || raw.trim().isEmpty()) return;
        String line = raw.replace('\n', ' ').replace('\r', ' ').trim();
        mPollCounter++;
        try {
            JSONObject o = new JSONObject(line);
            boolean running = o.optBoolean("running", false);
            // A loader failure can finish before the first HUD poll.
            boolean justCompleted = mSessionStarted && !mExitHandled && !running;
            if (justCompleted) mExitHandled = true;
            if (forceLog || justCompleted || (mPollCounter % LOG_EVERY_N_POLLS == 0)) Log.i(LauncherBridge.LOG_TAG, line);
            if (justCompleted) handleProcessExit(o.optInt("exit_code", 0), o.optLong("frames_presented", 0L));
        } catch (Exception e) { if (forceLog) Log.i(LauncherBridge.LOG_TAG, line); }
    }

    private void handleProcessExit(int exitCode, long frames) {
        if (!mUserStopped) {
            boolean early = SystemClock.elapsedRealtime() - mSessionStartMs < 5000L && frames <= 1;
            if (early || exitCode != 0) publishCrashResult(exitCode, early);
            if (exitCode != 0) { finish(); return; }
        }
        if (mAutoFinish || quick) finish();
    }

    private void logCurrentTelemetry(String reason) {
        try {
            String raw = LauncherBridge.nativeGetTelemetryJson();
            Log.i(LauncherBridge.LOG_TAG, (raw != null && !raw.trim().isEmpty())
                    ? raw.replace('\n', ' ').replace('\r', ' ').trim()
                    : ("{\"event\":\"" + reason + "\",\"telemetry\":null}"));
        } catch (Throwable t) { Log.w(LauncherBridge.LOG_TAG, "Telemetry log failed on " + reason, t); }
    }

    private void setGameStateSafe(boolean isLoading, int mode) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            try {
                GameManager manager = getSystemService(GameManager.class);
                if (manager != null) {
                    manager.setGameState(new GameState(isLoading, mode));
                }
            } catch (Throwable t) {
                Log.w(LauncherBridge.LOG_TAG, "setGameState(" + isLoading + "," + mode + ") failed", t);
            }
        }
    }

    @SuppressWarnings("deprecation")
    private void enterImmersiveMode() {
        if (Build.VERSION.SDK_INT >= 30) {
            WindowInsetsController ctrl = getWindow().getInsetsController();
            if (ctrl != null) {
                ctrl.hide(WindowInsets.Type.statusBars() | WindowInsets.Type.navigationBars());
                ctrl.setSystemBarsBehavior(WindowInsetsController.BEHAVIOR_SHOW_TRANSIENT_BARS_BY_SWIPE);
            }
        } else {
            getWindow().getDecorView().setSystemUiVisibility(
                    View.SYSTEM_UI_FLAG_IMMERSIVE_STICKY | View.SYSTEM_UI_FLAG_FULLSCREEN
                            | View.SYSTEM_UI_FLAG_HIDE_NAVIGATION | View.SYSTEM_UI_FLAG_LAYOUT_FULLSCREEN
                            | View.SYSTEM_UI_FLAG_LAYOUT_HIDE_NAVIGATION | View.SYSTEM_UI_FLAG_LAYOUT_STABLE);
        }
    }

    private GradientDrawable makeOverlayBg(int fill, int stroke) {
        GradientDrawable bg = new GradientDrawable();
        bg.setColor(fill);
        bg.setCornerRadius(dp(5));
        bg.setStroke(dp(1), stroke);
        return bg;
    }

    private Button makeOverlayBtn(String text, int fillColor) {
        Button b = new Button(this);
        b.setText(text);
        b.setAllCaps(false);
        b.setTextColor(0xFFE6EDF3);
        b.setTextSize(TypedValue.COMPLEX_UNIT_SP, 11);
        b.setMinHeight(0); b.setMinimumHeight(0); b.setMinWidth(0); b.setMinimumWidth(0);
        b.setPadding(dp(9), dp(4), dp(9), dp(4));
        b.setBackground(makeOverlayBg(fillColor, 0x8830363D));
        return b;
    }

    private TouchOverlayView.Listener makeTouchListener() {
        return new TouchOverlayView.Listener() {
            @Override public void onMouseEvent(int m, float x, float y, int b, int w, boolean r) {
                if (!r) { x -= mSurfaceView.getLeft(); y -= mSurfaceView.getTop(); }
                mCurMouseBtns = b;
                LauncherBridge.nativeSendMouseEvent(m, x, y, b | mMouse.buttons, w, r);
            }
            @Override public void onKeyEvent(int vk, int sc, boolean dn) { LauncherBridge.nativeSendKeyEvent(vk, sc, dn); }
            @Override public void onGamepadState(int b, int lt, int rt, int lx, int ly, int rx, int ry) { LauncherBridge.nativeSendGamepadState(0, true, b, lt, rt, lx, ly, rx, ry, false); }
            @Override public void onToggleKeyboard() { showSoftKeyboard(); }
            @Override public void onCycleMouseMode() { applyInputPreset(mInputPreset, (mMouseMode + 1) % 3, mSensX, mSensY, mDeadzone, false); }
            @Override public void onRmbStateChanged(boolean active) { mAimHeld = active; }
            @Override public void onEditModeChanged(boolean ed) { if (mMenuBtn != null) mMenuBtn.setVisibility(ed ? View.GONE : View.VISIBLE); if (!ed) updateGestureExclusions(); }
            @Override public void onLayoutSaved(String name, boolean ok) { Log.i(LauncherBridge.LOG_TAG, "{\"event\":\"layout_saved\",\"name\":\"" + escJson(name) + "\",\"ok\":" + ok + "}"); }
        };
    }

    private void showSoftKeyboard() {
        InputMethodManager imm = (InputMethodManager) getSystemService(INPUT_METHOD_SERVICE);
        if (imm != null && mSurfaceView != null) { mSurfaceView.setFocusableInTouchMode(true); mSurfaceView.requestFocus(); imm.showSoftInput(mSurfaceView, InputMethodManager.SHOW_IMPLICIT); }
    }

    private InGameDrawerView.Listener makeDrawerListener() {
        return new InGameDrawerView.Listener() {
            @Override public void onPresetSelected(int p) { applyInputPreset(p, -1, mSensX, mSensY, mDeadzone, false); }
            @Override public void onCustomProfileSelected(String n) { if (mTouchOverlay != null && mTouchOverlay.loadCustomProfile(LauncherBridge.getProfilesDir(GameSurfaceActivity.this), n)) { mProfileName = n; mStickFloating = mTouchOverlay.isFloatingStick(); updateGestureExclusions(); syncDrawer(); } }
            @Override public void onMouseModeSelected(int m) { applyInputPreset(mInputPreset, m, mSensX, mSensY, mDeadzone, false); }
            @Override public void onFloatingStickChanged(boolean f) { mStickFloating = f; if (mTouchOverlay != null) mTouchOverlay.setFloatingStick(f); }
            @Override public void onTouchVisibleChanged(boolean v) { setTouchVisible(v); }
            @Override public void onSensitivityChanged(float sx, float sy) { mSensX = sx; mSensY = sy; LauncherBridge.nativeSetInputPreset(mInputPreset, mMouseMode, mSensX, mSensY, mDeadzone, false); }
            @Override public void onGyroModeSelected(int gm) { mGyroMode = clampIdx(gm, 3); updateGyroRegistration(); }
            @Override public void onShowKeyboard() { showSoftKeyboard(); }
            @Override public void onOpenLayoutEditor() { setTouchVisible(true); if (mTouchOverlay != null) mTouchOverlay.setEditMode(true); }
            @Override public void onUpscalerSelected(int m) { applyUpscaler(m, mSharpness, mRenderPreset); }
            @Override public void onSharpnessChanged(float sh) { applyUpscaler(mUpscaleMode, sh, mRenderPreset); }
            @Override public void onAspectModeSelected(int am) { applyAspectMode(am); }
            @Override public void onHudModeSelected(int hm) { applyHudMode(hm); }
            @Override public void onHudAnchorSelected(int anchor) { if (play != null) play.setHudAnchor(GameSurfaceActivity.this, anchor); if (mPerfHud != null) mPerfHud.setAnchor(anchor); syncDrawer(); }
            @Override public void onHudAlphaChanged(int ap) { applyHudAlpha(ap); }
            @Override public void onToggleCsv() { if (mPerfHud != null && mPerfHud.isCsvRecording()) stopCsvAction(); else startCsvAction(); }
            @Override public void onExitSavePgo() { exitSavePgo(); }
        };
    }

    private void applyUpscaler(int mode, float sharpness, int preset) {
        mUpscaleMode = clampIdx(mode, 5); mSharpness = Math.max(0f, Math.min(1f, sharpness)); mRenderPreset = clampIdx(preset, 5);
        syncDrawer();
        final int fm = mUpscaleMode, fp = mRenderPreset; final float fs = mSharpness;
        SESSION.execute(() -> Log.i(LauncherBridge.LOG_TAG, String.format(Locale.US,
                "{\"event\":\"upscaler_cfg\",\"mode\":%d,\"sharpness\":%.2f,\"preset\":%d,\"rc\":%d}",
                fm, fs, fp, LauncherBridge.nativeSetUpscalerConfig(fm, fs, fp))));
    }

    private void applyInputPreset(int preset, int mouseMode, float sx, float sy, float dz, boolean rmbTgl) {
        mInputPreset = clampIdx(preset, 4); mSensX = sx; mSensY = sy; mDeadzone = dz;
        mMouseMode = (mouseMode >= 0 && mouseMode <= 2) ? mouseMode : defaultMouseForPreset(mInputPreset);
        if (mTouchOverlay != null) { mTouchOverlay.setRmbToggle(rmbTgl); mTouchOverlay.setPreset(mInputPreset, mMouseMode); updateGestureExclusions(); }
        syncDrawer();
        int rc = LauncherBridge.nativeSetInputPreset(mInputPreset, mMouseMode, sx, sy, dz, rmbTgl);
        Log.i(LauncherBridge.LOG_TAG, "{\"event\":\"input_preset\",\"preset\":" + mInputPreset + ",\"mouse_mode\":" + mMouseMode + ",\"rc\":" + rc + "}");
    }

    private void setTouchVisible(boolean vis) {
        mTouchVisible = vis;
        if (mTouchOverlay != null) { mTouchOverlay.setControlsVisible(vis); updateGestureExclusions(); if (mPerfHud != null) mPerfHud.relayout(); }
        syncDrawer();
    }
    private void updateGyroRegistration() {
        if (mSensorMgr == null || mGyroSensor == null) return;
        boolean want = mResumed && !mDestroyed && mGyroMode != 0;
        if (want && !mGyroRegistered) { mSensorMgr.registerListener(this, mGyroSensor, SensorManager.SENSOR_DELAY_GAME); mGyroRegistered = true; }
        else if (!want && mGyroRegistered) unregisterGyro();
    }
    private void unregisterGyro() { if (mSensorMgr != null && mGyroRegistered) { mSensorMgr.unregisterListener(this); mGyroRegistered = false; } }
    @Override public void onAccuracyChanged(Sensor sensor, int accuracy) {}
    @Override public void onSensorChanged(SensorEvent e) {
        if (launcherOwnsInput() || mGyroMode == 0 || (mGyroMode == 2 && !mAimHeld) || e.values == null || e.values.length < 2) return;
        float dx = -e.values[1] * 8f, dy = -e.values[0] * 8f;
        if (Math.abs(dx) > 0.05f || Math.abs(dy) > 0.05f) LauncherBridge.nativeSendMouseEvent(LauncherBridge.MOUSE_FPS_RAW, dx, dy, mCurMouseBtns | mMouse.buttons, 0, true);
    }

    static final class HardwareMouse {
        int buttons, wheel;
        float x, y, lastX = Float.NaN, lastY;

        boolean update(int action, int state, float px, float py, float scroll, boolean relative) {
            boolean move = action == MotionEvent.ACTION_MOVE || action == MotionEvent.ACTION_HOVER_MOVE;
            boolean cancel = action == MotionEvent.ACTION_CANCEL;
            if (action == MotionEvent.ACTION_HOVER_EXIT) lastX = Float.NaN;
            if (!move && !cancel && action != MotionEvent.ACTION_SCROLL && action != MotionEvent.ACTION_DOWN
                    && action != MotionEvent.ACTION_UP && action != MotionEvent.ACTION_BUTTON_PRESS
                    && action != MotionEvent.ACTION_BUTTON_RELEASE) return false;
            int next = cancel || action == MotionEvent.ACTION_UP ? 0 : state & 7;
            if (action == MotionEvent.ACTION_DOWN && state == 0) next = MotionEvent.BUTTON_PRIMARY;
            wheel = action == MotionEvent.ACTION_SCROLL ? Math.round(120 * scroll) : 0;
            // Android reports first/last button changes via both touch and generic dispatch.
            if (!move && !cancel && wheel == 0 && next == buttons) return false;
            buttons = next;
            boolean delta = move && !Float.isNaN(lastX);
            x = !relative ? px : delta ? px - lastX : 0;
            y = !relative ? py : delta ? py - lastY : 0;
            lastX = cancel ? Float.NaN : px; lastY = py;
            return true;
        }
    }

    private boolean handleMouse(View target, MotionEvent e) {
        if (!e.isFromSource(InputDevice.SOURCE_MOUSE) || launcherOwnsInput()) return false;
        int action = e.getActionMasked();
        int mode = action == MotionEvent.ACTION_CANCEL ? LauncherBridge.MOUSE_TRACKPAD : mMouseMode;
        boolean relative = mode != LauncherBridge.MOUSE_DIRECT;
        float x = e.getX() + target.getLeft() - mSurfaceView.getLeft();
        float y = e.getY() + target.getTop() - mSurfaceView.getTop();
        if (mMouse.update(action, e.getButtonState(), x, y, e.getAxisValue(MotionEvent.AXIS_VSCROLL), relative))
            LauncherBridge.nativeSendMouseEvent(mode, mMouse.x, mMouse.y, mMouse.buttons | mCurMouseBtns, mMouse.wheel, relative);
        return true;
    }

    @Override
    public boolean dispatchGenericMotionEvent(MotionEvent ev) {
        int src = ev.getSource();
        if (((src & InputDevice.SOURCE_JOYSTICK) == InputDevice.SOURCE_JOYSTICK || (src & InputDevice.SOURCE_GAMEPAD) == InputDevice.SOURCE_GAMEPAD)
                && ev.getAction() == MotionEvent.ACTION_MOVE) {
            if (!launcherOwnsInput()) return input.motion(ev,mDeadzone);
        }
        return super.dispatchGenericMotionEvent(ev);
    }

    @Override
    public boolean dispatchKeyEvent(KeyEvent ev) {
        int src = ev.getSource(), kc = ev.getKeyCode();
        if (kc==KeyEvent.KEYCODE_VOLUME_UP || kc==KeyEvent.KEYCODE_VOLUME_DOWN || kc==KeyEvent.KEYCODE_VOLUME_MUTE)
            return super.dispatchKeyEvent(ev);
        if (kc == KeyEvent.KEYCODE_BACK || kc == KeyEvent.KEYCODE_BUTTON_MODE) {
            if (ev.getAction() == KeyEvent.ACTION_DOWN && ev.getRepeatCount() == 0) handleMenuBack();
            return true;
        }
        boolean isPad = (src & InputDevice.SOURCE_GAMEPAD) == InputDevice.SOURCE_GAMEPAD
                || (src & InputDevice.SOURCE_JOYSTICK) == InputDevice.SOURCE_JOYSTICK
                || (ev.isFromSource(InputDevice.SOURCE_DPAD) && !ev.isFromSource(InputDevice.SOURCE_KEYBOARD));
        if (isPad && (ev.getAction() == KeyEvent.ACTION_DOWN || ev.getAction() == KeyEvent.ACTION_UP)) {
            if (!launcherOwnsInput() && input.key(ev)) return true;
        }
        if (launcherOwnsInput()) return super.dispatchKeyEvent(ev);
        boolean down = ev.getAction() == KeyEvent.ACTION_DOWN;
        if ((down || ev.getAction() == KeyEvent.ACTION_UP) && LauncherBridge.androidVk(kc) != 0) {
            if (down) mHeldKeys.put(kc, true);
            else if (mHeldKeys.get(kc)) mHeldKeys.delete(kc);
            else return super.dispatchKeyEvent(ev);
            sendKey(kc, down);
            return true;
        }
        return super.dispatchKeyEvent(ev);
    }

    private static void sendKey(int kc, boolean down) {
        LauncherBridge.nativeSendKeyEvent(LauncherBridge.androidVk(kc), LauncherBridge.androidScan(kc), down);
    }

    private void updateFastHud() {
        int rc;
        boolean has64 = true;
        try { rc = LauncherBridge.nativeGetMetricsSnapshot64(mMetF, mMetI, mMetL); }
        catch (UnsatisfiedLinkError e) {
            has64 = false;
            try { rc = LauncherBridge.nativeGetMetricsSnapshot(mMetF, mMetI); } catch (Throwable ignored) { return; }
        }
        catch (Throwable ignored) { return; }
        if (rc < 0) return;
        if (mPerfHud != null) mPerfHud.updateFromSnapshot64(mMetF, mMetI, has64 ? mMetL : null, SystemClock.elapsedRealtime());
        boolean running = mMetI[LauncherBridge.MET_I_RUNNING] != 0;
        if (mSessionStarted && !mExitHandled && !running) {
            pollTelemetry(true);
            if (!mExitHandled) {
                mExitHandled = true;
                long frames = has64 ? mMetL[LauncherBridge.MET_L_FRAMES] : Integer.toUnsignedLong(mMetI[LauncherBridge.MET_I_FRAMES]);
                handleProcessExit(mMetI[LauncherBridge.MET_I_EXIT_CODE], frames);
            }
        }
    }

    private void runInjectInputTest() {
        int r0 = LauncherBridge.nativeSendMouseEvent(LauncherBridge.MOUSE_DIRECT, 320f, 180f, 1, 0, false);
        int r1 = LauncherBridge.nativeSendMouseEvent(LauncherBridge.MOUSE_TRACKPAD, 12f, -6f, 0, 120, true);
        int r2 = LauncherBridge.nativeSendMouseEvent(LauncherBridge.MOUSE_FPS_RAW, 8f, -4f, 1, 0, true);
        int r3 = LauncherBridge.nativeSendKeyEvent(0x57, 0x11, true) | LauncherBridge.nativeSendKeyEvent(0x57, 0x11, false);
        int r4 = LauncherBridge.nativeSendGamepadState(0, true, LauncherBridge.XINPUT_A, 128, 255, 16000, -8000, 4000, 2000, false);
        Log.i(LauncherBridge.LOG_TAG, "{\"event\":\"inject_input\",\"ok\":" + (r0 == 0 && r1 == 0 && r2 == 0 && r3 == 0 && r4 == 0)
                + ",\"rcs\":[" + r0 + "," + r1 + "," + r2 + "," + r3 + "," + r4 + "]}");
    }
    private static int normAxis(float v) { return Math.abs(v) < 0.08f ? 0 : Math.max(-32768, Math.min(32767, Math.round(v * 32767f))); }
    private static int normTrig(float v) { return Math.max(0, Math.min(255, Math.round(v * 255f))); }
    private static int clampIdx(int v, int n) { return (v >= 0 && v < n) ? v : 0; }
    private static int defaultMouseForPreset(int p) { return p == 2 ? LauncherBridge.MOUSE_FPS_RAW : (p == 3 ? LauncherBridge.MOUSE_TRACKPAD : LauncherBridge.MOUSE_DIRECT); }
    private static int renderPresetW(int p) { return p == 1 ? 960 : (p == 2 ? 1280 : (p == 3 ? 1600 : (p == 4 ? 1920 : 0))); }
    private static int renderPresetH(int p) { return p == 1 ? 540 : (p == 2 ? 720 : (p == 3 ? 900 : (p == 4 ? 1080 : 0))); }

    private static String nonNull(String s) { return s != null ? s : ""; }
    private static String escJson(String s) { return s == null ? "" : s.replace("\\", "\\\\").replace("\"", "\\\""); }
    private int dp(int v) { return Math.round(v * getResources().getDisplayMetrics().density); }
}
