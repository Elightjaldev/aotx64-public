package dev.aotx64.launcher;

import android.app.*;
import android.content.*;
import android.content.res.ColorStateList;
import android.database.Cursor;
import android.graphics.*;
import android.graphics.drawable.*;
import android.net.Uri;
import android.os.*;
import android.provider.OpenableColumns;
import android.util.*;
import android.view.*;
import android.widget.*;
import org.json.*;
import java.io.*;
import java.nio.charset.StandardCharsets;
import java.util.*;
import java.util.concurrent.*;
import java.util.function.*;

/** Pure-SDK OLED 3-tab programmatic launcher activity for aotx64 (W7-2c). */
public final class MainActivity extends Activity {

    private static final int REQ_PICK_EXE = 1001, REQ_PICK_DRIVER = 1002, REQ_PLAY_GAME = 1003;
    private static final int BG = 0xFF0D0F12, CARD = 0xFF161A20, BORDER = 0xFF2A313D, BTN_BG = 0xFF1F2630;
    private static final int ACCENT = 0xFF38BDF8, ACCENT_TINT = 0xFF132D3F, TEXT = 0xFFE6EDF3, MUTED = 0xFF8B949E;
    private static final int GREEN = 0xFF3FB950, RED = 0xFFF85149, DARK_DLG = android.R.style.Theme_DeviceDefault_Dialog_Alert;
    private static final String[] RES_L = { "Native", "540p", "720p", "900p", "1080p" }, ASP_L = { "Fit", "Fill", "16:9", "16:10", "4:3", "Native" };
    private static final String[] FPS_L = { "Off (0)", "30", "40", "45", "60", "90", "120" }, UP_L = { "Off", "SGSR 1", "SGSR 1 HQ", "NIS", "Integer" };
    private static final String[] TSO_L = { "Off", "LRCPC2", "Barrier" }, DRV_L = { "Auto", "System", "Turnip" }, BUF_L = { "1x", "2x", "4x" };
    private static final String[] IN_L = { "Explorer", "Xbox", "PC FPS", "PC RTS" }, HUD_L = { "Off", "Pill", "Strip", "Detailed", "Engineer" };
    private static final int[] FPS_V = { 0, 30, 40, 45, 60, 90, 120 }, BUF_V = { 1, 2, 4 };

    private final ExecutorService mIo = Executors.newSingleThreadExecutor();
    private final Map<String, Bitmap> mIconCache = new HashMap<>();
    private final Button[] mTabBtns = new Button[3];
    private final LinearLayout[] mTabs = new LinearLayout[3];
    private GameLibraryStore mStore;
    private boolean mBindingUi;
    private TextView mRuntimeInfoText, mPrefixStatusText, mCacheSizeText, mStatusLine, mHudAlphaVal;
    private LinearLayout mGamesList, mCacheList, mDriversList, mProfilesList;
    private Button mGrant;
    private Switch mSwAudioSafe, mSwHaptics;
    private Spinner mSpDriverPol, mSpAudioBuf, mSpHudMode;
    private SeekBar mSbHudAlpha;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        mStore = GameLibraryStore.forContext(this);
        play=PlaySettings.load(this,"");
        maybeForwardLaunchIntent(getIntent());
        buildPlay();
    }

    @Override
    protected void onNewIntent(Intent intent) {
        super.onNewIntent(intent);
        setIntent(intent);
        maybeForwardLaunchIntent(intent);
    }

    @Override
    protected void onResume() {
        super.onResume();
        if (!advanced) { scanPlay(); return; }
        if (mGamesList != null) {
            mGrant.setVisibility(Build.VERSION.SDK_INT >= 30 && !LauncherBridge.sharedGranted() ? View.VISIBLE : View.GONE);
            initializeRuntimeAsync();
        }
    }

    @Override
    protected void onDestroy() {
        super.onDestroy();
        mIo.shutdownNow();
    }

    private void maybeForwardLaunchIntent(Intent src) {
        if (src == null || src.hasExtra(LauncherBridge.EXTRA_EXE_PATH) || src.hasExtra(LauncherBridge.EXTRA_AOT_PATH)
                || src.hasExtra(LauncherBridge.EXTRA_DRIVER_PATH) || src.hasExtra(LauncherBridge.EXTRA_CWD)
                || src.hasExtra(LauncherBridge.EXTRA_ENV_KV) || src.hasExtra(LauncherBridge.EXTRA_ARGS)) return;
        String preset = src.getStringExtra(LauncherBridge.EXTRA_PRESET);
        GameLibraryStore.GameProfile installed = GameLibraryStore.installed(LauncherBridge.sharedGames(), preset);
        if (installed != null) {
            src.removeExtra(LauncherBridge.EXTRA_PRESET);
            launchGameProfile(installed,true,src);
            return;
        }
        if ("hello_x86".equals(preset) || "seh_x86".equals(preset) || "x87_probe".equals(preset)
                || "compat_probe_x86".equals(preset) || "compat_probe_x64".equals(preset)) {
            src.removeExtra(LauncherBridge.EXTRA_PRESET);
            // Fixed private APK asset only; never forward a caller-supplied path.
            File exe = new File(LauncherBridge.getPresetDir(this), preset + ".exe");
            startActivityForResult(new Intent(this, GameSurfaceActivity.class)
                    .putExtra(LauncherBridge.EXTRA_EXE_PATH, exe.getAbsolutePath())
                    .putExtra(LauncherBridge.EXTRA_AUTO_FINISH, true), REQ_PLAY_GAME);
            return;
        }
        boolean isExp = LauncherBridge.PRESET_WINE_EXPLORER.equals(preset);
        if (!isExp && !LauncherBridge.PRESET_DX11_WINDOW_PROBE.equals(preset)) return;
        src.removeExtra(LauncherBridge.EXTRA_PRESET);
        startActivity(new Intent(this, GameSurfaceActivity.class).putExtra(LauncherBridge.EXTRA_PRESET, preset)
                .putExtra(LauncherBridge.EXTRA_LAUNCH_MODE, isExp ? LauncherBridge.LAUNCH_MODE_EXPLORER : LauncherBridge.LAUNCH_MODE_GAME)
                .putExtra(LauncherBridge.EXTRA_GAME_NAME, isExp ? "Wine Explorer" : "DX11 Window Probe"));
    }

    private static final int MINT=0xff77ebbf, INK=0xff0c1015, SHEET=0xff151b22, SUB=0xff9caab9;
    private boolean advanced;
    private LinearLayout playGames;
    private Button playGo;
    private GameLibraryStore.GameProfile selected;
    private int scanId, cpuListGen;
    private volatile List<LauncherBridge.CpuEngineEntry> mCpuEngines =
            Collections.singletonList(new LauncherBridge.CpuEngineEntry(PlaySettings.DEFAULT_CPU_ENGINE, "aotx64 (Встроенный)"));
    private PlaySettings play;
    private Runnable dcacheRowRender;
    private LinearLayout.LayoutParams sized(int height,int top) {
        LinearLayout.LayoutParams lp=new LinearLayout.LayoutParams(-1,dp(height)); lp.topMargin=dp(top); return lp;
    }
    private LinearLayout right;
    private void buildPlay() {
        advanced=false;
        LinearLayout root=makeBox(LinearLayout.VERTICAL);
        root.setBackgroundColor(INK); root.setPadding(dp(24),dp(10),dp(24),dp(15));
        LinearLayout top=makeBox(LinearLayout.HORIZONTAL); top.setGravity(Gravity.CENTER_VERTICAL);
        root.addView(top,sized(36,0));
        TextView logo=makeText("◢  aotx64",MINT,19,true,false);
        top.addView(logo); top.addView(makeText("     /     Библиотека",TEXT,15,true,false),lpW(1,0,0));
        top.addView(makeButton("Расширенные   ›",SHEET,TEXT,v->{advanced=true;buildUi();initializeRuntimeAsync();}),new LinearLayout.LayoutParams(-2,dp(34)));
        LinearLayout body=makeBox(LinearLayout.HORIZONTAL);
        LinearLayout.LayoutParams span=new LinearLayout.LayoutParams(-1,0,1); span.topMargin=dp(12); root.addView(body,span);
        LinearLayout left=makeBox(LinearLayout.VERTICAL);
        body.addView(left,new LinearLayout.LayoutParams(0,-1,.91f));
        ScrollView games=new ScrollView(this); playGames=makeBox(LinearLayout.VERTICAL); games.addView(playGames);
        left.addView(games,new LinearLayout.LayoutParams(-1,0,1));
        playGo=makeButton("▶    Запустить",MINT,INK,v->{if (selected!=null) launchGameProfile(selected,true);});
        playGo.setTextSize(15); playGo.setTypeface(Typeface.DEFAULT_BOLD); playGo.setEnabled(false);
        left.addView(playGo,sized(47,9));
        ScrollView options=new ScrollView(this); options.setFillViewport(true);
        options.setBackground(makeStrokeRect(SHEET,BORDER,dp(1),dp(15)));
        LinearLayout.LayoutParams pane=new LinearLayout.LayoutParams(0,-1,1.12f); pane.leftMargin=dp(18); body.addView(options,pane);
        right=makeBox(LinearLayout.VERTICAL); options.addView(right);
        right.setPadding(dp(14),dp(7),dp(14),dp(8));
        setContentView(root);
        if (Build.VERSION.SDK_INT>=30) {
            WindowInsetsController c=getWindow().getInsetsController();
            if (c!=null) { c.hide(WindowInsets.Type.systemBars()); c.setSystemBarsBehavior(WindowInsetsController.BEHAVIOR_SHOW_TRANSIENT_BARS_BY_SWIPE); }
        }
    }
    private void profile() {
        right.removeAllViews();
        play=PlaySettings.load(this,selected.exePath);
        TextView header=makeText("Профиль   /   "+selected.name,MINT,13,true,false);
        header.setSingleLine(); header.setEllipsize(android.text.TextUtils.TruncateAt.END);
        right.addView(header,sized(28,0));
        option(right,PlaySettings.SIZE,"Разрешение");
        option(right,PlaySettings.SCALE,"Апскейлер");
        option(right,PlaySettings.JIT,"Режим JIT");
        dcacheExecRow(right);
        option(right,PlaySettings.FPS,"Лимит FPS");
        option(right,PlaySettings.HUD,"HUD");
        option(right,PlaySettings.INPUT,"Ввод");
        option(right,PlaySettings.GPU,"GPU · лимит");
        option(right,PlaySettings.SOUND,"Звук · AAudio");
        option(right,PlaySettings.PAD,"Геймпад");
        option(right,PlaySettings.LOOK,"Правый стик");
        level(right,PlaySettings.VOLUME,"Громкость",0,100);
        level(right,PlaySettings.DEAD,"Мёртвая зона",5,60);
        cpuEngineRow(right, selected);
        right.addView(makeButton("Окружение Wine и DLL   ›",BTN_BG,MINT,v->editOverrides()),sized(40,8));
        ScrollView options=(ScrollView)right.getParent();
        options.post(()->options.scrollTo(0,0));
    }
    private void editOverrides() {
        LinearLayout form=new LinearLayout(this);form.setOrientation(LinearLayout.VERTICAL);
        form.setPadding(dp(20),dp(10),dp(20),0);
        EditText env=new EditText(this), dll=new EditText(this);
        env.setHint("LANG=ru_RU.UTF-8\nGAME_MODE=1"); env.setText(play.env); env.setMinLines(2);
        dll.setHint("d3dx9_43=n,b;msvcp140=b"); dll.setText(play.dll);
        form.addView(env); form.addView(dll);
        AlertDialog dialog=new AlertDialog.Builder(this).setTitle(selected.name).setView(form)
            .setPositiveButton("Сохранить",null).setNegativeButton("Отмена",null).show();
        dialog.getButton(AlertDialog.BUTTON_POSITIVE).setOnClickListener(v->{
            String e=env.getText().toString().trim(),d=dll.getText().toString().trim();
            if(play.save(this,e,d)) dialog.dismiss();
            else if (!PlaySettings.valid(e,"")) env.setError("Проверьте LANG, LC_ALL, TZ, SDL_* или GAME_*; по строке на ключ");
            else dll.setError("Допустимы d3dx9_36/43, d3dcompiler_43/47, msvcp140, vcruntime140, xaudio2_7; режим b, n,b или b,n");
        });
    }
    private LinearLayout optionRow(LinearLayout right,String name) {
        LinearLayout row=makeBox(LinearLayout.HORIZONTAL); row.setGravity(Gravity.CENTER_VERTICAL);
        right.addView(row,sized(36,0));
        row.addView(makeText(name,TEXT,12,true,false),new LinearLayout.LayoutParams(dp(108),-2));
        return row;
    }
    private void option(LinearLayout right,int index,String name) {
        LinearLayout row=optionRow(right,name);
        String[] labels=PlaySettings.LABELS[index];
        Button[] group=new Button[labels.length];
        Runnable render=()->{
            for (int j=0;j<group.length;j++) {
                boolean on=play.values[index]==j;
                group[j].setSelected(on); group[j].setTextColor(on?MINT:SUB);
                group[j].setBackground(makeInteractiveBg(on?0xff173932:0xff212934,on?0xff358673:0,dp(8)));
            }
        };
        for (int i=0;i<labels.length;i++) {
            int v=i;
            Button b=makeButton(labels[i],INK,SUB,view->{
                play.set(this,index,v);
                render.run();
                if (index==PlaySettings.JIT && dcacheRowRender!=null) dcacheRowRender.run();
            });
            b.setPadding(0,0,0,0); b.setTextSize(11); b.setSingleLine(); b.setContentDescription(name+" · "+labels[i]);
            LinearLayout.LayoutParams lp=new LinearLayout.LayoutParams(0,dp(30),1); lp.leftMargin=dp(3);
            row.addView(b,lp); group[i]=b;
        }
        render.run();
    }
    private void dcacheExecRow(LinearLayout right) {
        LinearLayout row=optionRow(right,"Диск-кеш JIT");
        String[] labels={"Вкл","Выкл"};
        Button[] group=new Button[2];
        Runnable render=()->{
            boolean fast=play.isGameFast();
            boolean eff=play.effectiveDcacheExec();
            for (int j=0;j<2;j++) {
                boolean on=(j==0)?eff:!eff;
                group[j].setEnabled(fast);
                group[j].setSelected(on);
                group[j].setAlpha(fast?1f:0.45f);
                group[j].setTextColor(on&&fast?MINT:SUB);
                group[j].setBackground(makeInteractiveBg(on&&fast?0xff173932:0xff212934,on&&fast?0xff358673:0,dp(8)));
            }
        };
        for (int i=0;i<2;i++) {
            boolean want=(i==0);
            Button b=makeButton(labels[i],INK,SUB,view->{
                if (!play.isGameFast()) return;
                play.setDcacheExec(this,want);
                render.run();
            });
            b.setPadding(0,0,0,0); b.setTextSize(11); b.setSingleLine(); b.setContentDescription("Диск-кеш JIT · "+labels[i]);
            LinearLayout.LayoutParams lp=new LinearLayout.LayoutParams(0,dp(30),1); lp.leftMargin=dp(3);
            row.addView(b,lp); group[i]=b;
        }
        dcacheRowRender=render;
        render.run();
    }
    private void level(LinearLayout right,int index,String name,int min,int max) {
        LinearLayout row=optionRow(right,name);
        SeekBar bar=new SeekBar(this); bar.setMin(min); bar.setMax(max); bar.setProgress(play.values[index]);
        bar.setProgressTintList(ColorStateList.valueOf(MINT)); bar.setThumbTintList(ColorStateList.valueOf(MINT));
        row.addView(bar,new LinearLayout.LayoutParams(0,-1,1));
        TextView value=makeText(play.values[index]+"%",MINT,11,true,false); value.setGravity(Gravity.END);
        row.addView(value,new LinearLayout.LayoutParams(dp(35),-2));
        bar.setOnSeekBarChangeListener(new SeekBar.OnSeekBarChangeListener(){
            public void onProgressChanged(SeekBar s,int v,boolean user) { if (user) { play.set(MainActivity.this,index,v); value.setText(v+"%"); } }
            public void onStartTrackingTouch(SeekBar s) {}
            public void onStopTrackingTouch(SeekBar s) {}
        });
    }
    private void cpuEngineRow(LinearLayout right, GameLibraryStore.GameProfile game) {
        LinearLayout row = optionRow(right, "CPU-движок");
        Spinner sp = new Spinner(this);
        sp.setBackground(makeInteractiveBg(BTN_BG, BORDER, dp(6)));
        sp.setFocusable(true);
        row.addView(sp, new LinearLayout.LayoutParams(0, dp(30), 1));
        final int gen = ++cpuListGen;
        final List<LauncherBridge.CpuEngineEntry> current = new ArrayList<>();
        final boolean[] ready = { false };
        Runnable bind = () -> {
            String[] labels = new String[current.size()];
            String saved = play.effectiveCpuEngine();
            int sel = 0;
            for (int i = 0; i < current.size(); i++) {
                labels[i] = current.get(i).label;
                if (current.get(i).id.equals(saved)) sel = i;
            }
            ready[0] = false;
            sp.setAdapter(new ArrayAdapter<String>(this, android.R.layout.simple_spinner_item, labels) {
                @Override public View getView(int p, View c, ViewGroup g) { return styleItem(super.getView(p, c, g), false); }
                @Override public View getDropDownView(int p, View c, ViewGroup g) { return styleItem(super.getDropDownView(p, c, g), true); }
                private View styleItem(View v, boolean drop) {
                    if (v instanceof TextView) {
                        TextView t = (TextView) v;
                        t.setTextColor(drop ? TEXT : MINT);
                        t.setTextSize(TypedValue.COMPLEX_UNIT_SP, 11);
                        t.setSingleLine();
                        t.setEllipsize(android.text.TextUtils.TruncateAt.END);
                        if (drop) { t.setBackgroundColor(CARD); t.setPadding(dp(10), dp(8), dp(10), dp(8)); }
                    }
                    return v;
                }
            });
            sp.setSelection(sel);
            ready[0] = true;
        };
        sp.setOnItemSelectedListener(new AdapterView.OnItemSelectedListener() {
            @Override public void onItemSelected(AdapterView<?> p, View v, int pos, long id) {
                if (!ready[0] || pos < 0 || pos >= current.size()) return;
                play.setCpuEngine(MainActivity.this, current.get(pos).id);
            }
            @Override public void onNothingSelected(AdapterView<?> p) {}
        });
        current.addAll(mCpuEngines);
        bind.run();
        mIo.execute(() -> {
            List<LauncherBridge.CpuEngineEntry> verified = LauncherBridge.discoverCpuEngines(this);
            mCpuEngines = verified;
            ui(() -> {
                if (advanced || gen != cpuListGen || selected != game) return;
                current.clear();
                current.addAll(verified);
                bind.run();
            });
        });
    }
    private void scanPlay() {
        final int request=++scanId;
        mIo.execute(()->{
            mCpuEngines=LauncherBridge.discoverCpuEngines(this);
            File root=LauncherBridge.sharedGames();
            List<GameLibraryStore.GameProfile> list=new ArrayList<>();
            Set<String> folders=new HashSet<>();
            for (String id:new String[]{"tld","lushfoil"}) {
                GameLibraryStore.GameProfile game=GameLibraryStore.installed(root,id);
                if (game!=null) { list.add(game); folders.add(new File(root.toURI().relativize(new File(game.exePath).toURI()).getPath()).getPath().split("/")[0]); }
            }
            List<File> files=new ArrayList<>(); scanRoot(root,files,new HashSet<>());
            files.sort(Comparator.comparingInt((File f)->f.getPath().length()).thenComparing(File::getPath));
            for (File f:files) {
                String rel=root.toURI().relativize(f.toURI()).getPath();
                if (rel.toLowerCase(Locale.ROOT).matches(".*(redist|unins|setup|crash|installer|vc_redist|removesaves|prereq|reporter|benchmark).*")) continue;
                String folder=rel.split("/")[0];
                if (!folders.add(folder)) continue;
                list.add(GameLibraryStore.GameProfile.createDefault("local:"+folder,stripExt(folder),f.getPath(),true));
            }
            Map<String,String> badges=new HashMap<>();
            for (GameLibraryStore.GameProfile g:list) badges.put(g.exePath,PeMachine.badge(new File(g.exePath)));
            ui(()->{if (!advanced && request==scanId) showPlay(list,badges);});
        });
    }
    private void showPlay(List<GameLibraryStore.GameProfile> list,Map<String,String> badges) {
        playGames.removeAllViews(); selected=null; playGo.setEnabled(!list.isEmpty());
        if (list.isEmpty()) {
            playGames.addView(makeText("Нет доступных .exe в папке games",SUB,13,false,false));
            playGames.addView(makeButton("Открыть доступ к играм",SHEET,MINT,v->{
                try { startActivity(new Intent(android.provider.Settings.ACTION_MANAGE_APP_ALL_FILES_ACCESS_PERMISSION,Uri.parse("package:"+getPackageName()))); }
                catch(ActivityNotFoundException | SecurityException ex) { Toast.makeText(this,"Проверьте доступ к файлам",Toast.LENGTH_SHORT).show(); }
            })); return;
        }
        String current=PlaySettings.prefs(this).getString("game","");
        for (GameLibraryStore.GameProfile g:list) {
            LinearLayout tile=makeRow(SHEET,BORDER,10,7,12);
            ImageView icon=new ImageView(this);
            tile.addView(icon,new LinearLayout.LayoutParams(dp(52),dp(52)));
            bindGameIcon(icon,g,dp(52));
            LinearLayout title=makeBox(LinearLayout.VERTICAL);
            TextView game=makeText(g.name,TEXT,14,true,false); game.setMaxLines(2);
            title.addView(game);
            LinearLayout details=makeBox(LinearLayout.HORIZONTAL);
            details.setGravity(Gravity.CENTER_VERTICAL);
            String arch=badges.get(g.exePath);
            if (!arch.isEmpty()) {
                boolean x86=arch.startsWith("x86");
                TextView chip=makeText(arch,x86?0xffdcc6ff:MINT,10,true,false);
                chip.setBackground(makeStrokeRect(x86?0xff392d50:0xff153632,0,0,dp(5)));
                chip.setPadding(dp(6),dp(1),dp(6),dp(1));
                details.addView(chip);
            }
            String info=g.id.startsWith("local:")?new File(g.exePath).getName():
                "DX11 · "+("tld".equals(g.id)?"Unity":"Unreal Engine 5");
            TextView desc=makeText(info,SUB,11,false,false);
            desc.setSingleLine(); desc.setEllipsize(android.text.TextUtils.TruncateAt.END);
            details.addView(desc,lpW(1,dp(6),0)); title.addView(details);
            tile.addView(title,lpW(1,dp(11),dp(4)));
            tile.addView(makeText("○",SUB,18,true,false));
            tile.setFocusable(true); tile.setOnClickListener(v->{
                selected=g; profile(); PlaySettings.prefs(this).edit().putString("game",g.id).apply();
                for (int i=0;i<playGames.getChildCount();i++) {
                    LinearLayout t=(LinearLayout)playGames.getChildAt(i); boolean on=t==v;
                    t.setSelected(on); t.setBackground(makeInteractiveBg(on?0xff132a29:SHEET,on?MINT:BORDER,dp(12)));
                    TextView mark=(TextView)t.getChildAt(2); mark.setText(on?"◉":"○"); mark.setTextColor(on?MINT:SUB);
                }
            });
            playGames.addView(tile,sized(68,playGames.getChildCount()==0?0:8));
            if (g.id.equals(current)) selected=g;
        }
        playGames.getChildAt(Math.max(0,list.indexOf(selected))).performClick();
    }

    private void buildUi() {
        getWindow().getDecorView().setBackgroundColor(BG);
        LinearLayout root = makeBox(LinearLayout.VERTICAL), header = makeBox(LinearLayout.HORIZONTAL); root.setBackgroundColor(BG); header.setGravity(Gravity.CENTER_VERTICAL);
        root.setOnApplyWindowInsetsListener((v, ins) -> { int[] p = readInsets(ins); v.setPadding(p[0] + dp(12), p[1] + dp(8), p[2] + dp(12), p[3] + dp(8)); return ins; });
        root.addView(header, lpMW(0, dp(8))); header.addView(makeButton("‹  Игры",BTN_BG,MINT,v->{buildPlay();scanPlay();}));
        LinearLayout seg = makeRow(CARD, BORDER, 3, 3, 10); String[] titles = { "Библиотека", "Контейнеры и AOT/PGO", "Движок и ввод" };
        for (int i = 0; i < 3; i++) { final int idx = i; Button b = makeButton(titles[i], CARD, MUTED, v -> switchTab(idx)); b.setPadding(dp(12), dp(6), dp(12), dp(6)); mTabBtns[i] = b; seg.addView(b, lpWW(i > 0 ? dp(4) : 0)); }
        header.addView(seg); ScrollView scroll = new ScrollView(this); scroll.setFillViewport(true); FrameLayout body = new FrameLayout(this);
        scroll.addView(body, new ViewGroup.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT));
        mTabs[0] = buildLibraryTab(); mTabs[1] = buildContainersTab(); mTabs[2] = buildEngineTab();
        for (LinearLayout t : mTabs) body.addView(t, new FrameLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT));
        root.addView(scroll, new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, 0, 1f));
        mStatusLine = makeText("", MUTED, 11, false, true); root.addView(mStatusLine, lpMW(dp(6), 0));
        setContentView(root); root.requestApplyInsets(); bindGlobalSettingsUi(); switchTab(0);
    }
    @SuppressWarnings("deprecation")
    private int[] readInsets(WindowInsets ins) {
        if (Build.VERSION.SDK_INT >= 30) { Insets in = ins.getInsets(WindowInsets.Type.systemBars() | WindowInsets.Type.displayCutout()); return new int[]{ in.left, in.top, in.right, in.bottom }; }
        DisplayCutout c = ins.getDisplayCutout();
        return new int[]{ Math.max(ins.getSystemWindowInsetLeft(), c != null ? c.getSafeInsetLeft() : 0), Math.max(ins.getSystemWindowInsetTop(), c != null ? c.getSafeInsetTop() : 0), Math.max(ins.getSystemWindowInsetRight(), c != null ? c.getSafeInsetRight() : 0), Math.max(ins.getSystemWindowInsetBottom(), c != null ? c.getSafeInsetBottom() : 0) };
    }
    private void switchTab(int idx) {
        for (int i = 0; i < 3; i++) {
            boolean on = (i == idx); mTabs[i].setVisibility(on ? View.VISIBLE : View.GONE);
            mTabBtns[i].setBackground(makeInteractiveBg(on ? ACCENT_TINT : CARD, on ? ACCENT : 0, dp(7))); mTabBtns[i].setTextColor(on ? ACCENT : MUTED); mTabBtns[i].setTypeface(on ? Typeface.DEFAULT_BOLD : Typeface.DEFAULT);
        }
    }
    private LinearLayout buildLibraryTab() {
        LinearLayout tab = makeBox(LinearLayout.VERTICAL), bar = makeBox(LinearLayout.HORIZONTAL);
        Button addBtn = makeButton("+ Добавить .exe", ACCENT, BG, v -> showAddExeDialog()); addBtn.setTypeface(Typeface.DEFAULT_BOLD); bar.addView(addBtn, lpW(1f, 0, dp(6)));
        bar.addView(makeButton("Рабочий стол / Explorer", ACCENT_TINT, ACCENT, v -> launchUtility(LauncherBridge.LAUNCH_MODE_EXPLORER, "Wine Explorer", LauncherBridge.PRESET_WINE_EXPLORER)), lpW(1f, dp(6), 0));
        tab.addView(bar, lpMW(0, dp(10)));
        mGrant = makeButton("Запросить доступ к " + LauncherBridge.SHARED_GAMES, BTN_BG, TEXT, v -> {
            try {
                startActivity(new Intent(android.provider.Settings.ACTION_MANAGE_APP_ALL_FILES_ACCESS_PERMISSION,
                        Uri.parse("package:" + getPackageName())));
            } catch (ActivityNotFoundException | SecurityException e) {
                Toast.makeText(this, "Откройте настройки доступа ко всем файлам", Toast.LENGTH_LONG).show();
            }
        });
        tab.addView(mGrant, lpMW(0, dp(10)));
        mGamesList = makeBox(LinearLayout.VERTICAL); tab.addView(mGamesList, lpMW(0, 0)); return tab;
    }
    private LinearLayout buildContainersTab() {
        LinearLayout tab = makeBox(LinearLayout.VERTICAL), st = makeCard("Контейнер Wine и диск D:\\"), util = makeCard("Утилиты Wine"), urow = makeBox(LinearLayout.HORIZONTAL), cache = makeCard("Кеш AOT и PGO (cacheDir/aot_cache)"), crow = makeBox(LinearLayout.HORIZONTAL);
        mPrefixStatusText = makeText("WINEPREFIX: инициализация...", TEXT, 12, false, true); mRuntimeInfoText = makeText("Runtime: initializing...", MUTED, 11, false, true);
        st.addView(mPrefixStatusText, lpMW(0, dp(4))); st.addView(mRuntimeInfoText, lpMW(0, dp(6)));
        tab.addView(st, lpMW(0, dp(10)));
        urow.addView(makeButton("Wine Explorer", BTN_BG, TEXT, v -> launchUtility(LauncherBridge.LAUNCH_MODE_EXPLORER, "Wine Explorer", LauncherBridge.PRESET_WINE_EXPLORER)), lpW(1f, 0, dp(5)));
        urow.addView(makeButton("winecfg", BTN_BG, TEXT, v -> launchUtility(LauncherBridge.LAUNCH_MODE_WINECFG, "winecfg", null)), lpW(1f, dp(5), dp(5)));
        urow.addView(makeButton("taskmgr", BTN_BG, TEXT, v -> launchUtility(LauncherBridge.LAUNCH_MODE_TASKMGR, "taskmgr", null)), lpW(1f, dp(5), 0));
        util.addView(urow, lpMW(0, 0)); tab.addView(util, lpMW(0, dp(10)));
        mCacheSizeText = makeText("Размер: расчёт...", MUTED, 12, false, true); mCacheList = makeBox(LinearLayout.VERTICAL);
        crow.addView(makeButton("Оптимизировать (PGO)", ACCENT_TINT, ACCENT, v -> runPgoOptimizeAction()), lpW(1f, 0, dp(6)));
        crow.addView(makeButton("Очистить кеш", 0xFF3A181B, RED, v -> runCacheOpAsync(true)), lpW(1f, dp(6), 0));
        cache.addView(mCacheSizeText, lpMW(0, dp(6))); cache.addView(mCacheList, lpMW(0, dp(8))); cache.addView(crow, lpMW(0, 0)); tab.addView(cache, lpMW(0, 0)); return tab;
    }
    private LinearLayout buildEngineTab() {
        LinearLayout tab = makeBox(LinearLayout.VERTICAL), drv = makeCard("Драйверы Vulkan (filesDir/drivers/)"), aud = makeCard("AAudio, виброотклик и HUD по умолчанию"), prof = makeCard("Раскладки сенсорного ввода (filesDir/profiles/*.json)");
        mSpDriverPol = addSpinnerRow(drv, "Политика:", DRV_L, 0, pos -> updateGlobal(g -> g.driverPolicy = pos));
        drv.addView(makeButton("Импорт Turnip .so (SAF)", ACCENT_TINT, ACCENT, v -> openSafPicker(REQ_PICK_DRIVER)), lpMW(dp(6), dp(6)));
        mDriversList = makeBox(LinearLayout.VERTICAL); drv.addView(mDriversList, lpMW(0, 0)); tab.addView(drv, lpMW(0, dp(10)));
        mSwAudioSafe = addSwitch(aud, "Безопасный режим AAudio Safe (выкл = Low Latency)", false, ch -> updateGlobal(g -> g.audioSafe = ch));
        mSpAudioBuf = addSpinnerRow(aud, "Буфер:", BUF_L, 0, pos -> updateGlobal(g -> g.audioBufMult = BUF_V[pos]));
        mSwHaptics = addSwitch(aud, "Тактильный отклик (Haptics)", true, ch -> updateGlobal(g -> g.hapticsEnabled = ch));
        mSpHudMode = addSpinnerRow(aud, "HUD:", HUD_L, 1, pos -> updateGlobal(g -> g.defaultHudMode = pos));
        mHudAlphaVal = makeText("65%", ACCENT, 12, true, true);
        mSbHudAlpha = addSeekRow(aud, "Фон HUD:", 85, 65, mHudAlphaVal, p -> p + "%", p -> { if (!mBindingUi) updateGlobal(g -> g.defaultHudAlpha = p); });
        tab.addView(aud, lpMW(0, dp(10))); mProfilesList = makeBox(LinearLayout.VERTICAL); prof.addView(mProfilesList, lpMW(0, 0)); tab.addView(prof, lpMW(0, 0)); return tab;
    }

    private void bindGlobalSettingsUi() {
        mBindingUi = true; GameLibraryStore.GlobalSettings gs = mStore.getGlobalSettings();
        mSpDriverPol.setSelection(clamp(gs.driverPolicy, 0, 2));
        mSwAudioSafe.setChecked(gs.audioSafe); mSpAudioBuf.setSelection(idxOf(BUF_V, gs.audioBufMult, 0));
        mSwHaptics.setChecked(gs.hapticsEnabled); mSpHudMode.setSelection(clamp(gs.defaultHudMode, 0, 4));
        mSbHudAlpha.setProgress(clamp(gs.defaultHudAlpha, 0, 85)); mHudAlphaVal.setText(gs.defaultHudAlpha + "%"); mBindingUi = false;
    }
    private void updateGlobal(Consumer<GameLibraryStore.GlobalSettings> m) { GameLibraryStore.GlobalSettings g = mStore.getGlobalSettings(); m.accept(g); mStore.saveGlobalSettings(g); }
    private void ui(Runnable r) { runOnUiThread(() -> { if (!isFinishing() && !isDestroyed()) r.run(); }); }

    private void initializeRuntimeAsync() {
        mIo.execute(() -> {
            int initRc = LauncherBridge.ensureEnvInitialized(this);
            String rtJson, cacheJson = "[]", cacheDir = getCacheDir().getAbsolutePath(); long cacheBytes = -1L;
            try { rtJson = LauncherBridge.nativeGetRuntimeInfoJson(); cacheBytes = LauncherBridge.nativeGetCacheSizeBytes(cacheDir); cacheJson = LauncherBridge.nativeListAotCacheJson(cacheDir); }
            catch (Throwable t) { Log.e(LauncherBridge.LOG_TAG, "Runtime query failed", t); rtJson = "{\"error\":\"" + t.getMessage() + "\"}"; }
            String rtLine = formatRuntimeInfo(rtJson, initRc), fj = cacheJson; long fb = cacheBytes;
            ui(() -> { mRuntimeInfoText.setText(rtLine); refreshContainerStatus(); updateCacheUi(fb, fj); refreshLibraryList(); refreshDriversList(); refreshTouchProfilesList(); });
        });
    }

    private void refreshContainerStatus() {
        File p = new File(getFilesDir(), "prefix"), d = LauncherBridge.getEffectiveGamesDir(this);
        mPrefixStatusText.setText("WINEPREFIX: " + p.getAbsolutePath() + " (" + (new File(p, "dosdevices").isDirectory() ? "готов" : "подготовка") + ")\nДиск D:\\ -> " + d.getAbsolutePath());
    }

    private String formatRuntimeInfo(String rawJson, int initRc) {
        if (rawJson == null || rawJson.trim().isEmpty()) return "Runtime: init_rc=" + initRc;
        try {
            JSONObject o = new JSONObject(rawJson);
            StringBuilder sb = new StringBuilder("Runtime: abi=").append(o.optString("abi", "arm64-v8a"));
            if (o.has("hwcap")) sb.append(" hwcap=").append(o.opt("hwcap"));
            if (o.has("page_size")) sb.append(" page=").append(o.optInt("page_size"));
            if (o.has("adpf_supported")) sb.append(" adpf=").append(o.optBoolean("adpf_supported"));
            if (o.has("selinux_ctx")) sb.append(" ctx=").append(o.optString("selinux_ctx"));
            if (initRc != 0) sb.append(" init_rc=").append(initRc);
            return sb.toString();
        } catch (Exception ignored) { return "Runtime: " + rawJson; }
    }

    private void runCacheOpAsync(boolean clear) {
        String cacheDir = getCacheDir().getAbsolutePath(); if (clear) mStatusLine.setText("Очистка кеша AOT...");
        mIo.execute(() -> {
            int rc = 0; long bytes = -1L; String json = "[]";
            try { if (clear) rc = LauncherBridge.nativeClearAotCache(cacheDir); bytes = LauncherBridge.nativeGetCacheSizeBytes(cacheDir); json = LauncherBridge.nativeListAotCacheJson(cacheDir); }
            catch (Throwable t) { rc = -1; Log.w(LauncherBridge.LOG_TAG, "Cache op failed", t); }
            int frc = rc; long fb = bytes; String fj = json;
            ui(() -> { updateCacheUi(fb, fj); if (clear) { String m = frc == 0 ? ("Кеш очищен (" + LauncherBridge.formatBytes(fb) + ")") : ("Ошибка очистки (rc=" + frc + ")"); mStatusLine.setText(m); Toast.makeText(this, m, Toast.LENGTH_SHORT).show(); } });
        });
    }

    private void updateCacheUi(long bytes, String listJson) {
        mCacheSizeText.setText(bytes < 0L ? "Размер: недоступно" : String.format(Locale.US, "Размер: %s (%d B)", LauncherBridge.formatBytes(bytes), bytes));
        mCacheList.removeAllViews();
        try {
            JSONArray arr = new JSONArray((listJson == null || listJson.trim().isEmpty()) ? "[]" : listJson);
            if (arr.length() == 0) { mCacheList.addView(makeText("Кеш пуст (нет .aot / .pgo файлов).", MUTED, 11, false, false)); return; }
            for (int i = 0; i < arr.length(); i++) {
                JSONObject o = arr.optJSONObject(i); if (o == null) continue;
                LinearLayout row = makeRow(BG, BORDER, 8, 5, 6); String st = o.optString("status", "unknown");
                row.addView(makeText(o.optString("name", "?") + " [" + o.optString("kind", "aot").toUpperCase(Locale.US) + "]  " + LauncherBridge.formatBytes(o.optLong("size_bytes", 0L)), TEXT, 11, false, true), lpW(1f, 0, dp(6)));
                int sc = "compatible".equals(st) ? GREEN : ("stale".equals(st) ? RED : MUTED);
                TextView badge = makeText("compatible".equals(st) ? "совместим" : ("stale".equals(st) ? "устарел" : "н/д"), sc, 10, true, false);
                badge.setPadding(dp(6), dp(2), dp(6), dp(2)); badge.setBackground(makeStrokeRect(CARD, sc, dp(1), dp(5)));
                row.addView(badge); mCacheList.addView(row, lpMW(dp(3), 0));
            }
        } catch (Exception e) { mCacheList.addView(makeText("Ошибка чтения кеша: " + e.getMessage(), RED, 11, false, true)); }
    }

    private void runPgoOptimizeAction() {
        File[] pgos = new File(getCacheDir(), "aot_cache").listFiles((d, n) -> n != null && n.toLowerCase(Locale.US).endsWith(".pgo"));
        int cnt = pgos != null ? pgos.length : 0; boolean pOk = LauncherBridge.getPresetPgoAotFile(this).isFile();
        String msg = "Встроенный PGO AOT (dx11_window_probe.pgo.aot): " + (pOk ? "готов" : "нет") + "\nФайлов профиля .pgo в кеше: " + cnt
                + "\n\nОфлайн-компилятор AOT (recomp-cli --pgo-profile) выполняется на хосте; на устройстве AOT не пересобирается. Флаг PGO в профиле включает готовый .pgo.aot и сбор профиля.";
        mStatusLine.setText("PGO: preset=" + (pOk ? "ready" : "missing") + ", .pgo=" + cnt);
        new AlertDialog.Builder(this, DARK_DLG).setTitle("Оптимизация AOT / PGO").setMessage(msg).setPositiveButton("OK", null).show();
    }

    @SuppressWarnings("deprecation") private void openSafPicker(int req) { startActivityForResult(new Intent(Intent.ACTION_OPEN_DOCUMENT).addCategory(Intent.CATEGORY_OPENABLE).setType("*/*"), req); }
    @SuppressWarnings("deprecation") private void startGameForResult(Intent i) { startActivityForResult(i, REQ_PLAY_GAME); }

    @Override
    protected void onActivityResult(int req, int res, Intent data) {
        super.onActivityResult(req, res, data);
        if ((req == REQ_PICK_EXE || req == REQ_PICK_DRIVER) && res == RESULT_OK && data != null && data.getData() != null) {
            boolean exe = (req == REQ_PICK_EXE); importSafFileAsync(data.getData(), exe ? "games" : "drivers", exe ? "game.exe" : "turnip.so", exe ? ".exe" : ".so", exe);
        } else if (req == REQ_PLAY_GAME && data != null) {
            int ec = data.getIntExtra(LauncherBridge.RESULT_EXIT_CODE, 0);
            if (ec != 0)
                showCrashDialog(data.getStringExtra(LauncherBridge.RESULT_GAME_NAME), ec, data.getStringExtra(LauncherBridge.RESULT_LOG_TAIL), data.getStringExtra(LauncherBridge.EXTRA_EXE_PATH));
        }
    }

    private void importSafFileAsync(Uri uri, String subDir, String fallback, String reqExt, boolean addGame) {
        mStatusLine.setText("Импорт " + reqExt + "...");
        mIo.execute(() -> {
            String safeName = LauncherBridge.sanitizeFilename(queryDisplayName(uri), fallback, reqExt);
            File tmp = null; long copied = 0; String err = null, path = null;
            try {
                if (!"content".equals(uri.getScheme()) || safeName.length() > 255) throw new IOException("Invalid document");
                File dir = LauncherBridge.privateDir(this, subDir); tmp = File.createTempFile(".import-", ".tmp", dir);
                long expected = -1;
                try (Cursor c = getContentResolver().query(uri, new String[]{OpenableColumns.SIZE}, null, null, null)) {
                    if (c != null && c.moveToFirst() && !c.isNull(0)) expected = c.getLong(0);
                }
                try (InputStream in = getContentResolver().openInputStream(uri); FileOutputStream out = new FileOutputStream(tmp)) {
                    if (in == null) throw new IOException("Cannot open URI stream");
                    byte[] buf = new byte[65536]; int n;
                    while ((n = in.read(buf)) != -1) { if (n == 0 || Thread.currentThread().isInterrupted()) throw new InterruptedIOException(); out.write(buf, 0, n); copied += n; }
                    out.getFD().sync();
                }
                if (copied <= 0 || (expected >= 0 && copied != expected)) throw new IOException("Empty or incomplete file");
                int rc = ".exe".equals(reqExt) ? LauncherBridge.nativeFinishImport(dir.getPath(), tmp.getName(), safeName, copied)
                        : LauncherBridge.nativeFinishImportAny(dir.getPath(), tmp.getName(), safeName, copied, reqExt);
                if (rc != 0) throw new IOException("Import commit failed (rc=" + rc + ")");
                path = new File(dir, safeName).getAbsolutePath();
            } catch (Exception e) { err = e.toString(); Log.e(LauncherBridge.LOG_TAG, "SAF import failed", e); }
            finally { if (tmp != null && tmp.exists() && !tmp.delete()) Log.w(LauncherBridge.LOG_TAG, "Temporary file cleanup failed"); }
            String fe = err, fp = path; long fc = copied;
            ui(() -> {
                if (fe != null) { mStatusLine.setText("Ошибка импорта: " + fe); Toast.makeText(this, "Ошибка импорта: " + fe, Toast.LENGTH_SHORT).show(); }
                else {
                    if (addGame) { mStore.addGame(stripExt(safeName), fp); refreshLibraryList(); } else { updateGlobal(g -> g.driverPath = fp); refreshDriversList(); }
                    mStatusLine.setText(String.format(Locale.US, "Импортирован %s (%s)", safeName, LauncherBridge.formatBytes(fc)));
                }
            });
        });
    }

    private String queryDisplayName(Uri uri) {
        try (Cursor c = getContentResolver().query(
                uri, new String[]{OpenableColumns.DISPLAY_NAME}, null, null, null)) {
            if (c != null && c.moveToFirst()) {
                int idx = c.getColumnIndex(OpenableColumns.DISPLAY_NAME);
                if (idx >= 0 && c.getString(idx) != null && !c.getString(idx).trim().isEmpty()) {
                    return c.getString(idx);
                }
            }
        } catch (Exception ignored) {}
        String last = uri.getLastPathSegment();
        return (last != null && !last.isEmpty()) ? last : "game.exe";
    }

    private void showAddExeDialog() {
        new AlertDialog.Builder(this, DARK_DLG).setTitle("Добавить игру (.exe)").setItems(new String[]{ "Импорт .exe через SAF (в filesDir/games/)", "Выбрать существующий .exe из D:\\" }, (d, w) -> { if (w == 0) openSafPicker(REQ_PICK_EXE); else showScanDriveDDialog(); }).show();
    }
    private void showScanDriveDDialog() {
        File eff = LauncherBridge.getEffectiveGamesDir(this), priv = LauncherBridge.getGamesDir(this);
        List<File> found = new ArrayList<>(); Set<String> seen = new HashSet<>();
        scanRoot(eff, found, seen); scanRoot(LauncherBridge.getExternalGamesDir(this), found, seen); if (!eff.equals(priv)) scanRoot(priv, found, seen);
        if (found.isEmpty()) { Toast.makeText(this, "В папке игр D:\\ не найдено .exe файлов", Toast.LENGTH_SHORT).show(); return; }
        found.sort((a, b) -> a.getName().compareToIgnoreCase(b.getName())); String[] labels = new String[found.size()];
        for (int i = 0; i < found.size(); i++) labels[i] = found.get(i).getName() + " (" + LauncherBridge.formatBytes(found.get(i).length()) + ")";
        new AlertDialog.Builder(this, DARK_DLG).setTitle("Выбрать .exe из D:\\").setItems(labels, (d, w) -> { File f = found.get(w); mStore.addGame(stripExt(f.getName()), f.getAbsolutePath()); refreshLibraryList(); mStatusLine.setText("Добавлена игра: " + f.getName()); }).show();
    }
    private void scanRoot(File root, List<File> out, Set<String> seen) {
        if (root == null || !root.isDirectory()) return;
        try { String rp = root.getCanonicalPath(); if (!root.getPath().equals(rp)) return; scanExes(new File(rp), rp.endsWith(File.separator) ? rp : (rp + File.separator), 0, out, seen); } catch (IOException ignored) {}
    }
    private void scanExes(File dir, String rootPrefix, int depth, List<File> out, Set<String> seen) {
        if (dir == null || !dir.isDirectory() || depth > 4 || out.size() >= 128) return;
        File[] list = dir.listFiles(); if (list == null) return;
        for (File f : list) {
            if (out.size() >= 128) return;
            try {
                String cp = f.getCanonicalPath();
                if (!cp.equals(f.getPath()) || !cp.startsWith(rootPrefix) || cp.contains("..")) continue;
                if (f.isDirectory()) scanExes(new File(cp), rootPrefix, depth + 1, out, seen);
                else if (f.isFile() && f.getName().toLowerCase(Locale.US).endsWith(".exe") && seen.add(cp)) out.add(new File(cp));
            } catch (IOException ignored) {}
        }
    }

    private void refreshLibraryList() {
        mGamesList.removeAllViews(); int iconPx = dp(44);
        for (GameLibraryStore.GameProfile p : mStore.visibleGames(LauncherBridge.sharedGames())) {
            LinearLayout card = makeRow(CARD, BORDER, 10, 9, 10), info = makeBox(LinearLayout.VERTICAL);
            card.setBackground(makeInteractiveBg(CARD, BORDER, dp(10))); card.setFocusable(true); card.setOnClickListener(v -> launchGameProfile(p));
            ImageView iv = new ImageView(this); LinearLayout.LayoutParams ilp = new LinearLayout.LayoutParams(iconPx, iconPx); ilp.rightMargin = dp(10);
            card.addView(iv, ilp); bindGameIcon(iv, p, iconPx);
            info.addView(makeText(p.name, TEXT, 14, true, false)); info.addView(makeText(p.formatBadges(), ACCENT, 11, false, true), lpMW(dp(2), 0));
            info.addView(makeText((p.exePath.isEmpty() ? "dx11_window_probe.exe" : new File(p.exePath).getName()) + (p.builtIn ? " · встроенный" : ""), MUTED, 10, false, false), lpMW(dp(1), 0));
            card.addView(info, lpW(1f, 0, 0));
            Button playBtn = makeButton("Играть", ACCENT, BG, v -> launchGameProfile(p)); playBtn.setTypeface(Typeface.DEFAULT_BOLD);
            card.addView(playBtn, lpWW(dp(8)));
            if (!p.builtIn || LauncherBridge.PRESET_DX11_WINDOW_PROBE.equals(p.id)) card.addView(makeButton("Профиль", BTN_BG, TEXT, v -> showProfileEditorDialog(p)), lpWW(dp(6)));
            mGamesList.addView(card, lpMW(0, dp(8)));
        }
    }

    private void bindGameIcon(ImageView iv, GameLibraryStore.GameProfile p, int sizePx) {
        File pe = (p.exePath == null || p.exePath.isEmpty()) ? LauncherBridge.getPresetExeFile(this) : new File(p.exePath);
        String key = pe.getPath() + "|" + p.name; iv.setTag(key); Bitmap cached = mIconCache.get(key);
        if (cached != null) { iv.setImageBitmap(cached); return; }
        mIo.execute(() -> { Bitmap bmp = PeIconExtractor.loadGameIcon(pe, p.name, sizePx); ui(() -> { mIconCache.put(key, bmp); if (key.equals(iv.getTag())) iv.setImageBitmap(bmp); }); });
    }

    private void launchGameProfile(GameLibraryStore.GameProfile p) { launchGameProfile(p,false,null); }
    private void launchGameProfile(GameLibraryStore.GameProfile p,boolean quick) { launchGameProfile(p,quick,null); }
    private void launchGameProfile(GameLibraryStore.GameProfile p,boolean quick,Intent launchOverrides) {
        PlaySettings active = PlaySettings.load(this, p.exePath);
        if (launchOverrides != null) {
            Integer ovSize = launchOverrides.hasExtra(LauncherBridge.EXTRA_SIZE_PRESET)
                    ? LauncherBridge.getIntExtra(launchOverrides, LauncherBridge.EXTRA_SIZE_PRESET, active.values[PlaySettings.SIZE]) : null;
            Integer ovScale = launchOverrides.hasExtra(LauncherBridge.EXTRA_SCALE_MODE)
                    ? LauncherBridge.getIntExtra(launchOverrides, LauncherBridge.EXTRA_SCALE_MODE, active.values[PlaySettings.SCALE]) : null;
            Integer ovJit = null;
            if (launchOverrides.hasExtra(LauncherBridge.EXTRA_JIT_MODE)) {
                ovJit = LauncherBridge.getIntExtra(launchOverrides, LauncherBridge.EXTRA_JIT_MODE, active.values[PlaySettings.JIT]);
            } else if (launchOverrides.hasExtra(LauncherBridge.EXTRA_ENABLE_FAST_FP)) {
                ovJit = LauncherBridge.getBoolExtra(launchOverrides, LauncherBridge.EXTRA_ENABLE_FAST_FP, active.isGameFast()) ? 0 : 1;
            }
            Boolean ovDcache = launchOverrides.hasExtra(LauncherBridge.EXTRA_DCACHE_EXEC)
                    ? LauncherBridge.getBoolExtra(launchOverrides, LauncherBridge.EXTRA_DCACHE_EXEC, active.dcacheExec) : null;
            String ovEngine = launchOverrides.hasExtra(LauncherBridge.EXTRA_CPU_ENGINE)
                    ? launchOverrides.getStringExtra(LauncherBridge.EXTRA_CPU_ENGINE) : null;
            Integer ovHud = launchOverrides.hasExtra(LauncherBridge.EXTRA_HUD_MODE)
                    ? LauncherBridge.getIntExtra(launchOverrides, LauncherBridge.EXTRA_HUD_MODE, active.hud()) : null;
            active.applyLaunchOverrides(ovSize, ovScale, ovJit, ovDcache, ovEngine, ovHud);
        }
        if (quick) { play = active; active.apply(p); }
        String requestedEngine = active.effectiveCpuEngine();
        if (!PlaySettings.DEFAULT_CPU_ENGINE.equals(requestedEngine)) {
            mCpuEngines = LauncherBridge.discoverCpuEngines(this);
        }
        String chosenEngine = PlaySettings.DEFAULT_CPU_ENGINE;
        for (LauncherBridge.CpuEngineEntry entry : mCpuEngines) {
            if (entry.id.equals(requestedEngine)) { chosenEngine = entry.id; break; }
        }
        boolean effectiveDcache = p.fastFp && active.effectiveDcacheExec();
        try { LauncherBridge.nativeSetCpuEngine(chosenEngine); }
        catch (UnsatisfiedLinkError ignored) {}
        try { LauncherBridge.nativeSetDcacheExec(effectiveDcache); }
        catch (UnsatisfiedLinkError ignored) {}
        boolean isPreset = LauncherBridge.PRESET_DX11_WINDOW_PROBE.equals(p.id);
        if (!isPreset && (p.exePath.isEmpty() || !new File(p.exePath).isFile())) { Toast.makeText(this, "Файл .exe не найден: " + p.exePath, Toast.LENGTH_SHORT).show(); return; }
        GameLibraryStore.GlobalSettings gs = mStore.getGlobalSettings();
        startGameForResult(makeBaseLaunchIntent(LauncherBridge.LAUNCH_MODE_GAME, p.name, p.driverPolicy, !p.driverPath.isEmpty() ? p.driverPath : gs.driverPath, p.audioSafe, p.audioBufMult, p.hudMode, gs)
                .putExtra("aotx.play",quick).putExtra(LauncherBridge.EXTRA_GAME_ID, p.id).putExtra(isPreset ? LauncherBridge.EXTRA_PRESET : LauncherBridge.EXTRA_EXE_PATH, isPreset ? LauncherBridge.PRESET_DX11_WINDOW_PROBE : p.exePath)
                .putExtra(LauncherBridge.EXTRA_CWD, p.cwd).putExtra(LauncherBridge.EXTRA_ARGS, p.args).putExtra(LauncherBridge.EXTRA_ENV_KV, p.envKv).putExtra(LauncherBridge.EXTRA_RENDER_PRESET, p.renderPreset)
                .putExtra(LauncherBridge.EXTRA_RENDER_720P, p.renderPreset == LauncherBridge.RENDER_720P).putExtra(LauncherBridge.EXTRA_ASPECT_MODE, p.aspectMode).putExtra(LauncherBridge.EXTRA_FPS_LIMIT, p.fpsLimit)
                .putExtra(LauncherBridge.EXTRA_UPSCALE_MODE, p.upscaleMode).putExtra(LauncherBridge.EXTRA_SHARPNESS, p.sharpness).putExtra(LauncherBridge.EXTRA_TSO_MODE, p.tsoMode)
                .putExtra(LauncherBridge.EXTRA_ENABLE_LRCPC2, p.tsoMode == LauncherBridge.TSO_LRCPC2).putExtra(LauncherBridge.EXTRA_ENABLE_FAST_FP, p.fastFp).putExtra(LauncherBridge.EXTRA_PDATA_OPT, p.pdataStackOpt)
                .putExtra(LauncherBridge.EXTRA_DCACHE_EXEC, effectiveDcache).putExtra(LauncherBridge.EXTRA_CPU_ENGINE, chosenEngine)
                .putExtra(LauncherBridge.EXTRA_ENABLE_PGO, p.enablePgo).putExtra(LauncherBridge.EXTRA_ENABLE_PIN_TOPOLOGY, p.pinAdpf).putExtra(LauncherBridge.EXTRA_ENABLE_ADPF, p.pinAdpf)
                .putExtra(LauncherBridge.EXTRA_INPUT_PRESET, p.inputPreset).putExtra(LauncherBridge.EXTRA_PROFILE_NAME, p.touchProfile).putExtra(LauncherBridge.EXTRA_STICK_FLOATING, p.stickFloating)
                .putExtra(LauncherBridge.EXTRA_SENS_X, p.sensX).putExtra(LauncherBridge.EXTRA_SENS_Y, p.sensY).putExtra(LauncherBridge.EXTRA_DEADZONE, p.deadzone));
    }
    private void launchUtility(int launchMode, String title, String preset) {
        GameLibraryStore.GlobalSettings gs = mStore.getGlobalSettings();
        Intent i = makeBaseLaunchIntent(launchMode, title, gs.driverPolicy, gs.driverPath, gs.audioSafe, gs.audioBufMult, gs.defaultHudMode, gs).putExtra(LauncherBridge.EXTRA_INPUT_PRESET, LauncherBridge.INPUT_PRESET_EXPLORER).putExtra(LauncherBridge.EXTRA_ASPECT_MODE, LauncherBridge.ASPECT_FIT).putExtra(LauncherBridge.EXTRA_ENABLE_PIN_TOPOLOGY, true).putExtra(LauncherBridge.EXTRA_ENABLE_ADPF, true);
        if (preset != null) i.putExtra(LauncherBridge.EXTRA_PRESET, preset);
        startGameForResult(i);
    }
    private Intent makeBaseLaunchIntent(int mode, String name, int drvPol, String drvReq, boolean audSafe, int audBuf, int hud, GameLibraryStore.GlobalSettings gs) {
        Intent i = new Intent(this, GameSurfaceActivity.class).putExtra(LauncherBridge.EXTRA_LAUNCH_MODE, mode).putExtra(LauncherBridge.EXTRA_GAME_NAME, name).putExtra(LauncherBridge.EXTRA_DRIVER_POLICY, drvPol).putExtra(LauncherBridge.EXTRA_AUDIO_SAFE, audSafe).putExtra(LauncherBridge.EXTRA_AUDIO_BUF_MULT, audBuf).putExtra(LauncherBridge.EXTRA_HUD_MODE, hud).putExtra(LauncherBridge.EXTRA_SHOW_HUD, hud != LauncherBridge.HUD_OFF).putExtra(LauncherBridge.EXTRA_HUD_ALPHA, gs.defaultHudAlpha).putExtra(LauncherBridge.EXTRA_HAPTICS, gs.hapticsEnabled);
        if (drvPol != LauncherBridge.DRIVER_SYSTEM) { String drv = LauncherBridge.findValidatedTurnipDriver(this, drvReq); if (!drv.isEmpty()) i.putExtra(LauncherBridge.EXTRA_DRIVER_PATH, drv); }
        return i;
    }
    private void showCrashDialog(String gameName, int exitCode, String logTail, String exe) {
        String title = (gameName == null || gameName.isEmpty()) ? "Сессия Wine" : gameName, log = (logTail == null || logTail.trim().isEmpty()) ? "(лог stderr пуст)" : logTail, full = "aotx64 crash (" + title + ", exit=" + exitCode + ")\n" + log;
        LinearLayout box = makeBox(LinearLayout.VERTICAL); box.setBackgroundColor(BG); box.setPadding(dp(14), dp(10), dp(14), dp(10)); box.addView(makeText("Код выхода: " + exitCode, RED, 13, true, true), lpMW(0, dp(6)));
        ScrollView sv = new ScrollView(this); sv.setBackground(makeStrokeRect(CARD, BORDER, dp(1), dp(6))); TextView tv = makeText(log, TEXT, 10, false, true); tv.setPadding(dp(8), dp(8), dp(8), dp(8)); sv.addView(tv);
        box.addView(sv, new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, dp(190)));
        AlertDialog.Builder dialog=new AlertDialog.Builder(this,DARK_DLG).setTitle("Радар совместимости: "+title).setView(box);
        int key=CompatRadar.suggestion(logTail,exitCode);
        if (key>=0 && exe!=null && !exe.isEmpty()) {
            PlaySettings retry=PlaySettings.load(this,exe);
            if (retry.values[key]==0) dialog.setNegativeButton(key==PlaySettings.JIT?"Попробовать Strict":"Профиль RX 580",(d,w)->{
                retry.set(this,key,1);
                if (!advanced && selected!=null && exe.equals(selected.exePath)) profile();
                Toast.makeText(this,"Применится при следующем запуске",Toast.LENGTH_SHORT).show();
            });
        }
        dialog.setPositiveButton("Закрыть", null).setNeutralButton("Копировать лог", (d, w) -> { ClipboardManager cm = (ClipboardManager) getSystemService(CLIPBOARD_SERVICE); if (cm != null) cm.setPrimaryClip(ClipData.newPlainText("aotx64_log", full)); Toast.makeText(this, "Лог скопирован", Toast.LENGTH_SHORT).show(); }).show();
    }
    private void showProfileEditorDialog(GameLibraryStore.GameProfile orig) {
        ScrollView sv = new ScrollView(this); sv.setBackgroundColor(BG); LinearLayout f = makeBox(LinearLayout.VERTICAL); f.setPadding(dp(14), dp(10), dp(14), dp(10)); sv.addView(f);
        EditText etName = addField(f, "Название", orig.name, "Название игры", false, true), etExe = addField(f, "Путь .exe", orig.exePath, "/.../game.exe", false, !orig.builtIn), etCwd = addField(f, "Рабочая папка (cwd)", orig.cwd, "Авто из папки .exe", false, true), etArgs = addField(f, "Аргументы запуска", orig.args, "-windowed ...", false, true), etEnv = addField(f, "Переменные KEY=VAL", orig.envKv, "DXVK_ASYNC=1", true, true);
        Spinner spRes = addSpinnerRow(f, "Разрешение:", RES_L, orig.renderPreset, null), spAsp = addSpinnerRow(f, "Соотношение:", ASP_L, orig.aspectMode, null), spFps = addSpinnerRow(f, "Лимит FPS:", FPS_L, idxOf(FPS_V, orig.fpsLimit, 0), null), spUp = addSpinnerRow(f, "Апскейлер:", UP_L, orig.upscaleMode, null);
        SeekBar sbSharp = addSeekRow(f, "Резкость:", 100, clamp(Math.round(orig.sharpness * 100f), 0, 100), null, p -> p + "%", null);
        Spinner spTso = addSpinnerRow(f, "TSO режим:", TSO_L, orig.tsoMode, null);
        Switch swFastFp = addSwitch(f, "Fast-FP", orig.fastFp, null), swPdata = addSwitch(f, ".pdata stack-opt", orig.pdataStackOpt, null), swPgo = addSwitch(f, "PGO (профильная оптимизация)", orig.enablePgo, null), swPin = addSwitch(f, "CPU Pin + ADPF", orig.pinAdpf, null);
        Spinner spDrvPol = addSpinnerRow(f, "Vulkan:", DRV_L, orig.driverPolicy, null);
        List<File> drvFiles = listSorted(LauncherBridge.getDriversDir(this), ".so"), profFiles = listSorted(LauncherBridge.getProfilesDir(this), ".json");
        String[] drvItems = fileLabels(drvFiles, "Авто (глобальный)", false), profItems = fileLabels(profFiles, "Встроенная", true);
        int drvIdx = 0, profIdx = 0;
        for (int i = 0; i < drvFiles.size(); i++) if (drvFiles.get(i).getAbsolutePath().equals(orig.driverPath)) drvIdx = i + 1;
        for (int i = 0; i < profFiles.size(); i++) if (profItems[i + 1].equals(orig.touchProfile) || profFiles.get(i).getName().equals(orig.touchProfile)) profIdx = i + 1;
        Spinner spDrvFile = addSpinnerRow(f, "Драйвер .so:", drvItems, drvIdx, null); Switch swAudioSafe = addSwitch(f, "AAudio Safe (выкл = Low Latency)", orig.audioSafe, null);
        Spinner spBuf = addSpinnerRow(f, "Буфер аудио:", BUF_L, idxOf(BUF_V, orig.audioBufMult, 0), null), spIn = addSpinnerRow(f, "Ввод:", IN_L, orig.inputPreset, null), spProf = addSpinnerRow(f, "JSON раскл.:", profItems, profIdx, null);
        Switch swFloat = addSwitch(f, "Плавающий стик (выкл = Fixed)", orig.stickFloating, null);
        SeekBar sbSx = addSeekRow(f, "Sens X:", 280, clamp(Math.round(orig.sensX * 100f) - 20, 0, 280), null, p -> String.format(Locale.US, "%.2fx", (p + 20) / 100f), null);
        SeekBar sbSy = addSeekRow(f, "Sens Y:", 280, clamp(Math.round(orig.sensY * 100f) - 20, 0, 280), null, p -> String.format(Locale.US, "%.2fx", (p + 20) / 100f), null);
        SeekBar sbDz = addSeekRow(f, "Deadzone:", 50, clamp(Math.round(orig.deadzone * 100f), 0, 50), null, p -> p + "%", null); Spinner spHud = addSpinnerRow(f, "HUD режим:", HUD_L, orig.hudMode, null);
        LinearLayout acts = makeBox(LinearLayout.HORIZONTAL);
        Button cloneBtn = makeButton("Клонировать", BTN_BG, ACCENT, null), resetBtn = makeButton("Сбросить", BTN_BG, TEXT, null), delBtn = orig.builtIn ? null : makeButton("Удалить", 0xFF3A181B, RED, null);
        acts.addView(cloneBtn, lpW(1f, 0, dp(4))); acts.addView(resetBtn, lpW(1f, dp(4), delBtn == null ? 0 : dp(4))); if (delBtn != null) acts.addView(delBtn, lpW(1f, dp(4), 0)); f.addView(acts, lpMW(dp(10), dp(4)));
        AlertDialog dlg = new AlertDialog.Builder(this, DARK_DLG).setTitle("Профиль: " + orig.name).setView(sv).setNegativeButton("Отмена", null).setPositiveButton("Сохранить", (d, w) -> {
            GameLibraryStore.GameProfile u = orig.copy(); String nm = etName.getText().toString().trim(); if (!nm.isEmpty()) u.name = nm;
            if (!orig.builtIn) u.exePath = etExe.getText().toString().trim();
            u.cwd = etCwd.getText().toString().trim(); u.args = etArgs.getText().toString().trim(); List<String> rej = new ArrayList<>(); u.envKv = LauncherBridge.filterEnvKv(etEnv.getText().toString(), rej);
            u.renderPreset = spRes.getSelectedItemPosition(); u.aspectMode = spAsp.getSelectedItemPosition(); u.fpsLimit = FPS_V[spFps.getSelectedItemPosition()]; u.upscaleMode = spUp.getSelectedItemPosition();
            u.sharpness = sbSharp.getProgress() / 100f; u.tsoMode = spTso.getSelectedItemPosition(); u.fastFp = swFastFp.isChecked(); u.pdataStackOpt = swPdata.isChecked(); u.enablePgo = swPgo.isChecked(); u.pinAdpf = swPin.isChecked();
            u.driverPolicy = spDrvPol.getSelectedItemPosition(); int di = spDrvFile.getSelectedItemPosition(), pi = spProf.getSelectedItemPosition();
            u.driverPath = di > 0 ? drvFiles.get(di - 1).getAbsolutePath() : ""; u.audioSafe = swAudioSafe.isChecked(); u.audioBufMult = BUF_V[spBuf.getSelectedItemPosition()];
            u.inputPreset = spIn.getSelectedItemPosition(); u.touchProfile = pi > 0 ? profItems[pi] : ""; u.stickFloating = swFloat.isChecked();
            u.sensX = (sbSx.getProgress() + 20) / 100f; u.sensY = (sbSy.getProgress() + 20) / 100f; u.deadzone = sbDz.getProgress() / 100f; u.hudMode = spHud.getSelectedItemPosition();
            mStore.upsertGame(u); refreshLibraryList(); if (!rej.isEmpty()) Toast.makeText(this, "Отклонены env: " + rej, Toast.LENGTH_LONG).show();
        }).create();
        cloneBtn.setOnClickListener(v -> { mStore.cloneGame(orig.id); refreshLibraryList(); dlg.dismiss(); Toast.makeText(this, "Профиль клонирован", Toast.LENGTH_SHORT).show(); });
        resetBtn.setOnClickListener(v -> { mStore.resetGame(orig.id); refreshLibraryList(); dlg.dismiss(); Toast.makeText(this, "Профиль сброшен", Toast.LENGTH_SHORT).show(); });
        if (delBtn != null) delBtn.setOnClickListener(v -> { mStore.removeGame(orig.id); refreshLibraryList(); dlg.dismiss(); });
        dlg.show();
    }
    private void refreshDriversList() {
        mDriversList.removeAllViews(); List<File> list = listSorted(LauncherBridge.getDriversDir(this), ".so");
        if (list.isEmpty()) { mDriversList.addView(makeText("Нет .so драйверов в filesDir/drivers/.", MUTED, 11, false, false)); return; }
        String active = mStore.getGlobalSettings().driverPath;
        for (File f : list) {
            boolean sel = f.getAbsolutePath().equals(active); LinearLayout row = makeRow(sel ? ACCENT_TINT : BG, sel ? ACCENT : BORDER, 8, 6, 6);
            row.setBackground(makeInteractiveBg(sel ? ACCENT_TINT : BG, sel ? ACCENT : BORDER, dp(6))); row.setFocusable(true);
            row.addView(makeText((sel ? "★ " : "") + f.getName() + " (" + LauncherBridge.formatBytes(f.length()) + ")", sel ? ACCENT : TEXT, 11, sel, true), lpW(1f, 0, dp(6)));
            row.setOnClickListener(v -> { updateGlobal(g -> g.driverPath = sel ? "" : f.getAbsolutePath()); refreshDriversList(); });
            Button del = makeButton("✕", 0xFF3A181B, RED, v -> { if (f.delete()) { if (sel) updateGlobal(g -> g.driverPath = ""); refreshDriversList(); } });
            del.setPadding(dp(10), dp(4), dp(10), dp(4)); row.addView(del); mDriversList.addView(row, lpMW(dp(4), 0));
        }
    }
    private void refreshTouchProfilesList() {
        mProfilesList.removeAllViews(); List<File> list = listSorted(LauncherBridge.getProfilesDir(this), ".json");
        if (list.isEmpty()) { mProfilesList.addView(makeText("Нет сохранённых раскладок (создайте в редакторе во время игры).", MUTED, 11, false, false)); return; }
        for (File f : list) {
            LinearLayout row = makeRow(BG, BORDER, 8, 6, 6); row.setBackground(makeInteractiveBg(BG, BORDER, dp(6))); row.setFocusable(true);
            row.addView(makeText(f.getName() + " (" + LauncherBridge.formatBytes(f.length()) + ")", TEXT, 11, false, true), lpW(1f, 0, dp(6)));
            Button info = makeButton("Инфо", BTN_BG, ACCENT, v -> showTouchProfileInfo(f)), del = makeButton("Удалить", 0xFF3A181B, RED, v -> { if (f.delete()) refreshTouchProfilesList(); });
            info.setPadding(dp(10), dp(4), dp(10), dp(4)); del.setPadding(dp(10), dp(4), dp(10), dp(4)); row.addView(info); row.addView(del, lpWW(dp(6))); mProfilesList.addView(row, lpMW(dp(4), 0));
        }
    }
    private void showTouchProfileInfo(File f) {
        String info;
        try (FileInputStream fis = new FileInputStream(f)) {
            byte[] b = new byte[(int) Math.min(f.length(), 131072)]; int n = fis.read(b);
            JSONObject o = new JSONObject(new String(b, 0, Math.max(0, n), StandardCharsets.UTF_8)); JSONArray items = o.optJSONArray("items");
            info = "Имя: " + o.optString("name", stripExt(f.getName())) + "\nПресет: " + o.optInt("preset", 0) + "\nПлавающий стик: " + o.optBoolean("floatingStick", true) + "\nЭлементов: " + (items != null ? items.length() : 0) + "\nФайл: " + f.getAbsolutePath();
        } catch (Exception e) { info = "Файл: " + f.getAbsolutePath() + "\nОшибка JSON: " + e.getMessage(); }
        new AlertDialog.Builder(this, DARK_DLG).setTitle("Раскладка " + f.getName()).setMessage(info).setPositiveButton("OK", null).show();
    }

    private List<File> listSorted(File dir, String suffix) {
        List<File> out = new ArrayList<>(); File[] arr = (dir != null && dir.isDirectory()) ? dir.listFiles((d, n) -> n != null && n.toLowerCase(Locale.US).endsWith(suffix)) : null;
        if (arr != null) { Arrays.sort(arr, (a, b) -> a.getName().compareToIgnoreCase(b.getName())); for (File f : arr) if (f.isFile()) out.add(f); }
        return out;
    }
    private static String[] fileLabels(List<File> files, String first, boolean strip) {
        String[] arr = new String[files.size() + 1]; arr[0] = first;
        for (int i = 0; i < files.size(); i++) arr[i + 1] = strip ? stripExt(files.get(i).getName()) : files.get(i).getName();
        return arr;
    }
    private LinearLayout makeBox(int orientation) {
        LinearLayout l = new LinearLayout(this);
        l.setOrientation(orientation);
        return l;
    }
    private LinearLayout makeRow(int fill, int stroke, int ph, int pv, int rad) { LinearLayout r = makeBox(LinearLayout.HORIZONTAL); r.setGravity(Gravity.CENTER_VERTICAL); r.setPadding(dp(ph), dp(pv), dp(ph), dp(pv)); r.setBackground(makeStrokeRect(fill, stroke, dp(1), dp(rad))); return r; }
    private LinearLayout makeCard(String heading) { LinearLayout c = makeBox(LinearLayout.VERTICAL); c.setPadding(dp(12), dp(10), dp(12), dp(10)); c.setBackground(makeStrokeRect(CARD, BORDER, dp(1), dp(10))); c.addView(makeText(heading, TEXT, 14, true, false), lpMW(0, dp(6))); return c; }
    private TextView makeText(String s, int color, int sp, boolean bold, boolean mono) {
        TextView tv = new TextView(this);
        tv.setText(s);
        tv.setTextColor(color);
        tv.setTextSize(TypedValue.COMPLEX_UNIT_SP, sp);
        if (mono) tv.setTypeface(Typeface.MONOSPACE);
        else if (bold) tv.setTypeface(Typeface.DEFAULT_BOLD);
        return tv;
    }
    private Button makeButton(String label, int bgColor, int fgColor, View.OnClickListener onClick) {
        Button b = new Button(this); b.setText(label); b.setAllCaps(false); b.setTextColor(fgColor); b.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12); b.setPadding(dp(12), dp(8), dp(12), dp(8)); b.setMinHeight(0); b.setMinimumHeight(0); b.setFocusable(true); b.setBackground(makeInteractiveBg(bgColor, BORDER, dp(8))); if (onClick != null) b.setOnClickListener(onClick); return b;
    }
    private Switch addSwitch(LinearLayout p, String label, boolean on, Consumer<Boolean> cb) {
        Switch sw = new Switch(this); sw.setText(label); sw.setTextColor(TEXT); sw.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12); sw.setChecked(on); if (cb != null) sw.setOnCheckedChangeListener((b, ch) -> { if (!mBindingUi) cb.accept(ch); }); p.addView(sw, lpMW(dp(2), dp(2))); return sw;
    }
    private EditText addField(LinearLayout p, String label, String val, String hint, boolean multi, boolean enabled) {
        p.addView(makeText(label, MUTED, 11, false, false), lpMW(dp(4), dp(2))); EditText et = new EditText(this); et.setText(val != null ? val : ""); et.setHint(hint); et.setTextColor(enabled ? TEXT : MUTED); et.setHintTextColor(MUTED); et.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12); et.setPadding(dp(8), dp(6), dp(8), dp(6)); et.setBackground(makeInteractiveBg(CARD, BORDER, dp(6))); et.setSingleLine(!multi); et.setEnabled(enabled); if (multi) { et.setMinLines(2); et.setMaxLines(4); et.setTypeface(Typeface.MONOSPACE); } p.addView(et, lpMW(0, dp(2))); return et;
    }
    private LinearLayout labeledRow(String label) { LinearLayout r = makeBox(LinearLayout.HORIZONTAL); r.setGravity(Gravity.CENTER_VERTICAL); r.addView(makeText(label, TEXT, 12, false, false), new LinearLayout.LayoutParams(dp(96), ViewGroup.LayoutParams.WRAP_CONTENT)); return r; }
    private Spinner addSpinnerRow(LinearLayout parent, String label, String[] items, int initIdx, IntConsumer onChange) {
        LinearLayout row = labeledRow(label); Spinner sp = new Spinner(this);
        sp.setAdapter(new ArrayAdapter<String>(this, android.R.layout.simple_spinner_item, items) {
            @Override public View getView(int p, View c, ViewGroup g) { return st(super.getView(p, c, g), false); }
            @Override public View getDropDownView(int p, View c, ViewGroup g) { return st(super.getDropDownView(p, c, g), true); }
            private View st(View v, boolean d) { if (v instanceof TextView) { TextView t = (TextView) v; t.setTextColor(TEXT); t.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12); if (d) { t.setBackgroundColor(CARD); t.setPadding(dp(10), dp(8), dp(10), dp(8)); } } return v; }
        });
        sp.setSelection(clamp(initIdx, 0, items.length - 1)); sp.setBackground(makeInteractiveBg(BTN_BG, BORDER, dp(6))); sp.setFocusable(true);
        if (onChange != null) sp.setOnItemSelectedListener(new AdapterView.OnItemSelectedListener() { @Override public void onItemSelected(AdapterView<?> p, View v, int pos, long id) { if (!mBindingUi) onChange.accept(pos); } @Override public void onNothingSelected(AdapterView<?> p) {} });
        row.addView(sp, lpW(1f, 0, 0)); parent.addView(row, lpMW(dp(3), dp(2))); return sp;
    }
    private SeekBar addSeekRow(LinearLayout parent, String label, int max, int init, TextView extVal, IntFunction<String> fmt, IntConsumer onChange) {
        LinearLayout row = labeledRow(label); TextView valTv = extVal != null ? extVal : makeText(fmt.apply(init), ACCENT, 11, true, true); SeekBar sb = new SeekBar(this); sb.setMax(max); sb.setProgress(init);
        sb.setOnSeekBarChangeListener(new SeekBar.OnSeekBarChangeListener() { @Override public void onProgressChanged(SeekBar s, int p, boolean u) { valTv.setText(fmt.apply(p)); if (onChange != null) onChange.accept(p); } @Override public void onStartTrackingTouch(SeekBar s) {} @Override public void onStopTrackingTouch(SeekBar s) {} });
        row.addView(sb, lpW(1f, 0, 0)); row.addView(valTv, new LinearLayout.LayoutParams(dp(48), ViewGroup.LayoutParams.WRAP_CONTENT)); parent.addView(row, lpMW(dp(3), dp(2))); return sb;
    }
    private Drawable makeInteractiveBg(int fill, int stroke, int radPx) {
        StateListDrawable sld = new StateListDrawable(); sld.addState(new int[]{ android.R.attr.state_focused }, makeStrokeRect(fill, ACCENT, dp(2), radPx)); sld.addState(StateSet.WILD_CARD, makeStrokeRect(fill, stroke, stroke == 0 ? 0 : dp(1), radPx));
        return new RippleDrawable(ColorStateList.valueOf(0x3838BDF8), sld, makeStrokeRect(0xFFFFFFFF, 0, 0, radPx));
    }
    private GradientDrawable makeStrokeRect(int fill, int stroke, int strokePx, int radPx) { GradientDrawable gd = new GradientDrawable(); gd.setColor(fill); gd.setCornerRadius(radPx); if (strokePx > 0) gd.setStroke(strokePx, stroke); return gd; }
    private LinearLayout.LayoutParams lpMW(int top, int bottom) {
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        lp.setMargins(0, top, 0, bottom);
        return lp;
    }
    private LinearLayout.LayoutParams lpW(float w, int left, int right) { LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, w); lp.setMargins(left, 0, right, 0); return lp; }
    private LinearLayout.LayoutParams lpWW(int left) { LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT); lp.leftMargin = left; return lp; }
    private static int clamp(int v, int lo, int hi) { return Math.max(lo, Math.min(hi, v)); }
    private static int idxOf(int[] arr, int val, int def) { for (int i = 0; i < arr.length; i++) if (arr[i] == val) return i; return def; }
    private static String stripExt(String name) { int d = name.lastIndexOf('.'); return d > 0 ? name.substring(0, d) : name; }
    private int dp(int v) { return Math.round(v * getResources().getDisplayMetrics().density); }
}
