package dev.aotx64.launcher;

import android.content.Context;
import android.content.SharedPreferences;
import java.util.*;

/** A bounded profile per executable; pre-W13 preferences are read-only defaults. */
final class PlaySettings {
    static final int SIZE=0,SCALE=1,JIT=2,SOUND=3,PAD=4,HUD=5,LOOK=6,VOLUME=7,DEAD=8,
            FPS=9,GPU=10,INPUT=11;
    static final String[] KEYS={"size","scale","jit","sound","pad","hud","look","volume","deadzone",
            "fps","gpu","input"};
    static final String[][] LABELS={{"854×480","960×540","1280×720"},{"Bilinear","SGSR-HQ"},
        {"Game Fast","Strict"},{"Вкл","Выкл"},{"Авто","Вкл","Выкл"},{"Мини","Выкл","PRO","Ludashi"},
        {"Стик","Мышь"},null,null,{"∞","30","40","60"},
        {"Adreno","RX 580 · 4 ГБ","RX 580 · 8 ГБ"},{"XInput","Мышь + клавиши"}};
    static final int[] WIDTH={854,960,1280}, HEIGHT={480,540,720}, LIMIT={0,30,40,60};
    static final String DEFAULT_CPU_ENGINE="aotx64";
    static final String KEY_CPU_ENGINE="cpu_engine", KEY_AUTO_APPLIED="autoProfileApplied",
            KEY_AUTO_ID="autoProfileId", KEY_DXVK_THREADS="dxvkCompilerThreads",
            KEY_DXVK_LATENCY="dxvkMaxFrameLatency", KEY_WINE_ESYNC="wineEsync",
            KEY_HUD_ANCHOR="hud_anchor", KEY_DCACHE_EXEC="dcacheExec";
    static final Set<String> ALLOWED_CPU_ENGINES=Collections.unmodifiableSet(new LinkedHashSet<>(Arrays.asList(
            DEFAULT_CPU_ENGINE,"libarm64ecfex.dll","libwow64fex.dll","box64ec.dll","wowbox64.dll")));
    final int[] values={1,0,0,0,0,0,0,80,16,0,0,0};
    private final String exeKey;
    private final String prefix;
    String env="", dll="", cpuEngine=DEFAULT_CPU_ENGINE, autoProfileId="";
    boolean autoProfileApplied=false, wineEsync=true, dcacheExec=true;
    int dxvkCompilerThreads=0, dxvkMaxFrameLatency=0;
    int hudAnchor=HudLayoutSolver.ANCHOR_TOP_CENTER;
    PlaySettings(Map<String,?> prefs) { this(prefs,""); }
    PlaySettings(Map<String,?> prefs,String exe) {
        exeKey=exe==null?"":exe;
        prefix=exePrefix(exeKey);
        for (int i=0;i<values.length;i++) {
            String key=prefix+KEYS[i];
            Object v=prefs.get(prefs.containsKey(key)?key:KEYS[i]);
            if (!(v instanceof Integer)) continue;
            int n=(Integer)v;
            if (n>=(i==DEAD?5:0) && n<=(i==DEAD?60:i==VOLUME?100:LABELS[i].length-1)) values[i]=n;
        }
        Object e=prefs.get(prefix+"env"),d=prefs.get(prefix+"dll");
        if (e instanceof String && d instanceof String && valid((String)e,(String)d)) {
            env=(String)e; dll=(String)d;
        }
        Object eng=prefs.get(prefix+KEY_CPU_ENGINE);
        if (eng instanceof String) cpuEngine=sanitizeCpuEngine((String)eng);
        Object ap=prefs.get(prefix+KEY_AUTO_APPLIED);
        if (ap instanceof Boolean) autoProfileApplied=(Boolean)ap;
        Object aid=prefs.get(prefix+KEY_AUTO_ID);
        if (aid instanceof String) autoProfileId=(String)aid;
        Object nt=prefs.get(prefix+KEY_DXVK_THREADS);
        if (nt instanceof Integer && (Integer)nt>=0 && (Integer)nt<=16) dxvkCompilerThreads=(Integer)nt;
        Object ml=prefs.get(prefix+KEY_DXVK_LATENCY);
        if (ml instanceof Integer && (Integer)ml>=0 && (Integer)ml<=8) dxvkMaxFrameLatency=(Integer)ml;
        Object es=prefs.get(prefix+KEY_WINE_ESYNC);
        if (es instanceof Boolean) wineEsync=(Boolean)es;
        Object ha=prefs.get(prefs.containsKey(prefix+KEY_HUD_ANCHOR)?prefix+KEY_HUD_ANCHOR:KEY_HUD_ANCHOR);
        if (ha instanceof Integer) hudAnchor=HudLayoutSolver.clampAnchor((Integer)ha);
        Object dc=prefs.get(prefs.containsKey(prefix+KEY_DCACHE_EXEC)?prefix+KEY_DCACHE_EXEC:KEY_DCACHE_EXEC);
        if (dc instanceof Boolean) dcacheExec=(Boolean)dc;
    }
    static String exePrefix(String exe) { return (exe==null || exe.isEmpty())?"":"exe:"+exe+"/"; }
    static boolean isValidCpuEngine(String raw) {
        if (raw==null || raw.indexOf('\0')>=0) return false;
        String s=raw.trim();
        if (s.isEmpty() || s.contains("..") || s.indexOf('/')>=0 || s.indexOf('\\')>=0) return false;
        return ALLOWED_CPU_ENGINES.contains(s.toLowerCase(Locale.ROOT));
    }
    static String sanitizeCpuEngine(String raw) {
        return isValidCpuEngine(raw)?raw.trim().toLowerCase(Locale.ROOT):DEFAULT_CPU_ENGINE;
    }
    static SharedPreferences prefs(Context c) { return c.getSharedPreferences("play",Context.MODE_PRIVATE); }
    static PlaySettings load(Context c,String exe) {
        SharedPreferences sp=prefs(c);
        Map<String,Object> copy=new HashMap<>(sp.getAll());
        String key=exe==null?"":exe;
        if (!key.isEmpty()) {
            String pfx=exePrefix(key);
            if (!Boolean.TRUE.equals(copy.get(pfx+KEY_AUTO_APPLIED))) {
                ExeAutoProfiles.Profile applied=ExeAutoProfiles.applyIfFirstDiscovery(copy,key);
                SharedPreferences.Editor ed=sp.edit();
                if (applied!=null) {
                    ed.putInt(pfx+KEYS[SIZE],applied.sizePreset);
                    ed.putInt(pfx+KEYS[SCALE],applied.upscaleMode);
                    ed.putInt(pfx+KEYS[JIT],applied.jitMode);
                    ed.putString(pfx+KEY_CPU_ENGINE,applied.cpuEngine);
                    ed.putInt(pfx+KEY_DXVK_THREADS,applied.numCompilerThreads);
                    ed.putInt(pfx+KEY_DXVK_LATENCY,applied.maxFrameLatency);
                    ed.putBoolean(pfx+KEY_WINE_ESYNC,applied.wineEsync);
                    ed.putString(pfx+KEY_AUTO_ID,applied.id);
                }
                ed.putBoolean(pfx+KEY_AUTO_APPLIED,true).apply();
            }
        }
        return new PlaySettings(copy,key);
    }
    static PlaySettings loadWithAutoProfile(Map<String,Object> prefs,String exe) {
        ExeAutoProfiles.applyIfFirstDiscovery(prefs,exe);
        return new PlaySettings(prefs,exe);
    }
    String exeKey() { return exeKey; }
    String effectiveCpuEngine() { return sanitizeCpuEngine(cpuEngine); }
    boolean isGameFast() { return values[JIT]==0; }
    boolean effectiveDcacheExec() { return isGameFast() && dcacheExec; }
    void set(Context c,int i,int v) {
        values[i]=v;
        SharedPreferences.Editor ed=prefs(c).edit().putInt(prefix+KEYS[i],v);
        if (!exeKey.isEmpty()) ed.putBoolean(prefix+KEY_AUTO_APPLIED,true);
        ed.apply();
    }
    void setCpuEngine(Context c,String engine) {
        cpuEngine=sanitizeCpuEngine(engine);
        SharedPreferences.Editor ed=prefs(c).edit().putString(prefix+KEY_CPU_ENGINE,cpuEngine);
        if (!exeKey.isEmpty()) ed.putBoolean(prefix+KEY_AUTO_APPLIED,true);
        ed.apply();
    }
    void setDcacheExec(Context c,boolean enabled) {
        dcacheExec=enabled;
        SharedPreferences.Editor ed=prefs(c).edit().putBoolean(prefix+KEY_DCACHE_EXEC,enabled);
        if (!exeKey.isEmpty()) ed.putBoolean(prefix+KEY_AUTO_APPLIED,true);
        ed.apply();
    }
    void applyLaunchOverrides(Integer size,Integer scale,Integer jit,Boolean dcache,String engine,Integer hudMode) {
        if (size!=null && size>=0 && size<WIDTH.length) values[SIZE]=size;
        if (scale!=null && scale>=0 && scale<LABELS[SCALE].length) values[SCALE]=scale;
        if (jit!=null && jit>=0 && jit<LABELS[JIT].length) values[JIT]=jit;
        if (dcache!=null) dcacheExec=dcache;
        if (engine!=null && !engine.trim().isEmpty()) cpuEngine=sanitizeCpuEngine(engine);
        if (hudMode!=null) values[HUD]=hudIndexFromBridge(hudMode);
    }
    String dxvkConfigValue() {
        List<String> parts=new ArrayList<>();
        if (dxvkCompilerThreads>0) parts.add("dxvk.numCompilerThreads = "+dxvkCompilerThreads);
        if (dxvkMaxFrameLatency>0) parts.add("dxgi.maxFrameLatency = "+dxvkMaxFrameLatency);
        return String.join("; ",parts);
    }
    static boolean valid(String env,String dll) {
        if (env.length()>512 || dll.length()>128 || env.split("\n",-1).length>24) return false;
        Set<String> names=new HashSet<>();
        if (!env.isEmpty()) for(String line:env.split("\n",-1)) {
            if (!line.matches("(?:LANG|LC_ALL|TZ|SDL_[A-Z0-9_]{1,48}|GAME_[A-Z0-9_]{1,48})=[a-zA-Z0-9_./:+@,-]{1,96}")) return false;
            if (!names.add(line.substring(0,line.indexOf('=')))) return false;
        }
        if (!dll.isEmpty()) for(String part:dll.split(";",-1)) {
            if (!part.matches("(?:d3dx9_(?:36|43)|d3dcompiler_(?:43|47)|msvcp140|vcruntime140|xaudio2_7)=(?:b|n,b|b,n)")) return false;
            if (!names.add(part.substring(0,part.indexOf('=')))) return false;
        }
        return true;
    }
    boolean save(Context c,String e,String d) {
        if(!valid(e,d)) return false;
        env=e; dll=d;
        SharedPreferences.Editor ed=prefs(c).edit().putString(prefix+"env",env).putString(prefix+"dll",dll);
        if (!exeKey.isEmpty()) ed.putBoolean(prefix+KEY_AUTO_APPLIED,true);
        ed.apply();
        return true;
    }
    int volume() { return values[SOUND]==0?values[VOLUME]:0; }
    int width() { return WIDTH[values[SIZE]]; }
    int height() { return HEIGHT[values[SIZE]]; }
    void setHudAnchor(Context c,int anchor) {
        hudAnchor=HudLayoutSolver.clampAnchor(anchor);
        SharedPreferences.Editor ed=prefs(c).edit().putInt(prefix+KEY_HUD_ANCHOR,hudAnchor);
        if (!exeKey.isEmpty()) ed.putBoolean(prefix+KEY_AUTO_APPLIED,true);
        ed.apply();
    }
    static int migrateHudMode(int rawBridgeMode) {
        return HudTelemetryMath.modeToBridge(HudTelemetryMath.bridgeToMode(rawBridgeMode));
    }
    static int hudIndexFromBridge(int rawBridgeMode) {
        int m=migrateHudMode(rawBridgeMode);
        if (m==LauncherBridge.HUD_OFF) return 1;
        if (m==LauncherBridge.HUD_PILL) return 0;
        if (m==LauncherBridge.HUD_ENGINEER) return 2;
        return 3;
    }
    int hud() {
        return values[HUD]==0?LauncherBridge.HUD_PILL
             : values[HUD]==1?LauncherBridge.HUD_OFF
             : values[HUD]==2?LauncherBridge.HUD_ENGINEER
             : LauncherBridge.HUD_STRIP;
    }
    boolean mouse() { return values[INPUT]==1; }
    void apply(GameLibraryStore.GameProfile game) {
        game.renderPreset=values[SIZE]; game.upscaleMode=values[SCALE]*2;
        game.fastFp=values[JIT]==0; game.audioSafe=false; game.audioBufMult=4;
        game.tsoMode=game.fastFp?LauncherBridge.TSO_LRCPC2:LauncherBridge.TSO_BARRIER;
        game.deadzone=values[DEAD]*0.01f;
        game.hudMode=hud(); game.fpsLimit=LIMIT[values[FPS]];
        List<String> options=new ArrayList<>();
        if (!env.isEmpty()) options.add(env);
        if (!dll.isEmpty()) options.add("W13_DLL="+dll);
        if (values[GPU]!=0) options.add("W13_GPU="+(values[GPU]==1?"4096":"8192"));
        String dxvk=dxvkConfigValue();
        if (!dxvk.isEmpty() && !env.contains("DXVK_CONFIG=")) options.add("DXVK_CONFIG="+dxvk);
        game.envKv=String.join("\n",options);
        if ("tld".equals(game.id)) game.args="-force-d3d11 -screen-fullscreen 0 -screen-width "+width()+" -screen-height "+height();
        if ("lushfoil".equals(game.id)) game.args="-dx11 -windowed -ResX="+width()+" -ResY="+height();
    }
}
