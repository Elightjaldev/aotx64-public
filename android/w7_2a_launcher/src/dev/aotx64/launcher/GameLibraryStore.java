package dev.aotx64.launcher;

import android.content.Context;
import org.json.*;
import java.io.*;
import java.nio.charset.StandardCharsets;
import java.util.*;

/** Pure org.json atomic game library and global launcher settings store. */
public final class GameLibraryStore {
    public static final class GameProfile {
        public String id, name, exePath, cwd, args, envKv, driverPath, touchProfile;
        public int renderPreset, aspectMode, fpsLimit, upscaleMode, tsoMode, driverPolicy, audioBufMult, inputPreset, hudMode;
        public float sharpness, sensX, sensY, deadzone;
        public boolean fastFp, pdataStackOpt, enablePgo, pinAdpf, audioSafe, stickFloating, builtIn;

        public GameProfile copy() {
            GameProfile c = new GameProfile();
            c.id = id; c.name = name; c.exePath = exePath; c.cwd = cwd; c.args = args; c.envKv = envKv;
            c.driverPath = driverPath; c.touchProfile = touchProfile; c.renderPreset = renderPreset; c.aspectMode = aspectMode;
            c.fpsLimit = fpsLimit; c.upscaleMode = upscaleMode; c.tsoMode = tsoMode; c.driverPolicy = driverPolicy;
            c.audioBufMult = audioBufMult; c.inputPreset = inputPreset; c.hudMode = hudMode; c.sharpness = sharpness;
            c.sensX = sensX; c.sensY = sensY; c.deadzone = deadzone; c.fastFp = fastFp; c.pdataStackOpt = pdataStackOpt;
            c.enablePgo = enablePgo; c.pinAdpf = pinAdpf; c.audioSafe = audioSafe; c.stickFloating = stickFloating; c.builtIn = builtIn;
            return c;
        }

        public static GameProfile createDefault(String id, String name, String exePath, boolean builtIn) {
            GameProfile p = new GameProfile();
            p.id = nn(id); p.name = nn(name); p.exePath = nn(exePath);
            File par = p.exePath.isEmpty() ? null : new File(p.exePath).getParentFile();
            p.cwd = par != null ? par.getPath() : ""; p.args = ""; p.envKv = ""; p.driverPath = ""; p.touchProfile = "";
            p.renderPreset = LauncherBridge.RENDER_720P; p.aspectMode = LauncherBridge.ASPECT_FIT;
            p.upscaleMode = LauncherBridge.UPSCALE_SGSR1_HQ; p.tsoMode = LauncherBridge.TSO_LRCPC2;
            p.driverPolicy = LauncherBridge.DRIVER_AUTO; p.audioBufMult = 1;
            p.inputPreset = LauncherBridge.INPUT_PRESET_EXPLORER; p.hudMode = LauncherBridge.HUD_PILL;
            p.sharpness = 0.5f; p.sensX = 1.0f; p.sensY = 1.0f; p.deadzone = 0.15f;
            p.pdataStackOpt = true; p.enablePgo = true; p.pinAdpf = true; p.stickFloating = true; p.builtIn = builtIn;
            return p;
        }

        public String formatBadges() {
            String[] res = { "Native", "540p", "720p", "900p", "1080p" }, ups = { "Off", "SGSR1", "SGSR-HQ", "NIS", "Int" }, tso = { "TSO:Off", "LRCPC2", "Barrier" };
            String s = res[clamp(renderPreset, 0, 4)] + " · " + ups[clamp(upscaleMode, 0, 4)] + " · " + tso[clamp(tsoMode, 0, 2)] + " · " + (enablePgo ? "AOT/PGO" : "AOT");
            return fpsLimit > 0 ? (s + " · " + fpsLimit + "fps") : s;
        }
    }

    public static final class GlobalSettings {
        public int driverPolicy = LauncherBridge.DRIVER_AUTO, audioBufMult = 1, defaultHudMode = LauncherBridge.HUD_PILL, defaultHudAlpha = 65;
        public String driverPath = "";
        public boolean audioSafe = false, hapticsEnabled = true, useExternalGamesDir = false;

        public GlobalSettings copy() {
            GlobalSettings c = new GlobalSettings();
            c.driverPolicy = driverPolicy; c.audioBufMult = audioBufMult; c.defaultHudMode = defaultHudMode;
            c.defaultHudAlpha = defaultHudAlpha; c.driverPath = nn(driverPath); c.audioSafe = audioSafe;
            c.hapticsEnabled = hapticsEnabled; c.useExternalGamesDir = useExternalGamesDir; return c;
        }
    }

    private final File mStoreFile;
    private final List<GameProfile> mGames = new ArrayList<>();
    private GlobalSettings mGlobal = new GlobalSettings();

    public GameLibraryStore(File storeFile) { mStoreFile = storeFile; loadLocked(); }

    public static GameLibraryStore forContext(Context ctx) {
        GameLibraryStore s = new GameLibraryStore(new File(ctx.getFilesDir(), "library.json"));
        if (s.findById(LauncherBridge.PRESET_DX11_WINDOW_PROBE) == null) {
            s.upsertGame(GameProfile.createDefault(LauncherBridge.PRESET_DX11_WINDOW_PROBE, "DX11 Window Probe",
                    LauncherBridge.getPresetExeFile(ctx).getAbsolutePath(), true));
        }
        return s;
    }

    // Ephemeral profiles: never trust persisted fields for an exported preset, and
    // never retain the scan after access is revoked. Do not select DLC or stubs.
    static GameProfile installed(File root, String id) {
        if (root == null) return null;
        String name, relative, args;
        if ("tld".equals(id)) {
            name = "The Long Dark";
            relative = "TheLongDark/tld.exe";
            args = "-force-d3d11 -screen-fullscreen 0 -screen-width 1280 -screen-height 720";
        } else if ("lushfoil".equals(id)) {
            name = "Lushfoil Photography Sim";
            relative = name + "/LushfoilSim/Binaries/Win64/LushfoilSim-Win64-Shipping.exe";
            args = "-dx11 -windowed -ResX=960 -ResY=540";
        } else return null;
        try {
            File exe = new File(root, relative);
            String path = LauncherBridge.validateCanonicalInRoot(root, exe.getPath(), ".exe");
            if (!exe.isFile() || !exe.canRead() || exe.length() == 0) return null;
            GameProfile p = GameProfile.createDefault(id, name, path, true);
            p.args = args;
            p.enablePgo = false;
            p.hudMode = LauncherBridge.HUD_OFF;
            if ("lushfoil".equals(id)) p.renderPreset = LauncherBridge.RENDER_540P;
            return p;
        } catch (IOException | SecurityException denied) { return null; }
    }

    List<GameProfile> visibleGames(File root) {
        List<GameProfile> games = listGames();
        for (String id : new String[]{"tld", "lushfoil"}) {
            GameProfile game = installed(root, id);
            if (game != null) games.add(game);
        }
        return games;
    }

    public synchronized List<GameProfile> listGames() { List<GameProfile> out = new ArrayList<>(mGames.size()); for (GameProfile p : mGames) out.add(p.copy()); return out; }
    public synchronized GameProfile findById(String id) { int i = findIdx(id); return i >= 0 ? mGames.get(i).copy() : null; }

    public synchronized GameProfile addGame(String name, String exePath) {
        String id = "game_" + System.currentTimeMillis() + "_" + (mGames.size() + 1);
        while (findIdx(id) >= 0) id += "x";
        GameProfile p = GameProfile.createDefault(id, (name == null || name.trim().isEmpty()) ? "Game" : name.trim(), nn(exePath), false);
        p.driverPolicy = mGlobal.driverPolicy; p.driverPath = nn(mGlobal.driverPath); p.audioSafe = mGlobal.audioSafe;
        p.audioBufMult = normBuf(mGlobal.audioBufMult); p.hudMode = clamp(mGlobal.defaultHudMode, 0, 4);
        mGames.add(p); save(); return p.copy();
    }

    public synchronized boolean upsertGame(GameProfile p) {
        if (p == null || p.id == null || p.id.trim().isEmpty()) return false;
        GameProfile c = normalize(p.copy()); int idx = findIdx(c.id);
        if (idx >= 0) mGames.set(idx, c); else mGames.add(c);
        return save();
    }

    public synchronized GameProfile cloneGame(String id) {
        int idx = findIdx(id); if (idx < 0) return null;
        GameProfile src = mGames.get(idx).copy(); String nid = src.id + "_copy_" + System.currentTimeMillis();
        while (findIdx(nid) >= 0) nid += "1";
        src.id = nid; src.name = src.name + " (Copy)"; src.builtIn = false;
        mGames.add(src); save(); return src.copy();
    }

    public synchronized GameProfile resetGame(String id) {
        int idx = findIdx(id); if (idx < 0) return null;
        GameProfile cur = mGames.get(idx), def = GameProfile.createDefault(cur.id, cur.name, cur.exePath, cur.builtIn);
        mGames.set(idx, def); save(); return def.copy();
    }

    public synchronized boolean removeGame(String id) {
        int idx = findIdx(id); if (idx < 0 || mGames.get(idx).builtIn) return false;
        mGames.remove(idx); return save();
    }

    public synchronized GlobalSettings getGlobalSettings() { return mGlobal.copy(); }
    public synchronized boolean saveGlobalSettings(GlobalSettings s) {
        if (s == null) return false;
        GlobalSettings c = s.copy();
        c.driverPolicy = clamp(c.driverPolicy, 0, 2); c.audioBufMult = normBuf(c.audioBufMult);
        c.defaultHudMode = clamp(c.defaultHudMode, 0, 4); c.defaultHudAlpha = clamp(c.defaultHudAlpha, 0, 85);
        mGlobal = c; return save();
    }

    public synchronized boolean save() {
        if (mStoreFile == null) return false;
        try {
            File par = mStoreFile.getParentFile();
            if (par != null && !par.isDirectory() && !par.mkdirs() && !par.isDirectory()) return false;
            JSONObject root = new JSONObject(); root.put("schema_version", 1); root.put("global", globalToJson(mGlobal));
            JSONArray arr = new JSONArray(); for (GameProfile p : mGames) arr.put(profileToJson(p)); root.put("games", arr);
            byte[] data = (root.toString(2) + "\n").getBytes(StandardCharsets.UTF_8);
            File tmp = new File(mStoreFile.getPath() + ".tmp");
            try (FileOutputStream fos = new FileOutputStream(tmp)) {
                fos.write(data); fos.flush(); try { fos.getFD().sync(); } catch (IOException ignored) {}
            } catch (IOException e) { tmp.delete(); return false; }
            if (tmp.renameTo(mStoreFile) || (mStoreFile.exists() && mStoreFile.delete() && tmp.renameTo(mStoreFile))) return true;
            tmp.delete(); return false;
        } catch (JSONException ignored) { return false; }
    }

    private void loadLocked() {
        if (mStoreFile == null || !mStoreFile.isFile()) return;
        try (FileInputStream fis = new FileInputStream(mStoreFile)) {
            ByteArrayOutputStream bos = new ByteArrayOutputStream(); byte[] buf = new byte[4096]; int n;
            while ((n = fis.read(buf)) > 0) { bos.write(buf, 0, n); if (bos.size() > 2 * 1024 * 1024) return; }
            JSONObject root = new JSONObject(new String(bos.toByteArray(), StandardCharsets.UTF_8));
            JSONObject g = root.optJSONObject("global"); if (g != null) mGlobal = globalFromJson(g);
            JSONArray arr = root.optJSONArray("games");
            if (arr != null) {
                mGames.clear();
                for (int i = 0; i < arr.length(); i++) {
                    JSONObject o = arr.optJSONObject(i);
                    if (o != null) { GameProfile p = profileFromJson(o); if (!p.id.isEmpty()) mGames.add(normalize(p)); }
                }
            }
        } catch (IOException | JSONException ignored) {}
    }

    private int findIdx(String id) {
        if (id == null) return -1;
        for (int i = 0; i < mGames.size(); i++) if (id.equals(mGames.get(i).id)) return i;
        return -1;
    }

    private static GameProfile normalize(GameProfile p) {
        p.id = nn(p.id).trim(); p.name = nn(p.name).trim(); p.exePath = nn(p.exePath); p.cwd = nn(p.cwd);
        p.args = nn(p.args); p.envKv = nn(p.envKv); p.driverPath = nn(p.driverPath); p.touchProfile = nn(p.touchProfile);
        p.renderPreset = clamp(p.renderPreset, 0, 4); p.aspectMode = clamp(p.aspectMode, 0, 5); p.fpsLimit = clamp(p.fpsLimit, 0, 240);
        p.upscaleMode = clamp(p.upscaleMode, 0, 4); p.tsoMode = clamp(p.tsoMode, 0, 2); p.driverPolicy = clamp(p.driverPolicy, 0, 2);
        p.audioBufMult = normBuf(p.audioBufMult); p.inputPreset = clamp(p.inputPreset, 0, 3); p.hudMode = clamp(p.hudMode, 0, 4);
        p.sharpness = clampF(p.sharpness, 0f, 1f); p.sensX = clampF(p.sensX, 0.1f, 5f); p.sensY = clampF(p.sensY, 0.1f, 5f);
        p.deadzone = clampF(p.deadzone, 0f, 0.5f); return p;
    }

    private static JSONObject profileToJson(GameProfile p) throws JSONException {
        JSONObject o = new JSONObject();
        o.put("id", nn(p.id)); o.put("name", nn(p.name)); o.put("exePath", nn(p.exePath)); o.put("cwd", nn(p.cwd));
        o.put("args", nn(p.args)); o.put("envKv", nn(p.envKv)); o.put("driverPath", nn(p.driverPath)); o.put("touchProfile", nn(p.touchProfile));
        o.put("renderPreset", p.renderPreset); o.put("aspectMode", p.aspectMode); o.put("fpsLimit", p.fpsLimit);
        o.put("upscaleMode", p.upscaleMode); o.put("tsoMode", p.tsoMode); o.put("driverPolicy", p.driverPolicy);
        o.put("audioBufMult", p.audioBufMult); o.put("inputPreset", p.inputPreset); o.put("hudMode", p.hudMode);
        o.put("sharpness", p.sharpness); o.put("sensX", p.sensX); o.put("sensY", p.sensY); o.put("deadzone", p.deadzone);
        o.put("fastFp", p.fastFp); o.put("pdataStackOpt", p.pdataStackOpt); o.put("enablePgo", p.enablePgo);
        o.put("pinAdpf", p.pinAdpf); o.put("audioSafe", p.audioSafe); o.put("stickFloating", p.stickFloating); o.put("builtIn", p.builtIn);
        return o;
    }

    private static GameProfile profileFromJson(JSONObject o) {
        GameProfile p = GameProfile.createDefault(o.optString("id", ""), o.optString("name", ""), o.optString("exePath", ""), o.optBoolean("builtIn", false));
        p.cwd = o.optString("cwd", p.cwd); p.args = o.optString("args", ""); p.envKv = o.optString("envKv", "");
        p.driverPath = o.optString("driverPath", ""); p.touchProfile = o.optString("touchProfile", "");
        p.renderPreset = o.optInt("renderPreset", p.renderPreset); p.aspectMode = o.optInt("aspectMode", p.aspectMode);
        p.fpsLimit = o.optInt("fpsLimit", p.fpsLimit); p.upscaleMode = o.optInt("upscaleMode", p.upscaleMode);
        p.tsoMode = o.optInt("tsoMode", p.tsoMode); p.driverPolicy = o.optInt("driverPolicy", p.driverPolicy);
        p.audioBufMult = o.optInt("audioBufMult", p.audioBufMult); p.inputPreset = o.optInt("inputPreset", p.inputPreset);
        p.hudMode = o.optInt("hudMode", p.hudMode); p.sharpness = (float) o.optDouble("sharpness", p.sharpness);
        p.sensX = (float) o.optDouble("sensX", p.sensX); p.sensY = (float) o.optDouble("sensY", p.sensY);
        p.deadzone = (float) o.optDouble("deadzone", p.deadzone); p.fastFp = o.optBoolean("fastFp", p.fastFp);
        p.pdataStackOpt = o.optBoolean("pdataStackOpt", p.pdataStackOpt); p.enablePgo = o.optBoolean("enablePgo", p.enablePgo);
        p.pinAdpf = o.optBoolean("pinAdpf", p.pinAdpf); p.audioSafe = o.optBoolean("audioSafe", p.audioSafe);
        p.stickFloating = o.optBoolean("stickFloating", p.stickFloating); return p;
    }

    private static JSONObject globalToJson(GlobalSettings g) throws JSONException {
        JSONObject o = new JSONObject();
        o.put("driverPolicy", g.driverPolicy); o.put("audioBufMult", g.audioBufMult); o.put("defaultHudMode", g.defaultHudMode);
        o.put("defaultHudAlpha", g.defaultHudAlpha); o.put("driverPath", nn(g.driverPath)); o.put("audioSafe", g.audioSafe);
        o.put("hapticsEnabled", g.hapticsEnabled); o.put("useExternalGamesDir", g.useExternalGamesDir); return o;
    }

    private static GlobalSettings globalFromJson(JSONObject o) {
        GlobalSettings g = new GlobalSettings();
        g.driverPolicy = clamp(o.optInt("driverPolicy", g.driverPolicy), 0, 2); g.audioBufMult = normBuf(o.optInt("audioBufMult", g.audioBufMult));
        g.defaultHudMode = clamp(o.optInt("defaultHudMode", g.defaultHudMode), 0, 4); g.defaultHudAlpha = clamp(o.optInt("defaultHudAlpha", g.defaultHudAlpha), 0, 85);
        g.driverPath = o.optString("driverPath", ""); g.audioSafe = o.optBoolean("audioSafe", g.audioSafe);
        g.hapticsEnabled = o.optBoolean("hapticsEnabled", g.hapticsEnabled); g.useExternalGamesDir = o.optBoolean("useExternalGamesDir", g.useExternalGamesDir);
        return g;
    }

    private static int normBuf(int m) { return (m == 2 || m == 4) ? m : 1; }
    private static int clamp(int v, int lo, int hi) { return Math.max(lo, Math.min(hi, v)); }
    private static float clampF(float v, float lo, float hi) { return Float.isNaN(v) ? lo : Math.max(lo, Math.min(hi, v)); }
    private static String nn(String s) { return s == null ? "" : s; }
}
