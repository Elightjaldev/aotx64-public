package dev.aotx64.launcher;

import java.util.Locale;
import java.util.Map;

/** Built-in per-EXE auto-tuning profiles applied strictly on first discovery. */
final class ExeAutoProfiles {

    static final class Profile {
        final String id;
        final String displayName;
        final String engineHint;
        final int sizePreset;
        final int upscaleMode;
        final int jitMode;
        final int numCompilerThreads;
        final int maxFrameLatency;
        final boolean wineEsync;
        final String cpuEngine;

        Profile(String id, String displayName, String engineHint,
                int sizePreset, int upscaleMode, int jitMode,
                int numCompilerThreads, int maxFrameLatency,
                boolean wineEsync, String cpuEngine) {
            this.id = id;
            this.displayName = displayName;
            this.engineHint = engineHint;
            this.sizePreset = sizePreset;
            this.upscaleMode = upscaleMode;
            this.jitMode = jitMode;
            this.numCompilerThreads = numCompilerThreads;
            this.maxFrameLatency = maxFrameLatency;
            this.wineEsync = wineEsync;
            this.cpuEngine = PlaySettings.sanitizeCpuEngine(cpuEngine);
        }

        String dxvkConfSnippet() {
            return "dxvk.numCompilerThreads = " + numCompilerThreads
                    + "\ndxgi.maxFrameLatency = " + maxFrameLatency;
        }

        String dxvkConfigValue() {
            return "dxvk.numCompilerThreads = " + numCompilerThreads
                    + "; dxgi.maxFrameLatency = " + maxFrameLatency;
        }
    }

    private static final Profile TLD = new Profile(
            "tld", "The Long Dark", "Unity",
            1, 1, 0,
            3, 1, true, PlaySettings.DEFAULT_CPU_ENGINE);

    private static final Profile LUSHFOIL = new Profile(
            "lushfoil", "Lushfoil Photography Sim", "UE5",
            1, 1, 0,
            4, 2, true, PlaySettings.DEFAULT_CPU_ENGINE);

    private static final Profile MAFIA2 = new Profile(
            "mafia2", "Mafia II / DX9 Classic", "DX9",
            1, 0, 0,
            2, 1, true, PlaySettings.DEFAULT_CPU_ENGINE);

    private static final Profile UE5_SHIPPING = new Profile(
            "ue5_shipping", "Unreal Engine 5", "UE5",
            0, 1, 0,
            4, 2, true, PlaySettings.DEFAULT_CPU_ENGINE);

    private ExeAutoProfiles() {}

    static String basenameLower(String exePathOrName) {
        if (exePathOrName == null) return "";
        String s = exePathOrName.trim();
        int slash = Math.max(s.lastIndexOf('/'), s.lastIndexOf('\\'));
        if (slash >= 0) s = s.substring(slash + 1);
        return s.toLowerCase(Locale.ROOT);
    }

    static Profile lookup(String exePathOrName) {
        String base = basenameLower(exePathOrName);
        if (base.isEmpty() || !base.endsWith(".exe")) return null;
        if ("tld.exe".equals(base) || base.startsWith("tld_")) return TLD;
        if (base.startsWith("lushfoil")) return LUSHFOIL;
        if ("mafia2.exe".equals(base) || base.startsWith("mafia")) return MAFIA2;
        if (base.endsWith("-win64-shipping.exe")) return UE5_SHIPPING;
        return null;
    }

    static boolean hasExistingExePrefs(Map<String, ?> prefs, String prefix) {
        if (prefs == null || prefix.isEmpty()) return false;
        for (String key : prefs.keySet()) {
            if (key != null && key.startsWith(prefix)) return true;
        }
        return false;
    }

    /**
     * Applies the matching auto-profile to {@code prefs} strictly on first discovery
     * of {@code exe}. Never overwrites existing manual edits.
     *
     * @return the applied profile, or {@code null} if already applied or no match
     */
    static Profile applyIfFirstDiscovery(Map<String, Object> prefs, String exe) {
        if (prefs == null || exe == null || exe.isEmpty()) return null;
        String prefix = PlaySettings.exePrefix(exe);
        String appliedKey = prefix + PlaySettings.KEY_AUTO_APPLIED;
        Object already = prefs.get(appliedKey);
        if (Boolean.TRUE.equals(already)) return null;
        if (hasExistingExePrefs(prefs, prefix)) {
            prefs.put(appliedKey, Boolean.TRUE);
            return null;
        }
        Profile p = lookup(exe);
        if (p == null) {
            prefs.put(appliedKey, Boolean.TRUE);
            return null;
        }
        prefs.put(prefix + PlaySettings.KEYS[PlaySettings.SIZE], p.sizePreset);
        prefs.put(prefix + PlaySettings.KEYS[PlaySettings.SCALE], p.upscaleMode);
        prefs.put(prefix + PlaySettings.KEYS[PlaySettings.JIT], p.jitMode);
        prefs.put(prefix + PlaySettings.KEY_CPU_ENGINE, p.cpuEngine);
        prefs.put(prefix + PlaySettings.KEY_DXVK_THREADS, p.numCompilerThreads);
        prefs.put(prefix + PlaySettings.KEY_DXVK_LATENCY, p.maxFrameLatency);
        prefs.put(prefix + PlaySettings.KEY_WINE_ESYNC, p.wineEsync);
        prefs.put(prefix + PlaySettings.KEY_AUTO_ID, p.id);
        prefs.put(appliedKey, Boolean.TRUE);
        return p;
    }
}
