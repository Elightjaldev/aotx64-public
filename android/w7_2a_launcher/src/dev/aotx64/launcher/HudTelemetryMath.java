package dev.aotx64.launcher;

/** Pure-Java telemetry math, palette tokens, and zero-alloc formatters for PerfHudView. */
final class HudTelemetryMath {
    static final int MODE_OFF = 0;
    static final int MODE_MINI = 1;
    static final int MODE_LUDASHI = 2;
    static final int MODE_PRO = 3;

    /* Winlator Ludashi capsule palette tokens */
    static final int COL_BG = 0xB80B0E14;
    static final int COL_STROKE = 0x33FFFFFF;
    static final int COL_DIVIDER = 0x40FFFFFF;
    static final int COL_SHADOW = 0xCC000000;
    static final int COL_VAL = 0xFFF8FAFC;
    static final int COL_PRO_LBL = 0xFF94A3B8;
    static final int COL_PRO_VAL = 0xFFE2E8F0;
    static final int COL_FPS_OK = 0xFF4ADE80;
    static final int COL_FPS_WARN = 0xFFFBBF24;
    static final int COL_FPS_BAD = 0xFFF87171;
    static final int COL_RENDER = 0xFFFFD54F;
    static final int COL_GPU = 0xFFC77DFF;
    static final int COL_CPU = 0xFF38BDF8;
    static final int COL_RAM = 0xFFBEF264;
    static final int COL_PWR = 0xFFFB923C;
    static final int COL_TEMP = 0xFFFF8A65;
    static final int COL_TEMP_HOT = 0xFFEF4444;
    static final int COL_ALERT = 0xFFFF6B4A;
    static final int COL_SPARK_REF = 0x38FFFFFF;

    static final int SPARK_CAP = 60;
    static final float SPARK_MAX_MS = 50f;
    static final float SPARK_REF_MS = 33.3f;
    static final int THERMAL_SEVERE = 3;

    /* Field visibility bitmasks for Ludashi line 1 progressive drop on tight widths */
    static final int F_RENDER = 1 << 0;
    static final int F_GPU    = 1 << 1;
    static final int F_CPU    = 1 << 2;
    static final int F_RAM    = 1 << 3;
    static final int F_PWR    = 1 << 4;
    static final int F_BAT    = 1 << 5;
    static final int F_ALL    = F_RENDER | F_GPU | F_CPU | F_RAM | F_PWR | F_BAT;

    private HudTelemetryMath() {}

    /** Map legacy LauncherBridge.HUD_* constants (0..4) to 4 canonical modes (OFF/MINI/LUDASHI/PRO). */
    static int bridgeToMode(int raw) {
        if (raw <= 0) return MODE_OFF;
        if (raw == 1) return MODE_MINI;
        if (raw == 2 || raw == 3) return MODE_LUDASHI; /* migrate legacy HUD_DETAILED(3) -> LUDASHI */
        return MODE_PRO;
    }

    /** Map 4 canonical modes back to LauncherBridge.HUD_* constants (0, 1, 2, 4). */
    static int modeToBridge(int mode) {
        if (mode <= MODE_OFF) return 0;
        if (mode == MODE_MINI) return 1;
        if (mode == MODE_LUDASHI) return 2;
        return 4;
    }

    static int fpsColor(float fps) {
        if (!Float.isFinite(fps) || fps < 20f) return COL_FPS_BAD;
        return fps >= 30f ? COL_FPS_OK : COL_FPS_WARN;
    }

    static int sparkColor(float frameMs) {
        if (!Float.isFinite(frameMs) || frameMs > 35f) return COL_FPS_BAD;
        return frameMs <= 18f ? COL_FPS_OK : COL_FPS_WARN;
    }

    static int tempColor(float tempC, int thermalStatus) {
        return (thermalStatus >= THERMAL_SEVERE || (Float.isFinite(tempC) && tempC >= 42f))
                ? COL_TEMP_HOT : COL_TEMP;
    }

    static int alertColor(long count, int normalColor) {
        return count > 0L ? COL_ALERT : normalColor;
    }

    /** Normalized Y coordinate [0=top(50ms), 1=bottom(0ms)] for sparkline. */
    static float sparkNormY(float frameMs) {
        if (!Float.isFinite(frameMs) || frameMs <= 0f) return 1f;
        float c = frameMs >= SPARK_MAX_MS ? SPARK_MAX_MS : frameMs;
        return 1f - (c / SPARK_MAX_MS);
    }

    /** Auto-detect BatteryManager CURRENT_NOW sign and µA/mA scale (Realme UI safe). */
    static float computeWatts(int currentNowProp, int voltageMv) {
        if (currentNowProp == Integer.MIN_VALUE || currentNowProp == 0 || voltageMv <= 0) return -1f;
        double absCur = Math.abs((double) currentNowProp);
        double amps = absCur > 10_000.0 ? (absCur / 1_000_000.0) : (absCur / 1_000.0);
        double watts = amps * (voltageMv / 1_000.0);
        if (!Double.isFinite(watts) || watts < 0.01 || watts > 100.0) return -1f;
        return (float) watts;
    }

    static int computeRamPct(long totalBytes, long availBytes) {
        if (totalBytes <= 0L) return -1;
        long clampedAvail = Math.max(0L, Math.min(totalBytes, availBytes));
        long used = totalBytes - clampedAvail;
        return (int) Math.max(0L, Math.min(100L, (used * 100L + totalBytes / 2L) / totalBytes));
    }

    /**
     * Compute GPU utilization percentage [0..100] from a two-number sysfs busy/total window
     * (e.g. Qualcomm Adreno kgsl {@code gpubusy}: {@code <busy_us> <total_us>}).
     * Returns 0 when both busy and total are 0 (idle window), clamps busy >= total to 100,
     * and returns -1 on negative values or invalid total==0 with busy>0.
     */
    static int computeGpuBusyRatioPct(long busy, long total) {
        if (busy < 0L || total < 0L) return -1;
        if (total == 0L) return busy == 0L ? 0 : -1;
        if (busy >= total) return 100;
        double pct = ((double) busy * 100.0) / (double) total;
        if (!Double.isFinite(pct) || pct < 0.0) return -1;
        return Math.max(0, Math.min(100, (int) Math.round(pct)));
    }

    /**
     * Parse GPU busy sysfs payload without allocations.
     * Supports both single percentage ({@code gpu_busy_percentage}, e.g. {@code " 42 %\n"})
     * and two-integer busy/total window ({@code gpubusy}, e.g. {@code "  106330 1014406\n"}).
     * When {@code expectPair} is true, strictly requires two non-negative integers.
     * Returns [0..100] on valid input, or -1 on malformed/negative/overflowing input.
     */
    static int parseGpuBusySysfs(byte[] buf, int len, boolean expectPair) {
        if (buf == null || len <= 0) return -1;
        int n = Math.min(len, buf.length);
        int i = 0;
        while (i < n && isSysfsSpace(buf[i])) i++;
        if (i >= n) return -1;

        long first = 0L;
        int d1 = 0;
        while (i < n && buf[i] >= '0' && buf[i] <= '9') {
            int digit = buf[i++] - '0';
            if (first > (Long.MAX_VALUE - digit) / 10L) return -1;
            first = first * 10L + digit;
            d1++;
        }
        if (d1 == 0) return -1;

        int wsBeforeSecond = 0;
        while (i < n && (buf[i] == ' ' || buf[i] == '\t')) {
            i++;
            wsBeforeSecond++;
        }

        if (wsBeforeSecond > 0 && i < n && buf[i] >= '0' && buf[i] <= '9') {
            long second = 0L;
            int d2 = 0;
            while (i < n && buf[i] >= '0' && buf[i] <= '9') {
                int digit = buf[i++] - '0';
                if (second > (Long.MAX_VALUE - digit) / 10L) return -1;
                second = second * 10L + digit;
                d2++;
            }
            if (d2 == 0) return -1;
            while (i < n && isSysfsSpace(buf[i])) i++;
            if (i != n) return -1;
            return computeGpuBusyRatioPct(first, second);
        }

        if (expectPair) return -1;
        if (i < n && buf[i] == '%') i++;
        while (i < n && isSysfsSpace(buf[i])) i++;
        if (i != n) return -1;
        return first >= 100L ? 100 : (int) first;
    }

    private static boolean isSysfsSpace(byte b) {
        return b == ' ' || b == '\t' || b == '\r' || b == '\n';
    }

    /**
     * Fallback GPU % from native timing metrics ({@code gpu_busy_ms / frame_ms} * 100).
     * Returns [0..100] when {@code frameMs > 0} and {@code gpuBusyMs >= 0} (clamping >= 100%),
     * or -1 when timing is unavailable or invalid.
     */
    static int computeGpuPctFromTiming(float gpuBusyMs, float frameMs) {
        if (!Float.isFinite(gpuBusyMs) || !Float.isFinite(frameMs)) return -1;
        if (gpuBusyMs < 0f || frameMs <= 0f) return -1;
        if (gpuBusyMs >= frameMs) return 100;
        double pct = ((double) gpuBusyMs * 100.0) / (double) frameMs;
        if (!Double.isFinite(pct) || pct < 0.0) return -1;
        return Math.max(0, Math.min(100, (int) Math.round(pct)));
    }

    /**
     * Resolve effective GPU % for HUD rendering:
     * 1. Valid sysfs reading [0..100],
     * 2. Else fallback from native {@code gpu_busy_ms / frame_ms},
     * 3. Else -1 (hide GPU segment cleanly; never fabricate 0%).
     */
    static int resolveGpuPct(int sysfsGpuPct, float gpuBusyMs, float frameMs) {
        if (sysfsGpuPct >= 0) return Math.min(100, sysfsGpuPct);
        return computeGpuPctFromTiming(gpuBusyMs, frameMs);
    }

    /** Safe unsigned-semantics decimal append for 64-bit counters (never wraps negative). */
    static void appendLong(StringBuilder sb, long v) {
        sb.append(v < 0L ? 0L : v);
    }

    /** Compact counter formatting (1.4K, 2.3M, 2.5B, 10.0B, 1.2T) without 32-bit overflow. */
    static void appendCompactCount(StringBuilder sb, long v) {
        if (v < 0L) { sb.append('0'); return; }
        if (v < 1_000L) { sb.append(v); return; }
        if (v < 1_000_000L) { appendScaled(sb, v, 1_000L, 'K'); return; }
        if (v < 1_000_000_000L) { appendScaled(sb, v, 1_000_000L, 'M'); return; }
        if (v < 1_000_000_000_000L) { appendScaled(sb, v, 1_000_000_000L, 'B'); return; }
        appendScaled(sb, v, 1_000_000_000_000L, 'T');
    }

    private static void appendScaled(StringBuilder sb, long v, long unit, char suffix) {
        long tenths = (v * 10L + unit / 2L) / unit;
        long whole = tenths / 10L;
        long frac = tenths % 10L;
        if (whole >= 100L) {
            sb.append((v + unit / 2L) / unit).append(suffix);
        } else {
            sb.append(whole).append('.').append(frac).append(suffix);
        }
    }

    static void appendFreqGhz(StringBuilder sb, long khz) {
        if (khz <= 0L) return;
        long tenths = (khz + 50_000L) / 100_000L;
        sb.append(tenths / 10L).append('.').append(tenths % 10L).append('G');
    }

    static void appendFixed1(StringBuilder sb, float v) {
        if (!Float.isFinite(v)) { sb.append("0.0"); return; }
        long t = Math.round((double) v * 10.0);
        if (t < 0L) { sb.append('-'); t = -t; }
        sb.append(t / 10L).append('.').append(t % 10L);
    }

    static void appendFixed2(StringBuilder sb, float v) {
        if (!Float.isFinite(v)) { sb.append("0.00"); return; }
        long t = Math.round((double) v * 100.0);
        if (t < 0L) { sb.append('-'); t = -t; }
        long fr = t % 100L;
        sb.append(t / 100L).append('.');
        if (fr < 10L) sb.append('0');
        sb.append(fr);
    }

    /** Push one frametime sample into a 60-element ring buffer. Returns updated count. */
    static int ringPush(float[] ring, int headIdx, int count, float ms) {
        ring[headIdx] = (Float.isFinite(ms) && ms >= 0f) ? ms : 0f;
        return count < ring.length ? count + 1 : ring.length;
    }

    /** Build Ludashi single-line text representation (for measurement & pure-JVM verification). */
    static void formatLudashiLine(StringBuilder sb, int mode, int fieldMask,
                                  float fps, float curMs, String renderTag,
                                  int gpuPct, int cpuPct, float cpuTempC,
                                  int ramPct, float watts, float batTempC) {
        sb.setLength(0);
        if (mode == MODE_MINI) {
            sb.append(Math.max(0, Math.round(Float.isFinite(fps) ? fps : 0f)));
            sb.append(' ');
            appendFixed1(sb, Math.max(0f, Float.isFinite(curMs) ? curMs : 0f));
            sb.append("ms");
            return;
        }
        sb.append("FPS ").append(Math.max(0, Math.round(Float.isFinite(fps) ? fps : 0f)));
        if ((fieldMask & F_RENDER) != 0 && renderTag != null && !renderTag.isEmpty()) {
            sb.append(" | ").append(renderTag);
        }
        if ((fieldMask & F_GPU) != 0 && gpuPct >= 0) {
            sb.append(" | GPU ").append(Math.min(100, gpuPct)).append('%');
        }
        if ((fieldMask & F_CPU) != 0 && (cpuPct >= 0 || cpuTempC > 0f)) {
            sb.append(" | CPU");
            if (cpuPct >= 0) sb.append(' ').append(Math.min(100, cpuPct)).append('%');
            if (cpuTempC > 0f) sb.append(' ').append(Math.round(cpuTempC)).append("°C");
        }
        if ((fieldMask & F_RAM) != 0 && ramPct >= 0) {
            sb.append(" | RAM ").append(Math.min(100, ramPct)).append('%');
        }
        if ((fieldMask & F_PWR) != 0 && watts > 0f) {
            sb.append(" | PWR ");
            appendFixed1(sb, watts);
            sb.append('W');
        }
        if ((fieldMask & F_BAT) != 0 && batTempC > 0f) {
            sb.append(" | BAT ").append(Math.round(batTempC)).append("°C");
        }
    }

    /** Build PRO 2nd-line telemetry representation (omitting unavailable metrics and separators). */
    static void formatProLine(StringBuilder sb, String engineTag, long ahbStaged,
                              long dcacheHits, long cExits, float cpuMs, float gpuMs,
                              long p7Khz, long aaXruns) {
        sb.setLength(0);
        boolean any = false;
        if (engineTag != null && !engineTag.isEmpty()) {
            sb.append(engineTag);
            any = true;
        }
        if (ahbStaged >= 0L) {
            if (any) sb.append(" | ");
            sb.append("AHB "); appendCompactCount(sb, ahbStaged);
            any = true;
        }
        if (dcacheHits >= 0L) {
            if (any) sb.append(" | ");
            sb.append("DC "); appendCompactCount(sb, dcacheHits);
            any = true;
        }
        if (cExits >= 0L) {
            if (any) sb.append(" | ");
            sb.append("C-EX "); appendCompactCount(sb, cExits);
            any = true;
        }
        if (cpuMs > 0f) {
            if (any) sb.append(" | ");
            sb.append("CPU ").append(Math.round(cpuMs)).append("ms");
            any = true;
        }
        if (gpuMs > 0f) {
            if (any) sb.append(" | ");
            sb.append("GPU ").append(Math.round(gpuMs)).append("ms");
            any = true;
        }
        if (p7Khz > 0L) {
            if (any) sb.append(" | ");
            sb.append("P7 "); appendFreqGhz(sb, p7Khz);
            any = true;
        }
        if (aaXruns >= 0L) {
            if (any) sb.append(" | ");
            sb.append("AA ").append(aaXruns);
        }
    }
}
