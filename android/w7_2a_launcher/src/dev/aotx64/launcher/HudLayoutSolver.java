package dev.aotx64.launcher;

/** Pure-Java collision-free HUD placement solver (zero android.* imports). */
final class HudLayoutSolver {
    static final int ANCHOR_TOP_LEFT = 0;
    static final int ANCHOR_TOP_CENTER = 1;
    static final int ANCHOR_TOP_RIGHT = 2;

    static final int MAX_OBSTACLES = 64;

    static final class Rect {
        float l, t, r, b;
        Rect() {}
        Rect(float l, float t, float r, float b) { set(l, t, r, b); }
        void set(float l, float t, float r, float b) { this.l = l; this.t = t; this.r = r; this.b = b; }
        boolean valid() { return r > l && b > t; }
        float intersectionArea(float ol, float ot, float or, float ob) {
            float il = Math.max(l, ol), it = Math.max(t, ot);
            float ir = Math.min(r, or), ib = Math.min(b, ob);
            return (ir > il && ib > it) ? (ir - il) * (ib - it) : 0f;
        }
        float intersectionArea(Rect o) {
            return o == null ? 0f : intersectionArea(o.l, o.t, o.r, o.b);
        }
    }

    static final class Result {
        float x, y, w, h;
        int anchor;
        int detailLevel; /* 0=full, 1=reduced, 2=core, 3=compact */
        boolean wrapped;
        boolean placed;
        void set(float x, float y, float w, float h, int anchor, int detailLevel, boolean wrapped, boolean placed) {
            this.x = x; this.y = y; this.w = w; this.h = h;
            this.anchor = anchor; this.detailLevel = detailLevel;
            this.wrapped = wrapped; this.placed = placed;
        }
    }

    /** Pre-allocated scratch buffers so solving during layout/drag stays allocation-free. */
    private final float[] mSegL = new float[MAX_OBSTACLES + 2];
    private final float[] mSegR = new float[MAX_OBSTACLES + 2];
    private final float[] mNextL = new float[MAX_OBSTACLES + 2];
    private final float[] mNextR = new float[MAX_OBSTACLES + 2];
    private final float[] mCandY = new float[MAX_OBSTACLES + 4];

    static int clampAnchor(int a) {
        return (a >= ANCHOR_TOP_LEFT && a <= ANCHOR_TOP_RIGHT) ? a : ANCHOR_TOP_CENTER;
    }

    static int snapAnchor(float boxCenterX, float screenW) {
        if (screenW <= 0f) return ANCHOR_TOP_CENTER;
        float rel = boxCenterX / screenW;
        if (rel < 0.33f) return ANCHOR_TOP_LEFT;
        if (rel > 0.67f) return ANCHOR_TOP_RIGHT;
        return ANCHOR_TOP_CENTER;
    }

    /**
     * Solve collision-free HUD placement against real control rects and cutout rects.
     *
     * @param tierW     candidate widths for detail levels 0..tierCount-1 (descending)
     * @param tierH     candidate heights for detail levels 0..tierCount-1
     * @param tierWrap  whether each tier wraps secondary metrics onto extra line
     * @param tierCount number of tiers (1..4)
     * @param obstacles packed LTRB float array [l0,t0,r0,b0,...] for controls + cutouts
     * @param obsCount  number of rectangles in {@code obstacles}
     */
    void solve(float screenW, float screenH,
               float insetL, float insetT, float insetR, float insetB,
               float edgePad, float gapPad, int preferredAnchor,
               constArrayFloat tierW, constArrayFloat tierH, int tierCount,
               float[] obstacles, int obsCount, Result out) {
        solve(screenW, screenH, insetL, insetT, insetR, insetB, edgePad, gapPad,
                preferredAnchor, tierW.data, tierH.data, null, tierCount, obstacles, obsCount, out);
    }

    static final class constArrayFloat { final float[] data; constArrayFloat(float[] d) { this.data = d; } }

    void solve(float screenW, float screenH,
               float insetL, float insetT, float insetR, float insetB,
               float edgePad, float gapPad, int preferredAnchor,
               float[] tierW, float[] tierH, boolean[] tierWrap, int tierCount,
               float[] obstacles, int obsCount, Result out) {
        int anchor = clampAnchor(preferredAnchor);
        float minX = insetL + edgePad;
        float minY = insetT + edgePad;
        float maxX = screenW - insetR - edgePad;
        float maxY = screenH - insetB - edgePad;
        if (maxX <= minX || maxY <= minY || tierCount <= 0) {
            out.set(minX, minY, 0f, 0f, anchor, 0, false, false);
            return;
        }
        int nObs = Math.min(Math.max(0, obsCount), obstacles == null ? 0 : Math.min(MAX_OBSTACLES, obstacles.length / 4));

        /* Build sorted candidate Y lines: top safe edge, then just below each obstacle's bottom. */
        int nY = 0;
        mCandY[nY++] = minY;
        for (int i = 0; i < nObs && nY < mCandY.length; i++) {
            float by = obstacles[i * 4 + 3] + gapPad;
            if (by > minY && by < maxY) mCandY[nY++] = by;
        }
        sortAscending(mCandY, nY);

        /* Pass 1: prefer top band (minY or directly below top cutout) across tiers;
         * Pass 2: allow lower safe Y bands if top band cannot hold even the smallest tier. */
        for (int pass = 0; pass < 2; pass++) {
            for (int t = 0; t < tierCount; t++) {
                float w = tierW[t], h = tierH[t];
                if (w <= 0f || h <= 0f || w > maxX - minX || h > maxY - minY) continue;
                boolean wrapped = tierWrap != null && t < tierWrap.length && tierWrap[t];
                int yLimit = (pass == 0) ? Math.min(nY, 1) : nY;
                for (int yi = 0; yi < yLimit; yi++) {
                    float y = mCandY[yi];
                    if (y + h > maxY) break;
                    if (tryPlaceAtY(minX, maxX, screenW, y, w, h, gapPad, anchor, obstacles, nObs, t, wrapped, out)) {
                        return;
                    }
                }
            }
        }
        /* Final fallback: shrink width to widest free horizontal interval at minY..maxY. */
        float fallbackH = tierH[tierCount - 1];
        float bestW = 0f, bestX = minX, bestY = minY;
        for (int yi = 0; yi < nY; yi++) {
            float y = mCandY[yi];
            if (y + fallbackH > maxY) break;
            int segN = buildFreeSegments(minX, maxX, y, y + fallbackH, gapPad, obstacles, nObs);
            for (int s = 0; s < segN; s++) {
                float sw = mSegR[s] - mSegL[s];
                if (sw > bestW) { bestW = sw; bestX = mSegL[s]; bestY = y; }
            }
        }
        out.set(bestX, bestY, bestW, bestW > 0f ? fallbackH : 0f, anchor, tierCount - 1, true, bestW > 0f);
    }

    /** Compute overlap area against every obstacle rectangle in packed LTRB array. */
    static float totalOverlapArea(float x, float y, float w, float h, float[] obstacles, int obsCount) {
        if (w <= 0f || h <= 0f || obstacles == null) return 0f;
        float r = x + w, b = y + h, sum = 0f;
        int n = Math.min(Math.max(0, obsCount), obstacles.length / 4);
        for (int i = 0; i < n; i++) {
            float ol = obstacles[i * 4], ot = obstacles[i * 4 + 1];
            float or = obstacles[i * 4 + 2], ob = obstacles[i * 4 + 3];
            if (or <= ol || ob <= ot) continue;
            float il = Math.max(x, ol), it = Math.max(y, ot);
            float ir = Math.min(r, or), ib = Math.min(b, ob);
            if (ir > il && ib > it) sum += (ir - il) * (ib - it);
        }
        return sum;
    }

    private boolean tryPlaceAtY(float minX, float maxX, float screenW,
                                float y, float w, float h, float gapPad, int anchor,
                                float[] obstacles, int nObs, int tier, boolean wrapped, Result out) {
        int segN = buildFreeSegments(minX, maxX, y, y + h, gapPad, obstacles, nObs);
        float wantX = anchor == ANCHOR_TOP_LEFT ? minX
                : anchor == ANCHOR_TOP_RIGHT ? (maxX - w)
                : (screenW - w) * 0.5f;
        boolean found = false;
        float bestX = minX, bestDist = Float.MAX_VALUE;
        for (int s = 0; s < segN; s++) {
            float sl = mSegL[s], sr = mSegR[s];
            if (sr - sl < w) continue;
            float cx = Math.max(sl, Math.min(sr - w, wantX));
            float dist = Math.abs(cx - wantX);
            if (!found || dist < bestDist) {
                found = true;
                bestDist = dist;
                bestX = cx;
            }
        }
        if (found) {
            out.set(bestX, y, w, h, anchor, tier, wrapped, true);
        }
        return found;
    }

    /** Subtract every obstacle overlapping [y, yEnd] horizontally from [minX, maxX]. */
    private int buildFreeSegments(float minX, float maxX, float y, float yEnd,
                                  float gapPad, float[] obstacles, int nObs) {
        int segN = 1;
        mSegL[0] = minX;
        mSegR[0] = maxX;
        for (int i = 0; i < nObs && segN > 0; i++) {
            float ol = obstacles[i * 4] - gapPad;
            float ot = obstacles[i * 4 + 1] - gapPad;
            float or = obstacles[i * 4 + 2] + gapPad;
            float ob = obstacles[i * 4 + 3] + gapPad;
            if (or <= ol || ob <= ot || ob <= y || ot >= yEnd) continue;
            int nextN = 0;
            for (int s = 0; s < segN; s++) {
                float sl = mSegL[s], sr = mSegR[s];
                if (or <= sl || ol >= sr) {
                    if (nextN < mNextL.length) { mNextL[nextN] = sl; mNextR[nextN] = sr; nextN++; }
                    continue;
                }
                if (ol > sl && nextN < mNextL.length) { mNextL[nextN] = sl; mNextR[nextN] = ol; nextN++; }
                if (or < sr && nextN < mNextL.length) { mNextL[nextN] = or; mNextR[nextN] = sr; nextN++; }
            }
            for (int s = 0; s < nextN; s++) { mSegL[s] = mNextL[s]; mSegR[s] = mNextR[s]; }
            segN = nextN;
        }
        return segN;
    }

    private static void sortAscending(float[] a, int n) {
        for (int i = 1; i < n; i++) {
            float v = a[i];
            int j = i - 1;
            while (j >= 0 && a[j] > v) { a[j + 1] = a[j]; j--; }
            a[j + 1] = v;
        }
    }
}
