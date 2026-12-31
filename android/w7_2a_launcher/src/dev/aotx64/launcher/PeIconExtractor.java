package dev.aotx64.launcher;

import android.graphics.*;
import java.io.*;
import java.util.Locale;

/** Bounds-checked PE32/PE32+ RT_GROUP_ICON/RT_ICON extractor with OLED monogram fallback. */
public final class PeIconExtractor {
    private static final int RT_ICON = 3, RT_GROUP_ICON = 14, MAX_PE_BYTES = 32 * 1024 * 1024;
    private static final int MAX_SECTIONS = 96, MAX_DIR_ENTRIES = 512, MAX_GRP_ENTRIES = 64, MAX_ICON_BYTES = 4 * 1024 * 1024;
    private PeIconExtractor() {}

    public static byte[] extractBestIconBytes(byte[] pe) {
        if (pe == null || pe.length < 64 || pe[0] != 'M' || pe[1] != 'Z') return null;
        long lfanew = u32(pe, 0x3C);
        if (lfanew < 0x40L || lfanew + 24L > pe.length) return null;
        int peOff = (int) lfanew;
        if (pe[peOff] != 'P' || pe[peOff + 1] != 'E' || pe[peOff + 2] != 0 || pe[peOff + 3] != 0) return null;
        int coff = peOff + 4, numSec = u16(pe, coff + 2), optSize = u16(pe, coff + 16), optOff = coff + 20;
        if (numSec <= 0 || numSec > MAX_SECTIONS || optSize < 96 || (long) optOff + optSize + (long) numSec * 40L > pe.length) return null;
        int magic = u16(pe, optOff);
        int numRvaOff = (magic == 0x10B) ? optOff + 92 : (magic == 0x20B ? optOff + 108 : -1);
        int dirOff = (magic == 0x10B) ? optOff + 96 : (magic == 0x20B ? optOff + 112 : -1);
        if (numRvaOff < 0 || numRvaOff + 4 > optOff + optSize || u32(pe, numRvaOff) < 3L || dirOff + 24 > optOff + optSize) return null;
        long rsrcRva = u32(pe, dirOff + 16), rsrcSize = u32(pe, dirOff + 20);
        if (rsrcRva == 0L || rsrcSize < 16L) return null;
        int secOff = optOff + optSize;
        long[] sVa = new long[numSec], sRaw = new long[numSec], sRawSz = new long[numSec];
        for (int i = 0; i < numSec; i++) {
            int o = secOff + i * 40; sVa[i] = u32(pe, o + 12); sRawSz[i] = u32(pe, o + 16); sRaw[i] = u32(pe, o + 20);
        }
        int rsrcBase = rvaToOff(pe.length, rsrcRva, 16L, sVa, sRaw, sRawSz);
        if (rsrcBase < 0) return null;
        int grpLang = walk3(pe, rsrcBase, RT_GROUP_ICON, 0, true);
        int[] grpLoc = grpLang >= 0 ? readDataEntry(pe, rsrcBase, grpLang, sVa, sRaw, sRawSz) : null;
        if (grpLoc == null || grpLoc[1] < 20) return null;
        int go = grpLoc[0], gsz = grpLoc[1], count = Math.min(u16(pe, go + 4), MAX_GRP_ENTRIES);
        if (u16(pe, go) != 0 || u16(pe, go + 2) != 1 || count <= 0 || 6L + (long) count * 14L > gsz) return null;
        int bestId = -1, bestW = 0, bestH = 0, bestCc = 0, bestPl = 1, bestBpp = 0;
        long bestScore = -1L;
        for (int i = 0; i < count; i++) {
            int eo = go + 6 + i * 14, wb = pe[eo] & 0xFF, hb = pe[eo + 1] & 0xFF, cc = pe[eo + 2] & 0xFF;
            int pl = u16(pe, eo + 4), bpp = u16(pe, eo + 6), nid = u16(pe, eo + 12);
            int w = wb == 0 ? 256 : wb, h = hb == 0 ? 256 : hb;
            long score = (long) Math.max(w, h) * 1000L + (long) bpp * 10L + (w == h ? 1L : 0L);
            if (score > bestScore) { bestScore = score; bestId = nid; bestW = wb; bestH = hb; bestCc = cc; bestPl = pl; bestBpp = bpp; }
        }
        int icoLang = bestId >= 0 ? walk3(pe, rsrcBase, RT_ICON, bestId, false) : -1;
        int[] icoLoc = icoLang >= 0 ? readDataEntry(pe, rsrcBase, icoLang, sVa, sRaw, sRawSz) : null;
        if (icoLoc == null || icoLoc[1] < 8 || icoLoc[1] > MAX_ICON_BYTES) return null;
        int io = icoLoc[0], isz = icoLoc[1];
        if ((pe[io] & 0xFF) == 0x89 && pe[io + 1] == 'P' && pe[io + 2] == 'N' && pe[io + 3] == 'G') {
            byte[] png = new byte[isz]; System.arraycopy(pe, io, png, 0, isz); return png;
        }
        byte[] ico = new byte[22 + isz];
        ico[2] = 1; ico[4] = 1; ico[6] = (byte) bestW; ico[7] = (byte) bestH; ico[8] = (byte) bestCc;
        putU16(ico, 10, bestPl); putU16(ico, 12, bestBpp); putU32(ico, 14, isz); putU32(ico, 18, 22);
        System.arraycopy(pe, io, ico, 22, isz); return ico;
    }

    public static byte[] extractBestIconFromFile(File peFile) {
        if (peFile == null || !peFile.isFile()) return null;
        long len = peFile.length();
        if (len < 64L || len > MAX_PE_BYTES) return null;
        byte[] buf = new byte[(int) len];
        try (FileInputStream fis = new FileInputStream(peFile)) {
            int off = 0, r; while (off < buf.length && (r = fis.read(buf, off, buf.length - off)) > 0) off += r;
            return off >= 64 ? extractBestIconBytes(buf) : null;
        } catch (IOException ignored) { return null; }
    }

    public static Bitmap loadGameIcon(File peFile, String fallbackTitle, int sizePx) {
        int sz = Math.max(24, Math.min(256, sizePx));
        byte[] raw = extractBestIconFromFile(peFile);
        if (raw != null && raw.length > 0) {
            try {
                Bitmap dec = BitmapFactory.decodeByteArray(raw, 0, raw.length);
                if (dec != null) {
                    if (dec.getWidth() == sz && dec.getHeight() == sz) return dec;
                    Bitmap sc = Bitmap.createScaledBitmap(dec, sz, sz, true);
                    if (sc != dec) dec.recycle();
                    return sc;
                }
            } catch (RuntimeException ignored) {}
        }
        return makeMonogram(fallbackTitle, sz);
    }

    private static Bitmap makeMonogram(String title, int sz) {
        Bitmap bmp = Bitmap.createBitmap(sz, sz, Bitmap.Config.ARGB_8888);
        Canvas c = new Canvas(bmp);
        float pad = Math.max(1.5f, sz * 0.04f), rad = sz * 0.22f;
        RectF r = new RectF(pad, pad, sz - pad, sz - pad);
        Paint p = new Paint(Paint.ANTI_ALIAS_FLAG);
        p.setColor(0xFF161A20); c.drawRoundRect(r, rad, rad, p);
        p.setStyle(Paint.Style.STROKE); p.setStrokeWidth(pad); p.setColor(0xCC38BDF8); c.drawRoundRect(r, rad, rad, p);
        p.setStyle(Paint.Style.FILL); p.setColor(0xFFE6EDF3); p.setTextAlign(Paint.Align.CENTER);
        p.setTypeface(Typeface.create(Typeface.SANS_SERIF, Typeface.BOLD)); p.setTextSize(sz * 0.42f);
        c.drawText(initials(title), sz * 0.5f, sz * 0.5f - (p.ascent() + p.descent()) * 0.5f, p);
        return bmp;
    }

    private static String initials(String title) {
        String s = title == null ? "" : title.trim();
        if (s.isEmpty()) return "EX";
        StringBuilder out = new StringBuilder(2);
        boolean next = true;
        for (int i = 0; i < s.length() && out.length() < 2; i++) {
            char c = s.charAt(i);
            if (Character.isLetterOrDigit(c)) { if (next) { out.append(Character.toUpperCase(c)); next = false; } } else next = true;
        }
        if (out.length() == 1) for (int i = 1; i < s.length(); i++) if (Character.isLetterOrDigit(s.charAt(i))) { out.append(Character.toUpperCase(s.charAt(i))); break; }
        return out.length() > 0 ? out.toString().toUpperCase(Locale.US) : "EX";
    }

    private static int walk3(byte[] pe, int base, int typeId, int nameId, boolean anyName) {
        long l1 = findDir(pe, base, 0, typeId, false);
        if (l1 < 0L || (l1 & 0x80000000L) == 0L) return -1;
        long l2 = findDir(pe, base, (int) (l1 & 0x7FFFFFFFL), nameId, anyName);
        if (l2 < 0L || (l2 & 0x80000000L) == 0L) return -1;
        long l3 = findDir(pe, base, (int) (l2 & 0x7FFFFFFFL), 0, true);
        return (l3 >= 0L && (l3 & 0x80000000L) == 0L) ? (int) l3 : -1;
    }

    private static long findDir(byte[] pe, int rsrcBase, int relOff, int targetId, boolean anyFirst) {
        long abs = (long) rsrcBase + (relOff & 0x7FFFFFFFL);
        if (abs < 0 || abs + 16L > pe.length) return -1L;
        int o = (int) abs, total = u16(pe, o + 12) + u16(pe, o + 14);
        if (total <= 0 || total > MAX_DIR_ENTRIES || abs + 16L + (long) total * 8L > pe.length) return -1L;
        for (int i = 0; i < total; i++) {
            int eo = o + 16 + i * 8; long id = u32(pe, eo), off = u32(pe, eo + 4);
            if (anyFirst || ((id & 0x80000000L) == 0L && (id & 0xFFFFL) == targetId)) return off;
        }
        return -1L;
    }

    private static int[] readDataEntry(byte[] pe, int rsrcBase, int relOff, long[] sVa, long[] sRaw, long[] sRawSz) {
        long abs = (long) rsrcBase + (relOff & 0x7FFFFFFFL);
        if (abs < 0 || abs + 16L > pe.length) return null;
        long rva = u32(pe, (int) abs), sz = u32(pe, (int) abs + 4);
        if (sz <= 0L || sz > MAX_ICON_BYTES) return null;
        int off = rvaToOff(pe.length, rva, sz, sVa, sRaw, sRawSz);
        return off >= 0 ? new int[]{ off, (int) sz } : null;
    }

    private static int rvaToOff(int peLen, long rva, long sz, long[] sVa, long[] sRaw, long[] sRawSz) {
        for (int i = 0; i < sVa.length; i++) if (rva >= sVa[i]) {
            long d = rva - sVa[i];
            if (d + sz <= sRawSz[i] && sRaw[i] + d + sz <= peLen) return (int) (sRaw[i] + d);
        }
        return -1;
    }

    private static int u16(byte[] b, int o) { return (b[o] & 0xFF) | ((b[o + 1] & 0xFF) << 8); }
    private static long u32(byte[] b, int o) { return (b[o] & 0xFFL) | ((b[o + 1] & 0xFFL) << 8) | ((b[o + 2] & 0xFFL) << 16) | ((b[o + 3] & 0xFFL) << 24); }
    private static void putU16(byte[] b, int o, int v) { b[o] = (byte) v; b[o + 1] = (byte) (v >>> 8); }
    private static void putU32(byte[] b, int o, int v) { b[o] = (byte) v; b[o + 1] = (byte) (v >>> 8); b[o + 2] = (byte) (v >>> 16); b[o + 3] = (byte) (v >>> 24); }
}
