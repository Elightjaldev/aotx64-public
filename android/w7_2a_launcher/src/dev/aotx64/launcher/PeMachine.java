package dev.aotx64.launcher;

import java.io.File;
import java.io.IOException;
import java.io.RandomAccessFile;

/** Read only the DOS header, COFF machine and optional-header magic on the scan worker. */
final class PeMachine {
    static String badge(File file) {
        try (RandomAccessFile in=new RandomAccessFile(file,"r")) {
            if (in.readUnsignedShort()!=0x4d5a) return "";
            in.seek(60);
            long off=Integer.toUnsignedLong(Integer.reverseBytes(in.readInt()));
            if (off<64 || off>in.length()-26) return "";
            in.seek(off);
            if (in.readInt()!=0x50450000) return "";
            int machine=Short.toUnsignedInt(Short.reverseBytes(in.readShort()));
            in.seek(off+24);
            int magic=Short.toUnsignedInt(Short.reverseBytes(in.readShort()));
            if (machine==0x14c && magic==0x10b) return "x86 (WoW64)";
            if (machine==0x8664 && magic==0x20b) return "x64";
        } catch (IOException | SecurityException ignored) { /* removed or permission revoked */ }
        return "";
    }
}
