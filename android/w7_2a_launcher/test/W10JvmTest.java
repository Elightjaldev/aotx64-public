package dev.aotx64.launcher;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.file.Files;
import java.nio.file.Path;

final class W10JvmTest {
    private static void check(Path path,byte[] content,String expected) throws IOException {
        Files.write(path,content);
        if (!expected.equals(PeMachine.badge(path.toFile()))) throw new AssertionError(expected);
    }
    static void run() throws IOException {
        Path path=Files.createTempFile("w10-", ".exe");
        try {
            ByteBuffer b=ByteBuffer.allocate(154).order(ByteOrder.LITTLE_ENDIAN);
            b.putShort(0,(short)0x5a4d).putInt(60,128).putInt(128,0x4550);
            b.putShort(132,(short)0x014c).putShort(152,(short)0x010b);
            check(path,b.array(),"x86 (WoW64)");
            b.putShort(132,(short)0x8664);
            check(path,b.array(),"");
            b.putShort(152,(short)0x020b);
            check(path,b.array(),"x64");
            b.putInt(60,-1);
            check(path,b.array(),"");
            b.putInt(60,128).putInt(128,0);
            check(path,b.array(),"");
            check(path,new byte[1],"");
        } finally { Files.delete(path); }
        System.out.println("W10 PE Machine: x86/x64 and malformed headers OK");
    }
}
