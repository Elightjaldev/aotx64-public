package dev.aotx64.launcher;

import java.util.LinkedHashSet;
import java.util.Locale;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/** No Android or JSON dependency: test with the same strings as the UI. */
final class CompatRadar {
    private static final Pattern DLL = Pattern.compile("(?i)([a-z0-9_+.-]+\\.(?:dll|drv))\\b");
    private static final Pattern FUNCTION = Pattern.compile(
            "(?i)(?:unimplemented function|function|wine_dbg_stub[: ]*)\\s*['\"]?([^\\s,'\"]+)");
    private static final Pattern ISA = Pattern.compile(
            "(?i)no-i386-decoder|SIGILL|illegal instruction|unsupported opcode|\\bAVX2?\\b|\\bx87\\b|\\bS1A\\b");
    private static void add(Set<String> set,String s) {
        if (set.size()<5) set.add(s.substring(0,Math.min(96,s.length())));
    }
    static int suggestion(String log, int code) {
        String l=log==null?"":log.toLowerCase(Locale.ROOT);
        if (code==0 || l.contains("нет dll") || l.contains("нет функции") || l.contains("status_dll_not_found")) return -1;
        if (l.contains("unsupported graphics card") || l.contains("unsupported gpu") || l.contains("insufficient video memory")) return PlaySettings.GPU;
        return code==0xc0000005 || l.contains("access violation") ? PlaySettings.JIT : -1;
    }
    static String describe(String log, String machine, String backend, int code) {
        Set<String> dll=new LinkedHashSet<>(), fn=new LinkedHashSet<>(), isa=new LinkedHashSet<>();
        boolean missing=code==0xc0000135;
        for (String line:log.split("\n")) {
            String lc=line.toLowerCase(Locale.ROOT);
            Matcher lib=DLL.matcher(line), fun=FUNCTION.matcher(line), op=ISA.matcher(line);
            // Optional OpenVR and OpenXR probes are not failed imports.
            if (lc.contains(":warn:module:load_dll")) continue;
            boolean status=lc.contains("status_dll_not_found") || lc.contains("c0000135");
            missing |= status;
            if (lc.contains("unimplemented function") || lc.contains("wine_dbg_stub") ||
                    (lc.contains("function") && lc.contains("not found"))) {
                String name=fun.find()?fun.group(1):"wine_dbg_stub";
                if (lib.find() && !name.contains(".")) name=lib.group(1)+"!"+name;
                add(fn,name);
            } else if (status || (lc.contains("import_dll") && lc.contains("not found"))) {
                if (lib.find()) add(dll,lib.group(1));
            }
            if (op.find() && !lc.contains("x87_probe") && !lc.contains("s1a_hits")
                    && !lc.matches(".* s1a [0-9a-f]{2}:[0-9]+.*"))
                add(isa,line.substring(op.start()).trim());
        }
        String s=machine+" · "+backend+String.format(Locale.ROOT," · ec=0x%08x",code);
        if (!dll.isEmpty() || missing) s+="\nНет DLL: "+(dll.isEmpty()?"STATUS_DLL_NOT_FOUND":String.join(", ",dll));
        if (!fn.isEmpty()) s+="\nНет функции: "+String.join(", ",fn);
        if (!isa.isEmpty()) s+="\nISA: "+String.join("; ",isa);
        return s;
    }
}
