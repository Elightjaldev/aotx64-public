package dev.aotx64.launcher;

import static android.view.KeyEvent.*;
import static android.view.MotionEvent.*;
import java.util.Map;

final class W9JvmTest {
    private static void require(boolean ok) { if (!ok) throw new AssertionError("W9 play"); }
    static void run() {
        PlaySettings opts=new PlaySettings(Map.of("sound",1,"size",0,"jit",1,"volume",-1,"pad","bad","scale",1,"hud",1,"deadzone",24));
        require(opts.width()==854 && opts.height()==480 && opts.volume()==0 && opts.values[PlaySettings.VOLUME]==80);
        GameLibraryStore.GameProfile g=new GameLibraryStore.GameProfile(); g.id="tld"; opts.apply(g);
        require(!g.fastFp && g.upscaleMode==2 && g.hudMode==LauncherBridge.HUD_OFF && g.args.contains("854") && opts.values[4]==0);
        require(g.tsoMode==LauncherBridge.TSO_BARRIER);
        Map<String,?> prefs=Map.of("volume",67,"exe:/a/fps",2,"exe:/a/gpu",1,"exe:/b/gpu",-1,
                "exe:/a/hud",2,"exe:/a/input",1,"exe:/a/env","LANG=ru_RU.UTF-8","exe:/a/dll","d3dx9_43=n,b");
        PlaySettings first=new PlaySettings(prefs,"/a"), b=new PlaySettings(prefs,"/b");
        first.apply(g);
        require(g.fpsLimit==40 && g.hudMode==LauncherBridge.HUD_ENGINEER && first.mouse());
        require(g.envKv.equals("LANG=ru_RU.UTF-8\nW13_DLL=d3dx9_43=n,b\nW13_GPU=4096"));
        require(LauncherBridge.filterEnvKv(g.envKv,null).equals(g.envKv));
        b.apply(g);
        require(g.fpsLimit==0 && g.envKv.isEmpty() && g.fastFp && g.tsoMode==LauncherBridge.TSO_LRCPC2);
        require(!b.mouse() && b.volume()==67 && b.hud()==LauncherBridge.HUD_PILL);
        for (String invalid:new String[]{"WINEPREFIX=x","HOME=/","PATH=x","W13_GPU=8192","LD_PRELOAD=x","LANG=a\nLANG=b","LANG=a\rb"})
            require(!PlaySettings.valid(invalid,""));
        for (String invalid:new String[]{"dxgi=n","msvcp140=n,b;d3d9=b","xaudio2_7=b;xaudio2_7=n,b","msvcp140=n","msvcp140=b;"})
            require(!PlaySettings.valid("",invalid));
        require(PlaySettings.valid("LANG=ru_RU.UTF-8\nGAME_MODE=1","d3dx9_43=n,b;msvcp140=b"));
        System.out.println("W13 EXE profiles, Strict/Fast, env/DLL, FPS, GPU, HUD and mouse OK");
        require(CompatRadar.suggestion("unsupported GPU",1)==PlaySettings.GPU);
        require(CompatRadar.suggestion("access violation",1)==PlaySettings.JIT);
        require(CompatRadar.suggestion("Нет DLL: foo.dll",0xc0000005)==-1 && CompatRadar.suggestion("DXVK",0)==-1);
        PadState p=new PadState();
        int[] codes={KEYCODE_BUTTON_A,KEYCODE_BUTTON_B,KEYCODE_BUTTON_X,KEYCODE_BUTTON_Y,KEYCODE_BUTTON_L1,KEYCODE_BUTTON_R1,
            KEYCODE_BUTTON_L2,KEYCODE_BUTTON_R2,KEYCODE_BUTTON_THUMBL,KEYCODE_BUTTON_THUMBR,KEYCODE_BUTTON_START,KEYCODE_BUTTON_SELECT,
            KEYCODE_BUTTON_MODE,KEYCODE_DPAD_UP,KEYCODE_DPAD_DOWN,KEYCODE_DPAD_LEFT,KEYCODE_DPAD_RIGHT};
        int[] bits={4096,8192,16384,32768,256,512,65536,131072,64,128,16,32,1024,1,2,4,8};
        for (int i=0;i<codes.length;i++) {
            require(p.key(codes[i],true) && p.keys==bits[i]);
            require(p.key(codes[i],false) && p.keys==0);
        }
        require(!p.key(KEYCODE_VOLUME_UP,true) && !p.key(KEYCODE_VOLUME_DOWN,true));
        float[] a=new float[32]; a[AXIS_X]=.1f; a[AXIS_Y]=1; a[AXIS_Z]=-1; a[AXIS_RZ]=-1; a[AXIS_BRAKE]=.5f;
        a[AXIS_GAS]=1; a[AXIS_HAT_X]=-1; a[AXIS_HAT_Y]=1;
        p.axes(a,.2f,true); require(p.lx==0 && p.ly==-32768 && p.rx==-32768 && p.ry==32767 && p.lt==128 && p.rt==255 && p.hat==6);
        a[AXIS_BRAKE]=a[AXIS_GAS]=0; a[AXIS_LTRIGGER]=1; a[AXIS_RTRIGGER]=.5f;
        a[AXIS_RX]=1; a[AXIS_RY]=1; a[AXIS_HAT_X]=1; a[AXIS_HAT_Y]=-1;
        p.axes(a,.15f,false); require(p.rx==32767 && p.ry==-32768 && p.hat==9 && p.lt==255 && p.rt==128);
        for (int[] size:new int[][]{{2800,1272},{1280,720},{854,480},{2400,1080}}) {
            PadState.Touch t=new PadState.Touch(); t.resize(size[0],size[1]);
            for (int i=0;i<t.x.length;i++) {
                float x=(t.x[i]+t.margin)*t.scale,y=t.y[i]*t.scale;
                require(t.r[i]>0 && t.hit(x,y)==i && t.down(31-i,x,y));
                require(x>=t.r[i]*t.scale && y>=t.r[i]*t.scale && size[0]-x>=t.r[i]*t.scale && size[1]-y>=t.r[i]*t.scale);
                for (int j=0;j<i;j++) require(Math.hypot(t.x[i]-t.x[j],t.y[i]-t.y[j])>t.r[i]+t.r[j]);
            }
            t.move(31,0,t.y[0]*t.scale); require(t.pad.lx==-32768 && t.pad.keys!=0);
            for (int i=t.x.length-1;i>=0;i--) {
                t.up(31-i); require(t.find(31-i)<0 && (t.pad.keys&PadState.Touch.BIT[i])==0);
                if (i!=0) require(t.owner[0]==31);
            }
            require(t.pad.lx==0 && t.pad.keys==0);
        }
        System.out.println("PASS W9 settings, buttons, axes, 17 pointer IDs, four aspect ratios");
    }
}
