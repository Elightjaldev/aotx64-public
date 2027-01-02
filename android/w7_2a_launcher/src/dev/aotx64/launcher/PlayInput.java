package dev.aotx64.launcher;

import android.app.Activity;
import android.hardware.input.InputManager;
import android.view.*;
import static android.view.KeyEvent.*;
import static android.view.MotionEvent.*;

/** Main-thread owner. Touch merges with slot zero; the second controller is independent. */
final class PlayInput implements InputManager.InputDeviceListener {
    final InputManager manager;
    final PadState[] pads={new PadState(),new PadState()};
    final int[] ids={-1,-1};
    final float[] axes=new float[32];
    private static final int[] AXES={AXIS_X,AXIS_Y,AXIS_RX,AXIS_RY,AXIS_Z,AXIS_RZ,AXIS_HAT_X,AXIS_HAT_Y,
        AXIS_LTRIGGER,AXIS_RTRIGGER,AXIS_BRAKE,AXIS_GAS};
    private static final int[] KEYS={KEYCODE_DPAD_UP,KEYCODE_DPAD_DOWN,KEYCODE_DPAD_LEFT,KEYCODE_DPAD_RIGHT,
        KEYCODE_ENTER,KEYCODE_ESCAPE,KEYCODE_X,KEYCODE_Y,KEYCODE_W,KEYCODE_S,KEYCODE_A,KEYCODE_D};
    final VirtualGamepadView view;
    int mode,held,mouse;
    boolean keyboard,esc;
    // Visibility is not hot-unplug. Once advertised, keep a neutral virtual
    // controller even while the player hides the overlay or uses WASD.
    private boolean virtualAttached;
    PlayInput(Activity a,int mode,boolean aim) {
        manager=a.getSystemService(InputManager.class); this.mode=mode;
        view=new VirtualGamepadView(a,()->send(0)); view.touch.mouse=aim;
    }
    void resume() { manager.registerInputDeviceListener(this,null); refresh(); }
    void pause() { manager.unregisterInputDeviceListener(this); release(); }
    void release() { for (PadState p:pads) p.clear(); view.reset(); send(1); }
    public void onInputDeviceAdded(int id) { refresh(); }
    public void onInputDeviceRemoved(int id) { refresh(); }
    public void onInputDeviceChanged(int id) { refresh(); }
    boolean physical() { return ids[0]>=0; }
    void refresh() {
        int a=-1,b=-1;
        for (int id:manager.getInputDeviceIds()) {
            InputDevice d=manager.getInputDevice(id);
            if (d==null || d.isVirtual() || !(d.supportsSource(InputDevice.SOURCE_GAMEPAD)||d.supportsSource(InputDevice.SOURCE_JOYSTICK))) continue;
            if (a<0) a=id; else if (b<0) b=id;
        }
        if (ids[0]!=a) pads[0].clear(); if (ids[1]!=b) pads[1].clear();
        ids[0]=a; ids[1]=b; update();
    }
    void update() {
        boolean show=mode==1 || (mode==0 && !physical());
        virtualAttached|=show;
        view.setVisibility(show?View.VISIBLE:View.GONE); view.reset(); send(1);
    }
    int slot(int id) { return ids[1]==id && id>=0?1:0; }
    boolean motion(MotionEvent e,float dead) {
        int s=slot(e.getDeviceId()); InputDevice dev=e.getDevice();
        for (int axis:AXES) axes[axis]=e.getAxisValue(axis);
        boolean z=dev!=null?dev.getMotionRange(AXIS_Z)!=null:axes[AXIS_Z]!=0 || axes[AXIS_RZ]!=0;
        pads[s].axes(axes,dead,z); send(s); return true;
    }
    boolean key(KeyEvent e) {
        int s=slot(e.getDeviceId());
        if (!pads[s].key(e.getKeyCode(),e.getAction()==KeyEvent.ACTION_DOWN)) return false;
        send(s); return true;
    }
    static void vk(int code,boolean pressed) { LauncherBridge.nativeSendKeyEvent(LauncherBridge.androidVk(code),LauncherBridge.androidScan(code),pressed); }
    void send(int s) {
        PadState p=pads[s],t=view.touch.pad;
        boolean touch=s==0 && virtualAttached && view.getVisibility()==View.VISIBLE;
        int k=p.keys|p.hat|(touch?t.keys:0);
        int lx=touch && view.touch.owner[0]>=0?t.lx:p.lx,ly=touch && view.touch.owner[0]>=0?t.ly:p.ly;
        boolean aim=touch && !view.touch.mouse && view.touch.owner[1]>=0;
        int lt=Math.max(p.left(),touch?t.left():0),rt=Math.max(p.right(),touch?t.right():0);
        boolean keys=keyboard && s==0;
        LauncherBridge.nativeSendGamepadState(s,ids[s]>=0 || (s==0 && virtualAttached),keys?0:k&0xffff,
            keys?0:lt,keys?0:rt,keys?0:lx,keys?0:ly,keys?0:(aim?t.rx:p.rx),keys?0:(aim?t.ry:p.ry),ids[s]>=0);
        if (s!=0) return;
        boolean escape=(k&PadState.ESC)!=0;
        if (escape!=esc) { esc=escape; vk(KEYCODE_ESCAPE,esc); }
        int bits=keys?(k&15)|((k>>8)&240)|(ly>12000?256:ly< -12000?512:0)|(lx< -12000?1024:lx>12000?2048:0):0;
        for (int i=0;i<KEYS.length;i++) if (((bits^held)&(1<<i))!=0) vk(KEYS[i],(bits&(1<<i))!=0);
        held=bits;
        int btn=keys?(rt>100?1:0)|(lt>100?2:0):0;
        if (mouse!=btn) { mouse=btn; LauncherBridge.nativeSendMouseEvent(LauncherBridge.MOUSE_TRACKPAD,0,0,btn,0,true); }
    }
}
