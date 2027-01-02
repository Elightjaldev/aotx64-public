package dev.aotx64.launcher;

import static android.view.KeyEvent.*;
import static android.view.MotionEvent.*;
import java.util.Arrays;

/** One owner per physical device. Keep HAT and digital keys independent. */
final class PadState {
    int keys,hat,lx,ly,rx,ry,lt,rt;
    static final int LT=65536,RT=131072,ESC=262144;
    static final int[] BUTTONS={KEYCODE_DPAD_UP,KEYCODE_DPAD_DOWN,KEYCODE_DPAD_LEFT,KEYCODE_DPAD_RIGHT,
        KEYCODE_BUTTON_START,KEYCODE_BUTTON_SELECT,KEYCODE_BUTTON_THUMBL,KEYCODE_BUTTON_THUMBR,
        KEYCODE_BUTTON_L1,KEYCODE_BUTTON_R1,KEYCODE_BUTTON_MODE,0,KEYCODE_BUTTON_A,KEYCODE_BUTTON_B,
        KEYCODE_BUTTON_X,KEYCODE_BUTTON_Y,KEYCODE_BUTTON_L2,KEYCODE_BUTTON_R2};
    boolean key(int code,boolean down) {
        for (int i=0;code!=0 && i<BUTTONS.length;i++) if (code==BUTTONS[i]) {
            if (down) keys|=1<<i; else keys&=~(1<<i);
            return true;
        }
        return false;
    }
    void clear() { keys=hat=lx=ly=rx=ry=lt=rt=0; }
    static int axis(float value,float dz) {
        float m=Math.abs(value);
        if (!(m>dz)) return 0;
        return Math.round(Math.min(1,(m-dz)/(1-dz))*(value<0?-32768:32767));
    }
    static int trig(float a,float b) { return Math.min(255,Math.max(0,Math.round(255*Math.max(a,b)))); }
    void axes(float[] a,float dz,boolean zPair) {
        lx=axis(a[AXIS_X],dz); ly=axis(-a[AXIS_Y],dz);
        rx=axis(a[zPair?AXIS_Z:AXIS_RX],dz); ry=axis(-a[zPair?AXIS_RZ:AXIS_RY],dz);
        lt=trig(a[AXIS_LTRIGGER],a[AXIS_BRAKE]); rt=trig(a[AXIS_RTRIGGER],a[AXIS_GAS]);
        float x=a[AXIS_HAT_X],y=a[AXIS_HAT_Y];
        hat=(x<-.5f?4:x>.5f?8:0)|(y<-.5f?1:y>.5f?2:0);
    }
    int left() { return (keys&LT)!=0?255:lt; }
    int right() { return (keys&RT)!=0?255:rt; }

    /** Geometry in a 800x360 design space. Capture pointer IDs, never pointer indices. */
    static final class Touch {
        static final String[] LABEL={"L","R","▲","▼","◀","▶","A","B","X","Y","LB","LT","RB","RT","Back","Start","Esc"};
        static final int[] BIT={0,0,1,2,4,8,4096,8192,16384,32768,256,LT,512,RT,32,16,ESC};
        final float[] x={98,582,208,208,171,245,701,745,657,701,63,125,737,675,340,460,400};
        final float[] y={196,281,234,308,271,271,239,195,195,151,82,82,82,82,315,315,315};
        final float[] r={52,52,21,21,21,21,26,26,26,26,26,26,26,26,25,25,25};
        final int[] owner=new int[x.length];
        final PadState pad=new PadState();
        float scale,margin,dx,dy;
        boolean mouse;
        Touch() { clear(); }
        void resize(int w,int h) {
            scale=Math.min(w/800f,h/360f); margin=(w/scale-800)/2;
            clear();
        }
        void clear() { Arrays.fill(owner,-1); pad.clear(); dx=dy=0; }
        int find(int id) { for (int i=0;i<owner.length;i++) if (owner[i]==id) return i; return -1; }
        int hit(float px,float py) {
            for (int i=0;i<x.length;i++) {
                float a=px/scale-margin-x[i],b=py/scale-y[i];
                if (a*a+b*b<=r[i]*r[i]) return i;
            }
            return -1;
        }
        boolean down(int id,float px,float py) {
            int i=hit(px,py);
            if (i<0 || owner[i]>=0 || find(id)>=0) return false;
            owner[i]=id; pad.keys|=BIT[i]; move(id,px,py); return true;
        }
        void move(int id,float px,float py) {
            int i=find(id);
            if (i<0 || i>1) return;
            float a=(px/scale-margin-x[i])/38,b=(py/scale-y[i])/38;
            float norm=Math.max(1,(float)Math.sqrt(a*a+b*b));
            int ax=axis(a/norm,.06f),ay=axis(-b/norm,.06f);
            if (i==0) { pad.lx=ax; pad.ly=ay; }
            else { pad.rx=ax; pad.ry=ay; dx=a/norm; dy=b/norm; }
        }
        void up(int id) {
            int i=find(id); if (i<0) return;
            owner[i]=-1; pad.keys&=~BIT[i];
            if (i==0) pad.lx=pad.ly=0;
            if (i==1) { pad.rx=pad.ry=0; dx=dy=0; }
        }
        int exportControlRects(float[] outLtrb, int offset) {
            if (outLtrb==null || scale<=0f) return 0;
            int n=0;
            for (int i=0;i<x.length && (offset+n+1)*4<=outLtrb.length;i++) {
                float cx=(x[i]+margin)*scale, cy=y[i]*scale, rad=r[i]*scale;
                int k=(offset+n)*4;
                outLtrb[k]=cx-rad; outLtrb[k+1]=cy-rad; outLtrb[k+2]=cx+rad; outLtrb[k+3]=cy+rad;
                n++;
            }
            return n;
        }
    }
}
