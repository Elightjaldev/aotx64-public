package dev.aotx64.launcher;

import android.content.Context;
import android.graphics.*;
import android.view.*;
import static dev.aotx64.launcher.PadState.Touch;

final class VirtualGamepadView extends View {
    final Touch touch=new Touch();
    final Paint brush=new Paint(Paint.ANTI_ALIAS_FLAG);
    private final Runnable publish;
    private boolean running;
    VirtualGamepadView(Context ctx,Runnable publish) {
        super(ctx); this.publish=publish;
        brush.setTextAlign(Paint.Align.CENTER); brush.setTypeface(Typeface.DEFAULT_BOLD);
    }
    private final Runnable look=new Runnable(){
        public void run() {
            running=touch.mouse && touch.owner[1]>=0 && isShown();
            if (!running) return;
            LauncherBridge.nativeSendMouseEvent(LauncherBridge.MOUSE_FPS_RAW,touch.dx*13,touch.dy*13,0,0,true);
            postOnAnimation(this);
        }
    };
    void reset() { removeCallbacks(look); running=false; touch.clear(); invalidate(); publish.run(); }
    int exportControlRects(float[] outLtrb, int offset) {
        if (getVisibility()!=View.VISIBLE) return 0;
        return touch.exportControlRects(outLtrb, offset);
    }
    @Override protected void onDetachedFromWindow() { reset(); super.onDetachedFromWindow(); }
    @Override protected void onSizeChanged(int w,int h,int oldW,int oldH) {
        if (w>0 && h>0) touch.resize(w,h);
        reset();
    }
    @Override public boolean onTouchEvent(MotionEvent e) {
        int i=e.getActionIndex(),action=e.getActionMasked();
        if (action==MotionEvent.ACTION_CANCEL) { reset(); return true; }
        if (action==MotionEvent.ACTION_DOWN || action==MotionEvent.ACTION_POINTER_DOWN) {
            if (!touch.down(e.getPointerId(i),e.getX(i),e.getY(i))) return action!=MotionEvent.ACTION_DOWN;
        } else if (action==MotionEvent.ACTION_MOVE) {
            for (i=0;i<e.getPointerCount();i++) touch.move(e.getPointerId(i),e.getX(i),e.getY(i));
        } else touch.up(e.getPointerId(i));
        if (!running && touch.mouse && touch.owner[1]>=0) { running=true; postOnAnimation(look); }
        invalidate(); publish.run(); return true;
    }
    @Override protected void onDraw(Canvas c) {
        c.save(); c.scale(touch.scale,touch.scale); c.translate(touch.margin,0);
        for (int i=0;i<touch.x.length;i++) {
            float x=touch.x[i],y=touch.y[i],r=touch.r[i]; boolean held=touch.owner[i]>=0;
            brush.setStyle(Paint.Style.FILL); brush.setColor(held?0xb24adbaa:0x58101a26); c.drawCircle(x,y,r,brush);
            brush.setStyle(Paint.Style.STROKE); brush.setStrokeWidth(held?2:1);
            brush.setColor(held?0xffbeffe5:0x8ddfeefa); c.drawCircle(x,y,r,brush);
            brush.setStyle(Paint.Style.FILL);
            if (i<2) {
                x+=32*(i==0?touch.pad.lx:touch.pad.rx)/32768f; y-=32*(i==0?touch.pad.ly:touch.pad.ry)/32768f;
                brush.setColor(held?0xccbaffdf:0x60b5d3e2); c.drawCircle(x,y,21,brush);
            }
            float size=i<2||i>9?12:17;
            brush.setTextSize(size); brush.setColor(held?0xff08251e:i==6?0xdf86ffd0:i==7?0xdfffadaa:i==8?0xdf92caff:i==9?0xdfffda85:0xdff4f8ff);
            c.drawText(i==1 && touch.mouse?"Aim":Touch.LABEL[i],x,y+size*.35f,brush);
        }
        c.restore();
    }
}
