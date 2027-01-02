package dev.aotx64.launcher;

import android.content.Context;
import android.graphics.*;
import android.view.View;

/** Local, resolution-independent landscape emblems. No game files or downloads. */
final class GameTile extends View {
    private final Paint p=new Paint(Paint.ANTI_ALIAS_FLAG);
    private final Path path=new Path();
    private final int scene;
    GameTile(Context c,String id) { super(c); scene="tld".equals(id)?0:"lushfoil".equals(id)?1:2; }
    private void tree(Canvas c,float x,float y,float h,int color) {
        p.setColor(color);
        for (int i=0;i<3;i++) {
            float r=h*(.12f+.035f*i),b=y-h*(.42f-.21f*i);
            path.rewind(); path.moveTo(x-r,b); path.lineTo(x,b-h*.59f); path.lineTo(x+r,b); path.close(); c.drawPath(path,p);
        }
    }
    @Override protected void onDraw(Canvas c) {
        c.save(); c.scale(getWidth()/100f,getHeight()/72f);
        path.rewind(); path.addRoundRect(0,0,100,72,10,10,Path.Direction.CW); c.clipPath(path);
        p.setColor(scene==0?0xff648bb9:scene==1?0xffffca84:0xff9a8ac8); c.drawRect(0,0,100,72,p);
        p.setColor(scene==0?0xffd5efff:0xfffff1ce); c.drawCircle(69,22,12,p);
        if (scene==2) {
            p.setColor(0xff493f76);
            for (int i=0;i<10;i++) c.drawRect(i*10,28+(i*17)%22,i*10+10,72,p);
            p.setColor(0xff231f43); c.drawRect(0,55,100,72,p);
        } else {
            p.setColor(scene==0?0xff345988:0xffca795d);
            path.rewind(); path.moveTo(0,51); path.lineTo(32,14); path.lineTo(56,42); path.lineTo(76,29);
            path.lineTo(100,50); path.lineTo(100,72); path.lineTo(0,72); c.drawPath(path,p);
            if (scene==0) {
                p.setColor(0xffe6f4ff); path.rewind(); path.moveTo(18,30); path.lineTo(32,14); path.lineTo(45,29);
                path.lineTo(32,23); path.lineTo(29,29); path.lineTo(26,26); c.drawPath(path,p);
            }
            int fg=scene==0?0xff132642:0xff193e3c;
            p.setColor(scene==0?0xffb0d1ee:0xff5d9b8e); c.drawRect(0,47,100,72,p);
            p.setColor(fg); path.rewind(); path.moveTo(0,46); path.lineTo(54,63); path.lineTo(100,49);
            path.lineTo(100,72); path.lineTo(0,72); c.drawPath(path,p);
            tree(c,9,54,34,fg); tree(c,24,57,23,fg); tree(c,89,55,35,fg); tree(c,76,58,18,fg);
        }
        c.restore();
    }
}
