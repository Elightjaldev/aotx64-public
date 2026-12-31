#version 450

layout(set = 0, binding = 0) uniform sampler2D u_src;
layout(push_constant) uniform PC {
    vec2 src_size;
    vec2 dst_size;
    vec2 rcp_src_size;
    float sharpness;
    uint flags;
} pc;

layout(location = 0) in vec2 v_uv;
layout(location = 0) out vec4 o_color;

void main() {
    vec2 src = max(pc.src_size, vec2(1.0));
    vec2 dst_px = v_uv * pc.dst_size;
    float ratio = min(pc.dst_size.x / src.x, pc.dst_size.y / src.y);
    float scale = floor(ratio);
    float useScale = (scale >= 1.0) ? scale : max(ratio, 1e-6);
    vec2 box = src * useScale;
    vec2 origin = (scale >= 1.0) ? floor((pc.dst_size - box) * 0.5)
                                 : (pc.dst_size - box) * 0.5;
    vec2 local = dst_px - origin;
    if (local.x < 0.0 || local.y < 0.0 || local.x >= box.x || local.y >= box.y) {
        o_color = vec4(0.0, 0.0, 0.0, 1.0);
        return;
    }
    vec2 uv = (floor(local / useScale) + 0.5) * pc.rcp_src_size;
    o_color = vec4(texture(u_src, uv).rgb, 1.0);
}
