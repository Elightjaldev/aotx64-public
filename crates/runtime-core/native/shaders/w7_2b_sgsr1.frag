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

float fastLanczos2(float x) {
    float d2 = min(x, 4.0);
    float wA = d2 - 4.0;
    float wB = d2 * wA - wA;
    wA *= wA;
    return wB * wA;
}

vec4 gatherLuma(vec2 uv) {
    return 0.299 * textureGather(u_src, uv, 0)
         + 0.587 * textureGather(u_src, uv, 1)
         + 0.114 * textureGather(u_src, uv, 2);
}

void main() {
    vec2 pos = v_uv * pc.src_size - 0.5;
    vec2 f = fract(pos);
    vec2 base = (floor(pos) + 0.5) * pc.rcp_src_size;
    vec2 r = pc.rcp_src_size;

    /* Core 2x2 quad RGB via textureGather: w=(0,0) z=(1,0) x=(0,1) y=(1,1). */
    vec2 q0 = base + 0.5 * r;
    vec4 gR = textureGather(u_src, q0, 0);
    vec4 gG = textureGather(u_src, q0, 1);
    vec4 gB = textureGather(u_src, q0, 2);
    vec4 l0 = 0.299 * gR + 0.587 * gG + 0.114 * gB;

    /* Outer 8 cross+box taps via 4 surrounding textureGather quads. */
    vec4 lTL = gatherLuma(base + vec2(-0.5, -0.5) * r); /* z=(0,-1), x=(-1,0) */
    vec4 lTR = gatherLuma(base + vec2( 1.5, -0.5) * r); /* w=(1,-1), y=(2,0) */
    vec4 lBL = gatherLuma(base + vec2(-0.5,  1.5) * r); /* w=(-1,1), y=(0,2) */
    vec4 lBR = gatherLuma(base + vec2( 1.5,  1.5) * r); /* z=(2,1),  x=(1,2) */

    /* Edge-adaptive directional metric from core + axial gradients. */
    float dx = abs(l0.z - l0.w) + abs(l0.y - l0.x) + 0.5 * abs(lTR.y - lTL.x);
    float dy = abs(l0.x - l0.w) + abs(l0.y - l0.z) + 0.5 * abs(lBL.y - lTL.z);
    float edge = clamp((dx - dy) / (dx + dy + 1e-4), -1.0, 1.0);
    vec2 aniso = vec2(1.0 + 0.35 * edge, 1.0 - 0.35 * edge);

    /* 12-tap anisotropic Lanczos-2 luma reconstruction. */
    vec2 off[12] = vec2[12](
        vec2(0.0, 0.0), vec2(1.0, 0.0), vec2(0.0, 1.0), vec2(1.0, 1.0),
        vec2(0.0, -1.0), vec2(1.0, -1.0), vec2(-1.0, 0.0), vec2(2.0, 0.0),
        vec2(-1.0, 1.0), vec2(2.0, 1.0), vec2(0.0, 2.0), vec2(1.0, 2.0)
    );
    float tap[12] = float[12](
        l0.w, l0.z, l0.x, l0.y,
        lTL.z, lTR.w, lTL.x, lTR.y,
        lBL.w, lBR.z, lBL.y, lBR.x
    );
    float lsum = 0.0, wsum = 0.0;
    for (int i = 0; i < 12; ++i) {
        vec2 d = (off[i] - f) * aniso;
        float w = fastLanczos2(dot(d, d));
        lsum += tap[i] * w;
        wsum += w;
    }
    float reconL = lsum / max(wsum, 1e-5);
    vec3 baseRgb = texture(u_src, v_uv).rgb;
    float baseL = dot(baseRgb, vec3(0.299, 0.587, 0.114));
    float s = clamp(pc.sharpness, 0.0, 1.0);
    float lMin = min(min(l0.w, l0.z), min(l0.x, l0.y));
    float lMax = max(max(l0.w, l0.z), max(l0.x, l0.y));
    float deltaL = (clamp(reconL, lMin, lMax) - baseL) * mix(0.65, 1.35, s);
    vec3 cMin = vec3(min(min(gR.w, gR.z), min(gR.x, gR.y)),
                     min(min(gG.w, gG.z), min(gG.x, gG.y)),
                     min(min(gB.w, gB.z), min(gB.x, gB.y)));
    vec3 cMax = vec3(max(max(gR.w, gR.z), max(gR.x, gR.y)),
                     max(max(gG.w, gG.z), max(gG.x, gG.y)),
                     max(max(gB.w, gB.z), max(gB.x, gB.y)));
    o_color = vec4(clamp(baseRgb + deltaL, cMin, cMax), 1.0);
}
