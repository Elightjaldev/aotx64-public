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

float luma(vec3 c) { return dot(c, vec3(0.299, 0.587, 0.114)); }

vec3 catmull4(vec3 p0, vec3 p1, vec3 p2, vec3 p3, float t) {
    float t2 = t * t, t3 = t2 * t;
    return 0.5 * ((2.0 * p1) + (-p0 + p2) * t
        + (2.0 * p0 - 5.0 * p1 + 4.0 * p2 - p3) * t2
        + (-p0 + 3.0 * p1 - 3.0 * p2 + p3) * t3);
}

void main() {
    vec2 pos = v_uv * pc.src_size - 0.5;
    vec2 f = fract(pos);
    vec2 base = (floor(pos) + 0.5) * pc.rcp_src_size;
    vec2 r = pc.rcp_src_size;

    /* 6-tap directional neighborhood: 4-tap axial Catmull-Rom + 2 diagonal probes. */
    vec3 cC = texture(u_src, v_uv).rgb;
    vec3 cL = texture(u_src, base + vec2(-1.0, f.y) * r).rgb;
    vec3 c0 = texture(u_src, base + vec2( 0.0, f.y) * r).rgb;
    vec3 c1 = texture(u_src, base + vec2( 1.0, f.y) * r).rgb;
    vec3 cR = texture(u_src, base + vec2( 2.0, f.y) * r).rgb;
    vec3 cU = texture(u_src, base + vec2(f.x, -1.0) * r).rgb;
    vec3 cD = texture(u_src, base + vec2(f.x,  2.0) * r).rgb;
    vec3 cT = texture(u_src, base + vec2(f.x,  0.0) * r).rgb;
    vec3 cB = texture(u_src, base + vec2(f.x,  1.0) * r).rgb;

    vec3 hScale = catmull4(cL, c0, c1, cR, f.x);
    vec3 vScale = catmull4(cU, cT, cB, cD, f.y);
    float gx = abs(luma(c1) - luma(c0)) + 0.5 * abs(luma(cR) - luma(cL));
    float gy = abs(luma(cB) - luma(cT)) + 0.5 * abs(luma(cD) - luma(cU));
    float dirW = clamp(gx / (gx + gy + 1e-4), 0.0, 1.0);
    vec3 scaled = mix(vScale, hScale, dirW);

    /* Crisp UI/text CAS unsharp mask controlled by pc.sharpness. */
    vec3 nMin = min(min(c0, c1), min(cT, cB));
    vec3 nMax = max(max(c0, c1), max(cT, cB));
    vec3 avg4 = 0.25 * (c0 + c1 + cT + cB);
    float s = clamp(pc.sharpness, 0.0, 1.0);
    vec3 casAmp = sqrt(clamp(min(nMin, 1.0 - nMax) / max(nMax, vec3(1e-4)), 0.0, 1.0));
    vec3 outRgb = scaled + (scaled - avg4) * (casAmp * mix(0.0, 0.85, s));
    outRgb = clamp(mix(cC, outRgb, 0.85), min(nMin, cC), max(nMax, cC));
    o_color = vec4(clamp(outRgb, 0.0, 1.0), 1.0);
}
