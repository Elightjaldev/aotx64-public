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

float fastLanczos2(float x) {
    float d2 = min(x, 4.0);
    float wA = d2 - 4.0;
    return (d2 * wA - wA) * (wA * wA);
}

void main() {
    vec2 pos = v_uv * pc.src_size - 0.5;
    vec2 f = fract(pos);
    vec2 base = (floor(pos) + 0.5) * pc.rcp_src_size;
    vec2 r = pc.rcp_src_size;

    /* 3x3 neighborhood around nearest anchor for structure-tensor edge orientation. */
    vec2 anchor = base + round(f) * r;
    vec2 fRel = f - round(f);
    vec3 cTL = texture(u_src, anchor + vec2(-1.0, -1.0) * r).rgb;
    vec3 cT  = texture(u_src, anchor + vec2( 0.0, -1.0) * r).rgb;
    vec3 cTR = texture(u_src, anchor + vec2( 1.0, -1.0) * r).rgb;
    vec3 cL  = texture(u_src, anchor + vec2(-1.0,  0.0) * r).rgb;
    vec3 cC  = texture(u_src, anchor).rgb;
    vec3 cR  = texture(u_src, anchor + vec2( 1.0,  0.0) * r).rgb;
    vec3 cBL = texture(u_src, anchor + vec2(-1.0,  1.0) * r).rgb;
    vec3 cB  = texture(u_src, anchor + vec2( 0.0,  1.0) * r).rgb;
    vec3 cBR = texture(u_src, anchor + vec2( 1.0,  1.0) * r).rgb;

    float lTL = luma(cTL), lT = luma(cT), lTR = luma(cTR);
    float lL  = luma(cL),  lC = luma(cC), lR  = luma(cR);
    float lBL = luma(cBL), lB = luma(cB), lBR = luma(cBR);

    /* Sobel gradients + structure tensor for continuous edge tangent & coherence. */
    float gx = (lTR + 2.0 * lR + lBR) - (lTL + 2.0 * lL + lBL);
    float gy = (lBL + 2.0 * lB + lBR) - (lTL + 2.0 * lT + lTR);
    float jxx = gx * gx, jyy = gy * gy, jxy = gx * gy;
    float tr = jxx + jyy;
    float disc = sqrt(max((jxx - jyy) * (jxx - jyy) + 4.0 * jxy * jxy, 0.0));
    float coh = clamp(disc / (tr + 0.02), 0.0, 1.0);
    float gLen = sqrt(tr + 1e-6);
    vec2 nrm = vec2(gx, gy) / gLen;
    vec2 tanDir = vec2(-nrm.y, nrm.x);

    /* Edge-directed anisotropic Lanczos-2: smooth along tangent, sharp across normal. */
    float sTan = mix(1.0, 0.65, coh);
    float sNrm = mix(1.0, 1.45, coh);
    vec3 taps[9] = vec3[9](cTL, cT, cTR, cL, cC, cR, cBL, cB, cBR);
    vec2 offs[9] = vec2[9](
        vec2(-1.0, -1.0), vec2(0.0, -1.0), vec2(1.0, -1.0),
        vec2(-1.0,  0.0), vec2(0.0,  0.0), vec2(1.0,  0.0),
        vec2(-1.0,  1.0), vec2(0.0,  1.0), vec2(1.0,  1.0)
    );
    vec3 sumC = vec3(0.0);
    float sumW = 0.0;
    for (int i = 0; i < 9; ++i) {
        vec2 d = offs[i] - fRel;
        float dt = dot(d, tanDir) * sTan;
        float dn = dot(d, nrm) * sNrm;
        float w = fastLanczos2(dt * dt + dn * dn);
        sumC += taps[i] * w;
        sumW += w;
    }
    vec3 recon = sumC / max(sumW, 1e-5);

    /* Local contrast-adaptive sharpening (CAS) clamped to 3x3 envelope. */
    vec3 nMin = min(min(min(cT, cB), min(cL, cR)), cC);
    vec3 nMax = max(max(max(cT, cB), max(cL, cR)), cC);
    vec3 amp = sqrt(clamp(min(nMin, 1.0 - nMax) / max(nMax, vec3(1e-4)), 0.0, 1.0));
    float peak = mix(0.0, 0.22, clamp(pc.sharpness, 0.0, 1.0));
    vec3 sharp = recon + (recon - 0.25 * (cT + cB + cL + cR)) * (amp * peak * 2.5);
    vec3 cMin3 = min(nMin, min(min(cTL, cTR), min(cBL, cBR)));
    vec3 cMax3 = max(nMax, max(max(cTL, cTR), max(cBL, cBR)));
    o_color = vec4(clamp(sharp, cMin3, cMax3), 1.0);
}
