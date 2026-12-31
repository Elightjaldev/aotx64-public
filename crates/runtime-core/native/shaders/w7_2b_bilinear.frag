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
    o_color = vec4(texture(u_src, v_uv).rgb, 1.0);
}
