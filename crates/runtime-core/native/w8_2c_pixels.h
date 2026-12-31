/* Private diagnostics, never part of the surface wire format. */
#ifndef W82C_PIXELS_H
#define W82C_PIXELS_H
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

struct w82c_rgb { uint32_t nonzero, max_rgb; };
struct w82c_upload { struct w82c_rgb rgb; uint32_t aspect, mode; bool staged; };

/* Check every frame up to the first non-black one, even if it is #11. */
static inline bool w82c_probe_due(uint32_t idx, bool saw_color) {
    return !saw_color || idx <= 10 || idx % 30 == 0;
}

/* Caller validates the plane extent. Ignore padding, X and alpha. */
static inline struct w82c_rgb w82c_pixels(const uint8_t *base, uint32_t w, uint32_t h,
                                         uint32_t row, uint32_t pixel) {
    struct w82c_rgb s = {0};
    for (uint32_t y = 0; y < h; ++y) {
        const uint8_t *line = base + (size_t)y * row;
        for (uint32_t x = 0; x < w; ++x) {
            const uint8_t *p = line + (size_t)x * pixel;
            unsigned m = p[0] > p[1] ? p[0] : p[1];
            if (m < p[2]) m = p[2];
            s.nonzero += m != 0;
            if (s.max_rgb < m) s.max_rgb = m;
        }
    }
    return s;
}

struct aotx_w72b_upscaler;
int w82c_present_rgba(struct aotx_w72b_upscaler *, const uint8_t *, uint32_t, uint32_t,
                     uint32_t, struct w82c_upload *);
#endif
