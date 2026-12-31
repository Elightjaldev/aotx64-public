#ifndef AOTX_W5_MAPS_H
#define AOTX_W5_MAPS_H

#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

struct aotx_wx_scan {
    bool maps_read_ok;
    uint32_t aotx_rwxp_count;
    uint32_t aotx_wx_count;
    uint32_t total_rwxp_count;
    uint32_t total_rwxs_count;
    uint32_t total_wx_count;
    char diag[768];
};

typedef bool (*aotx_maps_line_cb)(uint64_t lo, uint64_t hi, const char perms[5],
                                  const char *line, void *user);

static inline void aotx_maps_json_escape(char *out, size_t size, const char *text) {
    if (!size) return;
    size_t n = 0;
    for (; text && *text && n + 1 < size; ++text) {
        unsigned char c = (unsigned char)*text;
        if (c == '"' || c == '\\') {
            if (n + 2 >= size) break;
            out[n++] = '\\';
        }
        out[n++] = (c < 32u || c >= 127u) ? '?' : (char)c;
    }
    out[n] = '\0';
}

/* Fail-closed /proc/self/maps parser (W5-F6 & W5-F7).
 * Rejects missing files, 0-byte streams, truncated lines (no '\n'), malformed
 * address/perms fields, and read errors. Counts ALL W+X mappings (rwxp, rwxs,
 * -wxp, -wxs) and attributes project-owned W+X regardless of private/shared. */
static inline bool aotx_scan_maps_stream(FILE *f, aotx_maps_line_cb is_own,
                                         aotx_maps_line_cb on_line, void *user,
                                         struct aotx_wx_scan *out) {
    if (!out) return false;
    *out = (struct aotx_wx_scan){0};
    if (!f) return false;
    char line[4096], raw_diag[384] = {0};
    bool seen = false, ok = true;
    while (fgets(line, sizeof(line), f)) {
        if (!strchr(line, '\n')) { ok = false; break; }
        unsigned long long lo = 0, hi = 0;
        char perms[8] = {0};
        if (sscanf(line, "%llx-%llx %7s", &lo, &hi, perms) != 3 ||
            strlen(perms) != 4u || lo > hi) {
            ok = false;
            break;
        }
        seen = true;
        line[strcspn(line, "\n")] = '\0';
        if (on_line) (void)on_line((uint64_t)lo, (uint64_t)hi, perms, line, user);
        if (perms[1] != 'w' || perms[2] != 'x') continue;
        out->total_wx_count++;
        int is_rwxp = (strcmp(perms, "rwxp") == 0);
        int is_rwxs = (strcmp(perms, "rwxs") == 0);
        if (is_rwxp) out->total_rwxp_count++;
        if (is_rwxs) out->total_rwxs_count++;
        if (is_own && is_own((uint64_t)lo, (uint64_t)hi, perms, line, user)) {
            out->aotx_wx_count++;
            if (is_rwxp) out->aotx_rwxp_count++;
        }
        size_t used = strlen(raw_diag);
        if (used + 4u < sizeof(raw_diag))
            snprintf(raw_diag + used, sizeof(raw_diag) - used, "%s%s", used ? "; " : "", line);
    }
    ok = ok && seen && !ferror(f);
    if (!ok) {
        *out = (struct aotx_wx_scan){0};
        return false;
    }
    aotx_maps_json_escape(out->diag, sizeof(out->diag), raw_diag);
    out->maps_read_ok = true;
    return true;
}

static inline bool aotx_scan_maps_path(const char *path, aotx_maps_line_cb is_own,
                                       aotx_maps_line_cb on_line, void *user,
                                       struct aotx_wx_scan *out) {
    if (!out) return false;
    *out = (struct aotx_wx_scan){0};
    if (!path) return false;
    FILE *f = fopen(path, "r");
    if (!f) return false;
    bool ok = aotx_scan_maps_stream(f, is_own, on_line, user, out);
    if (fclose(f) != 0) {
        *out = (struct aotx_wx_scan){0};
        return false;
    }
    return ok;
}

#endif
