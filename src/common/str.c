#include "common/str.h"
#include <stdio.h>
#include <string.h>

void tiu_fmt_size(char *dst, size_t cap, uint64_t bytes) {
    static const char *unit[] = { "B", "K", "M", "G", "T" };
    double v = (double)bytes;
    size_t i = 0;
    while (v >= 1024.0 && i + 1 < sizeof unit / sizeof *unit) { v /= 1024.0; i++; }
    if (i == 0) snprintf(dst, cap, "%llu B", (unsigned long long)bytes);
    else snprintf(dst, cap, "%.1f %s", v, unit[i]);
}

void tiu_fmt_hex(char *dst, size_t cap, const void *p, size_t n) {
    static const char *d = "0123456789abcdef";
    const uint8_t *b = p;
    size_t i, o = 0;
    if (!dst || cap == 0) return;
    for (i = 0; i < n && o + 2 < cap; i++) {
        dst[o++] = d[b[i] >> 4];
        dst[o++] = d[b[i] & 0xF];
    }
    dst[o] = '\0';
}

const char *tiu_method_name(uint16_t method) {
    switch (method) {
    case 0:  return "stored";
    case 8:  return "deflate";
    case 13: return "ti-encrypted";
    default: return "unknown";
    }
}

const char *tiu_basename(const char *path) {
    const char *s;
    if (!path) return "";
    s = strrchr(path, '/');
    return s ? s + 1 : path;
}

int tiu_stricmp(const char *a, const char *b) {
    unsigned char ca, cb;
    if (a == b) return 0;
    if (!a) return -1;
    if (!b) return 1;
    do {
        ca = (unsigned char)*a++;
        cb = (unsigned char)*b++;
        if (ca >= 'A' && ca <= 'Z') ca = (unsigned char)(ca - 'A' + 'a');
        if (cb >= 'A' && cb <= 'Z') cb = (unsigned char)(cb - 'A' + 'a');
    } while (ca && ca == cb);
    return (int)ca - (int)cb;
}
