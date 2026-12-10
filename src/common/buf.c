#include "common/buf.h"
#include "common/alloc.h"
#include "common/err.h"
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

void tiu_buf_init(tiu_buf *b) { b->data = NULL; b->len = 0; b->cap = 0; }

void tiu_buf_free(tiu_buf *b) {
    tiu_free(b->data);
    tiu_buf_init(b);
}

void tiu_buf_reset(tiu_buf *b) { b->len = 0; }

int tiu_buf_reserve(tiu_buf *b, size_t need) {
    size_t cap;
    uint8_t *p;
    if (need <= b->cap) return TIU_OK;
    cap = b->cap ? b->cap : 256;
    while (cap < need) {
        if (cap > (size_t)-1 / 2) { tiu_error_set(TIU_E_IO, "buffer too large"); return TIU_E_IO; }
        cap *= 2;
    }
    p = tiu_realloc(b->data, cap);
    if (!p) return TIU_E_IO;
    b->data = p;
    b->cap = cap;
    return TIU_OK;
}

int tiu_buf_append(tiu_buf *b, const void *p, size_t n) {
    int rc;
    if (n == 0) return TIU_OK;
    rc = tiu_buf_reserve(b, b->len + n);
    if (rc) return rc;
    memcpy(b->data + b->len, p, n);
    b->len += n;
    return TIU_OK;
}

int tiu_buf_put8(tiu_buf *b, uint8_t v) { return tiu_buf_append(b, &v, 1); }

int tiu_buf_appendf(tiu_buf *b, const char *fmt, ...) {
    va_list ap;
    int n;
    va_start(ap, fmt);
    n = vsnprintf(NULL, 0, fmt, ap);
    va_end(ap);
    if (n < 0) { tiu_error_set(TIU_E_IO, "format error"); return TIU_E_IO; }
    if (tiu_buf_reserve(b, b->len + (size_t)n + 1)) return TIU_E_IO;
    va_start(ap, fmt);
    vsnprintf((char *)b->data + b->len, (size_t)n + 1, fmt, ap);
    va_end(ap);
    b->len += (size_t)n;
    return TIU_OK;
}

static int read_stream(FILE *f, tiu_buf *out) {
    uint8_t chunk[65536];
    size_t got;
    while ((got = fread(chunk, 1, sizeof chunk, f)) > 0) {
        if (tiu_buf_append(out, chunk, got)) return TIU_E_IO;
    }
    if (ferror(f)) { tiu_error_set(TIU_E_IO, "read error"); return TIU_E_IO; }
    return TIU_OK;
}

int tiu_buf_read_stdin(tiu_buf *out) { return read_stream(stdin, out); }

int tiu_buf_read_file(const char *path, tiu_buf *out) {
    FILE *f;
    int rc;
    if (!path) return TIU_E_USAGE;
    if (strcmp(path, "-") == 0) return tiu_buf_read_stdin(out);
    f = fopen(path, "rb");
    if (!f) { tiu_error_set(TIU_E_IO, "cannot open %s", path); return TIU_E_IO; }
    rc = read_stream(f, out);
    if (fclose(f) != 0 && rc == TIU_OK) { tiu_error_set(TIU_E_IO, "close failed on %s", path); rc = TIU_E_IO; }
    return rc;
}

int tiu_io_write(const char *path, const void *data, size_t n) {
    FILE *f;
    if (!path) return TIU_E_USAGE;
    if (strcmp(path, "-") == 0) {
        if (n && fwrite(data, 1, n, stdout) != n) { tiu_error_set(TIU_E_IO, "write error on stdout"); return TIU_E_IO; }
        return TIU_OK;
    }
    f = fopen(path, "wb");
    if (!f) { tiu_error_set(TIU_E_IO, "cannot create %s", path); return TIU_E_IO; }
    if (n && fwrite(data, 1, n, f) != n) {
        fclose(f);
        remove(path);
        tiu_error_set(TIU_E_IO, "write error on %s", path);
        return TIU_E_IO;
    }
    if (fclose(f) != 0) { remove(path); tiu_error_set(TIU_E_IO, "close failed on %s", path); return TIU_E_IO; }
    return TIU_OK;
}
