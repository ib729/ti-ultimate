#include "common/buf.h"
#include "common/alloc.h"
#include "common/err.h"
#include "common/path.h"
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

void ti_buf_init(ti_buf *b) { b->data = NULL; b->len = 0; b->cap = 0; }

void ti_buf_free(ti_buf *b) {
    ti_free(b->data);
    ti_buf_init(b);
}

void ti_buf_reset(ti_buf *b) { b->len = 0; }

int ti_buf_reserve(ti_buf *b, size_t need) {
    size_t cap;
    uint8_t *p;
    if (need <= b->cap) return TI_OK;
    cap = b->cap ? b->cap : 256;
    while (cap < need) {
        if (cap > (size_t)-1 / 2) { ti_error_set(TI_E_IO, "buffer too large"); return TI_E_IO; }
        cap *= 2;
    }
    p = ti_realloc(b->data, cap);
    if (!p) return TI_E_IO;
    b->data = p;
    b->cap = cap;
    return TI_OK;
}

int ti_buf_append(ti_buf *b, const void *p, size_t n) {
    int rc;
    if (n == 0) return TI_OK;
    if (n > (size_t)-1 - b->len) { ti_error_set(TI_E_IO, "buffer too large"); return TI_E_IO; }
    rc = ti_buf_reserve(b, b->len + n);
    if (rc) return rc;
    memcpy(b->data + b->len, p, n);
    b->len += n;
    return TI_OK;
}

int ti_buf_put8(ti_buf *b, uint8_t v) { return ti_buf_append(b, &v, 1); }

int ti_buf_appendf(ti_buf *b, const char *fmt, ...) {
    va_list ap;
    int n;
    va_start(ap, fmt);
    n = vsnprintf(NULL, 0, fmt, ap);
    va_end(ap);
    if (n < 0) { ti_error_set(TI_E_IO, "format error"); return TI_E_IO; }
    if ((size_t)n >= (size_t)-1 - b->len) {
        ti_error_set(TI_E_IO, "buffer too large");
        return TI_E_IO;
    }
    if (ti_buf_reserve(b, b->len + (size_t)n + 1)) return TI_E_IO;
    va_start(ap, fmt);
    vsnprintf((char *)b->data + b->len, (size_t)n + 1, fmt, ap);
    va_end(ap);
    b->len += (size_t)n;
    return TI_OK;
}

static int read_stream(FILE *f, ti_buf *out) {
    uint8_t chunk[65536];
    size_t got;
    while ((got = fread(chunk, 1, sizeof chunk, f)) > 0) {
        if (ti_buf_append(out, chunk, got)) return TI_E_IO;
    }
    if (ferror(f)) { ti_error_set(TI_E_IO, "read error"); return TI_E_IO; }
    return TI_OK;
}

int ti_buf_read_stdin(ti_buf *out) { return read_stream(stdin, out); }

int ti_buf_read_file(const char *path, ti_buf *out) {
    FILE *f;
    int rc;
    if (!path) { ti_error_set(TI_E_USAGE, "null path"); return TI_E_USAGE; }
    if (strcmp(path, "-") == 0) return ti_buf_read_stdin(out);
    f = fopen(path, "rb");
    if (!f) { ti_error_set(TI_E_IO, "cannot open %s", path); return TI_E_IO; }
    rc = read_stream(f, out);
    if (fclose(f) != 0 && rc == TI_OK) { ti_error_set(TI_E_IO, "close failed on %s", path); rc = TI_E_IO; }
    return rc;
}

int ti_io_write(const char *path, const void *data, size_t n) {
    /* Never truncate an existing destination in place: a failed write would
       leave the user with nothing. ti_write_atomic writes a sibling temp and
       renames only on success. */
    return ti_write_atomic(path, data, n);
}
