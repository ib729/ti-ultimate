#include "common/alloc.h"
#include "common/err.h"
#include <stdlib.h>
#include <string.h>

void *ti_alloc(size_t n) {
    void *p = malloc(n ? n : 1);
    if (!p) ti_error_set(TI_E_IO, "out of memory (%zu bytes)", n);
    return p;
}

void *ti_zalloc(size_t n) {
    void *p = calloc(1, n ? n : 1);
    if (!p) ti_error_set(TI_E_IO, "out of memory (%zu bytes)", n);
    return p;
}

void *ti_realloc(void *p, size_t n) {
    void *q = realloc(p, n ? n : 1);
    if (!q) ti_error_set(TI_E_IO, "out of memory (%zu bytes)", n);
    return q;
}

char *ti_strndup(const char *s, size_t n) {
    char *p;
    size_t len = 0;
    if (!s) return NULL;
    while (len < n && s[len] != '\0') len++;
    if (len == (size_t)-1) { ti_error_set(TI_E_IO, "string too long"); return NULL; }
    p = ti_alloc(len + 1);
    if (!p) return NULL;
    memcpy(p, s, len);
    p[len] = '\0';
    return p;
}

char *ti_strdup(const char *s) {
    return s ? ti_strndup(s, strlen(s)) : NULL;
}

void ti_free(void *p) {
    free(p);
}
