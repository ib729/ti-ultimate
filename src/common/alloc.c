#include "common/alloc.h"
#include "common/err.h"
#include <stdlib.h>
#include <string.h>

void *tiu_alloc(size_t n) {
    void *p = malloc(n ? n : 1);
    if (!p) tiu_error_set(TIU_E_IO, "out of memory (%zu bytes)", n);
    return p;
}

void *tiu_zalloc(size_t n) {
    void *p = calloc(1, n ? n : 1);
    if (!p) tiu_error_set(TIU_E_IO, "out of memory (%zu bytes)", n);
    return p;
}

void *tiu_realloc(void *p, size_t n) {
    void *q = realloc(p, n ? n : 1);
    if (!q) tiu_error_set(TIU_E_IO, "out of memory (%zu bytes)", n);
    return q;
}

char *tiu_strndup(const char *s, size_t n) {
    char *p;
    if (!s) return NULL;
    p = tiu_alloc(n + 1);
    if (!p) return NULL;
    memcpy(p, s, n);
    p[n] = '\0';
    return p;
}

char *tiu_strdup(const char *s) {
    return s ? tiu_strndup(s, strlen(s)) : NULL;
}

void tiu_free(void *p) {
    free(p);
}
