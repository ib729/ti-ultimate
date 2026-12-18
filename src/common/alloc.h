#ifndef TI_COMMON_ALLOC_H
#define TI_COMMON_ALLOC_H
#include <stddef.h>
void *ti_alloc(size_t n);
void *ti_zalloc(size_t n);
void *ti_realloc(void *p, size_t n);
char *ti_strdup(const char *s);
char *ti_strndup(const char *s, size_t n);
void ti_free(void *p);
#endif
