#ifndef TIU_COMMON_ALLOC_H
#define TIU_COMMON_ALLOC_H
#include <stddef.h>
void *tiu_alloc(size_t n);
void *tiu_zalloc(size_t n);
void *tiu_realloc(void *p, size_t n);
char *tiu_strdup(const char *s);
char *tiu_strndup(const char *s, size_t n);
void tiu_free(void *p);
#endif
