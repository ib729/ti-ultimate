#ifndef TIU_COMMON_STR_H
#define TIU_COMMON_STR_H
#include <stddef.h>
#include <stdint.h>
void tiu_fmt_size(char *dst, size_t cap, uint64_t bytes);
void tiu_fmt_hex(char *dst, size_t cap, const void *p, size_t n);
const char *tiu_method_name(uint16_t method);
const char *tiu_basename(const char *path);
int tiu_stricmp(const char *a, const char *b);
#endif
