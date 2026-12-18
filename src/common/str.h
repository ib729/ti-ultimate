#ifndef TI_COMMON_STR_H
#define TI_COMMON_STR_H
#include <stddef.h>
#include <stdint.h>
void ti_fmt_size(char *dst, size_t cap, uint64_t bytes);
void ti_fmt_hex(char *dst, size_t cap, const void *p, size_t n);
const char *ti_method_name(uint16_t method);
const char *ti_basename(const char *path);
int ti_stricmp(const char *a, const char *b);
#endif
