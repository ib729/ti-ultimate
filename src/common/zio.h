#ifndef TIU_COMMON_ZIO_H
#define TIU_COMMON_ZIO_H
#include "common/buf.h"
#include <stddef.h>
#include <stdint.h>
uint32_t tiu_crc32(const void *p, size_t n);
int tiu_inflate(const void *src, size_t n, size_t out_limit, tiu_buf *out);
int tiu_deflate(const void *src, size_t n, int level, tiu_buf *out);
#endif
