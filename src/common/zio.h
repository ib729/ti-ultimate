#ifndef TI_COMMON_ZIO_H
#define TI_COMMON_ZIO_H
#include "common/buf.h"
#include <stddef.h>
#include <stdint.h>
uint32_t ti_crc32(const void *p, size_t n);
int ti_inflate(const void *src, size_t n, size_t out_limit, ti_buf *out);
int ti_deflate(const void *src, size_t n, int level, ti_buf *out);
#endif
