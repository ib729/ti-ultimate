#ifndef TI_COMMON_BUF_H
#define TI_COMMON_BUF_H
#include <stddef.h>
#include <stdint.h>

typedef struct { uint8_t *data; size_t len, cap; } ti_buf;

void ti_buf_init(ti_buf *b);
void ti_buf_free(ti_buf *b);
void ti_buf_reset(ti_buf *b);
int  ti_buf_reserve(ti_buf *b, size_t need);
int  ti_buf_append(ti_buf *b, const void *p, size_t n);
int  ti_buf_put8(ti_buf *b, uint8_t v);
int  ti_buf_appendf(ti_buf *b, const char *fmt, ...);

int  ti_buf_read_file(const char *path, ti_buf *out);
int  ti_buf_read_stdin(ti_buf *out);
int  ti_io_write(const char *path, const void *data, size_t n);
#endif
