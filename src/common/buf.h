#ifndef TIU_COMMON_BUF_H
#define TIU_COMMON_BUF_H
#include <stddef.h>
#include <stdint.h>

typedef struct { uint8_t *data; size_t len, cap; } tiu_buf;

void tiu_buf_init(tiu_buf *b);
void tiu_buf_free(tiu_buf *b);
void tiu_buf_reset(tiu_buf *b);
int  tiu_buf_reserve(tiu_buf *b, size_t need);
int  tiu_buf_append(tiu_buf *b, const void *p, size_t n);
int  tiu_buf_put8(tiu_buf *b, uint8_t v);
int  tiu_buf_appendf(tiu_buf *b, const char *fmt, ...);

int  tiu_buf_read_file(const char *path, tiu_buf *out);
int  tiu_buf_read_stdin(tiu_buf *out);
int  tiu_io_write(const char *path, const void *data, size_t n);
#endif
