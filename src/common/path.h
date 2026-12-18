#ifndef TI_COMMON_PATH_H
#define TI_COMMON_PATH_H
#include <stddef.h>
int ti_path_mkdirs(const char *path);
int ti_path_join(char *dst, size_t cap, const char *a, const char *b);
int ti_path_dirname(char *dst, size_t cap, const char *path);
int ti_write_atomic(const char *path, const void *data, size_t n);
#endif
