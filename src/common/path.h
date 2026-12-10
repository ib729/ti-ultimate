#ifndef TIU_COMMON_PATH_H
#define TIU_COMMON_PATH_H
#include <stddef.h>
int tiu_path_mkdirs(const char *path);
int tiu_path_join(char *dst, size_t cap, const char *a, const char *b);
int tiu_path_dirname(char *dst, size_t cap, const char *path);
int tiu_write_atomic(const char *path, const void *data, size_t n);
#endif
