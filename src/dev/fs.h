#ifndef TIU_DEV_FS_H
#define TIU_DEV_FS_H
#include "common/buf.h"
#include "dev/session.h"
#include <stdbool.h>
#include <stdint.h>

typedef struct {
    char     name[240];
    uint64_t size;
    uint32_t date;   /* seconds since device reset, NOT epoch */
    bool     is_dir;
} tiu_dev_entry;

typedef struct { tiu_dev_entry *v; size_t n; } tiu_dev_list;

int  tiu_fs_list(tiu_session *s, const char *path, tiu_dev_list *out);
void tiu_dev_list_free(tiu_dev_list *l);
int  tiu_fs_attr(tiu_session *s, const char *path, tiu_dev_entry *out);
int  tiu_fs_get(tiu_session *s, const char *path, tiu_buf *out);
int  tiu_fs_put(tiu_session *s, const char *path, const void *data, size_t n);
int  tiu_fs_delete(tiu_session *s, const char *path);
int  tiu_fs_mkdir(tiu_session *s, const char *path);
int  tiu_fs_rmdir(tiu_session *s, const char *path);
int  tiu_fs_move(tiu_session *s, const char *src, const char *dst);
int  tiu_fs_copy(tiu_session *s, const char *src, const char *dst);
#endif
