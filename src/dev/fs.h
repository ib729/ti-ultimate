#ifndef TI_DEV_FS_H
#define TI_DEV_FS_H
#include "common/buf.h"
#include "dev/session.h"
#include <stdbool.h>
#include <stdint.h>

typedef struct {
    char     name[240];
    uint64_t size;
    uint32_t date;   /* seconds since device reset, NOT epoch */
    bool     is_dir;
} ti_dev_entry;

typedef struct { ti_dev_entry *v; size_t n; } ti_dev_list;

int  ti_fs_list(ti_session *s, const char *path, ti_dev_list *out);
void ti_dev_list_free(ti_dev_list *l);
int  ti_fs_attr(ti_session *s, const char *path, ti_dev_entry *out);
int  ti_fs_get(ti_session *s, const char *path, ti_buf *out);
int  ti_fs_put(ti_session *s, const char *path, const void *data, size_t n);
int  ti_fs_delete(ti_session *s, const char *path);
int  ti_fs_mkdir(ti_session *s, const char *path);
int  ti_fs_rmdir(ti_session *s, const char *path);
int  ti_fs_move(ti_session *s, const char *src, const char *dst);
int  ti_fs_copy(ti_session *s, const char *src, const char *dst);
#endif
