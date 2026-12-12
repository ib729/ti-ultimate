#include "cli.h"
#include "common/err.h"
#include "common/json.h"
#include "common/str.h"
#include "dev/fs.h"
#include "dev/session.h"
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int bad(const char *fmt, ...) {
    va_list ap;
    fputs("ti: ", stderr);
    va_start(ap, fmt);
    vfprintf(stderr, fmt, ap);
    va_end(ap);
    fputs("\nusage: ti dev ls [PATH]\n", stderr);
    return TIU_E_USAGE;
}

static int dev_open(tiu_session **out) {
    char detail[TIU_ERRMSG];
    int rc = tiu_session_open(out);
    if (rc == TIU_OK) return TIU_OK;
    snprintf(detail, sizeof detail, "%s", tiu_err.msg[0] ? tiu_err.msg : "no device");
    tiu_error_set(TIU_E_DEVICE, "no calculator on the usb transport: %s", detail);
    return TIU_E_DEVICE;
}

/* The session's own words have to be taken before the session goes away: a
   disconnect that fails clears the error, which would hide what went wrong. */
static int dev_fail(const char *detail, const char *fmt, ...) {
    char what[TIU_ERRMSG];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(what, sizeof what, fmt, ap);
    va_end(ap);
    tiu_error_set(TIU_E_DEVICE, "%s: %s", what, detail);
    return TIU_E_DEVICE;
}

static int cmp_name(const void *a, const void *b) {
    const tiu_dev_entry *x = (const tiu_dev_entry *)a;
    const tiu_dev_entry *y = (const tiu_dev_entry *)b;
    return strncmp(x->name, y->name, sizeof x->name);
}

int tiu_cmd_dev_ls(int argc, char **argv) {
    const char *path = "/";
    tiu_session *s = NULL;
    tiu_dev_list list;
    tiu_json j;
    char name[256];
    char detail[TIU_ERRMSG];
    int rc, i, only_pos = 0, npos = 0;

    for (i = 0; i < argc; i++) {
        const char *t = argv[i];
        if (!only_pos && !strcmp(t, "--")) { only_pos = 1; continue; }
        if (!only_pos && t[0] == '-' && t[1]) return bad("unknown option: %s", t);
        if (npos++) return bad("unexpected argument: %s", t);
        path = t;
    }

    rc = dev_open(&s);
    if (rc != TIU_OK) return rc;

    list.v = NULL;
    list.n = 0;
    rc = tiu_fs_list(s, path, &list);
    snprintf(detail, sizeof detail, "%s", tiu_err.msg[0] ? tiu_err.msg : "request rejected");
    tiu_session_close(s);
    s = NULL;
    if (rc != TIU_OK) {
        tiu_dev_list_free(&list);
        return dev_fail(detail, "cannot list %s", path);
    }

    /* The device returns its own order; sort like ls so output is stable. */
    if (list.n > 1) qsort(list.v, list.n, sizeof *list.v, cmp_name);

    if (tiu_g.json) {
        tiu_json_init(&j);
        tiu_json_obj_open(&j);
        tiu_json_key(&j, "path");
        tiu_json_str(&j, path);
        tiu_json_key(&j, "entries");
        tiu_json_arr_open(&j);
        for (i = 0; i < (int)list.n; i++) {
            const tiu_dev_entry *e = &list.v[i];
            snprintf(name, sizeof name, "%.*s", (int)sizeof e->name, e->name);
            tiu_json_obj_open(&j);
            tiu_json_key(&j, "name");
            tiu_json_str(&j, name);
            tiu_json_key(&j, "size");
            tiu_json_uint(&j, e->size);
            tiu_json_key(&j, "dir");
            tiu_json_bool(&j, e->is_dir);
            tiu_json_obj_close(&j);
        }
        tiu_json_arr_close(&j);
        tiu_json_obj_close(&j);
        printf("%s\n", tiu_json_text(&j));
        tiu_json_free(&j);
    } else {
        for (i = 0; i < (int)list.n; i++) {
            const tiu_dev_entry *e = &list.v[i];
            char size[32];
            tiu_fmt_size(size, sizeof size, e->size);
            /* The date is seconds since device reset: never print it as a date. */
            printf("%c %10s  %.*s\n", e->is_dir ? 'd' : '-', size,
                   (int)sizeof e->name, e->name);
        }
    }

    tiu_dev_list_free(&list);
    return TIU_OK;
}
