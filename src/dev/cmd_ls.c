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
    return TI_E_USAGE;
}

static int dev_open(ti_session **out) {
    char detail[TI_ERRMSG];
    int rc = ti_session_open(out);
    if (rc == TI_OK) return TI_OK;
    snprintf(detail, sizeof detail, "%s", ti_err.msg[0] ? ti_err.msg : "no device");
    ti_error_set(TI_E_DEVICE, "no calculator on the usb transport: %s", detail);
    return TI_E_DEVICE;
}

/* The session's own words have to be taken before the session goes away: a
   disconnect that fails clears the error, which would hide what went wrong. */
static int dev_fail(const char *detail, const char *fmt, ...) {
    char what[TI_ERRMSG];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(what, sizeof what, fmt, ap);
    va_end(ap);
    ti_error_set(TI_E_DEVICE, "%s: %s", what, detail);
    return TI_E_DEVICE;
}

static int cmp_name(const void *a, const void *b) {
    const ti_dev_entry *x = (const ti_dev_entry *)a;
    const ti_dev_entry *y = (const ti_dev_entry *)b;
    return strncmp(x->name, y->name, sizeof x->name);
}

int ti_cmd_dev_ls(int argc, char **argv) {
    const char *path = "/";
    ti_session *s = NULL;
    ti_dev_list list;
    ti_json j;
    char name[256];
    char detail[TI_ERRMSG];
    int rc, i, only_pos = 0, npos = 0;

    for (i = 0; i < argc; i++) {
        const char *t = argv[i];
        if (!only_pos && !strcmp(t, "--")) { only_pos = 1; continue; }
        if (!only_pos && t[0] == '-' && t[1]) return bad("unknown option: %s", t);
        if (npos++) return bad("unexpected argument: %s", t);
        path = t;
    }

    rc = dev_open(&s);
    if (rc != TI_OK) return rc;

    list.v = NULL;
    list.n = 0;
    rc = ti_fs_list(s, path, &list);
    snprintf(detail, sizeof detail, "%s", ti_err.msg[0] ? ti_err.msg : "request rejected");
    ti_session_close(s);
    s = NULL;
    if (rc != TI_OK) {
        ti_dev_list_free(&list);
        return dev_fail(detail, "cannot list %s", path);
    }

    /* The device returns its own order; sort like ls so output is stable. */
    if (list.n > 1) qsort(list.v, list.n, sizeof *list.v, cmp_name);

    if (ti_g.json) {
        ti_json_init(&j);
        ti_json_obj_open(&j);
        ti_json_key(&j, "path");
        ti_json_str(&j, path);
        ti_json_key(&j, "entries");
        ti_json_arr_open(&j);
        for (i = 0; i < (int)list.n; i++) {
            const ti_dev_entry *e = &list.v[i];
            snprintf(name, sizeof name, "%.*s", (int)sizeof e->name, e->name);
            ti_json_obj_open(&j);
            ti_json_key(&j, "name");
            ti_json_str(&j, name);
            ti_json_key(&j, "size");
            ti_json_uint(&j, e->size);
            ti_json_key(&j, "dir");
            ti_json_bool(&j, e->is_dir);
            ti_json_obj_close(&j);
        }
        ti_json_arr_close(&j);
        ti_json_obj_close(&j);
        printf("%s\n", ti_json_text(&j));
        ti_json_free(&j);
    } else {
        for (i = 0; i < (int)list.n; i++) {
            const ti_dev_entry *e = &list.v[i];
            char size[32];
            ti_fmt_size(size, sizeof size, e->size);
            /* The date is seconds since device reset: never print it as a date. */
            printf("%c %10s  %.*s\n", e->is_dir ? 'd' : '-', size,
                   (int)sizeof e->name, e->name);
        }
    }

    ti_dev_list_free(&list);
    return TI_OK;
}
