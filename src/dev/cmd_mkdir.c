#include "cli.h"
#include "common/err.h"
#include "common/json.h"
#include "dev/fs.h"
#include "dev/session.h"
#include <stdarg.h>
#include <stdio.h>
#include <string.h>

static int bad(const char *fmt, ...) {
    va_list ap;
    fputs("ti: ", stderr);
    va_start(ap, fmt);
    vfprintf(stderr, fmt, ap);
    va_end(ap);
    fputs("\nusage: ti dev mkdir PATH\n", stderr);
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

int ti_cmd_dev_mkdir(int argc, char **argv) {
    const char *path = NULL;
    ti_session *s = NULL;
    ti_dev_entry entry;
    ti_json j;
    int rc, i, only_pos = 0, npos = 0;

    for (i = 0; i < argc; i++) {
        const char *t = argv[i];
        if (!only_pos && !strcmp(t, "--")) { only_pos = 1; continue; }
        if (!only_pos && t[0] == '-' && t[1]) return bad("unknown option: %s", t);
        if (npos++) return bad("unexpected argument: %s", t);
        path = t;
    }
    if (!path) return bad("missing device path");
    if (!path[0]) return bad("empty device path");

    rc = dev_open(&s);
    if (rc != TI_OK) return rc;

    memset(&entry, 0, sizeof entry);
    if (ti_fs_attr(s, path, &entry) == TI_OK) {
        ti_session_close(s);
        ti_error_set(TI_E_DEVICE, "%s already exists on the device", path);
        return TI_E_DEVICE;
    }

    if (ti_g.dry_run) {
        fprintf(stderr, "ti: would create %s\n", path);
    } else {
        rc = ti_fs_mkdir(s, path);
        if (rc != TI_OK) {
            char detail[TI_ERRMSG];
            snprintf(detail, sizeof detail, "%s", ti_err.msg[0] ? ti_err.msg : "rejected");
            ti_session_close(s);
            ti_error_set(TI_E_DEVICE, "cannot create %s: %s", path, detail);
            return TI_E_DEVICE;
        }
        ti_progress("created %s", path);
    }
    ti_session_close(s);

    if (ti_g.json) {
        ti_json_init(&j);
        ti_json_obj_open(&j);
        ti_json_key(&j, "path");
        ti_json_str(&j, path);
        ti_json_key(&j, "dry_run");
        ti_json_bool(&j, ti_g.dry_run);
        ti_json_obj_close(&j);
        printf("%s\n", ti_json_text(&j));
        ti_json_free(&j);
    }
    return TI_OK;
}
