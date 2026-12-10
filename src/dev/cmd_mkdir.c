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
    fputs("tiu: ", stderr);
    va_start(ap, fmt);
    vfprintf(stderr, fmt, ap);
    va_end(ap);
    fputs("\nusage: tiu dev mkdir PATH\n", stderr);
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

int tiu_cmd_dev_mkdir(int argc, char **argv) {
    const char *path = NULL;
    tiu_session *s = NULL;
    tiu_dev_entry entry;
    tiu_json j;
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
    if (rc != TIU_OK) return rc;

    memset(&entry, 0, sizeof entry);
    if (tiu_fs_attr(s, path, &entry) == TIU_OK) {
        tiu_session_close(s);
        tiu_error_set(TIU_E_DEVICE, "%s already exists on the device", path);
        return TIU_E_DEVICE;
    }

    if (tiu_g.dry_run) {
        fprintf(stderr, "tiu: would create %s\n", path);
    } else {
        rc = tiu_fs_mkdir(s, path);
        if (rc != TIU_OK) {
            char detail[TIU_ERRMSG];
            snprintf(detail, sizeof detail, "%s", tiu_err.msg[0] ? tiu_err.msg : "rejected");
            tiu_session_close(s);
            tiu_error_set(TIU_E_DEVICE, "cannot create %s: %s", path, detail);
            return TIU_E_DEVICE;
        }
        tiu_progress("created %s", path);
    }
    tiu_session_close(s);

    if (tiu_g.json) {
        tiu_json_init(&j);
        tiu_json_obj_open(&j);
        tiu_json_key(&j, "path");
        tiu_json_str(&j, path);
        tiu_json_key(&j, "dry_run");
        tiu_json_bool(&j, tiu_g.dry_run);
        tiu_json_obj_close(&j);
        printf("%s\n", tiu_json_text(&j));
        tiu_json_free(&j);
    }
    return TIU_OK;
}
