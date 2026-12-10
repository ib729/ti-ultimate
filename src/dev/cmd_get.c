#include "cli.h"
#include "common/buf.h"
#include "common/err.h"
#include "common/json.h"
#include "common/path.h"
#include "common/str.h"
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
    fputs("\nusage: tiu dev get PATH [-o FILE]\n", stderr);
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

int tiu_cmd_dev_get(int argc, char **argv) {
    const char *src = NULL, *dst = NULL;
    tiu_session *s = NULL;
    tiu_buf data;
    tiu_json j;
    char size[32];
    int rc, i, only_pos = 0, npos = 0;

    for (i = 0; i < argc; i++) {
        const char *t = argv[i];
        if (!only_pos && !strcmp(t, "--")) { only_pos = 1; continue; }
        if (!only_pos && t[0] == '-' && t[1]) {
            if (!strcmp(t, "-o") || !strcmp(t, "--output")) {
                if (i + 1 >= argc) return bad("%s needs a file name", t);
                if (dst) return bad("destination given twice");
                dst = argv[++i];
            } else if (!strncmp(t, "--output=", 9)) {
                if (dst) return bad("destination given twice");
                dst = t + 9;
            } else if (t[1] == 'o' && t[2]) {
                if (dst) return bad("destination given twice");
                dst = t + 2;
            } else {
                return bad("unknown option: %s", t);
            }
            continue;
        }
        if (npos == 0) src = t;
        else if (npos == 1) {
            if (dst) return bad("destination given twice");
            dst = t;
        } else return bad("unexpected argument: %s", t);
        npos++;
    }
    if (!src) return bad("missing device path");
    if (!src[0]) return bad("empty device path");
    if (!dst) dst = "-";
    if (!dst[0]) return bad("empty output path");
    if (tiu_g.json && !strcmp(dst, "-")) return bad("--json needs -o FILE");

    rc = dev_open(&s);
    if (rc != TIU_OK) return rc;

    tiu_buf_init(&data);
    rc = tiu_fs_get(s, src, &data);
    if (rc != TIU_OK) {
        char detail[TIU_ERRMSG];
        snprintf(detail, sizeof detail, "%s", tiu_err.msg[0] ? tiu_err.msg : "request rejected");
        tiu_session_close(s);
        tiu_buf_free(&data);
        tiu_error_set(TIU_E_DEVICE, "cannot read %s: %s", src, detail);
        return TIU_E_DEVICE;
    }
    tiu_session_close(s);
    s = NULL;

    tiu_fmt_size(size, sizeof size, data.len);
    if (tiu_g.dry_run) {
        fprintf(stderr, "tiu: would write %s (%s) to %s\n", src, size,
                strcmp(dst, "-") ? dst : "stdout");
    } else {
        /* Written under a temporary name and renamed, so no half a file is left behind. */
        rc = tiu_write_atomic(dst, data.data, data.len);
        if (rc != TIU_OK) {
            tiu_buf_free(&data);
            return rc;
        }
        tiu_progress("get %s -> %s (%s)", src, strcmp(dst, "-") ? dst : "stdout", size);
    }

    if (tiu_g.json) {
        tiu_json_init(&j);
        tiu_json_obj_open(&j);
        tiu_json_key(&j, "path");
        tiu_json_str(&j, src);
        tiu_json_key(&j, "output");
        tiu_json_str(&j, dst);
        tiu_json_key(&j, "bytes");
        tiu_json_uint(&j, data.len);
        tiu_json_key(&j, "dry_run");
        tiu_json_bool(&j, tiu_g.dry_run);
        tiu_json_obj_close(&j);
        printf("%s\n", tiu_json_text(&j));
        tiu_json_free(&j);
    }
    tiu_buf_free(&data);
    return TIU_OK;
}
