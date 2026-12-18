#include "cli.h"
#include "common/buf.h"
#include "common/err.h"
#include "common/json.h"
#include "common/path.h"
#include "common/str.h"
#include "dev/fs.h"
#include "dev/session.h"
#include <stdarg.h>
#include <stdbool.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static int bad(const char *fmt, ...) {
    va_list ap;
    fputs("ti: ", stderr);
    va_start(ap, fmt);
    vfprintf(stderr, fmt, ap);
    va_end(ap);
    fputs("\nusage: ti dev get PATH [-o FILE] [-f]\n", stderr);
    return TI_E_USAGE;
}

static bool read_yes(void) {
    char line[16];
    if (!fgets(line, sizeof line, stdin)) return false;
    return line[0] == 'y' || line[0] == 'Y';
}

static int dev_open(ti_session **out) {
    char detail[TI_ERRMSG];
    int rc = ti_session_open(out);
    if (rc == TI_OK) return TI_OK;
    snprintf(detail, sizeof detail, "%s", ti_err.msg[0] ? ti_err.msg : "no device");
    ti_error_set(TI_E_DEVICE, "no calculator on the usb transport: %s", detail);
    return TI_E_DEVICE;
}

int ti_cmd_dev_get(int argc, char **argv) {
    const char *src = NULL, *dst = NULL;
    bool force = false;
    ti_session *s = NULL;
    ti_buf data;
    ti_json j;
    struct stat st;
    char size[32];
    int rc, i, only_pos = 0, npos = 0;

    for (i = 0; i < argc; i++) {
        const char *t = argv[i];
        if (!only_pos && !strcmp(t, "--")) { only_pos = 1; continue; }
        if (!only_pos && t[0] == '-' && t[1]) {
            if (!strcmp(t, "-f") || !strcmp(t, "--force")) {
                force = true;
            } else if (!strcmp(t, "-o") || !strcmp(t, "--output")) {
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
    /* "-" reads as stdout everywhere else in this CLI; on the device side it
       would be a file with that name, so refuse the ambiguity. */
    if (!strcmp(src, "-")) return bad("the device path cannot be -");
    if (!dst) dst = "-";
    if (!dst[0]) return bad("empty output path");
    if (ti_g.json && !strcmp(dst, "-")) return bad("--json needs -o FILE");

    rc = dev_open(&s);
    if (rc != TI_OK) return rc;

    ti_buf_init(&data);
    rc = ti_fs_get(s, src, &data);
    if (rc != TI_OK) {
        char detail[TI_ERRMSG];
        int real = rc;
        snprintf(detail, sizeof detail, "%s", ti_err.msg[0] ? ti_err.msg : "request rejected");
        ti_session_close(s);
        ti_buf_free(&data);
        /* The device's answer was a format or I/O fault, not a missing link:
           keep the code ti_fs_get chose and only add the path to the words. */
        ti_error_set(real, "cannot read %s: %s", src, detail);
        return real;
    }
    ti_session_close(s);
    s = NULL;

    ti_fmt_size(size, sizeof size, data.len);
    if (ti_g.dry_run) {
        fprintf(stderr, "ti: would write %s (%s) to %s\n", src, size,
                strcmp(dst, "-") ? dst : "stdout");
    } else {
        if (strcmp(dst, "-") != 0 && stat(dst, &st) == 0 && !force) {
            if (!isatty(STDIN_FILENO)) {
                ti_buf_free(&data);
                return bad("%s exists: pass -f to overwrite it", dst);
            }
            fprintf(stderr, "ti: %s exists: overwrite? [y/N] ", dst);
            fflush(stderr);
            if (!read_yes()) {
                fprintf(stderr, "ti: left %s alone\n", dst);
                ti_buf_free(&data);
                return TI_OK;
            }
        }
        /* Written under a temporary name and renamed, so no half a file is left behind. */
        rc = ti_write_atomic(dst, data.data, data.len);
        if (rc != TI_OK) {
            ti_buf_free(&data);
            return rc;
        }
        ti_progress("get %s -> %s (%s)", src, strcmp(dst, "-") ? dst : "stdout", size);
    }

    if (ti_g.json) {
        ti_json_init(&j);
        ti_json_obj_open(&j);
        ti_json_key(&j, "path");
        ti_json_str(&j, src);
        ti_json_key(&j, "output");
        ti_json_str(&j, dst);
        ti_json_key(&j, "bytes");
        ti_json_uint(&j, data.len);
        ti_json_key(&j, "dry_run");
        ti_json_bool(&j, ti_g.dry_run);
        ti_json_obj_close(&j);
        printf("%s\n", ti_json_text(&j));
        ti_json_free(&j);
    }
    ti_buf_free(&data);
    return TI_OK;
}
