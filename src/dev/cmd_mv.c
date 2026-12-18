#include "cli.h"
#include "common/err.h"
#include "common/json.h"
#include "dev/fs.h"
#include "dev/session.h"
#include <stdarg.h>
#include <stdbool.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

static int bad(const char *fmt, ...) {
    va_list ap;
    fputs("ti: ", stderr);
    va_start(ap, fmt);
    vfprintf(stderr, fmt, ap);
    va_end(ap);
    fputs("\nusage: ti dev mv [-f] SRC DST\n", stderr);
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

static bool read_yes(void) {
    char line[16];
    if (!fgets(line, sizeof line, stdin)) return false;
    return line[0] == 'y' || line[0] == 'Y';
}

int ti_cmd_dev_mv(int argc, char **argv) {
    const char *src = NULL, *dst = NULL;
    ti_session *s = NULL;
    ti_dev_entry entry;
    ti_json j;
    bool force = false, exists = false;
    char detail[TI_ERRMSG];
    int rc, i, npos = 0, only_pos = 0;

    for (i = 0; i < argc; i++) {
        const char *t = argv[i];
        if (!only_pos && !strcmp(t, "--")) { only_pos = 1; continue; }
        if (!only_pos && !strcmp(t, "--force")) { force = true; continue; }
        if (!only_pos && t[0] == '-' && t[1] == '-') return bad("unknown option: %s", t);
        if (!only_pos && t[0] == '-' && t[1]) {
            const char *p;
            for (p = t + 1; *p; p++) {
                if (*p != 'f') return bad("unknown option: -%c", *p);
                force = true;
            }
            continue;
        }
        if (npos == 0) src = t;
        else if (npos == 1) dst = t;
        else return bad("unexpected argument: %s", t);
        npos++;
    }
    if (!src || !dst) return bad("expected a source and a destination");
    if (!src[0] || !dst[0]) return bad("empty device path");
    if (!strcmp(src, dst)) return bad("source and destination are the same: %s", src);

    rc = dev_open(&s);
    if (rc != TI_OK) return rc;

    memset(&entry, 0, sizeof entry);
    if (ti_fs_attr(s, src, &entry) != TI_OK) {
        snprintf(detail, sizeof detail, "%s", ti_err.msg[0] ? ti_err.msg : "rejected");
        ti_session_close(s);
        ti_error_set(TI_E_DEVICE, "cannot read %s: %s", src, detail);
        return TI_E_DEVICE;
    }

    memset(&entry, 0, sizeof entry);
    if (ti_fs_attr(s, dst, &entry) == TI_OK) exists = true;

    if (exists && !ti_g.dry_run && !force) {
        if (!isatty(STDIN_FILENO)) {
            ti_session_close(s);
            return bad("%s exists on the device: pass -f to replace it", dst);
        }
        fprintf(stderr, "ti: moving %s onto %s destroys the latter: continue? [y/N] ", src, dst);
        fflush(stderr);
        if (!read_yes()) {
            fprintf(stderr, "ti: skipped %s\n", dst);
            ti_session_close(s);
            return TI_OK;
        }
    }
    if (ti_g.dry_run) {
        if (exists) fprintf(stderr, "ti: would destroy %s\n", dst);
        fprintf(stderr, "ti: would move %s to %s\n", src, dst);
        ti_session_close(s);
        s = NULL;
    } else {
        rc = ti_fs_move(s, src, dst);
        if (rc != TI_OK) {
            snprintf(detail, sizeof detail, "%s", ti_err.msg[0] ? ti_err.msg : "rejected");
            ti_session_close(s);
            ti_error_set(TI_E_DEVICE, "cannot move %s to %s: %s", src, dst, detail);
            return TI_E_DEVICE;
        }
        /* Only now, once the device has taken it: a refused move must never
           leave a log claiming the destination is gone. */
        if (exists) fprintf(stderr, "ti: replaced %s\n", dst);
        ti_progress("moved %s to %s", src, dst);
        ti_session_close(s);
        s = NULL;
    }

    if (ti_g.json) {
        ti_json_init(&j);
        ti_json_obj_open(&j);
        ti_json_key(&j, "from");
        ti_json_str(&j, src);
        ti_json_key(&j, "to");
        ti_json_str(&j, dst);
        ti_json_key(&j, "dry_run");
        ti_json_bool(&j, ti_g.dry_run);
        ti_json_obj_close(&j);
        printf("%s\n", ti_json_text(&j));
        ti_json_free(&j);
    }
    return TI_OK;
}
