#include "cli.h"
#include "common/alloc.h"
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
    fputs("\nusage: ti dev rm [-f] PATH...\n", stderr);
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

/* Removes whatever the path names.  The device has one call for a file and a
   different one for an empty folder, and it answers a folder sent to the file
   call by refusing the request, so the two have to be told apart first. */
static int remove_one(ti_session *s, const char *path) {
    ti_dev_entry e;
    char first[TI_ERRMSG];
    int code, first_code;

    memset(&e, 0, sizeof e);
    if (ti_fs_attr(s, path, &e) == TI_OK)
        return e.is_dir ? ti_fs_rmdir(s, path) : ti_fs_delete(s, path);

    /* No attributes to go on: try the file call, then the folder one.  Keep the
       first failure's words, because the second attempt asks the wrong question
       about whatever the path really is. */
    ti_error_clear();
    if (ti_fs_delete(s, path) == TI_OK) return TI_OK;
    first_code = ti_err.code;
    snprintf(first, sizeof first, "%s", ti_err.msg);
    ti_error_clear();
    code = ti_fs_rmdir(s, path);
    if (code == TI_OK) return TI_OK;
    if (first[0]) ti_error_set(first_code, "%s", first);
    return first_code;
}

int ti_cmd_dev_rm(int argc, char **argv) {
    const char **paths, **done;
    ti_session *s = NULL;
    ti_json j;
    bool force = false;
    int i, npaths = 0, failed = 0, removed = 0, only_pos = 0, rc = TI_OK;
    char detail[TI_ERRMSG];

    paths = ti_alloc(sizeof *paths * (size_t)(argc > 0 ? argc : 1));
    done = ti_alloc(sizeof *done * (size_t)(argc > 0 ? argc : 1));
    if (!paths || !done) {
        ti_free(paths);
        ti_free(done);
        return TI_E_IO;
    }

    for (i = 0; i < argc; i++) {
        const char *t = argv[i];
        if (!only_pos && !strcmp(t, "--")) { only_pos = 1; continue; }
        if (!only_pos && !strcmp(t, "--force")) { force = true; continue; }
        if (!only_pos && t[0] == '-' && t[1] == '-') {
            rc = bad("unknown option: %s", t);
            goto out;
        }
        if (!only_pos && t[0] == '-' && t[1]) {
            const char *p;
            for (p = t + 1; *p; p++) {
                if (*p != 'f') {
                    rc = bad("unknown option: -%c", *p);
                    goto out;
                }
                force = true;
            }
            continue;
        }
        if (!t[0]) { rc = bad("empty device path"); goto out; }
        paths[npaths++] = t;
    }
    if (!npaths) { rc = bad("missing device path"); goto out; }

    if (!force && !ti_g.dry_run && !isatty(STDIN_FILENO)) {
        fputs("ti: refusing to delete without confirmation: "
              "pass -f to delete without asking\n", stderr);
        rc = TI_E_USAGE;
        goto out;
    }

    rc = dev_open(&s);
    if (rc != TI_OK) goto out;

    for (i = 0; i < npaths; i++) {
        const char *p = paths[i];
        if (ti_g.dry_run) {
            fprintf(stderr, "ti: would remove %s\n", p);
            done[removed++] = p;
            continue;
        }
        if (force) {
            fprintf(stderr, "ti: removing %s\n", p);
        } else {
            fprintf(stderr, "ti: remove %s? [y/N] ", p);
            fflush(stderr);
            if (!read_yes()) {
                fprintf(stderr, "ti: skipped %s\n", p);
                continue;
            }
        }
        ti_error_clear();
        if (remove_one(s, p) == TI_OK) {
            done[removed++] = p;
        } else {
            snprintf(detail, sizeof detail, "%s", ti_err.msg[0] ? ti_err.msg : "rejected");
            fprintf(stderr, "ti: cannot remove %s: %s\n", p, detail);
            failed++;
        }
    }
    ti_session_close(s);
    s = NULL;

    if (failed) {
        fprintf(stderr, "ti: %d of %d path(s) not removed\n", failed, npaths);
        ti_error_clear();
        rc = TI_E_DEVICE;
        goto out;
    }

    if (ti_g.json) {
        ti_json_init(&j);
        ti_json_obj_open(&j);
        ti_json_key(&j, "removed");
        ti_json_arr_open(&j);
        for (i = 0; i < removed; i++) ti_json_str(&j, done[i]);
        ti_json_arr_close(&j);
        ti_json_key(&j, "dry_run");
        ti_json_bool(&j, ti_g.dry_run);
        ti_json_obj_close(&j);
        printf("%s\n", ti_json_text(&j));
        ti_json_free(&j);
    }
    rc = TI_OK;

out:
    if (s) ti_session_close(s);
    ti_free(done);
    ti_free(paths);
    return rc;
}
