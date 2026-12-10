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

static bool read_yes(void) {
    char line[16];
    if (!fgets(line, sizeof line, stdin)) return false;
    return line[0] == 'y' || line[0] == 'Y';
}

/* Removes whatever the path names.  The device has one call for a file and a
   different one for an empty folder, and it answers a folder sent to the file
   call by refusing the request, so the two have to be told apart first. */
static int remove_one(tiu_session *s, const char *path) {
    tiu_dev_entry e;
    char first[TIU_ERRMSG];
    int code, first_code;

    memset(&e, 0, sizeof e);
    if (tiu_fs_attr(s, path, &e) == TIU_OK)
        return e.is_dir ? tiu_fs_rmdir(s, path) : tiu_fs_delete(s, path);

    /* No attributes to go on: try the file call, then the folder one.  Keep the
       first failure's words, because the second attempt asks the wrong question
       about whatever the path really is. */
    tiu_error_clear();
    if (tiu_fs_delete(s, path) == TIU_OK) return TIU_OK;
    first_code = tiu_err.code;
    snprintf(first, sizeof first, "%s", tiu_err.msg);
    tiu_error_clear();
    code = tiu_fs_rmdir(s, path);
    if (code == TIU_OK) return TIU_OK;
    if (first[0]) tiu_error_set(first_code, "%s", first);
    return first_code;
}

int tiu_cmd_dev_rm(int argc, char **argv) {
    const char **paths, **done;
    tiu_session *s = NULL;
    tiu_json j;
    bool force = false;
    int i, npaths = 0, failed = 0, removed = 0, only_pos = 0, rc = TIU_OK;
    char detail[TIU_ERRMSG];

    paths = tiu_alloc(sizeof *paths * (size_t)(argc > 0 ? argc : 1));
    done = tiu_alloc(sizeof *done * (size_t)(argc > 0 ? argc : 1));
    if (!paths || !done) {
        tiu_free(paths);
        tiu_free(done);
        return TIU_E_IO;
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

    if (!force && !tiu_g.dry_run && !isatty(STDIN_FILENO)) {
        fputs("ti: refusing to delete without confirmation: "
              "pass -f to delete without asking\n", stderr);
        rc = TIU_E_USAGE;
        goto out;
    }

    rc = dev_open(&s);
    if (rc != TIU_OK) goto out;

    for (i = 0; i < npaths; i++) {
        const char *p = paths[i];
        if (tiu_g.dry_run) {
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
        tiu_error_clear();
        if (remove_one(s, p) == TIU_OK) {
            done[removed++] = p;
        } else {
            snprintf(detail, sizeof detail, "%s", tiu_err.msg[0] ? tiu_err.msg : "rejected");
            fprintf(stderr, "ti: cannot remove %s: %s\n", p, detail);
            failed++;
        }
    }
    tiu_session_close(s);
    s = NULL;

    if (failed) {
        fprintf(stderr, "ti: %d of %d path(s) not removed\n", failed, npaths);
        tiu_error_clear();
        rc = TIU_E_DEVICE;
        goto out;
    }

    if (tiu_g.json) {
        tiu_json_init(&j);
        tiu_json_obj_open(&j);
        tiu_json_key(&j, "removed");
        tiu_json_arr_open(&j);
        for (i = 0; i < removed; i++) tiu_json_str(&j, done[i]);
        tiu_json_arr_close(&j);
        tiu_json_key(&j, "dry_run");
        tiu_json_bool(&j, tiu_g.dry_run);
        tiu_json_obj_close(&j);
        printf("%s\n", tiu_json_text(&j));
        tiu_json_free(&j);
    }
    rc = TIU_OK;

out:
    if (s) tiu_session_close(s);
    tiu_free(done);
    tiu_free(paths);
    return rc;
}
