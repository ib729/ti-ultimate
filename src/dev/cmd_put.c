#include "cli.h"
#include "common/buf.h"
#include "common/err.h"
#include "common/json.h"
#include "common/str.h"
#include "dev/fs.h"
#include "dev/session.h"
#include <errno.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

enum { PATH_CAP = 1024 };

typedef struct {
    const char *local;
    const char *dst;
    bool force, no_verify;
} put_args;

static int bad(const char *fmt, ...) {
    va_list ap;
    fputs("tiu: ", stderr);
    va_start(ap, fmt);
    vfprintf(stderr, fmt, ap);
    va_end(ap);
    fputs("\nusage: tiu dev put FILE [PATH] [-f] [--no-verify] [-o PATH]\n", stderr);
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

static bool is_stdin(const char *p) { return p && !strcmp(p, "-"); }

/* Keep the link layer's own words when it has any. */
static void copy_detail(char *dst, size_t cap, const char *fallback) {
    snprintf(dst, cap, "%s", tiu_err.msg[0] ? tiu_err.msg : fallback);
}

/* Local-then-device order: the device path may be positional or -o, never both. */
static int put_parse(int argc, char **argv, put_args *a) {
    int i, npos = 0, only_pos = 0;

    memset(a, 0, sizeof *a);
    for (i = 0; i < argc; i++) {
        const char *t = argv[i];
        if (!only_pos && !strcmp(t, "--")) { only_pos = 1; continue; }
        if (!only_pos) {
            if (!strcmp(t, "--force")) { a->force = true; continue; }
            if (!strcmp(t, "--no-verify")) { a->no_verify = true; continue; }
            if (!strcmp(t, "-o") || !strcmp(t, "--output")) {
                if (i + 1 >= argc) return bad("%s needs a device path", t);
                if (a->dst) return bad("device path given twice");
                a->dst = argv[++i];
                continue;
            }
            if (!strncmp(t, "--output=", 9)) {
                if (a->dst) return bad("device path given twice");
                a->dst = t + 9;
                continue;
            }
            if (t[0] == '-' && t[1] && t[1] != '-') {
                const char *p = t + 1;
                while (*p) {
                    if (*p == 'f') { a->force = true; p++; continue; }
                    if (*p != 'o') return bad("unknown option: -%c", *p);
                    if (a->dst) return bad("device path given twice");
                    if (p[1]) { a->dst = p + 1; break; }
                    if (i + 1 >= argc) return bad("-o needs a device path");
                    a->dst = argv[++i];
                    break;
                }
                continue;
            }
            if (t[0] == '-' && t[1] == '-') return bad("unknown option: %s", t);
        }
        if (npos == 0) a->local = t;
        else if (npos == 1) {
            if (a->dst) return bad("device path given twice");
            a->dst = t;
        } else return bad("unexpected argument: %s", t);
        npos++;
    }
    if (!a->local) return bad("missing file to send");
    return TIU_OK;
}

/* Fill buf with the device path, joining the local file name when it ends in '/'. */
static int resolve_dst(const char *given, const char *local, char *buf, size_t cap) {
    size_t n, bn;
    const char *base;

    if (!given) {
        if (is_stdin(local)) return bad("destination required when reading stdin: pass -o PATH");
        base = tiu_basename(local);
        if (!base[0]) return bad("cannot derive a device path from %s: pass -o PATH", local);
        if (strlen(base) + 2 > cap) return bad("device path too long");
        snprintf(buf, cap, "/%s", base);
    } else {
        if (!given[0]) return bad("empty device path");
        if (strlen(given) >= cap) return bad("device path too long");
        snprintf(buf, cap, "%s", given);
    }
    n = strlen(buf);
    if (buf[n - 1] != '/') return TIU_OK;
    if (is_stdin(local)) return bad("%s names a directory: give the full device path", buf);
    base = tiu_basename(local);
    bn = strlen(base);
    if (!bn) return bad("%s names a directory: give the full device path", buf);
    if (n + bn >= cap) return bad("device path too long");
    memcpy(buf + n, base, bn + 1);
    return TIU_OK;
}

static bool read_yes(void) {
    char line[16];
    if (!fgets(line, sizeof line, stdin)) return false;
    return line[0] == 'y' || line[0] == 'Y';
}

int tiu_cmd_dev_put(int argc, char **argv) {
    put_args a;
    tiu_session *s = NULL;
    tiu_buf data, back;
    tiu_dev_entry entry;
    tiu_json j;
    char dstbuf[PATH_CAP];
    const char *dst;
    char size[32];
    bool exists = false, verified = false;
    struct stat st;
    int rc;

    rc = put_parse(argc, argv, &a);
    if (rc != TIU_OK) return rc;
    rc = resolve_dst(a.dst, a.local, dstbuf, sizeof dstbuf);
    if (rc != TIU_OK) return rc;
    dst = dstbuf;

    if (!is_stdin(a.local)) {
        if (stat(a.local, &st) != 0) {
            tiu_error_set(TIU_E_IO, "cannot read %s: %s", a.local, strerror(errno));
            return TIU_E_IO;
        }
        if (S_ISDIR(st.st_mode)) {
            tiu_error_set(TIU_E_IO, "%s is a directory", a.local);
            return TIU_E_IO;
        }
    }

    rc = dev_open(&s);
    if (rc != TIU_OK) return rc;

    memset(&entry, 0, sizeof entry);
    if (tiu_fs_attr(s, dst, &entry) == TIU_OK) exists = true;
    if (exists && !tiu_g.dry_run && !a.force) {
        if (!isatty(STDIN_FILENO)) {
            tiu_session_close(s);
            return bad("%s exists on the device: pass -f to overwrite it", dst);
        }
        fprintf(stderr, "tiu: %s exists: overwrite? [y/N] ", dst);
        fflush(stderr);
        if (!read_yes()) {
            fprintf(stderr, "tiu: skipped %s\n", dst);
            tiu_session_close(s);
            return TIU_OK;
        }
    }

    tiu_buf_init(&data);
    if (is_stdin(a.local)) rc = tiu_buf_read_stdin(&data);
    else rc = tiu_buf_read_file(a.local, &data);
    if (rc != TIU_OK) {
        tiu_session_close(s);
        tiu_buf_free(&data);
        return rc;
    }
    tiu_fmt_size(size, sizeof size, data.len);

    if (exists) {
        fprintf(stderr, "tiu: %s %s\n", tiu_g.dry_run ? "would destroy" : "destroying", dst);
    }
    if (tiu_g.dry_run) {
        fprintf(stderr, "tiu: would write %s to %s (%s)\n",
                is_stdin(a.local) ? "stdin" : a.local, dst, size);
        tiu_session_close(s);
        goto report;
    }

    tiu_progress("put %s -> %s (%s)", is_stdin(a.local) ? "stdin" : a.local, dst, size);
    rc = tiu_fs_put(s, dst, data.data, data.len);
    if (rc != TIU_OK) {
        char detail[TIU_ERRMSG];
        copy_detail(detail, sizeof detail, "request rejected");
        tiu_session_close(s);
        tiu_buf_free(&data);
        tiu_error_set(TIU_E_DEVICE, "cannot write %s: %s", dst, detail);
        return TIU_E_DEVICE;
    }

    /* Never trust the write: read it back and compare byte for byte. */
    if (!a.no_verify) {
        tiu_buf_init(&back);
        rc = tiu_fs_get(s, dst, &back);
        if (rc != TIU_OK) {
            char detail[TIU_ERRMSG];
            copy_detail(detail, sizeof detail, "request rejected");
            tiu_session_close(s);
            tiu_buf_free(&back);
            tiu_buf_free(&data);
            tiu_error_set(TIU_E_DEVICE, "cannot read %s back for verification: %s", dst, detail);
            return TIU_E_DEVICE;
        }
        if (back.len != data.len || (data.len && memcmp(back.data, data.data, data.len) != 0)) {
            tiu_session_close(s);
            tiu_buf_free(&back);
            tiu_buf_free(&data);
            tiu_error_set(TIU_E_DEVICE,
                          "verification failed: %s holds a different file after the write", dst);
            return TIU_E_DEVICE;
        }
        tiu_buf_free(&back);
        verified = true;
        tiu_progress("verified %s (%s)", dst, size);
    }
    tiu_session_close(s);
    s = NULL;

report:
    if (tiu_g.json) {
        tiu_json_init(&j);
        tiu_json_obj_open(&j);
        tiu_json_key(&j, "source");
        tiu_json_str(&j, is_stdin(a.local) ? "-" : a.local);
        tiu_json_key(&j, "path");
        tiu_json_str(&j, dst);
        tiu_json_key(&j, "bytes");
        tiu_json_uint(&j, data.len);
        tiu_json_key(&j, "verified");
        tiu_json_bool(&j, verified);
        tiu_json_key(&j, "dry_run");
        tiu_json_bool(&j, tiu_g.dry_run);
        tiu_json_obj_close(&j);
        printf("%s\n", tiu_json_text(&j));
        tiu_json_free(&j);
    }
    tiu_buf_free(&data);
    return TIU_OK;
}
