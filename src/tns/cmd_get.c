#include "cli.h"
#include "common/buf.h"
#include "common/err.h"
#include "common/json.h"
#include "common/zio.h"
#include "crypto/m13.h"
#include "tns/container.h"
#include "tns/zip.h"
#include <stdbool.h>
#include <stdio.h>
#include <string.h>

/* Defined in cmd_info.c; the tns group owns no header in this task. */
int  tiu_tns_cmd_load(const char *path, tiu_buf *raw, tiu_kind *kind, tiu_zip *z, bool *zopen);
void tiu_tns_cmd_json_head(tiu_json *j, const char *file, tiu_kind kind, const tiu_zip *z);
void tiu_tns_cmd_json_entries(tiu_json *j, const tiu_zip *z, long only);
int  tiu_tns_cmd_json_flush(tiu_json *j);

/* Inflate cap when the header leaves uncompressed_size at zero. A deflate
   stream cannot expand more than 1032 times. */
static size_t plain_limit(const tiu_zip_entry *e, size_t stored) {
    if (e->usize) return (size_t)e->usize;
    if (stored > ((size_t)-1 - 65536) / 1032) return (size_t)-1;
    return stored * 1032 + 65536;
}

static void usage(void) {
    fprintf(stderr, "usage: tiu tns get FILE ENTRY [-o FILE] [--json]\n");
}

int tiu_cmd_tns_get(int argc, char **argv) {
    const char *file = NULL, *want = NULL, *out = "-";
    bool json = tiu_g.json, opts = true;
    tiu_buf raw, stored, plain;
    tiu_zip z;
    tiu_kind kind;
    bool zopen = false;
    const tiu_zip_entry *e;
    const uint8_t *bytes = NULL;
    size_t nbytes = 0;
    long idx;
    int i, rc, npos = 0;

    for (i = 0; i < argc; i++) {
        const char *a = argv[i];
        if (opts && !strcmp(a, "--")) {
            opts = false;
            continue;
        }
        if (opts && a[0] == '-' && a[1] != '\0') {
            if (!strcmp(a, "--json")) {
                json = true;
                tiu_g.json = true;
                continue;
            }
            if (!strcmp(a, "-o") || !strcmp(a, "--output")) {
                if (++i >= argc) {
                    usage();
                    return TIU_E_USAGE;
                }
                out = argv[i];
                continue;
            }
            if (!strncmp(a, "--output=", 9)) {
                out = a + 9;
                continue;
            }
            usage();
            return TIU_E_USAGE;
        }
        if (npos == 0) file = a;
        else if (npos == 1) want = a;
        else {
            usage();
            return TIU_E_USAGE;
        }
        npos++;
    }
    if (!file || !want) {
        usage();
        return TIU_E_USAGE;
    }
    if (json && !strcmp(out, "-")) {
        tiu_error_set(TIU_E_USAGE, "--json needs -o FILE: the payload cannot share stdout");
        return TIU_E_USAGE;
    }

    tiu_buf_init(&stored);
    tiu_buf_init(&plain);
    rc = tiu_tns_cmd_load(file, &raw, &kind, &z, &zopen);
    if (rc != TIU_OK) goto out;
    if (!zopen) {
        tiu_error_set(TIU_E_FORMAT, "%s: %s, not a document container", file, tiu_kind_name(kind));
        rc = TIU_E_FORMAT;
        goto out;
    }
    idx = tiu_zip_index(&z, want);
    e = tiu_zip_find(&z, want);
    if (idx < 0 || !e) {
        tiu_error_set(TIU_E_USAGE, "%s has no entry named %s", file, want);
        rc = TIU_E_USAGE;
        goto out;
    }
    rc = tiu_zip_raw(&z, e, &stored);
    if (rc != TIU_OK) goto out;
    switch (e->method) {
    case 0:
        bytes = stored.data;
        nbytes = stored.len;
        break;
    case 8:
        rc = tiu_inflate(stored.data, stored.len, plain_limit(e, stored.len), &plain);
        bytes = plain.data;
        nbytes = plain.len;
        break;
    case 13:
        rc = tiu_m13_decode(stored.data, stored.len, &plain);
        bytes = plain.data;
        nbytes = plain.len;
        break;
    default:
        tiu_error_set(TIU_E_FORMAT, "%s: compression method %u is not supported", e->name,
                      (unsigned)e->method);
        rc = TIU_E_FORMAT;
        break;
    }
    if (rc != TIU_OK) goto out;
    rc = tiu_io_write(out, bytes, nbytes);
    if (rc != TIU_OK) goto out;
    if (json) {
        tiu_json j;
        tiu_json_init(&j);
        tiu_json_obj_open(&j);
        tiu_tns_cmd_json_head(&j, file, kind, &z);
        tiu_tns_cmd_json_entries(&j, &z, idx);
        tiu_json_obj_close(&j);
        rc = tiu_tns_cmd_json_flush(&j);
    }
out:
    tiu_buf_free(&plain);
    tiu_buf_free(&stored);
    if (zopen) tiu_zip_close(&z);
    tiu_buf_free(&raw);
    return rc;
}
