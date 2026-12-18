#include "cli.h"
#include "common/buf.h"
#include "common/err.h"
#include "common/json.h"
#include "common/zio.h"
#include "crypto/m13.h"
#include "tns/decode.h"
#include "tns/container.h"
#include "tns/zip.h"
#include <stdbool.h>
#include <stdio.h>
#include <string.h>

/* Defined in cmd_info.c; the tns group owns no header in this task. */
int  ti_tns_cmd_load(const char *path, ti_buf *raw, ti_kind *kind, ti_zip *z, bool *zopen);
void ti_tns_cmd_json_head(ti_json *j, const char *file, ti_kind kind, const ti_zip *z);
void ti_tns_cmd_json_entries(ti_json *j, const ti_zip *z, long only);
int  ti_tns_cmd_json_flush(ti_json *j);

/* Inflate cap when the header leaves uncompressed_size at zero. A deflate
   stream cannot expand more than 1032 times. */
static size_t plain_limit(const ti_zip_entry *e, size_t stored) {
    if (e->usize) return (size_t)e->usize;
    if (stored > ((size_t)-1 - 65536) / 1032) return (size_t)-1;
    return stored * 1032 + 65536;
}

static void usage(void) {
    fprintf(stderr, "usage: ti tns get FILE ENTRY [-o FILE] [--json]\n");
}

int ti_cmd_tns_get(int argc, char **argv) {
    const char *file = NULL, *want = NULL, *out = "-";
    bool json = ti_g.json, opts = true;
    ti_buf raw, stored, plain;
    ti_zip z;
    ti_kind kind;
    bool zopen = false;
    const ti_zip_entry *e;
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
                ti_g.json = true;
                continue;
            }
            if (!strcmp(a, "-o") || !strcmp(a, "--output")) {
                if (++i >= argc) {
                    usage();
                    return TI_E_USAGE;
                }
                out = argv[i];
                continue;
            }
            if (!strncmp(a, "--output=", 9)) {
                out = a + 9;
                continue;
            }
            usage();
            return TI_E_USAGE;
        }
        if (npos == 0) file = a;
        else if (npos == 1) want = a;
        else {
            usage();
            return TI_E_USAGE;
        }
        npos++;
    }
    if (!file || !want) {
        usage();
        return TI_E_USAGE;
    }
    if (json && !strcmp(out, "-")) {
        ti_error_set(TI_E_USAGE, "--json needs -o FILE: the payload cannot share stdout");
        return TI_E_USAGE;
    }

    ti_buf_init(&stored);
    ti_buf_init(&plain);
    rc = ti_tns_cmd_load(file, &raw, &kind, &z, &zopen);
    if (rc != TI_OK) goto out;
    if (!zopen) {
        ti_error_set(TI_E_FORMAT, "%s: %s, not a document container", file, ti_kind_name(kind));
        rc = TI_E_FORMAT;
        goto out;
    }
    idx = ti_zip_index(&z, want);
    e = ti_zip_find(&z, want);
    if (idx < 0 || !e) {
        ti_error_set(TI_E_USAGE, "%s has no entry named %s", file, want);
        rc = TI_E_USAGE;
        goto out;
    }
    rc = ti_zip_raw(&z, e, &stored);
    if (rc != TI_OK) goto out;
    rc = ti_tns_decode_entry(e, &stored, plain_limit(e, stored.len), &plain);
    if (rc != TI_OK) goto out;
    bytes = plain.data;
    nbytes = plain.len;
    rc = ti_io_write(out, bytes, nbytes);
    if (rc != TI_OK) goto out;
    if (json) {
        ti_json j;
        ti_json_init(&j);
        ti_json_obj_open(&j);
        ti_tns_cmd_json_head(&j, file, kind, &z);
        ti_tns_cmd_json_entries(&j, &z, idx);
        ti_json_obj_close(&j);
        rc = ti_tns_cmd_json_flush(&j);
    }
out:
    ti_buf_free(&plain);
    ti_buf_free(&stored);
    if (zopen) ti_zip_close(&z);
    ti_buf_free(&raw);
    return rc;
}
