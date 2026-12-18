#include "cli.h"
#include "common/buf.h"
#include "common/err.h"
#include "common/json.h"
#include "common/str.h"
#include "tns/container.h"
#include "tns/zip.h"
#include <stdbool.h>
#include <stdio.h>
#include <string.h>

/* The tns group owns no header in this task, so the few helpers shared by the
   four read-only commands live here and the other files repeat the prototypes.
   Everything else in the group is file-local. */

/* Read path ("-" is stdin), classify it, and open the ZIP part when the file is
   a document. A program, a text file or an empty file is never an error here:
   that decision belongs to the caller. The caller frees raw and closes z. */
int ti_tns_cmd_load(const char *path, ti_buf *raw, ti_kind *kind, ti_zip *z, bool *zopen) {
    int rc;

    *kind = TI_KIND_UNKNOWN;
    *zopen = false;
    ti_buf_init(raw);
    rc = ti_buf_read_file(path, raw);
    if (rc != TI_OK) return rc;
    *kind = ti_container_kind(raw->data, raw->len);
    if (*kind != TI_KIND_DOCUMENT) return TI_OK;
    rc = ti_zip_open(raw->data, raw->len, z);
    if (rc != TI_OK) return rc;
    *zopen = true;
    return TI_OK;
}

/* The document tag is the four ASCII hex digits of "*TIMLP####", which zip.h
   keeps as a bare uint16 (0x0900 for "0900"). %04X reproduces them. */
static void version_str(const ti_zip *z, char out[5]) {
    snprintf(out, 5, "%04X", (unsigned)z->version);
}

void ti_tns_cmd_json_head(ti_json *j, const char *file, ti_kind kind, const ti_zip *z) {
    char ver[5];

    ti_json_key(j, "file");
    ti_json_str(j, file);
    ti_json_key(j, "kind");
    ti_json_str(j, ti_kind_name(kind));
    ti_json_key(j, "version");
    if (z && kind == TI_KIND_DOCUMENT) {
        version_str(z, ver);
        ti_json_str(j, ver);
    } else {
        ti_json_raw(j, "null");
    }
}

/* "entries":[...] in stored order. only >= 0 emits a single entry. */
void ti_tns_cmd_json_entries(ti_json *j, const ti_zip *z, long only) {
    size_t i;

    ti_json_key(j, "entries");
    ti_json_arr_open(j);
    for (i = 0; z && i < z->count; i++) {
        const ti_zip_entry *e = &z->entries[i];
        char crc[9];
        if (only >= 0 && (long)i != only) continue;
        snprintf(crc, sizeof crc, "%08x", (unsigned)e->crc32);
        ti_json_obj_open(j);
        ti_json_key(j, "name");
        ti_json_str(j, e->name);
        ti_json_key(j, "method");
        ti_json_uint(j, e->method);
        ti_json_key(j, "uncompressed");
        ti_json_uint(j, e->usize);
        ti_json_key(j, "stored");
        ti_json_uint(j, e->csize);
        ti_json_key(j, "crc32");
        ti_json_str(j, crc);
        ti_json_obj_close(j);
    }
    ti_json_arr_close(j);
}

int ti_tns_cmd_json_flush(ti_json *j) {
    int rc = TI_OK;

    if (printf("%s\n", ti_json_text(j)) < 0) {
        ti_error_set(TI_E_IO, "write error on stdout");
        rc = TI_E_IO;
    }
    ti_json_free(j);
    return rc;
}

static void print_table(const ti_zip *z) {
    size_t name_w = strlen("name"), meth_w = strlen("method"), i;
    char us[24], cs[24];

    for (i = 0; i < z->count; i++) {
        size_t n = strlen(z->entries[i].name);
        size_t m = strlen(ti_method_name(z->entries[i].method));
        if (n > name_w) name_w = n;
        if (m > meth_w) meth_w = m;
    }
    printf("%-*s  %-*s  %12s  %12s  %s\n", (int)name_w, "name", (int)meth_w, "method",
           "uncompressed", "stored", "crc32");
    for (i = 0; i < z->count; i++) {
        const ti_zip_entry *e = &z->entries[i];
        ti_fmt_size(us, sizeof us, e->usize);
        ti_fmt_size(cs, sizeof cs, e->csize);
        printf("%-*s  %-*s  %12s  %12s  %08x\n", (int)name_w, e->name, (int)meth_w,
               ti_method_name(e->method), us, cs, (unsigned)e->crc32);
    }
}

static void print_info(const char *path, ti_kind kind, size_t size, const ti_zip *z) {
    char sz[24], ver[5];

    printf("%-8s %s\n", "file", path);
    printf("%-8s %s\n", "kind", ti_kind_name(kind));
    if (!z) {
        ti_fmt_size(sz, sizeof sz, size);
        printf("%-8s %s\n", "size", sz);
        return;
    }
    version_str(z, ver);
    printf("%-8s %s\n", "version", ver);
    printf("%-8s %zu\n", "entries", z->count);
    if (z->count) {
        putchar('\n');
        print_table(z);
    }
}

static void usage(void) {
    fprintf(stderr, "usage: ti tns info FILE [--json]\n");
}

int ti_cmd_tns_info(int argc, char **argv) {
    const char *file = NULL;
    bool json = ti_g.json, opts = true;
    ti_buf raw;
    ti_zip z;
    ti_kind kind;
    bool zopen = false;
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
            usage();
            return TI_E_USAGE;
        }
        if (npos++) {
            usage();
            return TI_E_USAGE;
        }
        file = a;
    }
    if (!file) {
        usage();
        return TI_E_USAGE;
    }

    rc = ti_tns_cmd_load(file, &raw, &kind, &z, &zopen);
    if (rc != TI_OK) {
        ti_buf_free(&raw);
        return rc;
    }
    if (json) {
        ti_json j;
        ti_json_init(&j);
        ti_json_obj_open(&j);
        ti_tns_cmd_json_head(&j, file, kind, zopen ? &z : NULL);
        ti_tns_cmd_json_entries(&j, zopen ? &z : NULL, -1);
        ti_json_obj_close(&j);
        rc = ti_tns_cmd_json_flush(&j);
    } else {
        print_info(file, kind, raw.len, zopen ? &z : NULL);
    }
    if (zopen) ti_zip_close(&z);
    ti_buf_free(&raw);
    return rc;
}
