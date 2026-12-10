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
int tiu_tns_cmd_load(const char *path, tiu_buf *raw, tiu_kind *kind, tiu_zip *z, bool *zopen) {
    int rc;

    *kind = TIU_KIND_UNKNOWN;
    *zopen = false;
    tiu_buf_init(raw);
    rc = tiu_buf_read_file(path, raw);
    if (rc != TIU_OK) return rc;
    *kind = tiu_container_kind(raw->data, raw->len);
    if (*kind != TIU_KIND_DOCUMENT) return TIU_OK;
    rc = tiu_zip_open(raw->data, raw->len, z);
    if (rc != TIU_OK) return rc;
    *zopen = true;
    return TIU_OK;
}

/* The document tag is the four ASCII hex digits of "*TIMLP####", which zip.h
   keeps as a bare uint16 (0x0900 for "0900"). %04X reproduces them. */
static void version_str(const tiu_zip *z, char out[5]) {
    snprintf(out, 5, "%04X", (unsigned)z->version);
}

void tiu_tns_cmd_json_head(tiu_json *j, const char *file, tiu_kind kind, const tiu_zip *z) {
    char ver[5];

    tiu_json_key(j, "file");
    tiu_json_str(j, file);
    tiu_json_key(j, "kind");
    tiu_json_str(j, tiu_kind_name(kind));
    tiu_json_key(j, "version");
    if (z && kind == TIU_KIND_DOCUMENT) {
        version_str(z, ver);
        tiu_json_str(j, ver);
    } else {
        tiu_json_raw(j, "null");
    }
}

/* "entries":[...] in stored order. only >= 0 emits a single entry. */
void tiu_tns_cmd_json_entries(tiu_json *j, const tiu_zip *z, long only) {
    size_t i;

    tiu_json_key(j, "entries");
    tiu_json_arr_open(j);
    for (i = 0; z && i < z->count; i++) {
        const tiu_zip_entry *e = &z->entries[i];
        char crc[9];
        if (only >= 0 && (long)i != only) continue;
        snprintf(crc, sizeof crc, "%08x", (unsigned)e->crc32);
        tiu_json_obj_open(j);
        tiu_json_key(j, "name");
        tiu_json_str(j, e->name);
        tiu_json_key(j, "method");
        tiu_json_uint(j, e->method);
        tiu_json_key(j, "uncompressed");
        tiu_json_uint(j, e->usize);
        tiu_json_key(j, "stored");
        tiu_json_uint(j, e->csize);
        tiu_json_key(j, "crc32");
        tiu_json_str(j, crc);
        tiu_json_obj_close(j);
    }
    tiu_json_arr_close(j);
}

int tiu_tns_cmd_json_flush(tiu_json *j) {
    int rc = TIU_OK;

    if (printf("%s\n", tiu_json_text(j)) < 0) {
        tiu_error_set(TIU_E_IO, "write error on stdout");
        rc = TIU_E_IO;
    }
    tiu_json_free(j);
    return rc;
}

static void print_table(const tiu_zip *z) {
    size_t name_w = strlen("name"), meth_w = strlen("method"), i;
    char us[24], cs[24];

    for (i = 0; i < z->count; i++) {
        size_t n = strlen(z->entries[i].name);
        size_t m = strlen(tiu_method_name(z->entries[i].method));
        if (n > name_w) name_w = n;
        if (m > meth_w) meth_w = m;
    }
    printf("%-*s  %-*s  %12s  %12s  %s\n", (int)name_w, "name", (int)meth_w, "method",
           "uncompressed", "stored", "crc32");
    for (i = 0; i < z->count; i++) {
        const tiu_zip_entry *e = &z->entries[i];
        tiu_fmt_size(us, sizeof us, e->usize);
        tiu_fmt_size(cs, sizeof cs, e->csize);
        printf("%-*s  %-*s  %12s  %12s  %08x\n", (int)name_w, e->name, (int)meth_w,
               tiu_method_name(e->method), us, cs, (unsigned)e->crc32);
    }
}

static void print_info(const char *path, tiu_kind kind, size_t size, const tiu_zip *z) {
    char sz[24], ver[5];

    printf("%-8s %s\n", "file", path);
    printf("%-8s %s\n", "kind", tiu_kind_name(kind));
    if (!z) {
        tiu_fmt_size(sz, sizeof sz, size);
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
    fprintf(stderr, "usage: tiu tns info FILE [--json]\n");
}

int tiu_cmd_tns_info(int argc, char **argv) {
    const char *file = NULL;
    bool json = tiu_g.json, opts = true;
    tiu_buf raw;
    tiu_zip z;
    tiu_kind kind;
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
                tiu_g.json = true;
                continue;
            }
            usage();
            return TIU_E_USAGE;
        }
        if (npos++) {
            usage();
            return TIU_E_USAGE;
        }
        file = a;
    }
    if (!file) {
        usage();
        return TIU_E_USAGE;
    }

    rc = tiu_tns_cmd_load(file, &raw, &kind, &z, &zopen);
    if (rc != TIU_OK) {
        tiu_buf_free(&raw);
        return rc;
    }
    if (json) {
        tiu_json j;
        tiu_json_init(&j);
        tiu_json_obj_open(&j);
        tiu_tns_cmd_json_head(&j, file, kind, zopen ? &z : NULL);
        tiu_tns_cmd_json_entries(&j, zopen ? &z : NULL, -1);
        tiu_json_obj_close(&j);
        rc = tiu_tns_cmd_json_flush(&j);
    } else {
        print_info(file, kind, raw.len, zopen ? &z : NULL);
    }
    if (zopen) tiu_zip_close(&z);
    tiu_buf_free(&raw);
    return rc;
}
