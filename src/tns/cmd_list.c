#include "cli.h"
#include "common/buf.h"
#include "common/err.h"
#include "common/json.h"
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

static void usage(void) {
    fprintf(stderr, "usage: tiu tns list FILE [--json]\n");
}

int tiu_cmd_tns_list(int argc, char **argv) {
    const char *file = NULL;
    bool json = tiu_g.json, opts = true;
    tiu_buf raw;
    tiu_zip z;
    tiu_kind kind;
    bool zopen = false;
    int i, rc, npos = 0;
    size_t k;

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
    } else if (!zopen) {
        /* Nothing was listed, so this must not exit 0. */
        fprintf(stderr, "tiu: %s: %s, not a document container\n", file, tiu_kind_name(kind));
        rc = TIU_E_FORMAT;
    } else {
        for (k = 0; k < z.count; k++) printf("%s\n", z.entries[k].name);
    }
    if (zopen) tiu_zip_close(&z);
    tiu_buf_free(&raw);
    return rc;
}
