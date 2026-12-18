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
int  ti_tns_cmd_load(const char *path, ti_buf *raw, ti_kind *kind, ti_zip *z, bool *zopen);
void ti_tns_cmd_json_head(ti_json *j, const char *file, ti_kind kind, const ti_zip *z);
void ti_tns_cmd_json_entries(ti_json *j, const ti_zip *z, long only);
int  ti_tns_cmd_json_flush(ti_json *j);

static void usage(void) {
    fprintf(stderr, "usage: ti tns list FILE [--json]\n");
}

int ti_cmd_tns_list(int argc, char **argv) {
    const char *file = NULL;
    bool json = ti_g.json, opts = true;
    ti_buf raw;
    ti_zip z;
    ti_kind kind;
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
    } else if (!zopen) {
        /* Nothing was listed, so this must not exit 0. */
        fprintf(stderr, "ti: %s: %s, not a document container\n", file, ti_kind_name(kind));
        rc = TI_E_FORMAT;
    } else {
        for (k = 0; k < z.count; k++) printf("%s\n", z.entries[k].name);
    }
    if (zopen) ti_zip_close(&z);
    ti_buf_free(&raw);
    return rc;
}
