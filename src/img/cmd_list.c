/* ti img list -- name, format, dimensions and alpha of every image member,
 * in archive order. A container with no images is a success with an empty
 * list; a .bmp-named member that does not decode is reported with its
 * diagnosis and makes the exit code nonzero, so scripts can tell the two
 * apart while a human still sees everything the file holds.
 */
#include "cli.h"
#include "common/err.h"
#include "common/json.h"
#include "img/img.h"
#include <stdbool.h>
#include <stdio.h>
#include <string.h>

static void usage(void) {
    fprintf(stderr, "usage: ti img list FILE [--json]\n");
}

static void json_row(tiu_json *j, const tiu_img_member *m) {
    tiu_json_obj_open(j);
    tiu_json_key(j, "name");
    tiu_json_str(j, m->name);
    if (m->status == TIU_OK) {
        tiu_json_key(j, "format");
        tiu_json_str(j, tiu_img_format_name(m->format));
        tiu_json_key(j, "width");
        tiu_json_uint(j, m->width);
        tiu_json_key(j, "height");
        tiu_json_uint(j, m->height);
        tiu_json_key(j, "opaque");
        tiu_json_bool(j, m->opaque);
        tiu_json_key(j, "min_alpha");
        tiu_json_uint(j, m->min_alpha);
    } else {
        tiu_json_key(j, "error");
        tiu_json_str(j, m->problem);
    }
    tiu_json_obj_close(j);
}

static void print_rows(const tiu_img_inventory *inv) {
    size_t name_w = strlen("name"), fmt_w = strlen("format"), dim_w = strlen("dimensions");
    size_t alpha_w = strlen("alpha"), i;
    char dims[32], alpha[24];

    for (i = 0; i < inv->count; i++) {
        const tiu_img_member *m = &inv->members[i];
        size_t n = strlen(m->name);
        if (n > name_w) name_w = n;
        if (m->status == TIU_OK) {
            snprintf(dims, sizeof dims, "%ux%u", m->width, m->height);
            snprintf(alpha, sizeof alpha, m->opaque ? "opaque" : "min %u", m->min_alpha);
        } else {
            snprintf(dims, sizeof dims, "-");
            snprintf(alpha, sizeof alpha, "-");
        }
        if (strlen(dims) > dim_w) dim_w = strlen(dims);
        if (strlen(alpha) > alpha_w) alpha_w = strlen(alpha);
    }
    printf("%-*s  %-*s  %-*s  %-*s  note\n", (int)name_w, "name", (int)fmt_w, "format",
           (int)dim_w, "dimensions", (int)alpha_w, "alpha");
    for (i = 0; i < inv->count; i++) {
        const tiu_img_member *m = &inv->members[i];
        if (m->status == TIU_OK) {
            snprintf(dims, sizeof dims, "%ux%u", m->width, m->height);
            snprintf(alpha, sizeof alpha, m->opaque ? "opaque" : "min %u", m->min_alpha);
            printf("%-*s  %-*s  %-*s  %-*s\n", (int)name_w, m->name, (int)fmt_w,
                   tiu_img_format_name(m->format), (int)dim_w, dims, (int)alpha_w, alpha);
        } else {
            printf("%-*s  %-*s  %-*s  %-*s  %s\n", (int)name_w, m->name, (int)fmt_w, "-",
                   (int)dim_w, "-", (int)alpha_w, "-", m->problem);
        }
    }
}

int tiu_cmd_img_list(int argc, char **argv) {
    const char *file = NULL;
    bool json = tiu_g.json, opts = true;
    tiu_buf raw;
    tiu_zip z;
    tiu_img_inventory inv;
    bool open = false, scanned = false;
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

    rc = tiu_img_open_document(file, &raw, &z);
    if (rc != TIU_OK) return rc;
    open = true;
    rc = tiu_img_scan_container(&z, &inv);
    if (rc != TIU_OK) goto out;
    scanned = true;

    if (json) {
        tiu_json j;
        size_t k;
        tiu_json_init(&j);
        tiu_json_arr_open(&j);
        for (k = 0; k < inv.count; k++) json_row(&j, &inv.members[k]);
        tiu_json_arr_close(&j);
        if (printf("%s\n", tiu_json_text(&j)) < 0) {
            tiu_error_set(TIU_E_IO, "write error on stdout");
            rc = TIU_E_IO;
        }
        tiu_json_free(&j);
    } else if (inv.count) {
        print_rows(&inv);
    } else {
        tiu_progress("%s holds no image members", file);
    }

    if (rc == TIU_OK && inv.ok != inv.count) {
        tiu_error_set(TIU_E_FORMAT, "%u of %u image member(s) could not be decoded",
                      (unsigned)(inv.count - inv.ok), (unsigned)inv.count);
        rc = TIU_E_FORMAT;
    }

out:
    if (scanned) tiu_img_inventory_free(&inv);
    if (open) tiu_zip_close(&z);
    tiu_buf_free(&raw);
    return rc;
}
