/* ti img extract -- write every image member of a document container into a
 * flat output directory, as RGBA PNG (the default) or as the byte-exact TI
 * BMP the archive stores. Names come from the archive member basename, so an
 * entry can never place files outside the directory; every name, collision
 * and existing destination is settled before the first write.
 */
#include "cli.h"
#include "common/alloc.h"
#include "common/buf.h"
#include "common/err.h"
#include "common/json.h"
#include "common/path.h"
#include "common/str.h"
#include "img/img.h"
#include <stdbool.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>

#define TI_PATHMAX 4096

static void usage(void) {
    fprintf(stderr, "usage: ti img extract FILE -o DIR [--format png|bmp] [-f] [--json]\n");
}

/* One plan slot per image member, in archive order. bad != TI_OK means the
   member is skipped and problem says why; planning never aborts the walk, so
   the user sees every fault in one run. */
typedef struct {
    const ti_img_member *m;
    char                  name[256];
    char                  problem[192];
    int                   bad;
} img_plan;

/* Basename of the member, extension swapped, nothing that could escape the
   output directory or collide by case. */
static void plan_name(const ti_img_member *m, const char *ext, img_plan *p) {
    const char *base = ti_basename(m->name);
    size_t n = strlen(base);
    size_t i, stem;

    p->bad = TI_OK;
    p->problem[0] = '\0';
    for (i = 0; i < n; i++) {
        unsigned char c = (unsigned char)base[i];
        if (c == '\\' || c < 0x20 || c == 0x7F) {
            p->bad = TI_E_FORMAT;
            snprintf(p->problem, sizeof p->problem,
                     "member name holds a backslash or control character");
            return;
        }
    }
    if (n < 4) {   /* unreachable after the suffix filter, but stay honest */
        p->bad = TI_E_FORMAT;
        snprintf(p->problem, sizeof p->problem, "member name is too short");
        return;
    }
    stem = n - 4;
    if (stem == 0) {
        p->bad = TI_E_FORMAT;
        snprintf(p->problem, sizeof p->problem, "member \".bmp\" has an empty image name");
        return;
    }
    if (stem + strlen(ext) >= sizeof p->name) {
        p->bad = TI_E_FORMAT;
        snprintf(p->problem, sizeof p->problem, "output name is too long");
        return;
    }
    memcpy(p->name, base, stem);
    memcpy(p->name + stem, ext, strlen(ext) + 1);
}

static int join_out(char *dst, size_t cap, const char *dir, const char *name) {
    if (ti_path_join(dst, cap, dir, name) != TI_OK || strlen(dst) >= cap - 1) {
        ti_error_set(TI_E_IO, "path too long: %s/%s", dir, name);
        return TI_E_IO;
    }
    return TI_OK;
}

int ti_cmd_img_extract(int argc, char **argv) {
    const char *file = NULL, *out_dir = NULL;
    const char *fmt = "png";
    const char *ext = ".png";   /* derived from fmt once the value is validated */
    bool force = false, json = ti_g.json, opts = true;
    ti_buf raw;
    ti_zip z;
    ti_img_inventory inv;
    img_plan *plan = NULL;
    size_t written = 0, skipped = 0, planned = 0, i;
    const char *dup_of = NULL;
    bool open = false, scanned = false;
    int rc, npos = 0, argi;

    for (argi = 0; argi < argc; argi++) {
        const char *a = argv[argi];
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
            if (!strcmp(a, "-f") || !strcmp(a, "--force")) {
                force = true;
                continue;
            }
            if (!strcmp(a, "-o") || !strcmp(a, "--output") || !strcmp(a, "--format")) {
                const char **slot = strcmp(a, "--format") ? &out_dir : &fmt;
                if (++argi >= argc) {
                    ti_error_set(TI_E_USAGE, "%s needs an argument", a);
                    return TI_E_USAGE;
                }
                *slot = argv[argi];
                continue;
            }
            if (!strncmp(a, "--output=", 9)) {
                out_dir = a + 9;
                continue;
            }
            if (!strncmp(a, "--format=", 9)) {
                fmt = a + 9;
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
    if (!file || !out_dir) {
        usage();
        return TI_E_USAGE;
    }
    if (!strcmp(out_dir, "-")) {
        ti_error_set(TI_E_USAGE, "extract writes into a directory, not stdout");
        return TI_E_USAGE;
    }
    if (strcmp(fmt, "png") && strcmp(fmt, "bmp")) {
        ti_error_set(TI_E_USAGE, "--format is png or bmp, not %s", fmt);
        return TI_E_USAGE;
    }
    ext = strcmp(fmt, "bmp") ? ".png" : ".bmp";

    rc = ti_img_open_document(file, &raw, &z);
    if (rc != TI_OK) return rc;
    open = true;
    rc = ti_img_scan_container(&z, &inv);
    if (rc != TI_OK) goto out;
    scanned = true;

    /* Plan every output before touching the directory: decode status first,
       then the flat name, then collisions, then existing files. A name
       collision is not a per-member skip: two members fighting over one file
       is an ambiguous extraction, so nothing is written at all. */
    plan = ti_zalloc((inv.count ? inv.count : 1) * sizeof *plan);
    if (!plan) {
        ti_error_set(TI_E_IO, "img: out of memory for the extraction plan");
        rc = TI_E_IO;
        goto out;
    }
    for (i = 0; i < inv.count; i++) {
        const ti_img_member *m = &inv.members[i];
        img_plan *p = &plan[i];
        size_t k;

        p->m = m;
        if (m->status != TI_OK) {
            p->bad = m->status;
            snprintf(p->problem, sizeof p->problem, "%s", m->problem);
            continue;
        }
        plan_name(m, ext, p);
        for (k = 0; p->bad == TI_OK && k < i; k++) {
            if (plan[k].bad == TI_OK && !ti_stricmp(plan[k].name, p->name)) {
                p->bad = TI_E_FORMAT;
                snprintf(p->problem, sizeof p->problem,
                         "output name %s is already taken (case-insensitive)", p->name);
                dup_of = p->name;
            }
        }
        if (p->bad == TI_OK) planned++;
    }
    if (dup_of) {
        ti_error_set(TI_E_FORMAT, "%s: two members would both write %s "
                      "(case-insensitive); nothing extracted", file, dup_of);
        rc = TI_E_FORMAT;
        goto out;
    }

    if (!force) {
        for (i = 0; i < inv.count; i++) {
            char path[TI_PATHMAX];
            struct stat st;
            if (plan[i].bad != TI_OK) continue;
            if (join_out(path, sizeof path, out_dir, plan[i].name) != TI_OK) {
                rc = TI_E_IO;
                goto out;
            }
            if (stat(path, &st) == 0) {
                ti_error_set(TI_E_IO, "%s exists (use -f to overwrite)", path);
                rc = TI_E_IO;
                goto out;
            }
        }
    }

    if (ti_g.dry_run) {
        if (json) {
            ti_json j;
            ti_json_init(&j);
            ti_json_obj_open(&j);
            ti_json_key(&j, "file");
            ti_json_str(&j, file);
            ti_json_key(&j, "format");
            ti_json_str(&j, fmt);
            ti_json_key(&j, "dry_run");
            ti_json_bool(&j, true);
            ti_json_key(&j, "written");
            ti_json_uint(&j, 0);
            ti_json_key(&j, "skipped");
            ti_json_uint(&j, inv.count - planned);
            ti_json_key(&j, "outputs");
            ti_json_arr_open(&j);
            for (i = 0; i < inv.count; i++) {
                char path[TI_PATHMAX];
                if (plan[i].bad != TI_OK) continue;
                ti_json_obj_open(&j);
                ti_json_key(&j, "name");
                ti_json_str(&j, plan[i].m->name);
                ti_json_key(&j, "file");
                if (join_out(path, sizeof path, out_dir, plan[i].name) != TI_OK) {
                    ti_json_free(&j);
                    rc = TI_E_IO;
                    goto out;
                }
                ti_json_str(&j, path);
                ti_json_obj_close(&j);
            }
            ti_json_arr_close(&j);
            ti_json_obj_close(&j);
            if (printf("%s\n", ti_json_text(&j)) < 0) {
                ti_error_set(TI_E_IO, "write error on stdout");
                rc = TI_E_IO;
            }
            ti_json_free(&j);
        } else {
            for (i = 0; i < inv.count; i++) {
                char path[TI_PATHMAX];
                if (plan[i].bad != TI_OK) {
                    fprintf(stderr, "ti: would skip %s: %s\n", plan[i].m->name,
                            plan[i].problem);
                    continue;
                }
                if (join_out(path, sizeof path, out_dir, plan[i].name) != TI_OK) {
                    rc = TI_E_IO;
                    goto out;
                }
                fprintf(stderr, "ti: would write %s\n", path);
            }
            if (planned) {
                fprintf(stderr, "ti: would create %s and write %u image(s) "
                        "(-n, nothing done)\n", out_dir, (unsigned)planned);
            } else {
                fprintf(stderr, "ti: %s holds no extractable image member(s) "
                        "(-n, nothing done)\n", file);
            }
        }
        /* -n is a successful run that changed nothing: exit 0, but keep a
           write error raised by the report itself. */
        goto out;
    }

    /* Nothing writable: refuse to even create the directory, so a fully
       malformed container leaves no trace. */
    if (planned == 0) {
        if (json) {
            ti_json j;
            ti_json_init(&j);
            ti_json_obj_open(&j);
            ti_json_key(&j, "file");
            ti_json_str(&j, file);
            ti_json_key(&j, "format");
            ti_json_str(&j, fmt);
            ti_json_key(&j, "written");
            ti_json_uint(&j, 0);
            ti_json_key(&j, "skipped");
            ti_json_uint(&j, inv.count);
            ti_json_key(&j, "outputs");
            ti_json_arr_open(&j);
            ti_json_arr_close(&j);
            ti_json_obj_close(&j);
            if (printf("%s\n", ti_json_text(&j)) < 0) {
                ti_error_set(TI_E_IO, "write error on stdout");
                rc = TI_E_IO;
            }
            ti_json_free(&j);
        } else {
            ti_progress("%s holds no extractable image member(s)", file);
        }
        if (rc == TI_OK && inv.count) {
            ti_error_set(TI_E_FORMAT, "no image member of %s could be planned", file);
            rc = TI_E_FORMAT;
        }
        goto out;
    }

    rc = ti_path_mkdirs(out_dir);
    if (rc != TI_OK) goto out;

    for (i = 0; i < inv.count; i++) {
        char path[TI_PATHMAX];
        ti_buf out;
        size_t len;

        if (plan[i].bad != TI_OK) {
            ti_progress("skipping %s: %s", plan[i].m->name, plan[i].problem);
            skipped++;
            continue;
        }
        if (join_out(path, sizeof path, out_dir, plan[i].name) != TI_OK) {
            rc = TI_E_IO;
            goto out;
        }
        ti_buf_init(&out);
        if (!strcmp(fmt, "bmp")) {
            rc = ti_buf_append(&out, plan[i].m->payload.data, plan[i].m->payload.len);
            len = plan[i].m->payload.len;
        } else {
            rc = ti_img_png_encode(&plan[i].m->img, &out);
            len = out.len;
        }
        if (rc == TI_OK) rc = ti_write_atomic(path, out.data, out.len);
        ti_buf_free(&out);
        if (rc != TI_OK) goto out;   /* a failing disk stops the run */
        written++;
        ti_progress("wrote %s (%zu bytes)", path, len);
    }

    if (json) {
        ti_json j;
        ti_json_init(&j);
        ti_json_obj_open(&j);
        ti_json_key(&j, "file");
        ti_json_str(&j, file);
        ti_json_key(&j, "format");
        ti_json_str(&j, fmt);
        ti_json_key(&j, "written");
        ti_json_uint(&j, written);
        ti_json_key(&j, "skipped");
        ti_json_uint(&j, skipped);
        ti_json_key(&j, "outputs");
        ti_json_arr_open(&j);
        for (i = 0; i < inv.count; i++) {
            char path[TI_PATHMAX];
            if (plan[i].bad != TI_OK) continue;
            ti_json_obj_open(&j);
            ti_json_key(&j, "name");
            ti_json_str(&j, plan[i].m->name);
            ti_json_key(&j, "file");
            if (join_out(path, sizeof path, out_dir, plan[i].name) != TI_OK) {
                ti_json_free(&j);
                rc = TI_E_IO;
                goto out;
            }
            ti_json_str(&j, path);
            ti_json_obj_close(&j);
        }
        ti_json_arr_close(&j);
        ti_json_obj_close(&j);
        if (printf("%s\n", ti_json_text(&j)) < 0) {
            ti_error_set(TI_E_IO, "write error on stdout");
            rc = TI_E_IO;
        }
        ti_json_free(&j);
    } else if (inv.count) {
        ti_progress("extracted %u of %u image member(s) to %s", (unsigned)written,
                     (unsigned)inv.count, out_dir);
    } else {
        ti_progress("%s holds no image members", file);
    }

    if (rc == TI_OK && skipped) {
        ti_error_set(TI_E_FORMAT, "%u of %u image member(s) could not be extracted",
                      (unsigned)skipped, (unsigned)inv.count);
        rc = TI_E_FORMAT;
    }

out:
    if (scanned) ti_img_inventory_free(&inv);
    if (open) ti_zip_close(&z);
    ti_buf_free(&raw);
    ti_free(plan);
    return rc;
}
