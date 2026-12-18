#include "cli.h"

#include "common/err.h"
#include "common/json.h"
#include "common/str.h"
#include "flash/flash.h"
#include <stdio.h>
#include <string.h>

/* `ti flash info IMAGE` -- describe a raw NAND flash image. Data to stdout,
   diagnostics to stderr; --json prints exactly one JSON document. */

static void usage(FILE *f) {
    fprintf(f, "usage: ti flash info IMAGE [--json]\n");
}

static void json_body(ti_json *j, const char *file, const ti_flash_image *img) {
    char model[64];
    bool named = ti_flash_model_name(&img->manuf, model, sizeof model);
    int p;

    ti_json_key(j, "file");
    ti_json_str(j, file);
    ti_json_key(j, "format");
    ti_json_str(j, "nand");
    ti_json_key(j, "size_bytes");
    ti_json_uint(j, img->size_bytes);
    ti_json_key(j, "page_data_bytes");
    ti_json_uint(j, img->page_data_bytes);
    ti_json_key(j, "page_oob_bytes");
    ti_json_uint(j, img->page_oob_bytes);
    ti_json_key(j, "pages_per_block");
    ti_json_uint(j, img->pages_per_block);
    ti_json_key(j, "pages");
    ti_json_uint(j, img->pages);
    ti_json_key(j, "blocks");
    ti_json_uint(j, img->blocks);
    ti_json_key(j, "generation");
    ti_json_str(j, ti_flash_gen_name(img->manuf.generation));
    if (img->manuf.erased) {
        ti_json_key(j, "erased");
        ti_json_bool(j, true);
    }
    ti_json_key(j, "model");
    ti_json_str(j, named ? model : NULL);
    if (img->manuf.product_known) {
        ti_json_key(j, "product");
        ti_json_uint(j, img->manuf.product);
        if (img->manuf.generation == TI_FLASH_GEN_LEGACY) {
            ti_json_key(j, "revision");
            ti_json_uint(j, img->manuf.revision);
        }
    }
    if (img->manuf.features_present) {
        ti_json_key(j, "features");
        ti_json_uint(j, img->manuf.features);
    }
    if (img->manuf.partitions_present) {
        ti_json_key(j, "partitions");
        ti_json_arr_open(j);
        for (p = 0; p < TI_FLASH_PARTITIONS; p++) {
            ti_json_obj_open(j);
            ti_json_key(j, "name");
            ti_json_str(j, ti_flash_partition_name(p));
            ti_json_key(j, "offset_bytes");
            ti_json_uint(j, img->manuf.partition_bytes[p]);
            ti_json_obj_close(j);
        }
        ti_json_arr_close(j);
    }
}

static void emit_text(const char *file, const ti_flash_image *img) {
    char size[24], model[64];
    int p;

    printf("%-12s %s\n", "file", file);
    printf("%-12s %s\n", "format", "raw NAND");
    ti_fmt_size(size, sizeof size, img->size_bytes);
    printf("%-12s %llu bytes (%s)\n", "size", (unsigned long long)img->size_bytes, size);
    printf("%-12s %u data + %u spare bytes\n", "page",
           (unsigned)img->page_data_bytes, (unsigned)img->page_oob_bytes);
    printf("%-12s %u pages, %u blocks of %u pages\n", "layout",
           (unsigned)img->pages, (unsigned)img->blocks, (unsigned)img->pages_per_block);
    printf("%-12s %s%s\n", "generation", ti_flash_gen_name(img->manuf.generation),
           img->manuf.erased ? " (erased manuf data; CAS+ candidate)" : "");
    if (ti_flash_model_name(&img->manuf, model, sizeof model))
        printf("%-12s %s\n", "model", model);
    if (img->manuf.product_known) {
        if (img->manuf.generation == TI_FLASH_GEN_LEGACY)
            printf("%-12s 0x%04X (revision 0x%04X)\n", "product",
                   (unsigned)img->manuf.product, (unsigned)img->manuf.revision);
        else
            printf("%-12s 0x%04X\n", "product", (unsigned)img->manuf.product);
    }
    if (img->manuf.features_present)
        printf("%-12s 0x%08X\n", "features", (unsigned)img->manuf.features);
    if (img->manuf.partitions_present) {
        printf("%-12s ", "partitions");
        for (p = 0; p < TI_FLASH_PARTITIONS; p++)
            printf("%s%s 0x%X", p ? ", " : "", ti_flash_partition_name(p),
                   (unsigned)img->manuf.partition_bytes[p]);
        putchar('\n');
    }
}

int ti_cmd_flash_info(int argc, char **argv) {
    const char *file = NULL;
    bool json = ti_g.json, opts = true;
    ti_flash_image img;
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
            usage(stderr);
            return TI_E_USAGE;
        }
        if (npos++) {
            usage(stderr);
            return TI_E_USAGE;
        }
        file = a;
    }
    if (!file) {
        usage(stderr);
        return TI_E_USAGE;
    }

    rc = ti_flash_inspect_file(file, &img);
    if (rc != TI_OK) return rc;

    if (json) {
        ti_json j;
        ti_json_init(&j);
        ti_json_obj_open(&j);
        json_body(&j, file, &img);
        ti_json_obj_close(&j);
        if (ti_json_failed(&j)) {
            ti_json_free(&j);
            return TI_E_FORMAT;
        }
        if (printf("%s\n", ti_json_text(&j)) < 0) {
            ti_error_set(TI_E_IO, "write error on stdout");
            ti_json_free(&j);
            return TI_E_IO;
        }
        ti_json_free(&j);
    } else {
        emit_text(file, &img);
    }
    return TI_OK;
}
