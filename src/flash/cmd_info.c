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

static void json_body(tiu_json *j, const char *file, const tiu_flash_image *img) {
    char model[64];
    bool named = tiu_flash_model_name(&img->manuf, model, sizeof model);
    int p;

    tiu_json_key(j, "file");
    tiu_json_str(j, file);
    tiu_json_key(j, "format");
    tiu_json_str(j, "nand");
    tiu_json_key(j, "size_bytes");
    tiu_json_uint(j, img->size_bytes);
    tiu_json_key(j, "page_data_bytes");
    tiu_json_uint(j, img->page_data_bytes);
    tiu_json_key(j, "page_oob_bytes");
    tiu_json_uint(j, img->page_oob_bytes);
    tiu_json_key(j, "pages_per_block");
    tiu_json_uint(j, img->pages_per_block);
    tiu_json_key(j, "pages");
    tiu_json_uint(j, img->pages);
    tiu_json_key(j, "blocks");
    tiu_json_uint(j, img->blocks);
    tiu_json_key(j, "generation");
    tiu_json_str(j, tiu_flash_gen_name(img->manuf.generation));
    if (img->manuf.erased) {
        tiu_json_key(j, "erased");
        tiu_json_bool(j, true);
    }
    tiu_json_key(j, "model");
    tiu_json_str(j, named ? model : NULL);
    if (img->manuf.product_known) {
        tiu_json_key(j, "product");
        tiu_json_uint(j, img->manuf.product);
        if (img->manuf.generation == TIU_FLASH_GEN_LEGACY) {
            tiu_json_key(j, "revision");
            tiu_json_uint(j, img->manuf.revision);
        }
    }
    if (img->manuf.features_present) {
        tiu_json_key(j, "features");
        tiu_json_uint(j, img->manuf.features);
    }
    if (img->manuf.partitions_present) {
        tiu_json_key(j, "partitions");
        tiu_json_arr_open(j);
        for (p = 0; p < TIU_FLASH_PARTITIONS; p++) {
            tiu_json_obj_open(j);
            tiu_json_key(j, "name");
            tiu_json_str(j, tiu_flash_partition_name(p));
            tiu_json_key(j, "offset_bytes");
            tiu_json_uint(j, img->manuf.partition_bytes[p]);
            tiu_json_obj_close(j);
        }
        tiu_json_arr_close(j);
    }
}

static void emit_text(const char *file, const tiu_flash_image *img) {
    char size[24], model[64];
    int p;

    printf("%-12s %s\n", "file", file);
    printf("%-12s %s\n", "format", "raw NAND");
    tiu_fmt_size(size, sizeof size, img->size_bytes);
    printf("%-12s %llu bytes (%s)\n", "size", (unsigned long long)img->size_bytes, size);
    printf("%-12s %u data + %u spare bytes\n", "page",
           (unsigned)img->page_data_bytes, (unsigned)img->page_oob_bytes);
    printf("%-12s %u pages, %u blocks of %u pages\n", "layout",
           (unsigned)img->pages, (unsigned)img->blocks, (unsigned)img->pages_per_block);
    printf("%-12s %s%s\n", "generation", tiu_flash_gen_name(img->manuf.generation),
           img->manuf.erased ? " (erased manuf data; CAS+ candidate)" : "");
    if (tiu_flash_model_name(&img->manuf, model, sizeof model))
        printf("%-12s %s\n", "model", model);
    if (img->manuf.product_known) {
        if (img->manuf.generation == TIU_FLASH_GEN_LEGACY)
            printf("%-12s 0x%04X (revision 0x%04X)\n", "product",
                   (unsigned)img->manuf.product, (unsigned)img->manuf.revision);
        else
            printf("%-12s 0x%04X\n", "product", (unsigned)img->manuf.product);
    }
    if (img->manuf.features_present)
        printf("%-12s 0x%08X\n", "features", (unsigned)img->manuf.features);
    if (img->manuf.partitions_present) {
        printf("%-12s ", "partitions");
        for (p = 0; p < TIU_FLASH_PARTITIONS; p++)
            printf("%s%s 0x%X", p ? ", " : "", tiu_flash_partition_name(p),
                   (unsigned)img->manuf.partition_bytes[p]);
        putchar('\n');
    }
}

int tiu_cmd_flash_info(int argc, char **argv) {
    const char *file = NULL;
    bool json = tiu_g.json, opts = true;
    tiu_flash_image img;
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
            usage(stderr);
            return TIU_E_USAGE;
        }
        if (npos++) {
            usage(stderr);
            return TIU_E_USAGE;
        }
        file = a;
    }
    if (!file) {
        usage(stderr);
        return TIU_E_USAGE;
    }

    rc = tiu_flash_inspect_file(file, &img);
    if (rc != TIU_OK) return rc;

    if (json) {
        tiu_json j;
        tiu_json_init(&j);
        tiu_json_obj_open(&j);
        json_body(&j, file, &img);
        tiu_json_obj_close(&j);
        if (tiu_json_failed(&j)) {
            tiu_json_free(&j);
            return TIU_E_FORMAT;
        }
        if (printf("%s\n", tiu_json_text(&j)) < 0) {
            tiu_error_set(TIU_E_IO, "write error on stdout");
            tiu_json_free(&j);
            return TIU_E_IO;
        }
        tiu_json_free(&j);
    } else {
        emit_text(file, &img);
    }
    return TIU_OK;
}
