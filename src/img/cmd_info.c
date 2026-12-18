/* ti img info -- describe one standalone encoded image: a TI BMP file, an
 * inline Lua blob (the 20-byte-header form), or "-" for stdin. The encoding
 * is picked by signature, with --from forcing one. A PNG is recognized and
 * refused with a diagnosis rather than half-decoded: PNG pixels belong to
 * img convert, not to this verb.
 */
#include "cli.h"
#include "common/buf.h"
#include "common/err.h"
#include "common/json.h"
#include "img/img.h"
#include <stdbool.h>
#include <stdio.h>
#include <string.h>

static void usage(void) {
    fprintf(stderr, "usage: ti img info ENTRY [--from inline|bmp] [--json]\n");
}

/* Decode bytes as the requested format. TI_OK leaves img filled and the
   caller owns it. bytes_per_pixel comes back for the report. */
static int decode_as(ti_img_format want, const uint8_t *data, size_t len, ti_img *img,
                     unsigned *bpp) {
    int rc;

    memset(img, 0, sizeof *img);
    switch (want) {
    case TI_IMG_FMT_BMP:
        rc = ti_img_bmp_decode(data, len, img);
        *bpp = 3;
        return rc;
    case TI_IMG_FMT_INLINE:
        rc = ti_img_inline_decode(data, len, img);
        *bpp = 2;
        return rc;
    default:
        ti_error_set(TI_E_USAGE, "img: no decoder for %s", ti_img_format_name(want));
        return TI_E_USAGE;
    }
}

/* Auto-detection. "BM" can begin an inline blob whose width ends in 0x424D,
   so a failed BMP decode falls back to the inline reader instead of hiding
   behind the first guess. On failure ti_err carries the useful diagnosis. */
static int decode_auto(const uint8_t *data, size_t len, ti_img *img, ti_img_format *got,
                       unsigned *bpp) {
    char first[TI_ERRMSG];
    int bmp_rc;

    if (ti_img_png_probe(data, len)) {
        ti_error_set(TI_E_FORMAT, "PNG image: img info reads TI BMP and inline blobs only");
        return TI_E_FORMAT;
    }
    if (ti_img_bmp_probe(data, len)) {
        bmp_rc = decode_as(TI_IMG_FMT_BMP, data, len, img, bpp);
        if (bmp_rc == TI_OK) {
            *got = TI_IMG_FMT_BMP;
            return TI_OK;
        }
        snprintf(first, sizeof first, "%s", ti_error_str());
        if (ti_img_inline_probe(data, len)) {
            ti_img retry;
            unsigned retry_bpp;
            if (decode_as(TI_IMG_FMT_INLINE, data, len, &retry, &retry_bpp) == TI_OK) {
                ti_img_free(img);
                *img = retry;
                *bpp = retry_bpp;
                *got = TI_IMG_FMT_INLINE;
                return TI_OK;
            }
        }
        ti_error_set(TI_E_FORMAT, "%s", first);
        return bmp_rc;
    }
    if (ti_img_inline_probe(data, len)) {
        *got = TI_IMG_FMT_INLINE;
        return decode_as(TI_IMG_FMT_INLINE, data, len, img, bpp);
    }
    ti_error_set(TI_E_FORMAT, "unrecognized image encoding (%zu bytes, not TI BMP or "
                  "an inline blob)", len);
    return TI_E_FORMAT;
}

static void report_text(const char *file, ti_img_format fmt, const ti_img *img,
                        unsigned bpp, bool opaque, uint8_t min_alpha, size_t len) {
    char alpha[32];

    if (opaque) snprintf(alpha, sizeof alpha, "opaque");
    else snprintf(alpha, sizeof alpha, "partial (min %u)", min_alpha);
    printf("%-10s %s\n", "file", file);
    printf("%-10s %s\n", "format", ti_img_format_name(fmt));
    printf("%-10s %u\n", "width", img->width);
    printf("%-10s %u\n", "height", img->height);
    printf("%-10s %s\n", "alpha", alpha);
    printf("%-10s %lu\n", "pixels", (unsigned long)((uint64_t)img->width * img->height));
    if (fmt == TI_IMG_FMT_BMP) printf("%-10s 3 (rgb565 + 8-bit alpha)\n", "bytes/px");
    else printf("%-10s 2 (a1r5g5b5, bit 15 alpha)\n", "bytes/px");
    printf("%-10s %lu\n", "size", (unsigned long)len);
    if (bpp == 2) printf("%-10s this encoding stores opaque or transparent only\n", "note");
}

static void report_json(const char *file, ti_img_format fmt, const ti_img *img,
                        unsigned bpp, bool opaque, uint8_t min_alpha, size_t len) {
    ti_json j;

    ti_json_init(&j);
    ti_json_obj_open(&j);
    ti_json_key(&j, "file");
    ti_json_str(&j, file);
    ti_json_key(&j, "format");
    ti_json_str(&j, ti_img_format_name(fmt));
    ti_json_key(&j, "width");
    ti_json_uint(&j, img->width);
    ti_json_key(&j, "height");
    ti_json_uint(&j, img->height);
    ti_json_key(&j, "opaque");
    ti_json_bool(&j, opaque);
    ti_json_key(&j, "min_alpha");
    ti_json_uint(&j, min_alpha);
    ti_json_key(&j, "pixels");
    ti_json_uint(&j, (uint64_t)img->width * img->height);
    ti_json_key(&j, "bytes_per_pixel");
    ti_json_uint(&j, bpp);
    ti_json_key(&j, "size");
    ti_json_uint(&j, len);
    ti_json_obj_close(&j);
    if (printf("%s\n", ti_json_text(&j)) < 0) {
        ti_error_set(TI_E_IO, "write error on stdout");
    }
    ti_json_free(&j);
}

int ti_cmd_img_info(int argc, char **argv) {
    const char *file = NULL;
    ti_img_format forced = TI_IMG_FMT_NONE;
    bool json = ti_g.json, opts = true;
    ti_buf raw;
    ti_img img;
    ti_img_format got = TI_IMG_FMT_NONE;
    unsigned bpp = 0;
    bool opaque = true;
    uint8_t min_alpha = 255;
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
            if (!strcmp(a, "--from") || !strncmp(a, "--from=", 7)) {
                const char *v = a[6] == '=' ? a + 7 : NULL;
                if (!v) {
                    if (++i >= argc) {
                        usage();
                        return TI_E_USAGE;
                    }
                    v = argv[i];
                }
                if (!strcmp(v, "inline")) forced = TI_IMG_FMT_INLINE;
                else if (!strcmp(v, "bmp")) forced = TI_IMG_FMT_BMP;
                else {
                    ti_error_set(TI_E_USAGE, "--from is bmp or inline, not %s", v);
                    return TI_E_USAGE;
                }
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

    rc = ti_img_read_limited(file, TI_IMG_MAX_STANDALONE, &raw);
    if (rc != TI_OK) return rc;

    if (forced != TI_IMG_FMT_NONE) {
        rc = decode_as(forced, raw.data, raw.len, &img, &bpp);
        got = forced;
    } else {
        rc = decode_auto(raw.data, raw.len, &img, &got, &bpp);
    }
    if (rc != TI_OK) {
        ti_buf_free(&raw);
        return rc;
    }
    ti_img_alpha_stats(&img, &opaque, &min_alpha);

    if (json) report_json(file, got, &img, bpp, opaque, min_alpha, raw.len);
    else report_text(file, got, &img, bpp, opaque, min_alpha, raw.len);

    ti_img_free(&img);
    ti_buf_free(&raw);
    return TI_OK;
}
