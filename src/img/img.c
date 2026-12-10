/* The two native TI image encodings and the shared container walk behind
 * `ti img list`, `info` and `extract`. See img.h for the wire facts.
 *
 * Every reader validates the whole header and every declared size before a
 * single pixel is allocated, and every length computation runs in 64 bits:
 * a hostile file must reach a diagnosis, never an allocation it chose.
 */
#include "img/img.h"
#include "cli.h"
#include "common/alloc.h"
#include "common/endian.h"
#include "common/err.h"
#include "common/str.h"
#include "tns/container.h"
#include "tns/decode.h"
#include <stdarg.h>
#include <stdio.h>
#include <string.h>
#include <zlib.h>

#define BMP_HDR_LEN     54u  /* 14-byte file header + 40-byte DIB */
#define INLINE_HDR_LEN  20u

static const uint8_t PNG_SIG[8] = { 0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A };

const char *tiu_img_format_name(tiu_img_format f) {
    switch (f) {
    case TIU_IMG_FMT_BMP:    return "ti-bmp";
    case TIU_IMG_FMT_INLINE: return "ti-inline";
    case TIU_IMG_FMT_PNG:    return "png";
    default:                 return "unknown";
    }
}

void tiu_img_free(tiu_img *img) {
    if (!img) return;
    tiu_free(img->rgba);
    img->rgba = NULL;
    img->width = 0;
    img->height = 0;
}

int tiu_img_alpha_stats(const tiu_img *img, bool *opaque, uint8_t *min_alpha) {
    uint8_t min = 255;
    size_t i, n;

    if (!img || !opaque || !min_alpha) {
        tiu_error_set(TIU_E_USAGE, "img: alpha stats need an image and two outputs");
        return TIU_E_USAGE;
    }
    *opaque = true;
    *min_alpha = 255;
    if (!img->rgba) return TIU_OK;   /* a declared-but-empty image counts as opaque */
    n = (size_t)img->width * img->height;
    for (i = 0; i < n; i++) {
        uint8_t a = (uint8_t)(img->rgba[i] & 0xFF);
        if (a < min) min = a;
    }
    *min_alpha = min;
    *opaque = (min == 255);
    return TIU_OK;
}

/* 5- and 6-bit channel codes become 8 bits by repeating the high bits into
   the low ones, so a saturated channel reaches 255 and every representable
   code survives an encode/decode round trip. */
static uint32_t expand5(uint32_t v) { return (v << 3) | (v >> 2); }
static uint32_t expand6(uint32_t v) { return (v << 2) | (v >> 4); }

/* Dimension check shared by readers and writers: positive, and the pixel
   count inside the cap. out may be NULL when the caller only wants the veto. */
static int dims_sane(uint64_t w, uint64_t h, uint32_t *wout, uint32_t *hout) {
    if (w == 0 || h == 0) {
        tiu_error_set(TIU_E_FORMAT, "img: %lux%lu dimensions, images need a positive size",
                      (unsigned long)w, (unsigned long)h);
        return TIU_E_FORMAT;
    }
    if (w * h > TIU_IMG_MAX_PIXELS) {
        tiu_error_set(TIU_E_FORMAT, "img: %lux%lu pixels, the cap is %u",
                      (unsigned long)w, (unsigned long)h, (unsigned)TIU_IMG_MAX_PIXELS);
        return TIU_E_FORMAT;
    }
    if (wout) *wout = (uint32_t)w;
    if (hout) *hout = (uint32_t)h;
    return TIU_OK;
}

/* ---- TI private BMP ---- */

bool tiu_img_bmp_probe(const void *data, size_t len) {
    const uint8_t *d = (const uint8_t *)data;
    return d && len >= BMP_HDR_LEN && d[0] == 'B' && d[1] == 'M';
}

int tiu_img_bmp_decode(const void *data, size_t len, tiu_img *out) {
    const uint8_t *d = (const uint8_t *)data;
    uint32_t w = 0, h = 0;
    uint64_t pixels;
    int32_t sw, sh;
    uint32_t declared_size, offbits, dib, comp, size_image;
    uint16_t planes, bpp;
    uint32_t *px;
    size_t row, col;
    size_t rgb_at, alpha_at;

    if (!out) {
        tiu_error_set(TIU_E_USAGE, "img: no image to decode into");
        return TIU_E_USAGE;
    }
    memset(out, 0, sizeof *out);
    if (!tiu_img_bmp_probe(d, len)) {
        tiu_error_set(TIU_E_FORMAT, "not a BMP: %zu bytes cannot hold the 54-byte header", len);
        return TIU_E_FORMAT;
    }
    offbits       = tiu_rd32le(d + 10);
    dib           = tiu_rd32le(d + 14);
    sw            = (int32_t)tiu_rd32le(d + 18);
    sh            = (int32_t)tiu_rd32le(d + 22);
    planes        = tiu_rd16le(d + 26);
    bpp           = tiu_rd16le(d + 28);
    comp          = tiu_rd32le(d + 30);
    size_image    = tiu_rd32le(d + 34);
    declared_size = tiu_rd32le(d + 2);

    if (dib != 40) {
        if (dib == 52) {
            tiu_error_set(TIU_E_FORMAT, "BMP variant with a %u-byte DIB (BITMAPV4): "
                          "recognized, but no real document has fixed its masks yet", dib);
        } else {
            tiu_error_set(TIU_E_FORMAT, "BMP DIB header is %u bytes, the TI variant uses 40",
                          dib);
        }
        return TIU_E_FORMAT;
    }
    if (comp != 0x00010007u) {
        if (comp == 0) {
            tiu_error_set(TIU_E_FORMAT, "ordinary BMP (BI_RGB, no alpha plane): "
                          "not the TI private variant");
        } else {
            tiu_error_set(TIU_E_FORMAT, "BMP compression tag 0x%08X, the TI variant uses "
                          "0x00010007", (unsigned)comp);
        }
        return TIU_E_FORMAT;
    }
    if (sw < 0 || sh < 0) {
        tiu_error_set(TIU_E_FORMAT, "BMP dimensions %ldx%ld, the TI variant is top-down "
                      "with a positive height", (long)sw, (long)sh);
        return TIU_E_FORMAT;
    }
    if (dims_sane((uint64_t)(uint32_t)sw, (uint64_t)(uint32_t)sh, &w, &h) != TIU_OK) {
        return TIU_E_FORMAT;
    }
    if (bpp != 16) {
        tiu_error_set(TIU_E_FORMAT, "BMP depth %u bits, the TI variant uses 16", (unsigned)bpp);
        return TIU_E_FORMAT;
    }
    if (planes != 1) {
        tiu_error_set(TIU_E_FORMAT, "BMP declares %u planes, the TI variant uses 1",
                      (unsigned)planes);
        return TIU_E_FORMAT;
    }
    if (offbits != BMP_HDR_LEN) {
        tiu_error_set(TIU_E_FORMAT, "BMP pixel data starts at %u, the TI variant starts at 54",
                      (unsigned)offbits);
        return TIU_E_FORMAT;
    }
    pixels = (uint64_t)w * h;
    if ((uint64_t)size_image != 3 * pixels) {
        tiu_error_set(TIU_E_FORMAT, "BMP declares %lu image bytes, %lux%lu at 3 bytes/pixel "
                      "is %lu", (unsigned long)size_image, (unsigned long)w, (unsigned long)h,
                      (unsigned long)(3 * pixels));
        return TIU_E_FORMAT;
    }
    if ((uint64_t)declared_size != BMP_HDR_LEN + 3 * pixels) {
        tiu_error_set(TIU_E_FORMAT, "BMP declares %lu total bytes, headers plus %lux%lu "
                      "pixels are %lu", (unsigned long)declared_size, (unsigned long)w,
                      (unsigned long)h, (unsigned long)(BMP_HDR_LEN + 3 * pixels));
        return TIU_E_FORMAT;
    }
    if ((uint64_t)len < (uint64_t)declared_size) {
        tiu_error_set(TIU_E_FORMAT, "BMP pixel data is truncated: %lu declared, %lu bytes "
                      "present", (unsigned long)declared_size, (unsigned long)len);
        return TIU_E_FORMAT;
    }

    out->rgba = tiu_zalloc((size_t)pixels * sizeof *out->rgba);
    if (!out->rgba) {
        tiu_error_set(TIU_E_IO, "img: out of memory for %lu pixels", (unsigned long)pixels);
        return TIU_E_IO;
    }
    out->width = w;
    out->height = h;
    px = out->rgba;
    rgb_at = BMP_HDR_LEN;
    alpha_at = BMP_HDR_LEN + (size_t)pixels * 2;
    for (row = 0; row < h; row++) {
        for (col = 0; col < w; col++) {
            uint16_t v = tiu_rd16le(d + rgb_at + 2 * col);
            uint8_t alpha = d[alpha_at + col];
            uint32_t r = expand5((v >> 11) & 0x1F);
            uint32_t g = expand6((v >> 5) & 0x3F);
            uint32_t b = expand5(v & 0x1F);
            *px++ = (r << 24) | (g << 16) | (b << 8) | alpha;
        }
        rgb_at += (size_t)w * 2;
        alpha_at += w;
    }
    return TIU_OK;
}

int tiu_img_bmp_encode(const tiu_img *img, tiu_buf *out) {
    uint64_t pixels;
    size_t row, col;
    uint8_t hdr[BMP_HDR_LEN];
    int rc;

    if (!img || !out) {
        tiu_error_set(TIU_E_USAGE, "img: BMP encode needs an image and a buffer");
        return TIU_E_USAGE;
    }
    tiu_buf_reset(out);
    if (dims_sane(img->width, img->height, NULL, NULL) != TIU_OK) return TIU_E_FORMAT;
    if (!img->rgba) {
        tiu_error_set(TIU_E_FORMAT, "img: %ux%u image has no pixels", img->width, img->height);
        return TIU_E_FORMAT;
    }
    pixels = (uint64_t)img->width * img->height;

    memset(hdr, 0, sizeof hdr);
    hdr[0] = 'B';
    hdr[1] = 'M';
    tiu_wr32le(hdr + 2, (uint32_t)(BMP_HDR_LEN + 3 * pixels));   /* bfSize */
    tiu_wr32le(hdr + 10, BMP_HDR_LEN);                           /* bfOffBits */
    tiu_wr32le(hdr + 14, 40);                                    /* biSize */
    tiu_wr32le(hdr + 18, img->width);
    tiu_wr32le(hdr + 22, img->height);
    tiu_wr16le(hdr + 26, 1);                                     /* biPlanes */
    tiu_wr16le(hdr + 28, 16);                                    /* biBitCount */
    tiu_wr32le(hdr + 30, 0x00010007u);                           /* TI private */
    tiu_wr32le(hdr + 34, (uint32_t)(3 * pixels));                /* biSizeImage */
    rc = tiu_buf_append(out, hdr, sizeof hdr);
    /* Plane 1 holds every RGB565 row top-down, then plane 2 the alpha rows:
       two blocks, not interleaved rows. */
    for (row = 0; rc == TIU_OK && row < img->height; row++) {
        for (col = 0; rc == TIU_OK && col < img->width; col++) {
            uint32_t px = img->rgba[(size_t)row * img->width + col];
            uint32_t r = (px >> 24) & 0xFF, g = (px >> 16) & 0xFF, b = (px >> 8) & 0xFF;
            uint16_t v = (uint16_t)(((r >> 3) << 11) | ((g >> 2) << 5) | (b >> 3));
            uint8_t le[2] = { (uint8_t)(v & 0xFF), (uint8_t)(v >> 8) };
            rc = tiu_buf_append(out, le, 2);
        }
    }
    for (row = 0; rc == TIU_OK && row < img->height; row++) {
        for (col = 0; rc == TIU_OK && col < img->width; col++) {
            uint8_t alpha = (uint8_t)(img->rgba[(size_t)row * img->width + col] & 0xFF);
            rc = tiu_buf_put8(out, alpha);
        }
    }
    if (rc != TIU_OK) tiu_buf_reset(out);
    return rc;
}

/* ---- inline Lua blob ---- */

bool tiu_img_inline_probe(const void *data, size_t len) {
    const uint8_t *d = (const uint8_t *)data;
    uint64_t w;

    if (!d || len < INLINE_HDR_LEN) return false;
    if (d[8] != 0 || d[9] != 0 || tiu_rd16le(d + 10) != 0) return false;
    w = tiu_rd32le(d);
    if (w == 0 || tiu_rd32le(d + 4) == 0) return false;
    if ((uint64_t)tiu_rd32le(d + 12) != 2 * w) return false;
    return tiu_rd32le(d + 16) == 0x00010010u;   /* 16 bpp, 1 plane */
}

int tiu_img_inline_decode(const void *data, size_t len, tiu_img *out) {
    const uint8_t *d = (const uint8_t *)data;
    uint32_t w = 0, h = 0;
    uint64_t pixels;
    uint32_t align_b, flags, pad, stride;
    uint16_t bpp, planes;
    uint32_t *px;
    size_t row, col;

    if (!out) {
        tiu_error_set(TIU_E_USAGE, "img: no image to decode into");
        return TIU_E_USAGE;
    }
    memset(out, 0, sizeof *out);
    if (!d || len < INLINE_HDR_LEN) {
        tiu_error_set(TIU_E_FORMAT, "inline blob is %zu bytes, the 20-byte header alone "
                      "needs more", len);
        return TIU_E_FORMAT;
    }
    if (dims_sane(tiu_rd32le(d), tiu_rd32le(d + 4), &w, &h) != TIU_OK) return TIU_E_FORMAT;
    align_b = d[8];
    flags   = d[9];
    pad     = tiu_rd16le(d + 10);
    stride  = tiu_rd32le(d + 12);
    bpp     = tiu_rd16le(d + 16);
    planes  = tiu_rd16le(d + 18);
    pixels  = (uint64_t)w * h;

    if (align_b != 0 || flags != 0 || pad != 0) {
        tiu_error_set(TIU_E_FORMAT, "inline blob carries alignment/flags/padding "
                      "%u/%u/%u, only 0/0/0 is supported", (unsigned)align_b,
                      (unsigned)flags, (unsigned)pad);
        return TIU_E_FORMAT;
    }
    if (stride != 2 * w) {
        tiu_error_set(TIU_E_FORMAT, "inline blob declares a %lu-byte row, %lu pixels at "
                      "2 bytes each need %lu", (unsigned long)stride, (unsigned long)w,
                      (unsigned long)(2 * w));
        return TIU_E_FORMAT;
    }
    if (bpp != 16) {
        tiu_error_set(TIU_E_FORMAT, "inline blob depth is %u bits, only 16-bit 5-5-5 is "
                      "supported", (unsigned)bpp);
        return TIU_E_FORMAT;
    }
    if (planes != 1) {
        tiu_error_set(TIU_E_FORMAT, "inline blob declares %u planes, the supported blob "
                      "uses 1 (a 0 here is the RGB565 png2tiimage shape, a different "
                      "encoding)", (unsigned)planes);
        return TIU_E_FORMAT;
    }
    if ((uint64_t)len != INLINE_HDR_LEN + 2 * pixels) {
        tiu_error_set(TIU_E_FORMAT, "inline blob is %lu bytes, header plus %lux%lu at 2 "
                      "bytes/pixel is exactly %lu", (unsigned long)len, (unsigned long)w,
                      (unsigned long)h, (unsigned long)(INLINE_HDR_LEN + 2 * pixels));
        return TIU_E_FORMAT;
    }

    out->rgba = tiu_zalloc((size_t)pixels * sizeof *out->rgba);
    if (!out->rgba) {
        tiu_error_set(TIU_E_IO, "img: out of memory for %lu pixels", (unsigned long)pixels);
        return TIU_E_IO;
    }
    out->width = w;
    out->height = h;
    px = out->rgba;
    for (row = 0; row < h; row++) {
        for (col = 0; col < w; col++) {
            uint16_t v = tiu_rd16le(d + INLINE_HDR_LEN + 2 * ((size_t)row * w + col));
            uint32_t a = (v & 0x8000u) ? 255 : 0;
            uint32_t r = expand5((v >> 10) & 0x1F);
            uint32_t g = expand5((v >> 5) & 0x1F);
            uint32_t b = expand5(v & 0x1F);
            *px++ = (r << 24) | (g << 16) | (b << 8) | a;
        }
    }
    return TIU_OK;
}

int tiu_img_inline_encode(const tiu_img *img, tiu_buf *out) {
    uint8_t hdr[INLINE_HDR_LEN];
    size_t row, col;
    int rc;

    if (!img || !out) {
        tiu_error_set(TIU_E_USAGE, "img: inline encode needs an image and a buffer");
        return TIU_E_USAGE;
    }
    tiu_buf_reset(out);
    if (dims_sane(img->width, img->height, NULL, NULL) != TIU_OK) return TIU_E_FORMAT;
    if (!img->rgba) {
        tiu_error_set(TIU_E_FORMAT, "img: %ux%u image has no pixels", img->width, img->height);
        return TIU_E_FORMAT;
    }

    memset(hdr, 0, sizeof hdr);
    tiu_wr32le(hdr + 0, img->width);
    tiu_wr32le(hdr + 4, img->height);
    /* bytes 8..11 stay zero: alignment, flags, padding */
    tiu_wr32le(hdr + 12, (uint32_t)(2 * img->width));
    tiu_wr16le(hdr + 16, 16);   /* bpp */
    tiu_wr16le(hdr + 18, 1);    /* planes */
    rc = tiu_buf_append(out, hdr, sizeof hdr);
    for (row = 0; rc == TIU_OK && row < img->height; row++) {
        for (col = 0; rc == TIU_OK && col < img->width; col++) {
            uint32_t px = img->rgba[(size_t)row * img->width + col];
            uint32_t r = (px >> 24) & 0xFF, g = (px >> 16) & 0xFF, b = (px >> 8) & 0xFF;
            /* Alpha folds to one bit; every value below 255 becomes
               transparent. The caller is expected to say so, not the loop. */
            uint16_t v = (uint16_t)(((r >> 3) << 10) | ((g >> 3) << 5) | (b >> 3));
            uint8_t le[2];
            if ((px & 0xFF) == 255) v |= 0x8000u;
            le[0] = (uint8_t)(v & 0xFF);
            le[1] = (uint8_t)(v >> 8);
            rc = tiu_buf_append(out, le, 2);
        }
    }
    if (rc != TIU_OK) tiu_buf_reset(out);
    return rc;
}

/* ---- PNG output (noninterlaced 8-bit RGBA, filter 0, one IDAT) ---- */

bool tiu_img_png_probe(const void *data, size_t len) {
    const uint8_t *d = (const uint8_t *)data;
    return d && len >= sizeof PNG_SIG && memcmp(d, PNG_SIG, sizeof PNG_SIG) == 0;
}

/* One chunk: big-endian length, type, data, CRC-32 over type and data. */
static int png_chunk(tiu_buf *out, const char *type, const void *data, size_t n) {
    uint8_t head[12];
    uLong crc;
    int rc;

    if (n > 0x7FFFFFFFu) {
        tiu_error_set(TIU_E_IO, "png: a %zu-byte chunk cannot exist", n);
        return TIU_E_IO;
    }
    crc = crc32(0L, Z_NULL, 0);
    crc = crc32(crc, (const Bytef *)type, 4);
    if (n) crc = crc32(crc, (const Bytef *)data, (uInt)n);
    tiu_wr32be(head, (uint32_t)n);
    memcpy(head + 4, type, 4);
    rc = tiu_buf_append(out, head, 8);
    if (!rc && n) rc = tiu_buf_append(out, data, n);
    if (rc) return rc;
    tiu_wr32be(head, (uint32_t)crc);
    return tiu_buf_append(out, head, 4);
}

int tiu_img_png_encode(const tiu_img *img, tiu_buf *out) {
    uint8_t ihdr[13];
    uint8_t *rows = NULL;
    tiu_buf idat;
    size_t stride, total, x, y;
    size_t w, h;
    int rc;

    if (!img || !out) {
        tiu_error_set(TIU_E_USAGE, "img: PNG encode needs an image and a buffer");
        return TIU_E_USAGE;
    }
    tiu_buf_init(&idat);
    tiu_buf_reset(out);
    if (dims_sane(img->width, img->height, NULL, NULL) != TIU_OK) return TIU_E_FORMAT;
    if (!img->rgba) {
        tiu_error_set(TIU_E_FORMAT, "img: %ux%u image has no pixels", img->width, img->height);
        return TIU_E_FORMAT;
    }
    w = img->width;
    h = img->height;

    rc = tiu_buf_append(out, PNG_SIG, sizeof PNG_SIG);
    if (rc != TIU_OK) return rc;
    tiu_wr32be(ihdr + 0, (uint32_t)w);
    tiu_wr32be(ihdr + 4, (uint32_t)h);
    ihdr[8] = 8;    /* bits per sample */
    ihdr[9] = 6;    /* colour type RGBA */
    ihdr[10] = 0;   /* deflate */
    ihdr[11] = 0;   /* adaptive filtering */
    ihdr[12] = 0;   /* no interlace */
    rc = png_chunk(out, "IHDR", ihdr, sizeof ihdr);

    /* Every row is prefixed with its filter type; we emit none (0). */
    stride = w * 4;
    total = h * (stride + 1);
    rows = tiu_alloc(total);
    if (!rows) {
        tiu_buf_free(&idat);
        tiu_buf_reset(out);
        tiu_error_set(TIU_E_IO, "img: out of memory for %lu PNG rows", (unsigned long)h);
        return TIU_E_IO;
    }
    for (y = 0; y < h; y++) {
        uint8_t *row = rows + y * (stride + 1);
        row[0] = 0;
        for (x = 0; x < stride; x++) {
            uint32_t px = img->rgba[y * w + (x >> 2)];
            unsigned shift = 8 * (3u - (x & 3));   /* r, g, b, a byte order */
            row[1 + x] = (uint8_t)(px >> shift);
        }
    }

    /* PNG wraps a raw deflate stream in a two-byte zlib header and an adler32
       trailer; tiu_deflate produces exactly the raw middle. */
    rc = tiu_buf_put8(&idat, 0x78);
    if (rc == TIU_OK) rc = tiu_buf_put8(&idat, 0x01);
    if (rc == TIU_OK) rc = tiu_deflate(rows, total, 9, &idat);
    if (rc == TIU_OK) {
        uint32_t adler = (uint32_t)adler32(0L, Z_NULL, 0);
        uint8_t tr[4];
        adler = (uint32_t)adler32(adler, rows, (uInt)total);
        tiu_wr32be(tr, adler);
        rc = tiu_buf_append(&idat, tr, sizeof tr);
    }
    if (rc == TIU_OK) rc = png_chunk(out, "IDAT", idat.data, idat.len);
    if (rc == TIU_OK) rc = png_chunk(out, "IEND", "", 0);
    tiu_free(rows);
    tiu_buf_free(&idat);
    if (rc != TIU_OK) tiu_buf_reset(out);
    return rc;
}

/* ---- bounded input and the shared container walk ---- */

/* tiu_buf_read_file has no cap, and an inspection tool must not swallow a
   40 GiB path argument before refusing it. One byte is read past the cap so
   an exactly-cap-sized file stays legal and a bigger one is caught. */
int tiu_img_read_limited(const char *path, size_t limit, tiu_buf *out) {
    FILE *f;
    int rc = TIU_OK;
    size_t total = 0;
    bool is_stdin = path && !strcmp(path, "-");

    tiu_buf_init(out);
    if (!path) {
        tiu_error_set(TIU_E_USAGE, "img: no input path");
        return TIU_E_USAGE;
    }
    if (is_stdin) f = stdin;
    else {
        f = fopen(path, "rb");
        if (!f) {
            tiu_error_set(TIU_E_IO, "cannot open %s", path);
            return TIU_E_IO;
        }
    }
    while (rc == TIU_OK) {
        uint8_t chunk[65536];
        size_t room = limit - total;
        size_t want = sizeof chunk, got;

        if (want > room + 1) want = room + 1;
        got = fread(chunk, 1, want, f);
        total += got;
        if (got > room) {
            tiu_error_set(TIU_E_FORMAT, "%s is larger than the %u MiB inspection cap",
                          is_stdin ? "stdin" : path, (unsigned)(limit >> 20));
            rc = TIU_E_FORMAT;
            break;
        }
        if (got) rc = tiu_buf_append(out, chunk, got);
        if (got < want) {
            if (ferror(f)) {
                tiu_error_set(TIU_E_IO, "read error on %s", is_stdin ? "stdin" : path);
                rc = TIU_E_IO;
            }
            break;
        }
    }
    if (!is_stdin && fclose(f) != 0 && rc == TIU_OK) {
        tiu_error_set(TIU_E_IO, "close failed on %s", path);
        rc = TIU_E_IO;
    }
    if (rc != TIU_OK) tiu_buf_free(out);
    return rc;
}

int tiu_img_open_document(const char *path, tiu_buf *raw, tiu_zip *z) {
    int rc;

    tiu_buf_init(raw);
    memset(z, 0, sizeof *z);
    rc = tiu_img_read_limited(path, TIU_IMG_MAX_CONTAINER, raw);
    if (rc != TIU_OK) return rc;
    if (tiu_container_kind(raw->data, raw->len) != TIU_KIND_DOCUMENT) {
        tiu_error_set(TIU_E_FORMAT, "%s: %s, not a document container", path,
                      tiu_kind_name(tiu_container_kind(raw->data, raw->len)));
        tiu_buf_free(raw);
        return TIU_E_FORMAT;
    }
    rc = tiu_zip_open(raw->data, raw->len, z);
    if (rc != TIU_OK) {
        tiu_buf_free(raw);
        return rc;
    }
    if (!z->mangled_first) {
        tiu_error_set(TIU_E_FORMAT, "not a .tns document: no *TIMLP first header");
        tiu_zip_close(z);
        tiu_buf_free(raw);
        return TIU_E_FORMAT;
    }
    if (z->count == 0 || strcmp(z->entries[0].name, "Document.xml") != 0) {
        tiu_error_set(TIU_E_FORMAT, "first entry is %s, not Document.xml",
                      z->count ? z->entries[0].name : "(none)");
        tiu_zip_close(z);
        tiu_buf_free(raw);
        return TIU_E_FORMAT;
    }
    return TIU_OK;
}

/* Case-insensitive .bmp suffix: the only archive naming this pass trusts. */
static bool bmp_suffix(const char *name) {
    size_t n = strlen(name);
    if (n < 4) return false;
    return tiu_stricmp(name + n - 4, ".bmp") == 0;
}

static void member_fail(tiu_img_member *m, const char *fmt, ...) {
    va_list ap;

    m->status = TIU_E_FORMAT;
    m->format = TIU_IMG_FMT_NONE;
    va_start(ap, fmt);
    vsnprintf(m->problem, sizeof m->problem, fmt, ap);
    va_end(ap);
}

/* A candidate's stored bytes become its payload only after method, size and
   CRC checks pass: metadata that lies is the failure, not a decoding detail. */
static void member_decode(tiu_img_member *m, const tiu_zip *z, const tiu_zip_entry *e) {
    tiu_buf stored;
    int rc;

    tiu_buf_init(&stored);
    rc = tiu_zip_raw(z, e, &stored);
    if (rc != TIU_OK) {
        m->status = rc;
        snprintf(m->problem, sizeof m->problem, "%s", tiu_error_str());
        tiu_buf_free(&stored);
        return;
    }
    if (e->method != 0 && e->method != 8) {
        member_fail(m, "compression method %u (%s), image members support stored and "
                    "deflate only", (unsigned)e->method, tiu_method_name(e->method));
        tiu_buf_free(&stored);
        return;
    }
    if (stored.len > TIU_IMG_MAX_STANDALONE) {
        member_fail(m, "stored payload of %zu bytes exceeds the %u MiB image cap",
                    stored.len, (unsigned)(TIU_IMG_MAX_STANDALONE >> 20));
        tiu_buf_free(&stored);
        return;
    }
    if (e->method == 8) rc = tiu_inflate(stored.data, stored.len, TIU_IMG_MAX_STANDALONE,
                                         &m->payload);
    else rc = tiu_buf_append(&m->payload, stored.data, stored.len);
    tiu_buf_free(&stored);
    if (rc != TIU_OK) {
        m->status = rc;
        snprintf(m->problem, sizeof m->problem, "%s", tiu_error_str());
        tiu_buf_free(&m->payload);
        return;
    }
    /* decode.c trusts the directory record for CRC and size; a wrong one would
       otherwise surface as a mangled bitmap with no explanation. */
    if (e->crc32 != 0 && tiu_crc32(m->payload.data, m->payload.len) != e->crc32) {
        member_fail(m, "crc32 %08lx does not match the decoded payload %08lx",
                    (unsigned long)e->crc32,
                    (unsigned long)tiu_crc32(m->payload.data, m->payload.len));
        tiu_buf_free(&m->payload);
        return;
    }
    if (e->usize != 0 && e->usize != m->payload.len) {
        member_fail(m, "directory declares %lu uncompressed bytes, decoding gives %zu",
                    (unsigned long)e->usize, m->payload.len);
        tiu_buf_free(&m->payload);
        return;
    }
    rc = tiu_img_bmp_decode(m->payload.data, m->payload.len, &m->img);
    if (rc != TIU_OK) {
        m->status = rc;
        snprintf(m->problem, sizeof m->problem, "%s", tiu_error_str());
        tiu_img_free(&m->img);
        tiu_buf_free(&m->payload);
        return;
    }
    m->format = TIU_IMG_FMT_BMP;
    m->width = m->img.width;
    m->height = m->img.height;
    m->status = TIU_OK;
    tiu_img_alpha_stats(&m->img, &m->opaque, &m->min_alpha);
}

int tiu_img_scan_container(const tiu_zip *z, tiu_img_inventory *inv) {
    size_t i, cap = 0;

    if (!z || !inv || z->self != z) {
        tiu_error_set(TIU_E_USAGE, "img: scanning needs an open container and an inventory");
        return TIU_E_USAGE;
    }
    memset(inv, 0, sizeof *inv);
    inv->version = z->version;
    for (i = 0; i < z->count; i++) {
        tiu_img_member *m;

        if (!bmp_suffix(z->entries[i].name)) continue;
        if (inv->count == cap) {
            size_t next = cap ? cap * 2 : 8;
            tiu_img_member *grown = tiu_realloc(inv->members, next * sizeof *grown);
            if (!grown) {
                tiu_error_set(TIU_E_IO, "img: out of memory for the image inventory");
                tiu_img_inventory_free(inv);
                return TIU_E_IO;
            }
            inv->members = grown;
            cap = next;
        }
        m = &inv->members[inv->count++];
        memset(m, 0, sizeof *m);
        m->index = i;
        m->name = z->entries[i].name;
        m->min_alpha = 255;
        m->opaque = true;
        member_decode(m, z, &z->entries[i]);
        if (m->status == TIU_OK) inv->ok++;
    }
    return TIU_OK;
}

void tiu_img_inventory_free(tiu_img_inventory *inv) {
    size_t i;

    if (!inv) return;
    for (i = 0; i < inv->count; i++) {
        tiu_buf_free(&inv->members[i].payload);
        tiu_img_free(&inv->members[i].img);
    }
    tiu_free(inv->members);
    memset(inv, 0, sizeof *inv);
}
