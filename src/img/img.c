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

const char *ti_img_format_name(ti_img_format f) {
    switch (f) {
    case TI_IMG_FMT_BMP:    return "ti-bmp";
    case TI_IMG_FMT_INLINE: return "ti-inline";
    case TI_IMG_FMT_PNG:    return "png";
    default:                 return "unknown";
    }
}

void ti_img_free(ti_img *img) {
    if (!img) return;
    ti_free(img->rgba);
    img->rgba = NULL;
    img->width = 0;
    img->height = 0;
}

int ti_img_alpha_stats(const ti_img *img, bool *opaque, uint8_t *min_alpha) {
    uint8_t min = 255;
    size_t i, n;

    if (!img || !opaque || !min_alpha) {
        ti_error_set(TI_E_USAGE, "img: alpha stats need an image and two outputs");
        return TI_E_USAGE;
    }
    *opaque = true;
    *min_alpha = 255;
    if (!img->rgba) return TI_OK;   /* a declared-but-empty image counts as opaque */
    n = (size_t)img->width * img->height;
    for (i = 0; i < n; i++) {
        uint8_t a = (uint8_t)(img->rgba[i] & 0xFF);
        if (a < min) min = a;
    }
    *min_alpha = min;
    *opaque = (min == 255);
    return TI_OK;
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
        ti_error_set(TI_E_FORMAT, "img: %lux%lu dimensions, images need a positive size",
                      (unsigned long)w, (unsigned long)h);
        return TI_E_FORMAT;
    }
    if (w * h > TI_IMG_MAX_PIXELS) {
        ti_error_set(TI_E_FORMAT, "img: %lux%lu pixels, the cap is %u",
                      (unsigned long)w, (unsigned long)h, (unsigned)TI_IMG_MAX_PIXELS);
        return TI_E_FORMAT;
    }
    if (wout) *wout = (uint32_t)w;
    if (hout) *hout = (uint32_t)h;
    return TI_OK;
}

/* ---- TI private BMP ---- */

bool ti_img_bmp_probe(const void *data, size_t len) {
    const uint8_t *d = (const uint8_t *)data;
    return d && len >= BMP_HDR_LEN && d[0] == 'B' && d[1] == 'M';
}

int ti_img_bmp_decode(const void *data, size_t len, ti_img *out) {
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
        ti_error_set(TI_E_USAGE, "img: no image to decode into");
        return TI_E_USAGE;
    }
    memset(out, 0, sizeof *out);
    if (!ti_img_bmp_probe(d, len)) {
        ti_error_set(TI_E_FORMAT, "not a BMP: %zu bytes cannot hold the 54-byte header", len);
        return TI_E_FORMAT;
    }
    offbits       = ti_rd32le(d + 10);
    dib           = ti_rd32le(d + 14);
    sw            = (int32_t)ti_rd32le(d + 18);
    sh            = (int32_t)ti_rd32le(d + 22);
    planes        = ti_rd16le(d + 26);
    bpp           = ti_rd16le(d + 28);
    comp          = ti_rd32le(d + 30);
    size_image    = ti_rd32le(d + 34);
    declared_size = ti_rd32le(d + 2);

    if (dib != 40) {
        if (dib == 52) {
            ti_error_set(TI_E_FORMAT, "BMP variant with a %u-byte DIB (BITMAPV4): "
                          "recognized, but no real document has fixed its masks yet", dib);
        } else {
            ti_error_set(TI_E_FORMAT, "BMP DIB header is %u bytes, the TI variant uses 40",
                          dib);
        }
        return TI_E_FORMAT;
    }
    if (comp != 0x00010007u) {
        if (comp == 0) {
            ti_error_set(TI_E_FORMAT, "ordinary BMP (BI_RGB, no alpha plane): "
                          "not the TI private variant");
        } else {
            ti_error_set(TI_E_FORMAT, "BMP compression tag 0x%08X, the TI variant uses "
                          "0x00010007", (unsigned)comp);
        }
        return TI_E_FORMAT;
    }
    if (sw < 0 || sh < 0) {
        ti_error_set(TI_E_FORMAT, "BMP dimensions %ldx%ld, the TI variant is top-down "
                      "with a positive height", (long)sw, (long)sh);
        return TI_E_FORMAT;
    }
    if (dims_sane((uint64_t)(uint32_t)sw, (uint64_t)(uint32_t)sh, &w, &h) != TI_OK) {
        return TI_E_FORMAT;
    }
    if (bpp != 16) {
        ti_error_set(TI_E_FORMAT, "BMP depth %u bits, the TI variant uses 16", (unsigned)bpp);
        return TI_E_FORMAT;
    }
    if (planes != 1) {
        ti_error_set(TI_E_FORMAT, "BMP declares %u planes, the TI variant uses 1",
                      (unsigned)planes);
        return TI_E_FORMAT;
    }
    if (offbits != BMP_HDR_LEN) {
        ti_error_set(TI_E_FORMAT, "BMP pixel data starts at %u, the TI variant starts at 54",
                      (unsigned)offbits);
        return TI_E_FORMAT;
    }
    pixels = (uint64_t)w * h;
    if ((uint64_t)size_image != 3 * pixels) {
        ti_error_set(TI_E_FORMAT, "BMP declares %lu image bytes, %lux%lu at 3 bytes/pixel "
                      "is %lu", (unsigned long)size_image, (unsigned long)w, (unsigned long)h,
                      (unsigned long)(3 * pixels));
        return TI_E_FORMAT;
    }
    if ((uint64_t)declared_size != BMP_HDR_LEN + 3 * pixels) {
        ti_error_set(TI_E_FORMAT, "BMP declares %lu total bytes, headers plus %lux%lu "
                      "pixels are %lu", (unsigned long)declared_size, (unsigned long)w,
                      (unsigned long)h, (unsigned long)(BMP_HDR_LEN + 3 * pixels));
        return TI_E_FORMAT;
    }
    if ((uint64_t)len < (uint64_t)declared_size) {
        ti_error_set(TI_E_FORMAT, "BMP pixel data is truncated: %lu declared, %lu bytes "
                      "present", (unsigned long)declared_size, (unsigned long)len);
        return TI_E_FORMAT;
    }

    out->rgba = ti_zalloc((size_t)pixels * sizeof *out->rgba);
    if (!out->rgba) {
        ti_error_set(TI_E_IO, "img: out of memory for %lu pixels", (unsigned long)pixels);
        return TI_E_IO;
    }
    out->width = w;
    out->height = h;
    px = out->rgba;
    rgb_at = BMP_HDR_LEN;
    alpha_at = BMP_HDR_LEN + (size_t)pixels * 2;
    for (row = 0; row < h; row++) {
        for (col = 0; col < w; col++) {
            uint16_t v = ti_rd16le(d + rgb_at + 2 * col);
            uint8_t alpha = d[alpha_at + col];
            uint32_t r = expand5((v >> 11) & 0x1F);
            uint32_t g = expand6((v >> 5) & 0x3F);
            uint32_t b = expand5(v & 0x1F);
            *px++ = (r << 24) | (g << 16) | (b << 8) | alpha;
        }
        rgb_at += (size_t)w * 2;
        alpha_at += w;
    }
    return TI_OK;
}

int ti_img_bmp_encode(const ti_img *img, ti_buf *out) {
    uint64_t pixels;
    size_t row, col;
    uint8_t hdr[BMP_HDR_LEN];
    int rc;

    if (!img || !out) {
        ti_error_set(TI_E_USAGE, "img: BMP encode needs an image and a buffer");
        return TI_E_USAGE;
    }
    ti_buf_reset(out);
    if (dims_sane(img->width, img->height, NULL, NULL) != TI_OK) return TI_E_FORMAT;
    if (!img->rgba) {
        ti_error_set(TI_E_FORMAT, "img: %ux%u image has no pixels", img->width, img->height);
        return TI_E_FORMAT;
    }
    pixels = (uint64_t)img->width * img->height;

    memset(hdr, 0, sizeof hdr);
    hdr[0] = 'B';
    hdr[1] = 'M';
    ti_wr32le(hdr + 2, (uint32_t)(BMP_HDR_LEN + 3 * pixels));   /* bfSize */
    ti_wr32le(hdr + 10, BMP_HDR_LEN);                           /* bfOffBits */
    ti_wr32le(hdr + 14, 40);                                    /* biSize */
    ti_wr32le(hdr + 18, img->width);
    ti_wr32le(hdr + 22, img->height);
    ti_wr16le(hdr + 26, 1);                                     /* biPlanes */
    ti_wr16le(hdr + 28, 16);                                    /* biBitCount */
    ti_wr32le(hdr + 30, 0x00010007u);                           /* TI private */
    ti_wr32le(hdr + 34, (uint32_t)(3 * pixels));                /* biSizeImage */
    rc = ti_buf_append(out, hdr, sizeof hdr);
    /* Plane 1 holds every RGB565 row top-down, then plane 2 the alpha rows:
       two blocks, not interleaved rows. */
    for (row = 0; rc == TI_OK && row < img->height; row++) {
        for (col = 0; rc == TI_OK && col < img->width; col++) {
            uint32_t px = img->rgba[(size_t)row * img->width + col];
            uint32_t r = (px >> 24) & 0xFF, g = (px >> 16) & 0xFF, b = (px >> 8) & 0xFF;
            uint16_t v = (uint16_t)(((r >> 3) << 11) | ((g >> 2) << 5) | (b >> 3));
            uint8_t le[2] = { (uint8_t)(v & 0xFF), (uint8_t)(v >> 8) };
            rc = ti_buf_append(out, le, 2);
        }
    }
    for (row = 0; rc == TI_OK && row < img->height; row++) {
        for (col = 0; rc == TI_OK && col < img->width; col++) {
            uint8_t alpha = (uint8_t)(img->rgba[(size_t)row * img->width + col] & 0xFF);
            rc = ti_buf_put8(out, alpha);
        }
    }
    if (rc != TI_OK) ti_buf_reset(out);
    return rc;
}

/* ---- inline Lua blob ---- */

bool ti_img_inline_probe(const void *data, size_t len) {
    const uint8_t *d = (const uint8_t *)data;
    uint64_t w;

    if (!d || len < INLINE_HDR_LEN) return false;
    if (d[8] != 0 || d[9] != 0 || ti_rd16le(d + 10) != 0) return false;
    w = ti_rd32le(d);
    if (w == 0 || ti_rd32le(d + 4) == 0) return false;
    if ((uint64_t)ti_rd32le(d + 12) != 2 * w) return false;
    return ti_rd32le(d + 16) == 0x00010010u;   /* 16 bpp, 1 plane */
}

int ti_img_inline_decode(const void *data, size_t len, ti_img *out) {
    const uint8_t *d = (const uint8_t *)data;
    uint32_t w = 0, h = 0;
    uint64_t pixels;
    uint32_t align_b, flags, pad, stride;
    uint16_t bpp, planes;
    uint32_t *px;
    size_t row, col;

    if (!out) {
        ti_error_set(TI_E_USAGE, "img: no image to decode into");
        return TI_E_USAGE;
    }
    memset(out, 0, sizeof *out);
    if (!d || len < INLINE_HDR_LEN) {
        ti_error_set(TI_E_FORMAT, "inline blob is %zu bytes, the 20-byte header alone "
                      "needs more", len);
        return TI_E_FORMAT;
    }
    if (dims_sane(ti_rd32le(d), ti_rd32le(d + 4), &w, &h) != TI_OK) return TI_E_FORMAT;
    align_b = d[8];
    flags   = d[9];
    pad     = ti_rd16le(d + 10);
    stride  = ti_rd32le(d + 12);
    bpp     = ti_rd16le(d + 16);
    planes  = ti_rd16le(d + 18);
    pixels  = (uint64_t)w * h;

    if (align_b != 0 || flags != 0 || pad != 0) {
        ti_error_set(TI_E_FORMAT, "inline blob carries alignment/flags/padding "
                      "%u/%u/%u, only 0/0/0 is supported", (unsigned)align_b,
                      (unsigned)flags, (unsigned)pad);
        return TI_E_FORMAT;
    }
    if (stride != 2 * w) {
        ti_error_set(TI_E_FORMAT, "inline blob declares a %lu-byte row, %lu pixels at "
                      "2 bytes each need %lu", (unsigned long)stride, (unsigned long)w,
                      (unsigned long)(2 * w));
        return TI_E_FORMAT;
    }
    if (bpp != 16) {
        ti_error_set(TI_E_FORMAT, "inline blob depth is %u bits, only 16-bit 5-5-5 is "
                      "supported", (unsigned)bpp);
        return TI_E_FORMAT;
    }
    if (planes != 1) {
        ti_error_set(TI_E_FORMAT, "inline blob declares %u planes, the supported blob "
                      "uses 1 (a 0 here is the RGB565 png2tiimage shape, a different "
                      "encoding)", (unsigned)planes);
        return TI_E_FORMAT;
    }
    if ((uint64_t)len != INLINE_HDR_LEN + 2 * pixels) {
        ti_error_set(TI_E_FORMAT, "inline blob is %lu bytes, header plus %lux%lu at 2 "
                      "bytes/pixel is exactly %lu", (unsigned long)len, (unsigned long)w,
                      (unsigned long)h, (unsigned long)(INLINE_HDR_LEN + 2 * pixels));
        return TI_E_FORMAT;
    }

    out->rgba = ti_zalloc((size_t)pixels * sizeof *out->rgba);
    if (!out->rgba) {
        ti_error_set(TI_E_IO, "img: out of memory for %lu pixels", (unsigned long)pixels);
        return TI_E_IO;
    }
    out->width = w;
    out->height = h;
    px = out->rgba;
    for (row = 0; row < h; row++) {
        for (col = 0; col < w; col++) {
            uint16_t v = ti_rd16le(d + INLINE_HDR_LEN + 2 * ((size_t)row * w + col));
            uint32_t a = (v & 0x8000u) ? 255 : 0;
            uint32_t r = expand5((v >> 10) & 0x1F);
            uint32_t g = expand5((v >> 5) & 0x1F);
            uint32_t b = expand5(v & 0x1F);
            *px++ = (r << 24) | (g << 16) | (b << 8) | a;
        }
    }
    return TI_OK;
}

int ti_img_inline_encode(const ti_img *img, ti_buf *out) {
    uint8_t hdr[INLINE_HDR_LEN];
    size_t row, col;
    int rc;

    if (!img || !out) {
        ti_error_set(TI_E_USAGE, "img: inline encode needs an image and a buffer");
        return TI_E_USAGE;
    }
    ti_buf_reset(out);
    if (dims_sane(img->width, img->height, NULL, NULL) != TI_OK) return TI_E_FORMAT;
    if (!img->rgba) {
        ti_error_set(TI_E_FORMAT, "img: %ux%u image has no pixels", img->width, img->height);
        return TI_E_FORMAT;
    }

    memset(hdr, 0, sizeof hdr);
    ti_wr32le(hdr + 0, img->width);
    ti_wr32le(hdr + 4, img->height);
    /* bytes 8..11 stay zero: alignment, flags, padding */
    ti_wr32le(hdr + 12, (uint32_t)(2 * img->width));
    ti_wr16le(hdr + 16, 16);   /* bpp */
    ti_wr16le(hdr + 18, 1);    /* planes */
    rc = ti_buf_append(out, hdr, sizeof hdr);
    for (row = 0; rc == TI_OK && row < img->height; row++) {
        for (col = 0; rc == TI_OK && col < img->width; col++) {
            uint32_t px = img->rgba[(size_t)row * img->width + col];
            uint32_t r = (px >> 24) & 0xFF, g = (px >> 16) & 0xFF, b = (px >> 8) & 0xFF;
            /* Alpha folds to one bit; every value below 255 becomes
               transparent. The caller is expected to say so, not the loop. */
            uint16_t v = (uint16_t)(((r >> 3) << 10) | ((g >> 3) << 5) | (b >> 3));
            uint8_t le[2];
            if ((px & 0xFF) == 255) v |= 0x8000u;
            le[0] = (uint8_t)(v & 0xFF);
            le[1] = (uint8_t)(v >> 8);
            rc = ti_buf_append(out, le, 2);
        }
    }
    if (rc != TI_OK) ti_buf_reset(out);
    return rc;
}

/* ---- PNG output (noninterlaced 8-bit RGBA, filter 0, one IDAT) ---- */

bool ti_img_png_probe(const void *data, size_t len) {
    const uint8_t *d = (const uint8_t *)data;
    return d && len >= sizeof PNG_SIG && memcmp(d, PNG_SIG, sizeof PNG_SIG) == 0;
}

/* One chunk: big-endian length, type, data, CRC-32 over type and data. */
static int png_chunk(ti_buf *out, const char *type, const void *data, size_t n) {
    uint8_t head[12];
    uLong crc;
    int rc;

    if (n > 0x7FFFFFFFu) {
        ti_error_set(TI_E_IO, "png: a %zu-byte chunk cannot exist", n);
        return TI_E_IO;
    }
    crc = crc32(0L, Z_NULL, 0);
    crc = crc32(crc, (const Bytef *)type, 4);
    if (n) crc = crc32(crc, (const Bytef *)data, (uInt)n);
    ti_wr32be(head, (uint32_t)n);
    memcpy(head + 4, type, 4);
    rc = ti_buf_append(out, head, 8);
    if (!rc && n) rc = ti_buf_append(out, data, n);
    if (rc) return rc;
    ti_wr32be(head, (uint32_t)crc);
    return ti_buf_append(out, head, 4);
}

int ti_img_png_encode(const ti_img *img, ti_buf *out) {
    uint8_t ihdr[13];
    uint8_t *rows = NULL;
    ti_buf idat;
    size_t stride, total, x, y;
    size_t w, h;
    int rc;

    if (!img || !out) {
        ti_error_set(TI_E_USAGE, "img: PNG encode needs an image and a buffer");
        return TI_E_USAGE;
    }
    ti_buf_init(&idat);
    ti_buf_reset(out);
    if (dims_sane(img->width, img->height, NULL, NULL) != TI_OK) return TI_E_FORMAT;
    if (!img->rgba) {
        ti_error_set(TI_E_FORMAT, "img: %ux%u image has no pixels", img->width, img->height);
        return TI_E_FORMAT;
    }
    w = img->width;
    h = img->height;

    rc = ti_buf_append(out, PNG_SIG, sizeof PNG_SIG);
    if (rc != TI_OK) return rc;
    ti_wr32be(ihdr + 0, (uint32_t)w);
    ti_wr32be(ihdr + 4, (uint32_t)h);
    ihdr[8] = 8;    /* bits per sample */
    ihdr[9] = 6;    /* colour type RGBA */
    ihdr[10] = 0;   /* deflate */
    ihdr[11] = 0;   /* adaptive filtering */
    ihdr[12] = 0;   /* no interlace */
    rc = png_chunk(out, "IHDR", ihdr, sizeof ihdr);

    /* Every row is prefixed with its filter type; we emit none (0). */
    stride = w * 4;
    total = h * (stride + 1);
    rows = ti_alloc(total);
    if (!rows) {
        ti_buf_free(&idat);
        ti_buf_reset(out);
        ti_error_set(TI_E_IO, "img: out of memory for %lu PNG rows", (unsigned long)h);
        return TI_E_IO;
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
       trailer; ti_deflate produces exactly the raw middle. */
    rc = ti_buf_put8(&idat, 0x78);
    if (rc == TI_OK) rc = ti_buf_put8(&idat, 0x01);
    if (rc == TI_OK) rc = ti_deflate(rows, total, 9, &idat);
    if (rc == TI_OK) {
        uint32_t adler = (uint32_t)adler32(0L, Z_NULL, 0);
        uint8_t tr[4];
        adler = (uint32_t)adler32(adler, rows, (uInt)total);
        ti_wr32be(tr, adler);
        rc = ti_buf_append(&idat, tr, sizeof tr);
    }
    if (rc == TI_OK) rc = png_chunk(out, "IDAT", idat.data, idat.len);
    if (rc == TI_OK) rc = png_chunk(out, "IEND", "", 0);
    ti_free(rows);
    ti_buf_free(&idat);
    if (rc != TI_OK) ti_buf_reset(out);
    return rc;
}

/* ---- bounded input and the shared container walk ---- */

/* ti_buf_read_file has no cap, and an inspection tool must not swallow a
   40 GiB path argument before refusing it. One byte is read past the cap so
   an exactly-cap-sized file stays legal and a bigger one is caught. */
int ti_img_read_limited(const char *path, size_t limit, ti_buf *out) {
    FILE *f;
    int rc = TI_OK;
    size_t total = 0;
    bool is_stdin = path && !strcmp(path, "-");

    ti_buf_init(out);
    if (!path) {
        ti_error_set(TI_E_USAGE, "img: no input path");
        return TI_E_USAGE;
    }
    if (is_stdin) f = stdin;
    else {
        f = fopen(path, "rb");
        if (!f) {
            ti_error_set(TI_E_IO, "cannot open %s", path);
            return TI_E_IO;
        }
    }
    while (rc == TI_OK) {
        uint8_t chunk[65536];
        size_t room = limit - total;
        size_t want = sizeof chunk, got;

        if (want > room + 1) want = room + 1;
        got = fread(chunk, 1, want, f);
        total += got;
        if (got > room) {
            ti_error_set(TI_E_FORMAT, "%s is larger than the %u MiB inspection cap",
                          is_stdin ? "stdin" : path, (unsigned)(limit >> 20));
            rc = TI_E_FORMAT;
            break;
        }
        if (got) rc = ti_buf_append(out, chunk, got);
        if (got < want) {
            if (ferror(f)) {
                ti_error_set(TI_E_IO, "read error on %s", is_stdin ? "stdin" : path);
                rc = TI_E_IO;
            }
            break;
        }
    }
    if (!is_stdin && fclose(f) != 0 && rc == TI_OK) {
        ti_error_set(TI_E_IO, "close failed on %s", path);
        rc = TI_E_IO;
    }
    if (rc != TI_OK) ti_buf_free(out);
    return rc;
}

int ti_img_open_document(const char *path, ti_buf *raw, ti_zip *z) {
    int rc;

    ti_buf_init(raw);
    memset(z, 0, sizeof *z);
    rc = ti_img_read_limited(path, TI_IMG_MAX_CONTAINER, raw);
    if (rc != TI_OK) return rc;
    if (ti_container_kind(raw->data, raw->len) != TI_KIND_DOCUMENT) {
        ti_error_set(TI_E_FORMAT, "%s: %s, not a document container", path,
                      ti_kind_name(ti_container_kind(raw->data, raw->len)));
        ti_buf_free(raw);
        return TI_E_FORMAT;
    }
    rc = ti_zip_open(raw->data, raw->len, z);
    if (rc != TI_OK) {
        ti_buf_free(raw);
        return rc;
    }
    if (!z->mangled_first) {
        ti_error_set(TI_E_FORMAT, "not a .tns document: no *TIMLP first header");
        ti_zip_close(z);
        ti_buf_free(raw);
        return TI_E_FORMAT;
    }
    if (z->count == 0 || strcmp(z->entries[0].name, "Document.xml") != 0) {
        ti_error_set(TI_E_FORMAT, "first entry is %s, not Document.xml",
                      z->count ? z->entries[0].name : "(none)");
        ti_zip_close(z);
        ti_buf_free(raw);
        return TI_E_FORMAT;
    }
    return TI_OK;
}

/* Case-insensitive .bmp suffix: the only archive naming this pass trusts. */
static bool bmp_suffix(const char *name) {
    size_t n = strlen(name);
    if (n < 4) return false;
    return ti_stricmp(name + n - 4, ".bmp") == 0;
}

static void member_fail(ti_img_member *m, const char *fmt, ...) {
    va_list ap;

    m->status = TI_E_FORMAT;
    m->format = TI_IMG_FMT_NONE;
    va_start(ap, fmt);
    vsnprintf(m->problem, sizeof m->problem, fmt, ap);
    va_end(ap);
}

/* A candidate's stored bytes become its payload only after method, size and
   CRC checks pass: metadata that lies is the failure, not a decoding detail. */
static void member_decode(ti_img_member *m, const ti_zip *z, const ti_zip_entry *e) {
    ti_buf stored;
    int rc;

    ti_buf_init(&stored);
    rc = ti_zip_raw(z, e, &stored);
    if (rc != TI_OK) {
        m->status = rc;
        snprintf(m->problem, sizeof m->problem, "%s", ti_error_str());
        ti_buf_free(&stored);
        return;
    }
    if (e->method != 0 && e->method != 8) {
        member_fail(m, "compression method %u (%s), image members support stored and "
                    "deflate only", (unsigned)e->method, ti_method_name(e->method));
        ti_buf_free(&stored);
        return;
    }
    if (stored.len > TI_IMG_MAX_STANDALONE) {
        member_fail(m, "stored payload of %zu bytes exceeds the %u MiB image cap",
                    stored.len, (unsigned)(TI_IMG_MAX_STANDALONE >> 20));
        ti_buf_free(&stored);
        return;
    }
    if (e->method == 8) rc = ti_inflate(stored.data, stored.len, TI_IMG_MAX_STANDALONE,
                                         &m->payload);
    else rc = ti_buf_append(&m->payload, stored.data, stored.len);
    ti_buf_free(&stored);
    if (rc != TI_OK) {
        m->status = rc;
        snprintf(m->problem, sizeof m->problem, "%s", ti_error_str());
        ti_buf_free(&m->payload);
        return;
    }
    /* decode.c trusts the directory record for CRC and size; a wrong one would
       otherwise surface as a mangled bitmap with no explanation. */
    if (e->crc32 != 0 && ti_crc32(m->payload.data, m->payload.len) != e->crc32) {
        member_fail(m, "crc32 %08lx does not match the decoded payload %08lx",
                    (unsigned long)e->crc32,
                    (unsigned long)ti_crc32(m->payload.data, m->payload.len));
        ti_buf_free(&m->payload);
        return;
    }
    if (e->usize != 0 && e->usize != m->payload.len) {
        member_fail(m, "directory declares %lu uncompressed bytes, decoding gives %zu",
                    (unsigned long)e->usize, m->payload.len);
        ti_buf_free(&m->payload);
        return;
    }
    rc = ti_img_bmp_decode(m->payload.data, m->payload.len, &m->img);
    if (rc != TI_OK) {
        m->status = rc;
        snprintf(m->problem, sizeof m->problem, "%s", ti_error_str());
        ti_img_free(&m->img);
        ti_buf_free(&m->payload);
        return;
    }
    m->format = TI_IMG_FMT_BMP;
    m->width = m->img.width;
    m->height = m->img.height;
    m->status = TI_OK;
    ti_img_alpha_stats(&m->img, &m->opaque, &m->min_alpha);
}

int ti_img_scan_container(const ti_zip *z, ti_img_inventory *inv) {
    size_t i, cap = 0;

    if (!z || !inv || z->self != z) {
        ti_error_set(TI_E_USAGE, "img: scanning needs an open container and an inventory");
        return TI_E_USAGE;
    }
    memset(inv, 0, sizeof *inv);
    inv->version = z->version;
    for (i = 0; i < z->count; i++) {
        ti_img_member *m;

        if (!bmp_suffix(z->entries[i].name)) continue;
        if (inv->count == cap) {
            size_t next = cap ? cap * 2 : 8;
            ti_img_member *grown = ti_realloc(inv->members, next * sizeof *grown);
            if (!grown) {
                ti_error_set(TI_E_IO, "img: out of memory for the image inventory");
                ti_img_inventory_free(inv);
                return TI_E_IO;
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
        if (m->status == TI_OK) inv->ok++;
    }
    return TI_OK;
}

void ti_img_inventory_free(ti_img_inventory *inv) {
    size_t i;

    if (!inv) return;
    for (i = 0; i < inv->count; i++) {
        ti_buf_free(&inv->members[i].payload);
        ti_img_free(&inv->members[i].img);
    }
    ti_free(inv->members);
    memset(inv, 0, sizeof *inv);
}
