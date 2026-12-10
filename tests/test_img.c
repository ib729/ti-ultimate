/* tests/test_img.c — read-only image inspection.
 *
 * Codec level: hand-built ground-truth bytes for both native encodings,
 * encode/decode round trips, every truncation offset, header corruptions,
 * and a structural parse of the PNG we emit. Container and command level:
 * synthetic documents built with tiu_zip_write (stored and deflated members,
 * mixed-case suffixes, CRC and size lies, method-13 images, duplicate and
 * hostile output names), then the real tiu_cmd_img_* entry points with the
 * argv shape main.c produces.
 */
#include "cli.h"
#include "common/alloc.h"
#include "common/buf.h"
#include "common/endian.h"
#include "common/err.h"
#include "common/path.h"
#include "img/img.h"
#include "tns/zipw.h"
#include <fcntl.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#include <zlib.h>

static int failures;
static int checks;

static void ok(int cond, const char *what) {
    checks++;
    if (!cond) {
        failures++;
        printf("FAIL  %s\n", what);
    }
}

static void ok_rc(int cond, const char *what, int got, int want) {
    checks++;
    if (!cond) {
        failures++;
        printf("FAIL  %s (rc %d, want %d)\n", what, got, want);
    }
}

static void okf(int cond, const char *what, ...) {
    char buf[256];
    va_list ap;

    checks++;
    if (!cond) {
        failures++;
        va_start(ap, what);
        vsnprintf(buf, sizeof buf, what, ap);
        va_end(ap);
        printf("FAIL  %s\n", buf);
    }
}

/* ---- stdout capture, so command output can be asserted ---- */

static int saved_stdout = -1;
static const char CAP_TEMPLATE[] = "/tmp/ti-img-cap-XXXXXX";
static char cap_path[32];

static void capture_start(void) {
    int fd;

    fflush(stdout);
    saved_stdout = dup(1);
    snprintf(cap_path, sizeof cap_path, "%s", CAP_TEMPLATE);
    fd = mkstemp(cap_path);
    if (fd < 0 || saved_stdout < 0) {
        printf("FAIL  capture setup\n");
        exit(1);
    }
    dup2(fd, 1);
    close(fd);
}

static char *capture_stop(void) {
    FILE *f;
    tiu_buf b;
    char *text;

    fflush(stdout);
    dup2(saved_stdout, 1);
    close(saved_stdout);
    saved_stdout = -1;
    tiu_buf_init(&b);
    f = fopen(cap_path, "rb");
    if (f) {
        char chunk[4096];
        size_t got;
        while ((got = fread(chunk, 1, sizeof chunk, f)) > 0) tiu_buf_append(&b, chunk, got);
        fclose(f);
    }
    unlink(cap_path);
    if (tiu_buf_append(&b, "", 1) != TIU_OK) exit(1);
    text = (char *)b.data;
    return text;
}

/* ---- fixture helpers ---- */

static void write_file(const char *path, const void *data, size_t len) {
    FILE *f = fopen(path, "wb");

    if (!f) {
        printf("FAIL  cannot write %s\n", path);
        exit(1);
    }
    if (len && fwrite(data, 1, len, f) != len) {
        printf("FAIL  short write %s\n", path);
        exit(1);
    }
    fclose(f);
}

typedef struct {
    const char    *name;
    const uint8_t *data;
    size_t         len;
    uint16_t       method;   /* 0 stored, 8 deflated here, 13 passed through raw */
} c_item;

/* Build a document container the way luna does: Document.xml first, a real
   CRC-32 and usize per entry, raw deflate for method-8 payloads. */
static void build_container(const char *path, const c_item *items, size_t n, uint16_t version) {
    tiu_zip_item *it = tiu_zalloc(n * sizeof *it);
    tiu_buf *deflated = tiu_zalloc(n * sizeof *deflated);
    tiu_buf out;
    size_t i;

    if (!it || !deflated) exit(1);
    tiu_buf_init(&out);
    for (i = 0; i < n; i++) {
        snprintf(it[i].name, sizeof it[i].name, "%s", items[i].name);
        it[i].method = items[i].method;
        if (items[i].method == 8) {
            tiu_buf_init(&deflated[i]);
            if (tiu_deflate(items[i].data, items[i].len, 9, &deflated[i]) != TIU_OK) exit(1);
            it[i].data = deflated[i].data;
            it[i].size = deflated[i].len;
        } else {
            it[i].data = items[i].data;
            it[i].size = items[i].len;
        }
        it[i].crc32 = tiu_crc32(items[i].data, items[i].len);
        it[i].usize = (uint32_t)items[i].len;
    }
    if (tiu_zip_write(it, n, version, &out) != TIU_OK) {
        printf("FAIL  tiu_zip_write for %s: %s\n", path, tiu_error_str());
        exit(1);
    }
    write_file(path, out.data, out.len);
    tiu_buf_free(&out);
    for (i = 0; i < n; i++) tiu_buf_free(&deflated[i]);
    tiu_free(deflated);
    tiu_free(it);
}

static const char DOC_XML[] = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
                              "<problem><statement>harmless</statement></problem>\n";
static const char PROB_XML[] = "<?xml version=\"1.0\"?>\n<problem1/>\n";

/* ---- ground truth for the two native encodings ---- */

/* 3x2, asymmetric, one pixel at each alpha extreme plus intermediate
   channels that quantization must move. Row 0: red, green, blue.
   Row 1: white, muddy, near-black. */
static const uint32_t PX6[6] = {
    0xFF0000FFu, 0x00FF0080u, 0x0000FF00u,
    0xFFFFFFFEu, 0x80402001u, 0x010203FFu
};

/* What high-bit quantization plus bit replication turns each pixel into on
   the way through a 5- or 6-bit encoding. */
static void quant_expect(uint32_t px, int green6, uint32_t *out) {
    uint32_t r = (px >> 24) & 0xFF, g = (px >> 16) & 0xFF, b = (px >> 8) & 0xFF, a = px & 0xFF;
    uint32_t r5 = r >> 3, b5 = b >> 3;
    uint32_t rq = (r5 << 3) | (r5 >> 2);
    uint32_t bq = (b5 << 3) | (b5 >> 2);
    uint32_t gq;

    if (green6) {
        uint32_t g6 = g >> 2;
        gq = (g6 << 2) | (g6 >> 4);
    } else {
        uint32_t g5 = g >> 3;
        gq = (g5 << 3) | (g5 >> 2);
    }
    *out = (rq << 24) | (gq << 16) | (bq << 8) | a;
}

/* The 72-byte ground-truth TI BMP for PX6, built by hand, independent of the
   encoder: headers field by field, then the two planes. */
#define BMP72_LEN 72
static uint8_t bmp72[BMP72_LEN];

static void make_bmp72(void) {
    static const uint8_t words[12] = {
        0x00, 0xF8,   /* 0xF800: red */
        0xE0, 0x07,   /* 0x07E0: green */
        0x1F, 0x00,   /* 0x001F: blue */
        0xFF, 0xFF,   /* 0xFFFF: white */
        0x04, 0x82,   /* 0x8204: muddy */
        0x00, 0x00    /* 0x0000: near-black */
    };
    static const uint8_t alpha[6] = { 0xFF, 0x80, 0x00, 0xFE, 0x01, 0xFF };

    memset(bmp72, 0, sizeof bmp72);
    bmp72[0] = 'B';
    bmp72[1] = 'M';
    tiu_wr32le(bmp72 + 2, 72);            /* bfSize = 54 + 3*2*3 */
    tiu_wr32le(bmp72 + 10, 54);           /* bfOffBits */
    tiu_wr32le(bmp72 + 14, 40);           /* biSize */
    tiu_wr32le(bmp72 + 18, 3);            /* biWidth */
    tiu_wr32le(bmp72 + 22, 2);            /* biHeight, positive */
    tiu_wr16le(bmp72 + 26, 1);            /* biPlanes */
    tiu_wr16le(bmp72 + 28, 16);           /* biBitCount */
    tiu_wr32le(bmp72 + 30, 0x00010007u);  /* biCompression, TI private */
    tiu_wr32le(bmp72 + 34, 18);           /* biSizeImage = 3*w*h */
    memcpy(bmp72 + 54, words, sizeof words);
    memcpy(bmp72 + 66, alpha, sizeof alpha);
}

/* The 32-byte ground-truth inline blob for PX6 (5-5-5, bit-15 alpha). */
#define BLOB32_LEN 32
static uint8_t blob32[BLOB32_LEN];

static void make_blob32(void) {
    static const uint8_t words[12] = {
        0x00, 0xFC,   /* 0xFC00: bit 15 | 31<<10, red opaque */
        0xE0, 0x03,   /* 0x03E0: 31<<5, green transparent */
        0x1F, 0x00,   /* 0x001F: blue transparent */
        0xFF, 0x7F,   /* 0x7FFF: white, no bit 15 (alpha 254) */
        0x04, 0x41,   /* 0x4104: 16<<10 | 8<<5 | 4 (128, 64, 32 truncated) */
        0x00, 0x80    /* 0x8000: black opaque */
    };

    memset(blob32, 0, sizeof blob32);
    tiu_wr32le(blob32 + 0, 3);    /* width */
    tiu_wr32le(blob32 + 4, 2);    /* height */
    tiu_wr32le(blob32 + 12, 6);   /* stride = 2*w */
    tiu_wr16le(blob32 + 16, 16);  /* bpp */
    tiu_wr16le(blob32 + 18, 1);   /* planes */
    memcpy(blob32 + 20, words, sizeof words);
}

static void img_from_px(tiu_img *img, uint32_t w, uint32_t h, const uint32_t *px) {
    memset(img, 0, sizeof *img);
    img->width = w;
    img->height = h;
    img->rgba = tiu_zalloc((size_t)w * h * sizeof(uint32_t));
    if (!img->rgba) exit(1);
    memcpy(img->rgba, px, (size_t)w * h * sizeof(uint32_t));
}

/* ---- codec: TI BMP ---- */

static void test_bmp_codec(void) {
    tiu_img img, back;
    tiu_buf enc;
    uint32_t expect[6];
    size_t i;
    int rc;

    make_bmp72();
    img_from_px(&img, 3, 2, PX6);
    for (i = 0; i < 6; i++) quant_expect(PX6[i], 1, &expect[i]);

    tiu_buf_init(&enc);
    rc = tiu_img_bmp_encode(&img, &enc);
    ok(rc == TIU_OK, "bmp encode succeeds");
    ok(enc.len == BMP72_LEN, "bmp encode emits exactly 72 bytes");
    ok(enc.len == BMP72_LEN && memcmp(enc.data, bmp72, BMP72_LEN) == 0,
       "bmp encode matches the hand-built file");

    rc = tiu_img_bmp_decode(bmp72, BMP72_LEN, &back);
    ok(rc == TIU_OK, "hand-built bmp decodes");
    ok(back.width == 3 && back.height == 2, "hand-built bmp is 3x2");
    ok(back.rgba && memcmp(back.rgba, expect, sizeof expect) == 0,
       "hand-built bmp pixels quantize as documented");
    tiu_img_free(&back);

    rc = tiu_img_bmp_decode(enc.data, enc.len, &back);
    ok(rc == TIU_OK, "encoded bmp decodes");
    ok(back.rgba && memcmp(back.rgba, expect, sizeof expect) == 0,
       "decode(encode(x)) is the quantized image");

    /* Idempotence: re-encoding the decoded image reproduces the same bytes. */
    {
        tiu_buf again;
        tiu_buf_init(&again);
        ok(tiu_img_bmp_encode(&back, &again) == TIU_OK, "re-encode succeeds");
        ok(again.len == enc.len && memcmp(again.data, enc.data, enc.len) == 0,
           "encode(decode(encode(x))) == encode(x)");
        tiu_buf_free(&again);
    }
    tiu_img_free(&back);
    tiu_img_free(&img);
    tiu_buf_free(&enc);
}

static void test_bmp_exact_roundtrip(void) {
    /* Channels drawn from the replication set survive a full round trip
       unchanged, including both alpha extremes. */
    static const uint32_t exact[4] = {
        0x00000000u, 0xFFFFFFFFu, 0xFF0000FFu, 0x0000FF00u
    };
    tiu_img img, back;
    tiu_buf enc;
    int rc;

    img_from_px(&img, 2, 2, exact);
    tiu_buf_init(&enc);
    ok(tiu_img_bmp_encode(&img, &enc) == TIU_OK, "exact-palette encode");
    rc = tiu_img_bmp_decode(enc.data, enc.len, &back);
    ok(rc == TIU_OK, "exact-palette decode");
    ok(back.rgba && memcmp(back.rgba, exact, sizeof exact) == 0,
       "representable pixels round trip exactly");
    tiu_img_free(&back);
    tiu_img_free(&img);
    tiu_buf_free(&enc);

    /* A 1x1 image is the smallest legal BMP. */
    {
        static const uint32_t one[1] = { 0xFF0000FFu };
        tiu_buf small;
        tiu_buf_init(&small);
        img_from_px(&img, 1, 1, one);
        ok(tiu_img_bmp_encode(&img, &small) == TIU_OK, "1x1 encode");
        ok(small.len == 54 + 3, "1x1 encode is 57 bytes");
        rc = tiu_img_bmp_decode(small.data, small.len, &back);
        ok(rc == TIU_OK && back.width == 1 && back.height == 1, "1x1 decode");
        ok(rc == TIU_OK && back.rgba && back.rgba[0] == one[0], "1x1 pixel round trip");
        tiu_img_free(&back);
        tiu_img_free(&img);
        tiu_buf_free(&small);
    }
}

static void test_bmp_reject(void) {
    uint8_t bad[BMP72_LEN + 4];
    tiu_img img;
    size_t cut;

    make_bmp72();

    /* Every truncation must be rejected, not crash. */
    for (cut = 0; cut < BMP72_LEN; cut++) {
        int rc = tiu_img_bmp_decode(bmp72, cut, &img);
        okf(rc == TIU_E_FORMAT, "bmp truncated at %zu is rejected", cut);
        tiu_img_free(&img);
    }
    /* One byte of slack behind a complete payload is tolerated. */
    memcpy(bad, bmp72, BMP72_LEN);
    bad[BMP72_LEN] = 0xAA;
    ok(tiu_img_bmp_decode(bad, BMP72_LEN + 1, &img) == TIU_OK, "trailing byte tolerated");
    tiu_img_free(&img);

    /* Single flipped bytes across every header field. */
#define FLIP(off, what) do {                                            \
        memcpy(bad, bmp72, BMP72_LEN);                                  \
        bad[off] = (uint8_t)(bad[off] ^ 0xFF);                          \
        ok(tiu_img_bmp_decode(bad, BMP72_LEN, &img) == TIU_E_FORMAT,    \
           what);                                                       \
        tiu_img_free(&img);                                             \
    } while (0)
    FLIP(0,  "flipped magic rejected");
    FLIP(2,  "flipped bfSize rejected");
    FLIP(10, "flipped bfOffBits rejected");
    FLIP(14, "flipped biSize rejected");
    FLIP(18, "flipped width rejected");
    FLIP(22, "flipped height rejected");
    FLIP(26, "flipped planes rejected");
    FLIP(28, "flipped bpp rejected");
    FLIP(30, "flipped compression rejected");
    FLIP(34, "flipped biSizeImage rejected");
#undef FLIP

    /* Surgical corruptions where one flipped byte is not expressive. */
    {
        struct { size_t off; uint8_t b[4]; const char *what; } cases[] = {
            { 30, { 0x00, 0x00, 0x00, 0x00 }, "ordinary BI_RGB BMP refused" },
            { 30, { 0x03, 0x00, 0x00, 0x00 }, "BI_BITFIELDS BMP refused" },
            { 14, { 52, 0, 0, 0 },            "DIB-52 variant refused" },
            { 14, { 12, 0, 0, 0 },            "DIB-12 variant refused" },
            { 28, { 24, 0, 0, 0 },            "24-bit depth refused" },
            { 28, { 32, 0, 0, 0 },            "32-bit depth refused" },
            { 18, { 0, 0, 0, 0 },             "zero width refused" },
            { 22, { 0, 0, 0, 0 },             "zero height refused" },
            { 10, { 118, 0, 0, 0 },           "wrong pixel offset refused" },
        };
        size_t k;
        for (k = 0; k < sizeof cases / sizeof cases[0]; k++) {
            memcpy(bad, bmp72, BMP72_LEN);
            memcpy(bad + cases[k].off, cases[k].b, 4);
            ok(tiu_img_bmp_decode(bad, BMP72_LEN, &img) == TIU_E_FORMAT, cases[k].what);
            tiu_img_free(&img);
        }
    }

    /* Negative dimensions: the TI variant is strictly top-down positive. */
    memcpy(bad, bmp72, BMP72_LEN);
    tiu_wr32le(bad + 22, 0xFFFFFFFEu);
    ok(tiu_img_bmp_decode(bad, BMP72_LEN, &img) == TIU_E_FORMAT, "negative height refused");
    tiu_img_free(&img);

    /* Pixel-count overflow must fail before any allocation. */
    {
        uint8_t *big = tiu_zalloc(BMP72_LEN);
        ok(big != NULL, "scratch alloc for the overflow test");
        if (big) {
            memcpy(big, bmp72, BMP72_LEN);
            tiu_wr32le(big + 18, 4097);
            tiu_wr32le(big + 22, 4096);
            tiu_wr32le(big + 34, 3u * 4097u * 4096u);
            tiu_wr32le(big + 2, 54u + 3u * 4097u * 4096u);
            ok(tiu_img_bmp_decode(big, BMP72_LEN, &img) == TIU_E_FORMAT,
               "over-cap pixel count refused");
            tiu_img_free(&img);
            tiu_free(big);
        }
    }
}

/* ---- codec: inline Lua blob ---- */

static void test_inline_codec(void) {
    tiu_img img, back;
    tiu_buf enc;
    uint32_t expect[6];
    size_t i;
    int rc;

    make_blob32();
    img_from_px(&img, 3, 2, PX6);
    for (i = 0; i < 6; i++) quant_expect(PX6[i], 0, &expect[i]);

    tiu_buf_init(&enc);
    rc = tiu_img_inline_encode(&img, &enc);
    ok(rc == TIU_OK, "inline encode succeeds");
    ok(enc.len == BLOB32_LEN, "inline encode emits exactly 32 bytes");
    ok(enc.len == BLOB32_LEN && memcmp(enc.data, blob32, BLOB32_LEN) == 0,
       "inline encode matches the hand-built blob");

    /* The blob stores one alpha bit: fold it before comparing. */
    for (i = 0; i < 6; i++) expect[i] = (expect[i] & 0xFFFFFF00u)
                                            | ((PX6[i] & 0xFF) == 255 ? 0xFFu : 0x00u);
    rc = tiu_img_inline_decode(blob32, BLOB32_LEN, &back);
    ok(rc == TIU_OK, "hand-built blob decodes");
    ok(back.width == 3 && back.height == 2, "hand-built blob is 3x2");
    ok(back.rgba && memcmp(back.rgba, expect, sizeof expect) == 0,
       "hand-built blob pixels quantize as documented");
    ok(back.rgba && (back.rgba[1] & 0xFF) == 0,
       "intermediate alpha is folded away: 128 reads as transparent");
    ok(back.rgba && (back.rgba[5] & 0xFF) == 255, "opaque pixel keeps alpha 255");
    tiu_img_free(&back);

    /* Round trip through the lossy encoder is stable. */
    rc = tiu_img_inline_decode(enc.data, enc.len, &back);
    ok(rc == TIU_OK, "encoded blob decodes");
    {
        tiu_buf again;
        tiu_buf_init(&again);
        ok(tiu_img_inline_encode(&back, &again) == TIU_OK, "inline re-encode");
        ok(again.len == enc.len && memcmp(again.data, enc.data, enc.len) == 0,
           "inline encode(decode(encode(x))) == encode(x)");
        tiu_buf_free(&again);
    }
    tiu_img_free(&back);
    tiu_img_free(&img);
    tiu_buf_free(&enc);

    /* Fully opaque images round trip exactly. */
    {
        static const uint32_t opq[2] = { 0x112233FFu, 0xFFEEDDFFu };
        uint32_t want[2];
        tiu_buf e2;
        tiu_img b2;

        quant_expect(opq[0], 0, &want[0]);
        quant_expect(opq[1], 0, &want[1]);
        img_from_px(&img, 2, 1, opq);
        tiu_buf_init(&e2);
        ok(tiu_img_inline_encode(&img, &e2) == TIU_OK, "opaque inline encode");
        rc = tiu_img_inline_decode(e2.data, e2.len, &b2);
        ok(rc == TIU_OK, "opaque inline decode");
        ok(b2.rgba && memcmp(b2.rgba, want, sizeof want) == 0,
           "opaque inline round trip");
        tiu_img_free(&b2);
        tiu_img_free(&img);
        tiu_buf_free(&e2);
    }
}

static void test_inline_reject(void) {
    uint8_t bad[BLOB32_LEN + 2];
    tiu_img img;
    size_t cut;

    make_blob32();

    for (cut = 0; cut < BLOB32_LEN; cut++) {
        int rc = tiu_img_inline_decode(blob32, cut, &img);
        okf(rc == TIU_E_FORMAT, "blob truncated at %zu is rejected", cut);
        tiu_img_free(&img);
    }
    /* The length must be exact: one byte too many is malformed. */
    memcpy(bad, blob32, BLOB32_LEN);
    bad[BLOB32_LEN] = 0;
    ok(tiu_img_inline_decode(bad, BLOB32_LEN + 1, &img) == TIU_E_FORMAT,
       "trailing byte after a blob refused");
    tiu_img_free(&img);

#define FLIP_I(off, what) do {                                          \
        memcpy(bad, blob32, BLOB32_LEN);                                \
        bad[off] = (uint8_t)(bad[off] ^ 0xFF);                          \
        ok(tiu_img_inline_decode(bad, BLOB32_LEN, &img) == TIU_E_FORMAT,\
           what);                                                       \
        tiu_img_free(&img);                                             \
    } while (0)
    FLIP_I(8,  "nonzero alignment byte refused");
    FLIP_I(9,  "nonzero flags byte refused");
    FLIP_I(10, "nonzero padding refused");
    FLIP_I(13, "wrong stride refused");
    FLIP_I(16, "wrong depth refused");
    FLIP_I(18, "wrong plane count refused");
    FLIP_I(0,  "zero/garbage width refused");
    FLIP_I(4,  "zero/garbage height refused");
#undef FLIP_I

    /* The png2tiimage shape: depth 16 but planes 0. Recognized as a
       different encoding and refused, never guessed. */
    {
        uint8_t variant[BLOB32_LEN];
        memcpy(variant, blob32, BLOB32_LEN);
        tiu_wr16le(variant + 18, 0);
        ok(tiu_img_inline_decode(variant, BLOB32_LEN, &img) == TIU_E_FORMAT,
           "png2tiimage variant (planes 0) refused");
        tiu_img_free(&img);
    }
    /* Dimension overflow. */
    {
        uint8_t big[BLOB32_LEN];
        memcpy(big, blob32, BLOB32_LEN);
        tiu_wr32le(big + 0, 65536);
        tiu_wr32le(big + 4, 65536);
        tiu_wr32le(big + 12, 2 * 65536u);
        ok(tiu_img_inline_decode(big, BLOB32_LEN, &img) == TIU_E_FORMAT,
           "over-cap blob refused");
        tiu_img_free(&img);
    }
}

/* ---- codec: PNG output ---- */

/* Structurally parse the PNG we emit and compare every pixel. Uses zlib
   directly, independent of img.c's chunk writer. */
static int png_expect(const char *what, const uint8_t *d, size_t len,
                      uint32_t ew, uint32_t eh, const uint32_t *px) {
    size_t pos = 8, idat_count = 0;
    tiu_buf idat, rows;
    int good = 1;

    if (len < 8 || memcmp(d, "\x89PNG\r\n\x1a\n", 8) != 0) {
        printf("FAIL  %s: bad signature\n", what);
        return 0;
    }
    tiu_buf_init(&idat);
    while (pos + 12 <= len) {
        uint32_t n = tiu_rd32be(d + pos);
        const char *type = (const char *)d + pos + 4;
        const uint8_t *data = d + pos + 8;
        uLong crc;

        if ((uint64_t)n + 12 > len - pos) { printf("FAIL  %s: chunk overruns\n", what); good = 0; break; }
        crc = crc32(0L, Z_NULL, 0);
        crc = crc32(crc, (const Bytef *)type, 4);
        if (n) crc = crc32(crc, (const Bytef *)data, n);
        if ((uint32_t)crc != tiu_rd32be(data + n)) {
            printf("FAIL  %s: %.4s chunk CRC\n", what, type);
            good = 0;
            break;
        }
        if (!memcmp(type, "IHDR", 4)) {
            if (n != 13 || tiu_rd32be(data) != ew || tiu_rd32be(data + 4) != eh
                    || data[8] != 8 || data[9] != 6 || data[10] || data[11] || data[12]) {
                printf("FAIL  %s: IHDR fields\n", what);
                good = 0;
                break;
            }
        } else if (!memcmp(type, "IDAT", 4)) {
            tiu_buf_append(&idat, data, n);
            idat_count++;
        } else if (!memcmp(type, "IEND", 4)) {
            if (n != 0 || pos + 12 != len) { printf("FAIL  %s: IEND placement\n", what); good = 0; }
            break;
        }
        pos += 12 + (size_t)n;
    }
    if (idat_count != 1) {
        printf("FAIL  %s: %zu IDAT chunks\n", what, idat_count);
        good = 0;
    }
    if (good && (idat.len < 6 || idat.data[0] != 0x78 || idat.data[1] != 0x01)) {
        printf("FAIL  %s: zlib wrapper\n", what);
        good = 0;
    }
    tiu_buf_init(&rows);
    if (good && tiu_inflate(idat.data + 2, idat.len - 6, 64u * 1024 * 1024, &rows) != TIU_OK) {
        printf("FAIL  %s: inflate\n", what);
        good = 0;
    }
    if (good && rows.len != (size_t)eh * (ew * 4 + 1)) {
        printf("FAIL  %s: %zu raw bytes, want %zu\n", what, rows.len,
               (size_t)eh * (ew * 4 + 1));
        good = 0;
    }
    if (good) {
        uint32_t adler = (uint32_t)adler32(0L, Z_NULL, 0);
        adler = (uint32_t)adler32(adler, rows.data, (uInt)rows.len);
        if (adler != tiu_rd32be(idat.data + idat.len - 4)) {
            printf("FAIL  %s: adler32\n", what);
            good = 0;
        }
    }
    if (good) {
        uint32_t x, y;
        for (y = 0; y < eh && good; y++) {
            const uint8_t *row = rows.data + y * (ew * 4 + 1);
            if (row[0] != 0) { printf("FAIL  %s: filter byte\n", what); good = 0; break; }
            for (x = 0; x < ew; x++) {
                uint32_t want = px[y * ew + x];
                const uint8_t *got = row + 1 + x * 4;
                if (got[0] != ((want >> 24) & 0xFF) || got[1] != ((want >> 16) & 0xFF)
                        || got[2] != ((want >> 8) & 0xFF) || got[3] != (want & 0xFF)) {
                    printf("FAIL  %s: pixel %u,%u\n", what, x, y);
                    good = 0;
                    break;
                }
            }
        }
    }
    tiu_buf_free(&idat);
    tiu_buf_free(&rows);
    return good;
}

static void test_png_encode(void) {
    tiu_img img;
    tiu_buf png;

    img_from_px(&img, 3, 2, PX6);
    tiu_buf_init(&png);
    ok(tiu_img_png_encode(&img, &png) == TIU_OK, "png encode succeeds");
    ok(png.len > 70, "png has plausible size");
    /* PNG carries the exact 8-bit values and alpha, not the quantized ones. */
    ok(png_expect("png encode", png.data, png.len, 3, 2, PX6),
       "png structure, pixels and alpha are exact");
    tiu_buf_free(&png);
    tiu_img_free(&img);

    /* Refusals. */
    ok(tiu_img_png_encode(NULL, &png) == TIU_E_USAGE, "png encode needs an image");
    ok(tiu_img_png_encode(&img, NULL) == TIU_E_USAGE, "png encode needs a buffer");
    memset(&img, 0, sizeof img);
    ok(tiu_img_png_encode(&img, &png) == TIU_E_FORMAT, "png encode refuses 0x0");
    tiu_img_free(&img);
}

/* ---- probes ---- */

static void test_probes(void) {
    make_bmp72();
    make_blob32();

    ok(tiu_img_bmp_probe(bmp72, BMP72_LEN), "bmp probe on bmp");
    ok(!tiu_img_bmp_probe(blob32, BLOB32_LEN), "bmp probe not fooled by the blob");
    ok(!tiu_img_bmp_probe(bmp72, 20), "bmp probe needs 54 bytes");
    ok(!tiu_img_bmp_probe(NULL, 100), "bmp probe needs bytes");

    ok(tiu_img_inline_probe(blob32, BLOB32_LEN), "inline probe on blob");
    ok(!tiu_img_inline_probe(bmp72, BMP72_LEN), "inline probe not fooled by bmp");
    {
        uint8_t wrong[BLOB32_LEN];
        memcpy(wrong, blob32, BLOB32_LEN);
        tiu_wr32le(wrong + 12, 8);   /* stride that does not match the width */
        ok(!tiu_img_inline_probe(wrong, BLOB32_LEN), "inline probe checks the stride");
    }
    ok(tiu_img_png_probe("\x89PNG\r\n\x1a\n", 8), "png probe on the signature");
    ok(!tiu_img_png_probe("\x89PNG", 4), "png probe wants all 8 bytes");
}

/* ---- container: the shared inventory ---- */

#define CONTAINER_FULL   "/tmp/ti-img-full.tns"
#define CONTAINER_EMPTY  "/tmp/ti-img-empty.tns"
#define CONTAINER_BROKEN "/tmp/ti-img-broken.tns"
#define CONTAINER_DUP    "/tmp/ti-img-dup.tns"
#define CONTAINER_CTRL   "/tmp/ti-img-ctrl.tns"
#define CONTAINER_ORDER  "/tmp/ti-img-order.tns"
#define CONTAINER_DEAD   "/tmp/ti-img-dead.tns"

static uint8_t splash_bmp[57];
static const size_t splash_len = 57;

static void make_splash(void) {
    tiu_img img;
    tiu_buf enc;
    static const uint32_t one[1] = { 0xFF0000FFu };

    img_from_px(&img, 1, 1, one);
    tiu_buf_init(&enc);
    if (tiu_img_bmp_encode(&img, &enc) != TIU_OK || enc.len != 57) exit(1);
    memcpy(splash_bmp, enc.data, 57);
    tiu_buf_free(&enc);
    tiu_img_free(&img);
}

static void build_containers(void) {
    static const uint8_t bin[11] = { 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10 };
    static const char notes[] = "just text\n";
    static const uint8_t garbage2[40] = {
        0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA,
        0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA,
        0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA,
        0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA
    };
    static const uint8_t garbage[40] = {
        0xA0, 0xA1, 0xA2, 0xA3, 0xA4, 0xA5, 0xA6, 0xA7, 0xA8, 0xA9,
        0xB0, 0xB1, 0xB2, 0xB3, 0xB4, 0xB5, 0xB6, 0xB7, 0xB8, 0xB9,
        0xC0, 0xC1, 0xC2, 0xC3, 0xC4, 0xC5, 0xC6, 0xC7, 0xC8, 0xC9,
        0xD0, 0xD1, 0xD2, 0xD3, 0xD4, 0xD5, 0xD6, 0xD7, 0xD8, 0xD9
    };

    make_bmp72();
    make_blob32();
    make_splash();

    /* A supported document with images and non-images, stored and deflated. */
    build_container(CONTAINER_FULL, (c_item[]) {
        { "Document.xml",  (const uint8_t *)DOC_XML, strlen(DOC_XML), 0 },
        { "Problem1.xml",  (const uint8_t *)PROB_XML, strlen(PROB_XML), 8 },
        { "res/pic.bmp",   bmp72, BMP72_LEN, 0 },
        { "splash.BMP",    splash_bmp, splash_len, 8 },
        { "notes.txt",     (const uint8_t *)notes, strlen(notes), 0 },
        { "data.bin",      bin, sizeof bin, 8 },
        { "blob.lua",      (const uint8_t *)"_R.IMG.x = '...'", 16, 0 }
    }, 7, 0x0900);

    build_container(CONTAINER_EMPTY, (c_item[]) {
        { "Document.xml", (const uint8_t *)DOC_XML, strlen(DOC_XML), 0 }
    }, 1, 0x0500);

    /* One good candidate beside five ways to be malformed: garbage payload,
       a lying CRC, a lying size, a method we do not decode, a short
       payload. Metadata is written surgically, not through the convenience
       builder, because the whole point is that it lies. */
    {
        tiu_zip_item it[7];
        tiu_buf out;
        memset(it, 0, sizeof it);
        snprintf(it[0].name, sizeof it[0].name, "Document.xml");
        it[0].data = (const uint8_t *)DOC_XML;
        it[0].size = strlen(DOC_XML);
        it[0].method = 0;
        it[0].crc32 = tiu_crc32((const uint8_t *)DOC_XML, strlen(DOC_XML));
        it[0].usize = (uint32_t)strlen(DOC_XML);
        snprintf(it[1].name, sizeof it[1].name, "broken.bmp");
        it[1].data = garbage;
        it[1].size = sizeof garbage;
        it[1].method = 0;
        it[1].crc32 = tiu_crc32(garbage, sizeof garbage);
        it[1].usize = (uint32_t)sizeof garbage;
        snprintf(it[2].name, sizeof it[2].name, "badcrc.bmp");
        it[2].data = bmp72;
        it[2].size = BMP72_LEN;
        it[2].method = 0;
        it[2].crc32 = 0xDEADBEEFu;             /* wrong on purpose */
        it[2].usize = BMP72_LEN;
        snprintf(it[3].name, sizeof it[3].name, "badsize.bmp");
        it[3].data = bmp72;
        it[3].size = BMP72_LEN;
        it[3].method = 0;
        it[3].crc32 = tiu_crc32(bmp72, BMP72_LEN);
        it[3].usize = BMP72_LEN + 1;           /* wrong on purpose */
        snprintf(it[4].name, sizeof it[4].name, "m13.bmp");
        it[4].data = bmp72;
        it[4].size = BMP72_LEN;
        it[4].method = 13;                     /* right CRC, wrong method */
        it[4].crc32 = tiu_crc32(bmp72, BMP72_LEN);
        it[4].usize = BMP72_LEN;
        snprintf(it[5].name, sizeof it[5].name, "trunc.bmp");
        it[5].data = bmp72;
        it[5].size = BMP72_LEN - 5;            /* short payload, honest crc */
        it[5].method = 0;
        it[5].crc32 = tiu_crc32(bmp72, BMP72_LEN - 5);
        it[5].usize = BMP72_LEN - 5;
        snprintf(it[6].name, sizeof it[6].name, "good.bmp");
        /* The writer stores payloads untouched, so a deflate member must be
           deflated here; CRC and usize stay over the plain bytes. */
        {
            tiu_buf gz;
            tiu_buf_init(&gz);
            if (tiu_deflate(bmp72, BMP72_LEN, 9, &gz) != TIU_OK) exit(1);
            it[6].data = gz.data;
            it[6].size = gz.len;
            it[6].method = 8;
            it[6].crc32 = tiu_crc32(bmp72, BMP72_LEN);
            it[6].usize = BMP72_LEN;
            tiu_buf_init(&out);
            if (tiu_zip_write(it, 7, 0x0900, &out) != TIU_OK) exit(1);
            write_file(CONTAINER_BROKEN, out.data, out.len);
            tiu_buf_free(&gz);
        }
        tiu_buf_free(&out);
    }

    /* Only broken members: nothing extractable at all. */
    build_container(CONTAINER_DEAD, (c_item[]) {
        { "Document.xml", (const uint8_t *)DOC_XML, strlen(DOC_XML), 0 },
        { "dead1.bmp",    garbage2, sizeof garbage2, 0 },
        { "dead2.bmp",    garbage2, sizeof garbage2, 0 }
    }, 3, 0x0900);

    /* Two members whose flat names collide case-insensitively. */
    build_container(CONTAINER_DUP, (c_item[]) {
        { "Document.xml", (const uint8_t *)DOC_XML, strlen(DOC_XML), 0 },
        { "a.bmp",        bmp72, BMP72_LEN, 0 },
        { "sub/a.BMP",    splash_bmp, splash_len, 0 }
    }, 3, 0x0900);

    /* A control character in a member name, beside a good one. */
    build_container(CONTAINER_CTRL, (c_item[]) {
        { "Document.xml",  (const uint8_t *)DOC_XML, strlen(DOC_XML), 0 },
        { "bad\x01pic.bmp", bmp72, BMP72_LEN, 0 },
        { "good.bmp",      splash_bmp, splash_len, 0 }
    }, 3, 0x0900);

    /* A document whose only image sits in a subdirectory. */
    build_container(CONTAINER_ORDER, (c_item[]) {
        { "Document.xml", (const uint8_t *)DOC_XML, strlen(DOC_XML), 0 },
        { "deep/dir/only.bmp", splash_bmp, splash_len, 8 }
    }, 2, 0x0700);
}

static void test_container_scan(void) {
    tiu_buf raw;
    tiu_zip z;
    tiu_img_inventory inv;
    int rc;

    rc = tiu_img_open_document(CONTAINER_FULL, &raw, &z);
    ok_rc(rc == TIU_OK, "full container opens", rc, TIU_OK);
    if (rc != TIU_OK) return;
    ok(z.version == 0x0900, "container version read as 0x0900");
    ok(tiu_img_scan_container(&z, &inv) == TIU_OK, "inventory scan succeeds");
    ok(inv.count == 2, "two image candidates");
    ok(inv.ok == 2, "both candidates decode");
    if (inv.count == 2 && inv.ok == 2) {
        ok(strcmp(inv.members[0].name, "res/pic.bmp") == 0, "first candidate is res/pic.bmp");
        ok(inv.members[0].width == 3 && inv.members[0].height == 2, "pic is 3x2");
        ok(!inv.members[0].opaque && inv.members[0].min_alpha == 0, "pic is not opaque");
        ok(inv.members[0].payload.len == BMP72_LEN, "pic payload is the full BMP");
        ok(inv.members[0].img.rgba && inv.members[0].img.rgba[1] == 0x00FF0080u,
           "pic pixels decoded");
        ok(strcmp(inv.members[1].name, "splash.BMP") == 0, "second candidate is splash.BMP");
        ok(inv.members[1].width == 1 && inv.members[1].height == 1, "splash is 1x1");
        ok(inv.members[1].opaque, "splash is opaque");
    }
    tiu_img_inventory_free(&inv);
    tiu_zip_close(&z);
    tiu_buf_free(&raw);

    rc = tiu_img_open_document(CONTAINER_EMPTY, &raw, &z);
    ok_rc(rc == TIU_OK, "image-free container opens", rc, TIU_OK);
    if (rc == TIU_OK) {
        ok(tiu_img_scan_container(&z, &inv) == TIU_OK, "empty scan succeeds");
        ok(inv.count == 0, "no candidates in an image-free document");
        tiu_img_inventory_free(&inv);
        tiu_zip_close(&z);
        tiu_buf_free(&raw);
    }

    rc = tiu_img_open_document(CONTAINER_BROKEN, &raw, &z);
    ok_rc(rc == TIU_OK, "broken container opens", rc, TIU_OK);
    if (rc != TIU_OK) return;
    ok(tiu_img_scan_container(&z, &inv) == TIU_OK, "broken scan records, never aborts");
    ok(inv.count == 6, "all six candidates recorded");
    ok(inv.ok == 1, "only good.bmp decodes");
    if (inv.count == 6) {
        ok(inv.members[0].status != TIU_OK && inv.members[0].problem[0] != '\0',
           "broken.bmp carries a diagnosis");
        ok(inv.members[1].status != TIU_OK && strstr(inv.members[1].problem, "crc32"),
           "badcrc.bmp blamed on the CRC");
        ok(inv.members[2].status != TIU_OK && strstr(inv.members[2].problem, "uncompressed"),
           "badsize.bmp blamed on the size");
        ok(inv.members[3].status != TIU_OK && strstr(inv.members[3].problem, "method 13"),
           "m13.bmp blamed on the method");
        ok(inv.members[4].status != TIU_OK, "trunc.bmp rejected");
        ok(inv.members[5].status == TIU_OK
               && strcmp(inv.members[5].name, "good.bmp") == 0, "good.bmp decodes");
    }
    tiu_img_inventory_free(&inv);
    tiu_zip_close(&z);
    tiu_buf_free(&raw);
}

/* ---- command level ---- */

static void reset_globals(void) {
    tiu_g.json = false;
    tiu_g.color = true;
    tiu_g.dry_run = false;
    tiu_g.verbose = -1;   /* keep progress off the test transcript */
}

/* One-shot dry-run switch consumed by the next run(); main.c sets this
   flag from -n, and tests have no main. */
static int run_dry_next;

/* Invoke a verb with the argv shape main.c produces (argv[0] is the first
   real argument), with stdout captured into a malloc'd string when wanted. */
static int run(char **out, int (*fn)(int, char **), int argc, ...) {
    char *argv[16];
    va_list ap;
    int i, rc;

    if ((size_t)argc > sizeof argv / sizeof argv[0]) exit(1);
    va_start(ap, argc);
    for (i = 0; i < argc; i++) argv[i] = (char *)va_arg(ap, const char *);
    va_end(ap);
    reset_globals();
    tiu_g.dry_run = run_dry_next != 0;
    run_dry_next = 0;
    if (out) capture_start();
    rc = fn(argc, argv);
    if (out) *out = capture_stop();
    return rc;
}

static int read_file_buf(const char *path, tiu_buf *b) {
    FILE *f = fopen(path, "rb");
    char chunk[4096];
    size_t got;

    tiu_buf_init(b);
    if (!f) return -1;
    while ((got = fread(chunk, 1, sizeof chunk, f)) > 0) tiu_buf_append(b, chunk, got);
    fclose(f);
    return 0;
}

/* Join into a small rotating buffer: at most one join_fix per expression. */
static const char *join_fix(const char *a, const char *b) {
    static char buf[2][512];
    static int slot;

    slot = (slot + 1) % 2;
    if (tiu_path_join(buf[slot], sizeof buf[slot], a, b) != TIU_OK
            || strlen(buf[slot]) >= sizeof buf[slot] - 1) {
        printf("FAIL  join too long: %s/%s\n", a, b);
        exit(1);
    }
    return buf[slot];
}

static void cleanup_dir(const char *dir) {
    static const char *names[] = {
        "pic.png", "splash.png", "pic.bmp", "splash.bmp", "good.png", "only.png"
    };
    char path[256];
    size_t i;

    for (i = 0; i < sizeof names / sizeof names[0]; i++) {
        if (snprintf(path, sizeof path, "%s/%s", dir, names[i]) < (int)sizeof path) unlink(path);
    }
    rmdir(dir);
}

static void test_list_cmd(void) {
    static const uint8_t prg[8] = { 'P', 'R', 'G', 0, 1, 2, 3, 4 };
    const char *txtpath = "/tmp/ti-img-plain.txt";
    const char *prgpath = "/tmp/ti-img-prg.tns";
    const char *emptypath = "/tmp/ti-img-zero.tns";
    char *text;
    int rc;

    rc = run(&text, tiu_cmd_img_list, 1, CONTAINER_FULL);
    ok_rc(rc == TIU_OK, "list succeeds", rc, TIU_OK);
    ok(text && strstr(text, "res/pic.bmp"), "list names res/pic.bmp");
    ok(text && strstr(text, "splash.BMP"), "list names splash.BMP");
    ok(text && strstr(text, "3x2") && strstr(text, "1x1"), "list shows dimensions");
    ok(text && strstr(text, "min 0") && strstr(text, "opaque"), "list shows alpha facts");
    ok(text && strstr(text, "format"), "list has a header row");
    free(text);

    rc = run(&text, tiu_cmd_img_list, 2, CONTAINER_FULL, "--json");
    ok_rc(rc == TIU_OK, "list --json succeeds", rc, TIU_OK);
    ok(text && strstr(text, "\"name\": \"res/pic.bmp\""), "json carries the member name");
    ok(text && strstr(text, "\"format\": \"ti-bmp\""), "json names the format");
    ok(text && strstr(text, "\"width\": 3") && strstr(text, "\"height\": 2"),
       "json carries dimensions");
    ok(text && strstr(text, "\"opaque\": false"), "json carries alpha");
    free(text);

    rc = run(&text, tiu_cmd_img_list, 2, CONTAINER_EMPTY, "--json");
    ok_rc(rc == TIU_OK, "image-free document lists empty and succeeds", rc, TIU_OK);
    ok(text && strstr(text, "[]"), "empty json array");
    free(text);

    /* A container with broken members still lists everything, then exits 3. */
    rc = run(&text, tiu_cmd_img_list, 2, CONTAINER_BROKEN, "--json");
    ok_rc(rc == TIU_E_FORMAT, "broken member makes list exit 3", rc, TIU_E_FORMAT);
    ok(text && strstr(text, "\"good.bmp\""), "the good member is listed");
    ok(text && strstr(text, "\"badcrc.bmp\"") && strstr(text, "\"error\""),
       "broken members are listed with a diagnosis");
    free(text);

    write_file(prgpath, prg, sizeof prg);
    write_file(txtpath, "hello world\n", 12);
    write_file(emptypath, "", 0);
    rc = run(NULL, tiu_cmd_img_list, 1, prgpath);
    ok_rc(rc == TIU_E_FORMAT, "an ndless program is refused", rc, TIU_E_FORMAT);
    rc = run(NULL, tiu_cmd_img_list, 1, txtpath);
    ok_rc(rc == TIU_E_FORMAT, "plain text is refused", rc, TIU_E_FORMAT);
    rc = run(NULL, tiu_cmd_img_list, 1, emptypath);
    ok_rc(rc == TIU_E_FORMAT, "an empty file is refused", rc, TIU_E_FORMAT);
    rc = run(NULL, tiu_cmd_img_list, 1, "/tmp/ti-img-missing.tns");
    ok_rc(rc == TIU_E_IO, "a missing file is an I/O error", rc, TIU_E_IO);
    unlink(prgpath);
    unlink(txtpath);
    unlink(emptypath);

    rc = run(NULL, tiu_cmd_img_list, 0);
    ok_rc(rc == TIU_E_USAGE, "list without a file is usage", rc, TIU_E_USAGE);
    rc = run(NULL, tiu_cmd_img_list, 2, CONTAINER_FULL, "--wat");
    ok_rc(rc == TIU_E_USAGE, "list rejects unknown flags", rc, TIU_E_USAGE);
    rc = run(NULL, tiu_cmd_img_list, 2, CONTAINER_FULL, CONTAINER_FULL);
    ok_rc(rc == TIU_E_USAGE, "list rejects a second file", rc, TIU_E_USAGE);
}

static void test_info_cmd(void) {
    const char *bmppath = "/tmp/ti-img-info.bmp";
    const char *blobpath = "/tmp/ti-img-info.blob";
    const char *pngpath = "/tmp/ti-img-info.png";
    const char *junkpath = "/tmp/ti-img-junk.bin";
    char *text;
    tiu_buf png;
    tiu_img img;
    int rc;

    make_bmp72();
    make_blob32();
    write_file(bmppath, bmp72, BMP72_LEN);
    write_file(blobpath, blob32, BLOB32_LEN);

    rc = run(&text, tiu_cmd_img_info, 1, bmppath);
    ok_rc(rc == TIU_OK, "info on a standalone bmp", rc, TIU_OK);
    ok(text && strstr(text, "ti-bmp"), "info names the format");
    ok(text && strstr(text, "width") && strstr(text, "height"), "info shows dimensions");
    ok(text && strstr(text, "partial (min 0)"), "info shows the alpha range");
    free(text);

    rc = run(&text, tiu_cmd_img_info, 2, bmppath, "--json");
    ok_rc(rc == TIU_OK, "info --json", rc, TIU_OK);
    ok(text && strstr(text, "\"format\": \"ti-bmp\""), "json names ti-bmp");
    ok(text && strstr(text, "\"bytes_per_pixel\": 3"), "json shows 3 bytes/px");
    ok(text && strstr(text, "\"width\": 3"), "json shows width");
    free(text);

    rc = run(&text, tiu_cmd_img_info, 1, blobpath);
    ok_rc(rc == TIU_OK, "info auto-detects an inline blob", rc, TIU_OK);
    ok(text && strstr(text, "ti-inline"), "info names ti-inline");
    free(text);

    rc = run(NULL, tiu_cmd_img_info, 3, bmppath, "--from", "inline");
    ok_rc(rc == TIU_E_FORMAT, "--from inline on a bmp refuses", rc, TIU_E_FORMAT);
    rc = run(NULL, tiu_cmd_img_info, 3, blobpath, "--from", "bmp");
    ok_rc(rc == TIU_E_FORMAT, "--from bmp on a blob refuses", rc, TIU_E_FORMAT);
    rc = run(NULL, tiu_cmd_img_info, 3, bmppath, "--from", "jpg");
    ok_rc(rc == TIU_E_USAGE, "an unknown --from value is usage", rc, TIU_E_USAGE);
    rc = run(NULL, tiu_cmd_img_info, 2, bmppath, "--from");
    ok_rc(rc == TIU_E_USAGE, "--from without a value is usage", rc, TIU_E_USAGE);

    /* A PNG is recognized and refused with a diagnosis. */
    img_from_px(&img, 2, 1, PX6);
    tiu_buf_init(&png);
    ok(tiu_img_png_encode(&img, &png) == TIU_OK, "png fixture encodes");
    write_file(pngpath, png.data, png.len);
    tiu_buf_free(&png);
    tiu_img_free(&img);
    rc = run(NULL, tiu_cmd_img_info, 1, pngpath);
    ok_rc(rc == TIU_E_FORMAT, "a png input is refused with a diagnosis", rc, TIU_E_FORMAT);

    write_file(junkpath, "0123456789", 10);
    rc = run(NULL, tiu_cmd_img_info, 1, junkpath);
    ok_rc(rc == TIU_E_FORMAT, "garbage is refused", rc, TIU_E_FORMAT);
    rc = run(NULL, tiu_cmd_img_info, 1, "/tmp/ti-img-missing.bin");
    ok_rc(rc == TIU_E_IO, "a missing image is an I/O error", rc, TIU_E_IO);
    rc = run(NULL, tiu_cmd_img_info, 0);
    ok_rc(rc == TIU_E_USAGE, "info without input is usage", rc, TIU_E_USAGE);

    /* "-" reads stdin. */
    {
        int saved = dup(0);
        int fd = open(bmppath, O_RDONLY);

        ok(fd >= 0, "reopen the bmp for the stdin test");
        if (fd >= 0) {
            dup2(fd, 0);
            close(fd);
            rc = run(&text, tiu_cmd_img_info, 2, "-", "--json");
            ok_rc(rc == TIU_OK, "info reads stdin", rc, TIU_OK);
            ok(text && strstr(text, "\"format\": \"ti-bmp\""), "stdin info names the format");
            free(text);
        }
        if (saved >= 0) {
            dup2(saved, 0);
            close(saved);
        }
    }
    unlink(bmppath);
    unlink(blobpath);
    unlink(pngpath);
    unlink(junkpath);
}

static void test_extract_cmd(void) {
    char dir_png[] = "/tmp/ti-img-extract-XXXXXX";
    char dir_bmp[] = "/tmp/ti-img-extract2-XXXXXX";
    char dir_json[] = "/tmp/ti-img-extract9-XXXXXX";
    char dir_keep[] = "/tmp/ti-img-extract3-XXXXXX";
    char dir_dry[] = "/tmp/ti-img-extract4-XXXXXX";
    char dir_dup[] = "/tmp/ti-img-extract5-XXXXXX";
    char dir_ctrl[] = "/tmp/ti-img-extract6-XXXXXX";
    char dir_none[] = "/tmp/ti-img-extract7-XXXXXX";
    char dir_broken[] = "/tmp/ti-img-extract8-XXXXXX";
    uint32_t expect[6];
    tiu_buf got;
    char *text;
    struct stat st;
    size_t i;
    int rc;

    for (i = 0; i < 6; i++) quant_expect(PX6[i], 1, &expect[i]);
    ok(mkdtemp(dir_png) != NULL, "png output dir");
    ok(mkdtemp(dir_bmp) != NULL, "bmp output dir");

    /* Default: RGBA PNG, flat names, subdirectory components dropped. */
    rc = run(&text, tiu_cmd_img_extract, 3, CONTAINER_FULL, "-o", dir_png);
    ok_rc(rc == TIU_OK, "extract to png succeeds", rc, TIU_OK);
    free(text);
    ok(stat(dir_png, &st) == 0 && S_ISDIR(st.st_mode), "output dir exists");
    ok(read_file_buf(join_fix(dir_png, "pic.png"), &got) == 0, "pic.png written");
    ok(png_expect("extracted pic.png", got.data, got.len, 3, 2, expect),
       "extracted pic.png has the quantized pixels");
    tiu_buf_free(&got);
    ok(read_file_buf(join_fix(dir_png, "splash.png"), &got) == 0, "splash.png written");
    ok(png_expect("extracted splash.png", got.data, got.len, 1, 1,
                  (const uint32_t[]){ 0xFF0000FFu }),
       "extracted splash.png is the 1x1 red");
    tiu_buf_free(&got);
    ok(stat(join_fix(dir_png, "res"), &st) != 0, "no res/ directory was created");
    cleanup_dir(dir_png);

    /* --format bmp is byte-exact: the file equals the decoded member. */
    rc = run(NULL, tiu_cmd_img_extract, 5, CONTAINER_FULL, "-o", dir_bmp,
             "--format", "bmp");
    ok_rc(rc == TIU_OK, "extract to bmp succeeds", rc, TIU_OK);
    ok(read_file_buf(join_fix(dir_bmp, "pic.bmp"), &got) == 0, "pic.bmp written");
    ok(got.len == BMP72_LEN && memcmp(got.data, bmp72, BMP72_LEN) == 0,
       "pic.bmp is byte-exact TI BMP");
    tiu_buf_free(&got);
    ok(read_file_buf(join_fix(dir_bmp, "splash.bmp"), &got) == 0, "splash.bmp written");
    ok(got.len == splash_len && memcmp(got.data, splash_bmp, splash_len) == 0,
       "splash.bmp is byte-exact TI BMP");
    tiu_buf_free(&got);
    cleanup_dir(dir_bmp);

    /* --json reports what was written. */
    ok(mkdtemp(dir_json) != NULL, "json output dir");
    rc = run(&text, tiu_cmd_img_extract, 4, CONTAINER_FULL, "-o", dir_json, "--json");
    ok_rc(rc == TIU_OK, "extract --json succeeds", rc, TIU_OK);
    ok(text && strstr(text, "\"written\": 2"), "json counts two writes");
    ok(text && strstr(text, "\"format\": \"png\""), "json names the format");
    free(text);
    cleanup_dir(dir_json);

    /* No clobber without -f; with -f the destination is replaced. */
    ok(mkdtemp(dir_keep) != NULL, "clobber-test dir");
    write_file(join_fix(dir_keep, "pic.png"), "OLD", 3);
    rc = run(NULL, tiu_cmd_img_extract, 3, CONTAINER_FULL, "-o", dir_keep);
    ok_rc(rc == TIU_E_IO, "extract refuses an existing destination", rc, TIU_E_IO);
    ok(read_file_buf(join_fix(dir_keep, "pic.png"), &got) == 0
           && got.len == 3 && memcmp(got.data, "OLD", 3) == 0,
       "existing destination untouched without -f");
    tiu_buf_free(&got);
    rc = run(NULL, tiu_cmd_img_extract, 4, CONTAINER_FULL, "-o", dir_keep, "-f");
    ok_rc(rc == TIU_OK, "extract overwrites with -f", rc, TIU_OK);
    ok(read_file_buf(join_fix(dir_keep, "pic.png"), &got) == 0
           && got.len > 3 && got.data[0] == 0x89,
       "destination replaced under -f");
    tiu_buf_free(&got);
    cleanup_dir(dir_keep);

    /* Dry run: report, create nothing, on stdout as JSON or on stderr. */
    run_dry_next = 1;
    rc = run(NULL, tiu_cmd_img_extract, 3, CONTAINER_FULL, "-o", dir_dry);
    ok_rc(rc == TIU_E_USAGE, "dry run reports and stops", rc, TIU_E_USAGE);
    ok(stat(dir_dry, &st) != 0, "dry run creates no directory");
    run_dry_next = 1;
    rc = run(&text, tiu_cmd_img_extract, 4, CONTAINER_FULL, "-o", dir_dry, "--json");
    ok_rc(rc == TIU_E_USAGE, "dry run with --json still reports", rc, TIU_E_USAGE);
    ok(text && strstr(text, "\"dry_run\": true") && strstr(text, "pic.png"),
       "dry-run json lists the planned outputs");
    free(text);
    ok(stat(dir_dry, &st) != 0, "json dry run still creates nothing");

    /* Case-insensitive output collision: refuse before creating anything. */
    rc = run(NULL, tiu_cmd_img_extract, 3, CONTAINER_DUP, "-o", dir_dup);
    ok_rc(rc == TIU_E_FORMAT, "case-colliding outputs are refused", rc, TIU_E_FORMAT);
    ok(stat(dir_dup, &st) != 0, "refused extraction creates no directory");

    /* A control character in a member name: that member is skipped, the
       healthy one is still written. */
    ok(mkdtemp(dir_ctrl) != NULL, "ctrl-test dir");
    rc = run(NULL, tiu_cmd_img_extract, 3, CONTAINER_CTRL, "-o", dir_ctrl);
    ok_rc(rc == TIU_E_FORMAT, "control-character member is refused", rc, TIU_E_FORMAT);
    ok(read_file_buf(join_fix(dir_ctrl, "good.png"), &got) == 0, "good member written");
    tiu_buf_free(&got);
    cleanup_dir(dir_ctrl);

    /* Only broken members: nothing is written, exit 3, no directory. */
    rc = run(NULL, tiu_cmd_img_extract, 3, CONTAINER_DEAD, "-o", dir_broken);
    ok_rc(rc == TIU_E_FORMAT, "a container with only broken members exits 3",
          rc, TIU_E_FORMAT);
    ok(stat(dir_broken, &st) != 0, "no writes, no directory");

    /* Broken and healthy together: the healthy ones are extracted. */
    ok(mkdtemp(dir_broken) != NULL, "mixed dir");
    rc = run(NULL, tiu_cmd_img_extract, 3, CONTAINER_BROKEN, "-o", dir_broken);
    ok_rc(rc == TIU_E_FORMAT, "mixed container still extracts the good member",
          rc, TIU_E_FORMAT);
    ok(read_file_buf(join_fix(dir_broken, "good.png"), &got) == 0,
       "good member extracted from the mixed container");
    tiu_buf_free(&got);
    cleanup_dir(dir_broken);

    /* An image-free document extracts nothing and succeeds. */
    rc = run(NULL, tiu_cmd_img_extract, 3, CONTAINER_EMPTY, "-o", dir_none);
    ok_rc(rc == TIU_OK, "image-free extract succeeds", rc, TIU_OK);
    ok(stat(dir_none, &st) != 0, "nothing to write, no directory made");

    /* Usage. */
    rc = run(NULL, tiu_cmd_img_extract, 1, CONTAINER_FULL);
    ok_rc(rc == TIU_E_USAGE, "extract without -o is usage", rc, TIU_E_USAGE);
    rc = run(NULL, tiu_cmd_img_extract, 3, CONTAINER_FULL, "-o", "-");
    ok_rc(rc == TIU_E_USAGE, "extract refuses stdout as directory", rc, TIU_E_USAGE);
    rc = run(NULL, tiu_cmd_img_extract, 5, CONTAINER_FULL, "-o", dir_dry,
             "--format", "jpg");
    ok_rc(rc == TIU_E_USAGE, "unknown format is usage", rc, TIU_E_USAGE);
    rc = run(NULL, tiu_cmd_img_extract, 2, CONTAINER_FULL, "-o");
    ok_rc(rc == TIU_E_USAGE, "-o without a value is usage", rc, TIU_E_USAGE);
    rc = run(NULL, tiu_cmd_img_extract, 3, "/tmp/ti-img-missing.tns", "-o", dir_dry);
    ok_rc(rc == TIU_E_IO, "extract of a missing file is I/O", rc, TIU_E_IO);
}

static void deep_order(void) {
    /* A member in a nested directory is extracted flat. */
    char dir[] = "/tmp/ti-img-order-XXXXXX";
    tiu_buf got;
    char *text;
    struct stat st;
    int rc;

    ok(mkdtemp(dir) != NULL, "deep-order dir");
    rc = run(&text, tiu_cmd_img_extract, 4, CONTAINER_ORDER, "-o", dir, "--json");
    ok_rc(rc == TIU_OK, "deep member extracts", rc, TIU_OK);
    free(text);
    ok(read_file_buf(join_fix(dir, "only.png"), &got) == 0, "deep/only.bmp became only.png");
    tiu_buf_free(&got);
    ok(stat(join_fix(dir, "deep"), &st) != 0, "no deep/ path was created");
    cleanup_dir(dir);
}

int main(void) {
    /* A crashed earlier run must not look like a failed assertion: the
       dry-run, collision and dead-container checks use literal names and
       assert their absence. */
    {
        const char *stale_dirs[] = {
            "/tmp/ti-img-extract4-XXXXXX", "/tmp/ti-img-extract5-XXXXXX",
            "/tmp/ti-img-extract7-XXXXXX", "/tmp/ti-img-extract8-XXXXXX"
        };
        static const char *stale_files[] = {
            "pic.png", "splash.png", "a.png", "good.png", "only.png"
        };
        char path[128];
        size_t k, f;
        for (k = 0; k < sizeof stale_dirs / sizeof stale_dirs[0]; k++) {
            for (f = 0; f < sizeof stale_files / sizeof stale_files[0]; f++) {
                if (snprintf(path, sizeof path, "%s/%s", stale_dirs[k], stale_files[f])
                        < (int)sizeof path) unlink(path);
            }
            rmdir(stale_dirs[k]);
        }
    }
    build_containers();
    test_bmp_codec();
    test_bmp_exact_roundtrip();
    test_bmp_reject();
    test_inline_codec();
    test_inline_reject();
    test_png_encode();
    test_probes();
    test_container_scan();
    test_list_cmd();
    test_info_cmd();
    test_extract_cmd();
    deep_order();

    unlink(CONTAINER_FULL);
    unlink(CONTAINER_EMPTY);
    unlink(CONTAINER_BROKEN);
    unlink(CONTAINER_DEAD);
    unlink(CONTAINER_DUP);
    unlink(CONTAINER_CTRL);
    unlink(CONTAINER_ORDER);

    if (failures) {
        printf("test_img: %d of %d checks failed\n", failures, checks);
        return 1;
    }
    printf("test_img: %d checks, 0 failures\n", checks);
    return 0;
}

