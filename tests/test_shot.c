/* The screen header parser, the run-length decoder and the PNG writer: the part
 * of "ti dev shot" that needs no calculator.  The file that implements them is
 * compiled into this translation unit with TIU_TESTING, which exports them and
 * leaves the command itself out, so the copy the library build provides is the
 * only tiu_cmd_dev_shot.
 *
 * make test builds and runs this.  Nothing here touches a device.
 */
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <zlib.h>

#define TIU_TESTING
#include "dev/cmd_shot.c"

static int g_checks;
static int g_fails;

#define CHECK(cond, what)                                                     \
    do {                                                                      \
        g_checks++;                                                           \
        if (!(cond)) {                                                        \
            g_fails++;                                                        \
            printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, (what));           \
        }                                                                     \
    } while (0)

static void dump(const char *label, const uint8_t *p, size_t n) {
    size_t i;
    printf("  %s:", label);
    for (i = 0; i < n; i++) printf(" %02x", p[i]);
    printf("\n");
}

static void check_bytes(const uint8_t *got, const uint8_t *want, size_t n,
                        const char *what, int line) {
    g_checks++;
    if (memcmp(got, want, n) == 0) return;
    g_fails++;
    printf("FAIL %s:%d: %s\n", __FILE__, line, what);
    dump("got ", got, n);
    dump("want", want, n);
}

#define CHECK_BYTES(got, want, n, what) check_bytes((got), (want), (n), (what), __LINE__)

/* A four-by-two frame, sixteen bytes, reached with one literal run of two units
   and then two repeats of a third.  Red, green, blue and white first, then a dim
   green and black.  The pixels are little-endian RGB565, so red (0xF800) is the
   bytes 00 F8. */
static const uint8_t g_stream[] = {
    0xFF, 0x00, 0xF8, 0xE0, 0x07, 0x1F, 0x00, 0xFF, 0xFF,
    0x01, 0x00, 0x00, 0x00, 0x04
};
static const uint8_t g_frame[16] = {
    0x00, 0xF8, 0xE0, 0x07, 0x1F, 0x00, 0xFF, 0xFF,
    0x00, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x04
};

/* 0xFE is minus two: (-(-2) + 1) units of four bytes is twelve literal bytes. */
static void test_literal_run(void) {
    static const uint8_t stream[] = { 0xFE, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12 };
    uint8_t frame[12];
    size_t written = 0;
    int rc;

    memset(frame, 0, sizeof frame);
    rc = shot_rle_decode(stream, sizeof stream, frame, sizeof frame, &written);
    CHECK(rc == TIU_OK, "a literal run decodes");
    CHECK(written == sizeof frame, "a literal run fills the frame");
    CHECK_BYTES(frame, stream + 1, sizeof frame, "a literal run is copied as it came");
}

/* 0x00 repeats once, 0x02 repeats three times: four units of four bytes. */
static void test_repeat_run(void) {
    static const uint8_t stream[] = {
        0x00, 0xAA, 0xBB, 0xCC, 0xDD,
        0x02, 0xAA, 0xBB, 0xCC, 0xDD
    };
    static const uint8_t want[16] = {
        0xAA, 0xBB, 0xCC, 0xDD, 0xAA, 0xBB, 0xCC, 0xDD,
        0xAA, 0xBB, 0xCC, 0xDD, 0xAA, 0xBB, 0xCC, 0xDD
    };
    uint8_t frame[16];
    size_t written = 0;
    int rc;

    memset(frame, 0, sizeof frame);
    rc = shot_rle_decode(stream, sizeof stream, frame, sizeof frame, &written);
    CHECK(rc == TIU_OK, "a repeat run decodes");
    CHECK_BYTES(frame, want, sizeof want, "a repeat run is repeated as it came");
    CHECK(written == sizeof frame, "a repeat run fills the frame");
}

static void test_overflow(void) {
    /* 0x7F is 127: 128 units of four bytes do not fit a frame of sixteen. */
    static const uint8_t repeat[] = { 0x7F, 0x11, 0x22, 0x33, 0x44 };
    /* Three repeats of a unit is twelve bytes: one more than a frame of eight. */
    static const uint8_t repeat_long[] = { 0x02, 0xAA, 0xBB, 0xCC, 0xDD };
    /* 0xFF is minus one: eight literal bytes do not fit a frame of four. */
    static const uint8_t literal[] = { 0xFF, 1, 2, 3, 4, 5, 6, 7, 8 };
    /* A run that fits, then one that does not: the good prefix stays decoded,
       the run that would overrun is a corrupt image. */
    static const uint8_t mixed[] = { 0x00, 0x01, 0x02, 0x03, 0x04,
                                     0x03, 0x05, 0x06, 0x07, 0x08 };
    uint8_t frame[24];
    size_t written = 0, i;
    int rc;

    memset(frame, 0xA5, sizeof frame);
    rc = shot_rle_decode(repeat, sizeof repeat, frame, 16, &written);
    CHECK(rc == TIU_E_FORMAT, "a repeat run that would overflow is rejected");
    CHECK(written == 0, "an overlong repeat run reports nothing written");
    for (i = 0; i < sizeof frame; i++) {
        if (frame[i] != 0xA5) break;
    }
    CHECK(i == sizeof frame, "an overlong repeat run writes nothing, in the frame or past it");

    memset(frame, 0xA5, sizeof frame);
    rc = shot_rle_decode(repeat_long, sizeof repeat_long, frame, 8, &written);
    CHECK(rc == TIU_E_FORMAT, "a repeat run one byte too long is rejected");
    for (i = 0; i < sizeof frame; i++) {
        if (frame[i] != 0xA5) break;
    }
    CHECK(i == sizeof frame, "the refused repeat run wrote nothing");

    memset(frame, 0xA5, sizeof frame);
    rc = shot_rle_decode(literal, sizeof literal, frame, 4, &written);
    CHECK(rc == TIU_E_FORMAT, "a literal run that would overflow is rejected");
    for (i = 0; i < sizeof frame; i++) {
        if (frame[i] != 0xA5) break;
    }
    CHECK(i == sizeof frame, "an overlong literal run writes nothing");

    rc = shot_rle_decode(mixed, sizeof mixed, frame, 8, &written);
    CHECK(rc == TIU_E_FORMAT, "a run that overruns a partly filled frame is rejected");
    CHECK(frame[0] == 0x01 && frame[3] == 0x04, "the runs before the bad one stay decoded");
}

static void test_truncated(void) {
    /* A literal run that claims twelve bytes and carries three. */
    static const uint8_t short_literal[] = { 0xFE, 1, 2, 3 };
    /* A repeat run with no unit behind it. */
    static const uint8_t short_repeat[] = { 0x00 };
    /* A stream that runs out with the frame half full. */
    static const uint8_t short_frame[] = { 0x00, 1, 2, 3, 4 };
    uint8_t frame[16];
    size_t written = 0, cut;
    int rc;

    rc = shot_rle_decode(short_literal, sizeof short_literal, frame, 12, &written);
    CHECK(rc == TIU_E_FORMAT, "a literal run cut short is refused");
    CHECK(strstr(tiu_err.msg, "literal") != NULL, "the error names the run that is short");

    rc = shot_rle_decode(short_repeat, sizeof short_repeat, frame, 8, &written);
    CHECK(rc == TIU_E_FORMAT, "a repeat run with no unit is refused");
    CHECK(strstr(tiu_err.msg, "repeat") != NULL, "the error names the run with nothing to repeat");

    rc = shot_rle_decode(short_frame, sizeof short_frame, frame, 16, &written);
    CHECK(rc == TIU_E_FORMAT, "a stream that stops before the frame is full is refused");

    rc = shot_rle_decode(short_frame, 0, frame, 16, &written);
    CHECK(rc == TIU_E_FORMAT, "an empty stream is refused");

    /* Every prefix of a good stream is a truncated stream and must be refused,
       not decoded into a half picture. */
    for (cut = 0; cut < sizeof g_stream; cut++) {
        rc = shot_rle_decode(g_stream, cut, frame, sizeof g_frame, &written);
        if (rc != TIU_E_FORMAT) break;
    }
    CHECK(cut == sizeof g_stream, "every truncation of a good stream is refused");
}

/* A stream that fills the frame and then keeps going is not the image the
   header announced: the tail is refused, never ignored. */
static void test_trailing_bytes(void) {
    uint8_t stream[sizeof g_stream + 2];
    uint8_t frame[sizeof g_frame];
    size_t written = 0, extra;
    int rc;

    memcpy(stream, g_stream, sizeof g_stream);
    for (extra = 1; extra <= 2; extra++) {
        memset(stream + sizeof g_stream, 0x00, extra);
        memset(frame, 0xA5, sizeof frame);
        rc = shot_rle_decode(stream, sizeof g_stream + extra, frame, sizeof frame, &written);
        CHECK(rc == TIU_E_FORMAT, "bytes after a full frame are refused");
        CHECK(strstr(tiu_err.msg, "trailing") != NULL,
              "the error names the bytes behind the frame");
        CHECK(written == 0, "a stream with a tail reports nothing written");
    }
}

static void test_full_image(void) {
    uint8_t frame[sizeof g_frame];
    size_t written = 0;
    int rc;

    memset(frame, 0, sizeof frame);
    rc = shot_rle_decode(g_stream, sizeof g_stream, frame, sizeof frame, &written);
    CHECK(rc == TIU_OK, "a four by two frame decodes");
    CHECK(written == sizeof g_frame, "the whole frame is written");
    CHECK_BYTES(frame, g_frame, sizeof g_frame, "the decoded frame holds the encoded pixels");
}

/* A 15-byte header, the shape both clients in this tree read: 0x01, a 32-bit
   length, y, x, width, height, depth, sample model. */
static void mk_header_32(uint8_t *p, uint32_t encoded, unsigned w, unsigned h, unsigned bpp) {
    memset(p, 0, 15);
    p[0] = 0x01;
    tiu_wr32be(p + 1, encoded);
    tiu_wr16be(p + 9, (uint16_t)w);
    tiu_wr16be(p + 11, (uint16_t)h);
    p[13] = (uint8_t)bpp;
}

/* A 13-byte header with a 16-bit length: width, height and depth sit two bytes
   earlier.  Byte 0 is the 0x01 capture code in both readings: a reply that does
   not start with it is not a screen, and the reader is the only place that can
   still tell the two layouts apart. */
static void mk_header_16(uint8_t *p, unsigned encoded, unsigned w, unsigned h, unsigned bpp) {
    memset(p, 0, 13);
    p[0] = 0x01;
    tiu_wr16be(p + 1, (uint16_t)encoded);
    tiu_wr16be(p + 7, (uint16_t)w);
    tiu_wr16be(p + 9, (uint16_t)h);
    p[11] = (uint8_t)bpp;
}

static void test_header(void) {
    uint8_t hdr[32], hdr13[13];
    shot_frame f;
    int rc;

    memset(hdr, 0, sizeof hdr);
    mk_header_32(hdr, 4096, 320, 240, 16);
    rc = shot_parse_header(hdr, sizeof hdr, &f);
    CHECK(rc == TIU_OK, "a fifteen byte header parses, padding and all");
    CHECK(f.width == 320 && f.height == 240, "the header gives the screen size");
    CHECK(f.raw == 320 * 240 * 2, "the frame is width times height times two bytes");
    CHECK(f.encoded == 4096, "the header gives the encoded length");

    mk_header_16(hdr13, 4000, 320, 240, 16);
    rc = shot_parse_header(hdr13, sizeof hdr13, &f);
    CHECK(rc == TIU_OK, "a thirteen byte header parses");
    CHECK(f.width == 320 && f.height == 240 && f.encoded == 4000,
          "the thirteen byte reading finds the same screen");

    mk_header_32(hdr, 4096, 320, 240, 16);
    rc = shot_parse_header(hdr, 12, &f);
    CHECK(rc == TIU_E_FORMAT, "a reply shorter than both headers is refused");
    CHECK(strstr(tiu_err.msg, "12 bytes") != NULL, "the error gives the reply length");

    mk_header_32(hdr, 4096, 320, 240, 4);
    rc = shot_parse_header(hdr, sizeof hdr, &f);
    CHECK(rc == TIU_E_FORMAT, "a depth other than sixteen is refused");
    CHECK(strstr(tiu_err.msg, "bits per pixel") != NULL, "the error names the depth");

    mk_header_32(hdr, 4096, 0, 240, 16);
    rc = shot_parse_header(hdr, sizeof hdr, &f);
    CHECK(rc == TIU_E_FORMAT, "a zero width is refused");

    mk_header_32(hdr, 4096, 5000, 240, 16);
    rc = shot_parse_header(hdr, sizeof hdr, &f);
    CHECK(rc == TIU_E_FORMAT, "a screen with no such side is refused");

    mk_header_32(hdr, 4096, 4096, 4096, 16);
    rc = shot_parse_header(hdr, sizeof hdr, &f);
    CHECK(rc == TIU_E_FORMAT, "a frame larger than this client holds is refused");

    /* A four by two screen needs sixteen bytes, and no stream for it can be
       longer than sixteen plus a run header every four bytes. */
    mk_header_32(hdr, 2000000000u, 4, 2, 16);
    rc = shot_parse_header(hdr, sizeof hdr, &f);
    CHECK(rc == TIU_E_FORMAT, "a length larger than the frame could need is refused");
    CHECK(strstr(tiu_err.msg, "encoded bytes") != NULL, "the error names the length");

    mk_header_32(hdr, 0, 320, 240, 16);
    rc = shot_parse_header(hdr, sizeof hdr, &f);
    CHECK(rc == TIU_E_FORMAT, "a header that announces no image is refused");

    mk_header_32(hdr, 20, 4, 2, 16);
    rc = shot_parse_header(hdr, sizeof hdr, &f);
    CHECK(rc == TIU_OK, "the largest stream a small frame can need is accepted");
}

/* Every prefix of a header reply, not a chosen few: a cut reply is a corrupt
   reply, and reading half a header would invent a screen.  The two layouts
   overlap, which is exactly why the short ones have to be tried too: a cut at
   13 or 14 bytes is long enough for the 16-bit reading, and what that reading
   finds at those offsets is a zero width and a zero length, so it refuses.

   What is not reachable from here: the reply's first byte must be the 0x01
   capture code and every continuation packet the 0x02 contents code, but both
   checks live in shot_capture(), which needs a session and which TIU_TESTING
   compiles out.  This reader is only ever called after those checks pass, so a
   test for the tags needs the check inside shot_parse_header(). */
static void test_header_truncation(void) {
    uint8_t hdr[32];
    shot_frame f;
    size_t cut, bad;

    mk_header_32(hdr, 4096, 320, 240, 16);
    bad = 15;
    for (cut = 0; cut < 15 && bad == 15; cut++) {
        if (shot_parse_header(hdr, cut, &f) != TIU_E_FORMAT) bad = cut;
    }
    CHECK(bad == 15, "every cut of a fifteen byte header is refused");
    if (bad != 15) printf("  first accepted cut: %zu bytes\n", bad);

    mk_header_16(hdr, 4000, 320, 240, 16);
    bad = 13;
    for (cut = 0; cut < 13 && bad == 13; cut++) {
        if (shot_parse_header(hdr, cut, &f) != TIU_E_FORMAT) bad = cut;
    }
    CHECK(bad == 13, "every cut of a thirteen byte header is refused");
    if (bad != 13) printf("  first accepted cut: %zu bytes\n", bad);
}

/* The reply carries back the capture code the request used. Anything else is a
   refusal or an answer to another service, never geometry. */
static void test_header_tag(void) {
    static const uint8_t bad_tags[] = { 0x00, 0x02, 0xFF };
    uint8_t hdr[32];
    shot_frame f;
    size_t i;

    for (i = 0; i < sizeof bad_tags; i++) {
        mk_header_16(hdr, 4000, 320, 240, 16);
        hdr[0] = bad_tags[i];
        CHECK(shot_parse_header(hdr, 16, &f) == TIU_E_FORMAT,
              "a reply without the 0x01 capture code is refused");
    }
    mk_header_16(hdr, 4000, 320, 240, 16);
    CHECK(shot_parse_header(hdr, 16, &f) == TIU_OK, "the 0x01 capture code parses");
    CHECK(f.width == 320 && f.height == 240, "the capture code still parses");
}

/* Three by two pixels: red, green, blue on the first line, white, a dim green
   and black on the second. */
static void test_png(void) {
    static const uint8_t pixels[12] = {
        0x00, 0xF8, 0xE0, 0x07, 0x1F, 0x00,
        0xFF, 0xFF, 0x00, 0x04, 0x00, 0x00
    };
    static const uint8_t want_rows[20] = {
        0x00, 0xFF, 0x00, 0x00, 0x00, 0xFF, 0x00, 0x00, 0x00, 0xFF,
        0x00, 0xFF, 0xFF, 0xFF, 0x00, 0x82, 0x00, 0x00, 0x00, 0x00
    };
    static const uint8_t sig[8] = { 0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A };
    tiu_buf png;
    const uint8_t *idat = NULL;
    size_t idat_len = 0, off;
    int seen_ihdr = 0, seen_idat = 0, seen_iend = 0;
    int rc;

    tiu_buf_init(&png);
    rc = shot_png_write(&png, pixels, 3, 2);
    CHECK(rc == TIU_OK, "the PNG writer takes a small image");
    CHECK(png.len > 8 + 25 + 12, "the file holds a header, an image and an end");
    CHECK_BYTES(png.data, sig, sizeof sig, "the file starts with the PNG signature");

    CHECK(tiu_rd32be(png.data + 8) == 13, "the IHDR chunk is thirteen bytes");
    CHECK(memcmp(png.data + 12, "IHDR", 4) == 0, "the first chunk is IHDR");
    CHECK(tiu_rd32be(png.data + 16) == 3, "IHDR carries the width");
    CHECK(tiu_rd32be(png.data + 20) == 2, "IHDR carries the height");
    CHECK(png.data[24] == 8, "IHDR says eight bits per channel");
    CHECK(png.data[25] == 2, "IHDR says truecolour");
    CHECK(png.data[26] == 0 && png.data[27] == 0 && png.data[28] == 0,
          "IHDR says deflate, filter zero, no interlace");

    off = 8;
    while (off + 12 <= png.len) {
        uint32_t len = tiu_rd32be(png.data + off);
        const uint8_t *type = png.data + off + 4;
        uint32_t want;

        if (len > png.len - off - 12) {
            CHECK(0, "a chunk body fits in the file");
            break;
        }
        want = (uint32_t)crc32(0L, Z_NULL, 0);
        want = (uint32_t)crc32(want, (const Bytef *)type, 4);
        if (len) want = (uint32_t)crc32(want, (const Bytef *)(png.data + off + 8), (uInt)len);
        CHECK(tiu_rd32be(png.data + off + 8 + len) == want, "every chunk carries its own CRC");

        if (!memcmp(type, "IHDR", 4)) {
            seen_ihdr++;
        } else if (!memcmp(type, "IDAT", 4)) {
            seen_idat++;
            idat = png.data + off + 8;
            idat_len = len;
        } else if (!memcmp(type, "IEND", 4)) {
            seen_iend++;
            CHECK(len == 0, "IEND carries no data");
        } else {
            CHECK(0, "the file carries no chunk this client did not write");
        }
        off += 12 + len;
    }
    CHECK(off == png.len, "the chunks add up to the whole file");
    CHECK(seen_ihdr == 1 && seen_idat == 1 && seen_iend == 1, "one IHDR, one IDAT, one IEND");

    if (idat != NULL && idat_len != 0) {
        uint8_t rows[20];
        uLongf out = sizeof rows;

        rc = uncompress(rows, &out, idat, (uLong)idat_len);
        CHECK(rc == Z_OK, "the IDAT is a zlib stream");
        CHECK(out == sizeof want_rows, "it inflates to one filtered scanline per line");
        CHECK_BYTES(rows, want_rows, sizeof want_rows, "the scanlines carry eight-bit RGB");
    }
}

int main(void) {
    test_literal_run();
    test_repeat_run();
    test_overflow();
    test_truncated();
    test_trailing_bytes();
    test_full_image();
    test_header();
    test_header_truncation();
    test_header_tag();
    test_png();

    if (g_fails) {
        printf("test_shot: %d of %d checks failed\n", g_fails, g_checks);
        return 1;
    }
    printf("test_shot: %d checks\n", g_checks);
    return 0;
}
