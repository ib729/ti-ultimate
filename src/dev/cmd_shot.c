/* Remote screen capture: service 0x4024 of the classic TI-Nspire link.
 *
 * The request is one 0x00 byte.  The reply carries a header, then the screen
 * arrives as run-length encoded bytes over as many further replies as it takes;
 * each of those is one link packet and its first payload byte is the 0x02 code,
 * not image data.  The references disagree on the header's shape, so both
 * readings are accepted, and only one that describes a screen that can exist is
 * used:
 *
 *   15 bytes, a 32-bit length (what both clients in this tree implement):
 *     [0]       0x01, the capture code
 *     [1..4]    big-endian: how many encoded bytes follow
 *     [5..6]    y offset, always zero
 *     [7..8]    x offset, always zero
 *     [9..10]   big-endian width in pixels
 *     [11..12]  big-endian height in pixels
 *     [13]      bits per pixel, 16
 *     [14]      sample model, zero
 *
 *   13 bytes, a 16-bit length (older notes): width, height and depth sit two
 *   bytes earlier, at [7..8], [9..10] and [11].
 *
 * The stream is run-length encoded over four-byte units, one unit being two
 * 16-bit pixels:
 *   a negative count copies (-count + 1) units from the stream literally;
 *   a count of zero or more repeats the next unit (count + 1) times.
 * A stream that ends short, a run that does not fit the frame, or bytes left
 * over once the frame is full, is a corrupt image and is refused: there is no
 * partial picture.
 *
 * Pixels are RGB565, little-endian per pixel, so a saturated red (0xF800) on the
 * wire is 00 F8.  The output is an 8-bit truecolour PNG, one IDAT, filter 0 on
 * every scanline.
 */
#include "cli.h"
#include "common/alloc.h"
#include "common/buf.h"
#include "common/endian.h"
#include "common/err.h"
#include "common/json.h"
#include "common/path.h"
#include "common/str.h"
#include "dev/session.h"
#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#include <zlib.h>

#define TIU_SHOT_SID      0x4024
#define TIU_SHOT_BPP      16        /* the only pixel depth this client reads */
#define TIU_SHOT_BYTES    2         /* bytes per pixel at 16 bpp */
#define TIU_SHOT_UNIT     (TIU_SHOT_BYTES * 2)  /* one run covers two pixels */
#define TIU_SHOT_SIDE_MAX 4096      /* a screen wider or taller than this is not a screen */
#define TIU_SHOT_RAW_MAX  ((size_t)8 * 1024 * 1024)  /* fifty 320x240 frames over */

/* Decoding and PNG writing hold no session state, so the test suite compiles
   this file with TIU_TESTING to reach them; it then exports them and leaves the
   command out, so the library build's tiu_cmd_dev_shot is the only one. */
#ifdef TIU_TESTING
#define TIU_SHOT_FN
#else
#define TIU_SHOT_FN static
#endif

typedef struct {
    size_t   encoded;   /* bytes the device will send */
    size_t   raw;       /* bytes the decoded frame needs */
    uint16_t width, height;
} shot_frame;

/* One reading of the header: where the encoded length, the size and the depth
   sit, and how long the header is. */
typedef struct {
    const char *name;
    size_t bytes;
    size_t len_at, len_width;
    size_t width_at, height_at, bpp_at;
} shot_layout;

static const shot_layout shot_layouts[] = {
    { "a 32-bit length", 15, 1, 4, 9, 11, 13 },
    { "a 16-bit length", 13, 1, 2, 7, 9, 11 }
};

/* Reads one layout out of the header reply.  On failure it writes the reason
   into why[] and sets nothing else, so the caller can report every reading it
   tried. */
static int shot_header_read(const uint8_t *p, size_t n, const shot_layout *l,
                            shot_frame *f, char *why, size_t why_cap) {
    size_t raw, limit, encoded;
    unsigned w, h;
    int bpp;

    if (n < l->bytes) {
        snprintf(why, why_cap, "the reply holds %zu bytes and that reading needs %zu",
                 n, l->bytes);
        return TIU_E_FORMAT;
    }
    encoded = l->len_width == 4 ? tiu_rd32be(p + l->len_at)
                                : tiu_rd16be(p + l->len_at);
    w = tiu_rd16be(p + l->width_at);
    h = tiu_rd16be(p + l->height_at);
    bpp = p[l->bpp_at];
    if (w == 0 || h == 0) {
        snprintf(why, why_cap, "the screen is %ux%u pixels", w, h);
        return TIU_E_FORMAT;
    }
    if (w > TIU_SHOT_SIDE_MAX || h > TIU_SHOT_SIDE_MAX) {
        snprintf(why, why_cap, "%ux%u pixels is over %d a side", w, h, TIU_SHOT_SIDE_MAX);
        return TIU_E_FORMAT;
    }
    if (bpp != TIU_SHOT_BPP) {
        snprintf(why, why_cap, "%d bits per pixel", bpp);
        return TIU_E_FORMAT;
    }
    raw = (size_t)w * h * TIU_SHOT_BYTES;
    if (raw > TIU_SHOT_RAW_MAX) {
        snprintf(why, why_cap, "%ux%u pixels is %zu bytes of frame", w, h, raw);
        return TIU_E_FORMAT;
    }
    /* Every run header is one byte and every run carries at least one unit, so
       a stream is at most a quarter longer than the frame it describes.  A
       length past that is not an image. */
    limit = raw + raw / TIU_SHOT_UNIT + 8;
    if (encoded == 0) {
        snprintf(why, why_cap, "no encoded bytes for a %zu byte frame", raw);
        return TIU_E_FORMAT;
    }
    if (encoded > limit) {
        snprintf(why, why_cap, "%zu encoded bytes for a %zu byte frame, at most %zu",
                 encoded, raw, limit);
        return TIU_E_FORMAT;
    }
    f->encoded = encoded;
    f->raw = raw;
    f->width = (uint16_t)w;
    f->height = (uint16_t)h;
    return TIU_OK;
}

TIU_SHOT_FN int shot_parse_header(const uint8_t *p, size_t n, shot_frame *f) {
    char first[TIU_ERRMSG], second[TIU_ERRMSG];

    if (p == NULL || f == NULL) {
        tiu_error_set(TIU_E_USAGE, "screen header: nothing to read");
        return TIU_E_USAGE;
    }
    /* Both readings start with the capture code the request carried. Anything
       else is a refusal or an answer to some other service, and reading it as
       geometry would invent a screen. */
    if (n == 0 || p[0] != 0x01) {
        tiu_error_set(TIU_E_FORMAT, "screen header: 0x%02X is not the 0x01 capture code",
                      n != 0 ? p[0] : 0);
        return TIU_E_FORMAT;
    }
    memset(f, 0, sizeof *f);
    first[0] = '\0';
    second[0] = '\0';
    if (shot_header_read(p, n, &shot_layouts[0], f, first, sizeof first) == TIU_OK)
        return TIU_OK;
    if (shot_header_read(p, n, &shot_layouts[1], f, second, sizeof second) == TIU_OK)
        return TIU_OK;
    tiu_error_set(TIU_E_FORMAT, "screen header: as %s, %s; as %s, %s",
                  shot_layouts[0].name, first, shot_layouts[1].name, second);
    return TIU_E_FORMAT;
}

/* Expands the stream into a frame of out_cap bytes.  Every run is bounds-checked
   before a byte is copied, so an overlong stream is refused, never clipped. */
TIU_SHOT_FN int shot_rle_decode(const uint8_t *in, size_t in_len, uint8_t *out,
                              size_t out_cap, size_t *written) {
    size_t at = 0, used = 0;

    if (written) *written = 0;
    if (in == NULL || out == NULL) {
        tiu_error_set(TIU_E_USAGE, "screen stream: nothing to decode");
        return TIU_E_USAGE;
    }
    while (used < in_len && at < out_cap) {
        uint8_t field = in[used++];
        int count = (field & 0x80) ? (int)field - 256 : (int)field;  /* signed byte */
        if (count < 0) {
            size_t n = (size_t)(-count + 1) * TIU_SHOT_UNIT;
            if (n > in_len - used) {
                tiu_error_set(TIU_E_FORMAT,
                              "screen stream: a literal run of %zu bytes has %zu left",
                              n, in_len - used);
                return TIU_E_FORMAT;
            }
            if (n > out_cap - at) {
                tiu_error_set(TIU_E_FORMAT,
                              "screen stream: a literal run of %zu bytes overflows the %zu "
                              "left in the frame", n, out_cap - at);
                return TIU_E_FORMAT;
            }
            memcpy(out + at, in + used, n);
            at += n;
            used += n;
        } else {
            size_t repeat = (size_t)count + 1;
            size_t n = repeat * TIU_SHOT_UNIT;
            size_t i;
            if (in_len - used < TIU_SHOT_UNIT) {
                tiu_error_set(TIU_E_FORMAT,
                              "screen stream: a repeat run of %zu units has %zu of the %d bytes "
                              "to repeat", repeat, in_len - used, TIU_SHOT_UNIT);
                return TIU_E_FORMAT;
            }
            if (n > out_cap - at) {
                tiu_error_set(TIU_E_FORMAT,
                              "screen stream: a repeat run of %zu units overflows the %zu "
                              "left in the frame", repeat, out_cap - at);
                return TIU_E_FORMAT;
            }
            for (i = 0; i < repeat; i++) {
                memcpy(out + at, in + used, TIU_SHOT_UNIT);
                at += TIU_SHOT_UNIT;
            }
            used += TIU_SHOT_UNIT;
        }
    }
    if (at != out_cap) {
        tiu_error_set(TIU_E_FORMAT, "screen stream: ends at %zu of %zu pixel bytes", at, out_cap);
        return TIU_E_FORMAT;
    }
    /* The frame is full, so anything still here is a record the device should
       not have sent: a stream with a tail is not the image it announced. */
    if (used < in_len) {
        tiu_error_set(TIU_E_FORMAT, "screen stream: %zu trailing bytes after full frame",
                      in_len - used);
        return TIU_E_FORMAT;
    }
    if (written) *written = at;
    return TIU_OK;
}

/* RGB565 to eight bits per channel, high bits repeated into the low ones so a
   saturated channel reaches 255 and a white screen stays white. */
static uint8_t shot_expand5(uint16_t v) { return (uint8_t)((v << 3) | (v >> 2)); }
static uint8_t shot_expand6(uint16_t v) { return (uint8_t)((v << 2) | (v >> 4)); }

static const uint8_t shot_png_sig[8] = { 0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A };

/* One chunk: length, four-byte type, data, then the CRC-32 of type and data.
   The length counts the data only. */
static int shot_png_chunk(tiu_buf *b, const char *type, const void *data, size_t n) {
    uint8_t head[8];
    uint32_t crc;
    int rc;

    if (n > 0x7FFFFFFFu) {
        tiu_error_set(TIU_E_IO, "png: a %zu byte chunk is longer than a chunk can be", n);
        return TIU_E_IO;
    }
    crc = (uint32_t)crc32(0L, Z_NULL, 0);
    crc = (uint32_t)crc32(crc, (const Bytef *)type, 4);
    if (n) crc = (uint32_t)crc32(crc, (const Bytef *)data, (uInt)n);
    tiu_wr32be(head, (uint32_t)n);
    memcpy(head + 4, type, 4);
    rc = tiu_buf_append(b, head, 8);
    if (!rc && n) rc = tiu_buf_append(b, data, n);
    if (rc) return rc;
    tiu_wr32be(head, crc);
    return tiu_buf_append(b, head, 4);
}

/* Builds the whole PNG: signature, IHDR, one IDAT, IEND.  `pixels` holds
   width * height little-endian RGB565 words. */
TIU_SHOT_FN int shot_png_write(tiu_buf *png, const uint8_t *pixels,
                             uint16_t width, uint16_t height) {
    uint8_t *rows = NULL, *z = NULL;
    uint8_t ihdr[13];
    uLong zcap, zlen;
    size_t stride, total, x, y, w, h;
    int rc;

    if (png == NULL || pixels == NULL || width == 0 || height == 0) {
        tiu_error_set(TIU_E_USAGE, "png: an image needs pixels and a size");
        return TIU_E_USAGE;
    }
    w = width;
    h = height;
    stride = w * 3 + 1;
    total = stride * h;
    zcap = compressBound((uLong)total);
    rows = tiu_alloc(total);
    z = tiu_alloc((size_t)zcap);
    if (rows == NULL || z == NULL) {
        tiu_free(z);
        tiu_free(rows);
        return TIU_E_IO;
    }
    for (y = 0; y < h; y++) {
        uint8_t *row = rows + y * stride;
        row[0] = 0;                     /* filter: none */
        for (x = 0; x < w; x++) {
            uint16_t v = tiu_rd16le(pixels + (y * w + x) * TIU_SHOT_BYTES);
            row[1 + x * 3 + 0] = shot_expand5((uint16_t)((v >> 11) & 0x1F));
            row[1 + x * 3 + 1] = shot_expand6((uint16_t)((v >> 5) & 0x3F));
            row[1 + x * 3 + 2] = shot_expand5((uint16_t)(v & 0x1F));
        }
    }
    zlen = zcap;
    if (compress2(z, &zlen, rows, (uLong)total, Z_DEFAULT_COMPRESSION) != Z_OK) {
        tiu_error_set(TIU_E_IO, "png: cannot compress a %zu byte frame", total);
        rc = TIU_E_IO;
        goto out;
    }

    tiu_wr32be(ihdr, width);
    tiu_wr32be(ihdr + 4, height);
    ihdr[8] = 8;    /* bits per channel */
    ihdr[9] = 2;    /* colour type: truecolour, no alpha */
    ihdr[10] = 0;   /* compression: deflate */
    ihdr[11] = 0;   /* filter method */
    ihdr[12] = 0;   /* interlace: none */

    rc = tiu_buf_append(png, shot_png_sig, sizeof shot_png_sig);
    if (!rc) rc = shot_png_chunk(png, "IHDR", ihdr, sizeof ihdr);
    if (!rc) rc = shot_png_chunk(png, "IDAT", z, (size_t)zlen);
    if (!rc) rc = shot_png_chunk(png, "IEND", NULL, 0);
out:
    tiu_free(z);
    tiu_free(rows);
    return rc;
}

#ifndef TIU_TESTING

static int bad(const char *fmt, ...) {
    va_list ap;
    fputs("ti: ", stderr);
    va_start(ap, fmt);
    vfprintf(stderr, fmt, ap);
    va_end(ap);
    fputs("\nusage: ti dev shot [-o FILE] [-f]\n", stderr);
    return TIU_E_USAGE;
}

static int dev_open(tiu_session **out) {
    char detail[TIU_ERRMSG];
    int rc = tiu_session_open(out);
    if (rc == TIU_OK) return TIU_OK;
    snprintf(detail, sizeof detail, "%s", tiu_err.msg[0] ? tiu_err.msg : "no device");
    tiu_error_set(TIU_E_DEVICE, "no calculator on the usb transport: %s", detail);
    return TIU_E_DEVICE;
}

static bool read_yes(void) {
    char line[16];
    if (!fgets(line, sizeof line, stdin)) return false;
    return line[0] == 'y' || line[0] == 'Y';
}

/* Keeps the session layer's own words when it has any. */
static int call_fail(int rc, const char *what) {
    char detail[TIU_ERRMSG];
    snprintf(detail, sizeof detail, "%s", tiu_err.msg[0] ? tiu_err.msg : "no reply");
    tiu_error_set(rc, "%s: %s", what, detail);
    return rc;
}

/* One capture: the request, the header reply, then the encoded bytes. */
static int shot_capture(tiu_session *s, shot_frame *f, tiu_buf *enc) {
    uint8_t ask = 0x00;
    tiu_buf rep;
    unsigned stalls = 0;
    int rc;

    tiu_buf_init(&rep);
    tiu_buf_init(enc);
    rc = tiu_session_call(s, TIU_SHOT_SID, &ask, 1, &rep);
    if (rc) {
        rc = call_fail(rc, "cannot read the screen");
        goto out;
    }
    /* An empty reply is a refusal with nothing in it; the capture code itself
       is checked by shot_parse_header, which owns header interpretation. */
    if (rep.len < 1) {
        tiu_error_set(TIU_E_FORMAT, "screen: empty reply to a capture request");
        rc = TIU_E_FORMAT;
        goto out;
    }
    rc = shot_parse_header(rep.data, rep.len, f);
    if (rc) goto out;
    rc = tiu_buf_reserve(enc, f->encoded);
    if (rc) goto out;

    while (enc->len < f->encoded) {
        size_t left = f->encoded - enc->len;
        size_t take;
        tiu_buf_reset(&rep);
        rc = tiu_session_call(s, TIU_SHOT_SID, NULL, 0, &rep);
        if (rc) {
            rc = call_fail(rc, "cannot read the screen");
            goto out;
        }
        if (rep.len < 1) {
            tiu_error_set(TIU_E_FORMAT, "screen: empty reply with %zu bytes still to come", left);
            rc = TIU_E_FORMAT;
            goto out;
        }
        /* A continuation packet is one 0x02 contents code and then image
           bytes; another record arriving mid-stream means the reply sequence
           is not the one the header announced. */
        if (enc->len > 0 && rep.data[0] != 0x02) {
            tiu_error_set(TIU_E_FORMAT,
                          "screen: continuation packet starts with 0x%02X, not the 0x02 "
                          "contents code", rep.data[0]);
            rc = TIU_E_FORMAT;
            goto out;
        }
        take = rep.len - 1;
        /* A device that puts nothing behind the skip byte makes no progress;
           two of those in a row is a broken peer, not a hiccup. */
        if (take == 0) {
            if (++stalls > 2) {
                tiu_error_set(TIU_E_FORMAT, "screen: the device keeps sending empty replies "
                                            "with %zu bytes still to come", left);
                rc = TIU_E_FORMAT;
                goto out;
            }
            continue;
        }
        stalls = 0;
        if (take > left) {
            tiu_error_set(TIU_E_FORMAT,
                          "screen: the device sent more than the %zu bytes it announced",
                          f->encoded);
            rc = TIU_E_FORMAT;
            goto out;
        }
        rc = tiu_buf_append(enc, rep.data + 1, take);
        if (rc) goto out;
    }
out:
    tiu_buf_free(&rep);
    if (rc) tiu_buf_free(enc);
    return rc;
}

int tiu_cmd_dev_shot(int argc, char **argv) {
    const char *out_path = "shot.png";
    bool have_output = false, force = false, exists = false;
    tiu_session *s = NULL;
    shot_frame f;
    tiu_buf enc, png;
    uint8_t *raw = NULL;
    struct stat st;
    char size[32];
    char detail[TIU_ERRMSG];
    int rc, i, only_pos = 0;

    memset(&f, 0, sizeof f);
    detail[0] = '\0';
    tiu_buf_init(&enc);
    tiu_buf_init(&png);

    for (i = 0; i < argc; i++) {
        const char *t = argv[i];
        if (!only_pos && !strcmp(t, "--")) { only_pos = 1; continue; }
        if (!only_pos && !strcmp(t, "--force")) { force = true; continue; }
        if (!only_pos && (!strcmp(t, "-o") || !strcmp(t, "--output"))) {
            if (i + 1 >= argc) return bad("%s needs a file name", t);
            if (have_output) return bad("output file given twice");
            out_path = argv[++i];
            have_output = true;
            continue;
        }
        if (!only_pos && !strncmp(t, "--output=", 9)) {
            if (have_output) return bad("output file given twice");
            out_path = t + 9;
            have_output = true;
            continue;
        }
        if (!only_pos && t[0] == '-' && t[1] == '-') return bad("unknown option: %s", t);
        if (!only_pos && t[0] == '-' && t[1]) {
            const char *p;
            for (p = t + 1; *p; p++) {
                if (*p == 'f') { force = true; continue; }
                if (*p != 'o') return bad("unknown option: -%c", *p);
                if (have_output) return bad("output file given twice");
                if (p[1]) { out_path = p + 1; have_output = true; break; }
                if (i + 1 >= argc) return bad("-o needs a file name");
                out_path = argv[++i];
                have_output = true;
                break;
            }
            continue;
        }
        return bad("unexpected argument: %s", t);
    }
    if (!out_path[0]) return bad("empty output path");
    if (tiu_g.json && !strcmp(out_path, "-")) return bad("--json needs -o FILE");

    if (strcmp(out_path, "-") != 0 && stat(out_path, &st) == 0) {
        exists = true;
        if (!force && !tiu_g.dry_run) {
            if (!isatty(STDIN_FILENO)) {
                return bad("%s exists: pass -f to overwrite it", out_path);
            }
            fprintf(stderr, "ti: %s exists: overwrite? [y/N] ", out_path);
            fflush(stderr);
            if (!read_yes()) {
                fprintf(stderr, "ti: left %s alone\n", out_path);
                return TIU_OK;
            }
        }
    }
    if (exists) {
        fprintf(stderr, "ti: %s %s\n", tiu_g.dry_run ? "would destroy" : "replacing", out_path);
    }

    /* A dry run has nothing to prove about the link, so nothing is opened, no
       screen is asked for and no frame is decoded: it says what it would do. */
    if (tiu_g.dry_run) {
        fprintf(stderr, "ti: would capture the screen into %s\n",
                strcmp(out_path, "-") ? out_path : "stdout");
        if (tiu_g.json) {
            tiu_json j;
            tiu_json_init(&j);
            tiu_json_obj_open(&j);
            tiu_json_key(&j, "output");
            tiu_json_str(&j, out_path);
            tiu_json_key(&j, "dry_run");
            tiu_json_bool(&j, true);
            tiu_json_obj_close(&j);
            printf("%s\n", tiu_json_text(&j));
            tiu_json_free(&j);
        }
        return TIU_OK;
    }

    rc = dev_open(&s);
    if (rc != TIU_OK) goto out;

    tiu_progress("capturing the screen");
    rc = shot_capture(s, &f, &enc);
    /* A disconnect that fails clears the error, so take the capture's own words
       before the session goes away and can wipe them. */
    if (rc != TIU_OK) snprintf(detail, sizeof detail, "%s", tiu_err.msg);
    tiu_session_close(s);
    s = NULL;
    if (rc != TIU_OK) {
        if (detail[0]) tiu_error_set(rc, "%s", detail);
        goto out;
    }

    raw = tiu_alloc(f.raw);
    if (raw == NULL) { rc = TIU_E_IO; goto out; }
    rc = shot_rle_decode(enc.data, enc.len, raw, f.raw, NULL);
    if (rc != TIU_OK) goto out;
    rc = shot_png_write(&png, raw, f.width, f.height);
    if (rc != TIU_OK) goto out;

    tiu_fmt_size(size, sizeof size, png.len);
    rc = tiu_write_atomic(out_path, png.data, png.len);
    if (rc != TIU_OK) goto out;
    tiu_progress("shot %ux%u -> %s (%s)", (unsigned)f.width, (unsigned)f.height,
                 strcmp(out_path, "-") ? out_path : "stdout", size);

    if (tiu_g.json) {
        tiu_json j;
        tiu_json_init(&j);
        tiu_json_obj_open(&j);
        tiu_json_key(&j, "output");
        tiu_json_str(&j, out_path);
        tiu_json_key(&j, "width");
        tiu_json_uint(&j, f.width);
        tiu_json_key(&j, "height");
        tiu_json_uint(&j, f.height);
        tiu_json_key(&j, "encoded_bytes");
        tiu_json_uint(&j, enc.len);
        tiu_json_key(&j, "bytes");
        tiu_json_uint(&j, png.len);
        tiu_json_key(&j, "dry_run");
        tiu_json_bool(&j, tiu_g.dry_run);
        tiu_json_obj_close(&j);
        printf("%s\n", tiu_json_text(&j));
        tiu_json_free(&j);
    }

out:
    if (s) tiu_session_close(s);
    tiu_free(raw);
    tiu_buf_free(&enc);
    tiu_buf_free(&png);
    return rc;
}

#endif /* TIU_TESTING */
