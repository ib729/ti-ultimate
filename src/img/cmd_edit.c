/* ti img add / ti img rm -- the two container-mutating image verbs.
 *
 * add reads a PNG (noninterlaced, 8-bit: grey, RGB, palette, grey+alpha or
 * RGBA), encodes it into the TI BMP layout the archive stores -- the 14+40
 * byte headers, RGB565 plane and 8-bit alpha plane of src/img/img.h -- and
 * appends it as member N.bmp. rm rewrites the archive without one member and
 * refuses to take the last image out. Both copy every untouched member
 * through as stored bytes: order, method, DOS timestamps, CRC-32, declared
 * sizes and the container version, and publish with the temp-and-rename
 * write, so a failed run never leaves a half-written container.
 */
#include "cli.h"
#include "common/alloc.h"
#include "common/buf.h"
#include "common/endian.h"
#include "common/err.h"
#include "common/path.h"
#include "common/str.h"
#include "common/zio.h"
#include "img/img.h"
#include "img/imgw.h"
#include "tns/zip.h"
#include "tns/zipw.h"
#include <stdbool.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <zlib.h>

#define TIU_IMGW_MAX_PAYLOAD ((size_t)512 * 1024 * 1024)
#define TIU_TNS_VERSION_DEFAULT 0x0900u

static void usage_add(void) {
    fprintf(stderr, "usage: ti img add FILE --name N PNG\n");
}

static void usage_rm(void) {
    fprintf(stderr, "usage: ti img rm FILE --name N\n");
}

static void copy_name(char *dst, size_t cap, const char *src) {
    size_t n = strlen(src);
    if (n >= cap) n = cap - 1;
    memcpy(dst, src, n);
    dst[n] = '\0';
}

static bool ends_with_ci(const char *s, const char *suffix) {
    size_t n = strlen(s), m = strlen(suffix);
    return n >= m && tiu_stricmp(s + n - m, suffix) == 0;
}

/* An image resource is a member with the .bmp suffix, same rule as the
   container walk behind img list and img extract. */
static bool is_image_member(const char *name) {
    return ends_with_ci(name, ".bmp");
}

/* The archive member behind image name N: N itself when it already carries
   the .bmp suffix (case-insensitive), N.bmp otherwise. */
static int member_name(const char *name, char *out, size_t cap) {
    size_t n = strlen(name), i;

    if (n == 0) {
        tiu_error_set(TIU_E_USAGE, "an empty --name names no image");
        return TIU_E_USAGE;
    }
    for (i = 0; i < n; i++) {
        unsigned char ch = (unsigned char)name[i];
        if (ch == '/' || ch == '\\' || ch < 0x20 || ch == 0x7F) {
            tiu_error_set(TIU_E_USAGE, "image name \"%s\" holds a path separator or "
                          "control character", name);
            return TIU_E_USAGE;
        }
    }
    if (n + 1 > cap) {
        tiu_error_set(TIU_E_USAGE, "image name \"%s\" is too long for an archive member",
                      name);
        return TIU_E_USAGE;
    }
    if (is_image_member(name)) {
        memcpy(out, name, n + 1);
    } else {
        if (n + 4 + 1 > cap) {
            tiu_error_set(TIU_E_USAGE, "image name \"%s\" is too long for an archive member",
                          name);
            return TIU_E_USAGE;
        }
        memcpy(out, name, n);
        memcpy(out + n, ".bmp", 5);
    }
    return TIU_OK;
}

typedef struct {
    const char *file;   /* the container */
    const char *name;   /* --name value */
    const char *png;    /* add: the source image, "-" is stdin */
    bool        force;  /* rm: -f/--force */
} imgw_args;

/* Options may sit anywhere before --; after it everything is positional.
   --name takes the value separately or as --name=VALUE; -n stays the global
   dry run and is never the name short form. */
static int parse_args(int argc, char **argv, bool want_png, imgw_args *a) {
    bool opts = true;
    int i, npos = 0;

    memset(a, 0, sizeof *a);
    for (i = 0; i < argc; i++) {
        const char *arg = argv[i];
        if (opts && !strcmp(arg, "--")) {
            opts = false;
            continue;
        }
        if (opts && arg[0] == '-' && arg[1] != '\0') {
            if (!strcmp(arg, "-f") || !strcmp(arg, "--force")) {
                a->force = true;
                continue;
            }
            if (!strcmp(arg, "--name") || !strncmp(arg, "--name=", 7)) {
                const char *v = arg[6] == '=' ? arg + 7 : NULL;
                if (!v) {
                    if (++i >= argc) {
                        tiu_error_set(TIU_E_USAGE, "--name needs a value");
                        return TIU_E_USAGE;
                    }
                    v = argv[i];
                }
                if (a->name) {
                    tiu_error_set(TIU_E_USAGE, "--name given twice");
                    return TIU_E_USAGE;
                }
                a->name = v;
                continue;
            }
            tiu_error_set(TIU_E_USAGE, "unknown option %s", arg);
            return TIU_E_USAGE;
        }
        if (npos == 0) a->file = arg;
        else if (npos == 1 && want_png) a->png = arg;
        else {
            tiu_error_set(TIU_E_USAGE, "unexpected argument %s", arg);
            return TIU_E_USAGE;
        }
        npos++;
    }
    if (!a->file || !a->name || (want_png && !a->png)) {
        if (want_png) usage_add();
        else usage_rm();
        return TIU_E_USAGE;
    }
    return TIU_OK;
}

/* The document shape both verbs rewrite: *TIMLP first header, Document.xml at
   index 0, a directory that fits a uint16. */

/* Copy one member through untouched, as stored bytes. */
static int load_one(const tiu_zip *z, const tiu_zip_entry *e, tiu_zip_item *it, tiu_buf *b) {
    int rc;
    if ((size_t)e->csize > TIU_IMGW_MAX_PAYLOAD) {
        tiu_error_set(TIU_E_FORMAT, "entry \"%s\" declares %lu bytes, refusing", e->name,
                      (unsigned long)e->csize);
        return TIU_E_FORMAT;
    }
    rc = tiu_zip_raw(z, e, b);
    if (rc != TIU_OK) return rc;
    copy_name(it->name, sizeof it->name, e->name);
    it->data = b->data;
    it->size = b->len;
    it->method = e->method;
    it->dos_time = e->dos_time;
    it->dos_date = e->dos_date;
    it->crc32 = e->crc32;
    it->usize = e->usize;
    return TIU_OK;
}

/* ---- PNG input ----
 *
 * Chunk walk, CRC-32 on every chunk, then one zlib-wrapped inflate over the
 * concatenated IDATs. 16-bit depths, sub-byte depths and Adam7 interlace have
 * no honest place in a 5-6-5+alpha conversion and are refused with a
 * diagnosis instead of guessed at.
 */

#define PNG_SIG_LEN 8u

typedef struct {
    uint32_t width;      /* pixels, from IHDR */
    uint32_t height;
    uint8_t  color;      /* colour type 0, 2, 3, 4 or 6 */
    uint8_t  chan;       /* sample bytes per pixel: 1, 3, 1, 2, 4 */
    uint8_t  pal[768];   /* PLTE triples */
    uint32_t pal_n;
    uint8_t  talpha[256];/* tRNS alpha per palette entry */
    uint32_t talpha_n;
    uint16_t key_gray;   /* tRNS colour key, types 0 and 2 */
    uint16_t key_rgb[3];
    bool     keyed;
    tiu_buf  idat;       /* concatenated IDAT payloads */
    bool     ihdr;
    bool     idat_done;  /* a non-IDAT chunk followed the image data */
    bool     iend;
} png_src;

static uint8_t paeth(int a, int b, int c) {
    int p = a + b - c;
    int pa = p > a ? p - a : a - p;
    int pb = p > b ? p - b : b - p;
    int pc = p > c ? p - c : c - p;
    if (pa <= pb && pa <= pc) return (uint8_t)a;
    if (pb <= pc) return (uint8_t)b;
    return (uint8_t)c;
}

static int png_dim_sane(const png_src *c) {
    if (c->width == 0 || c->height == 0) {
        tiu_error_set(TIU_E_FORMAT, "png: %lux%lu dimensions, images need a positive size",
                      (unsigned long)c->width, (unsigned long)c->height);
        return TIU_E_FORMAT;
    }
    if ((uint64_t)c->width * c->height > TIU_IMG_MAX_PIXELS) {
        tiu_error_set(TIU_E_FORMAT, "png: %lux%lu pixels, the cap is %u",
                      (unsigned long)c->width, (unsigned long)c->height,
                      (unsigned)TIU_IMG_MAX_PIXELS);
        return TIU_E_FORMAT;
    }
    return TIU_OK;
}

static int png_parse_ihdr(const uint8_t *body, uint32_t clen, png_src *c) {
    uint8_t depth, comp, filt, inter;

    if (c->ihdr) {
        tiu_error_set(TIU_E_FORMAT, "png: duplicate IHDR");
        return TIU_E_FORMAT;
    }
    if (clen != 13) {
        tiu_error_set(TIU_E_FORMAT, "png: IHDR is %lu bytes, PNG fixes it at 13",
                      (unsigned long)clen);
        return TIU_E_FORMAT;
    }
    c->width  = tiu_rd32be(body);
    c->height = tiu_rd32be(body + 4);
    depth     = body[8];
    c->color  = body[9];
    comp      = body[10];
    filt      = body[11];
    inter     = body[12];
    if (depth != 8) {
        tiu_error_set(TIU_E_FORMAT, "png: bit depth %u, only 8-bit is supported",
                      (unsigned)depth);
        return TIU_E_FORMAT;
    }
    switch (c->color) {
    case 0: c->chan = 1; break;
    case 2: c->chan = 3; break;
    case 3: c->chan = 1; break;
    case 4: c->chan = 2; break;
    case 6: c->chan = 4; break;
    default:
        tiu_error_set(TIU_E_FORMAT, "png: colour type %u is not grey, RGB, palette, "
                      "grey+alpha or RGBA", (unsigned)c->color);
        return TIU_E_FORMAT;
    }
    if (comp != 0) {
        tiu_error_set(TIU_E_FORMAT, "png: compression method %u, PNG fixes it at 0",
                      (unsigned)comp);
        return TIU_E_FORMAT;
    }
    if (filt != 0) {
        tiu_error_set(TIU_E_FORMAT, "png: filter method %u, PNG fixes it at 0", (unsigned)filt);
        return TIU_E_FORMAT;
    }
    if (inter != 0) {
        tiu_error_set(TIU_E_FORMAT, "png: interlaced (Adam7) PNG is not supported");
        return TIU_E_FORMAT;
    }
    c->ihdr = true;
    return png_dim_sane(c);
}

static int png_chunk_walk(const uint8_t *d, size_t len, png_src *c) {
    static const uint8_t SIG[PNG_SIG_LEN] = { 0x89, 'P', 'N', 'G', 0x0D, 0x0A, 0x1A, 0x0A };
    size_t off = PNG_SIG_LEN;
    int rc = TIU_OK;

    if (len < PNG_SIG_LEN || memcmp(d, SIG, PNG_SIG_LEN) != 0) {
        tiu_error_set(TIU_E_FORMAT, "png: no PNG signature");
        return TIU_E_FORMAT;
    }
    while (!c->iend) {
        uint32_t clen;
        const uint8_t *type, *body;

        if (len - off < 12) {
            tiu_error_set(TIU_E_FORMAT, "png: chunk at byte %zu is truncated", off);
            return TIU_E_FORMAT;
        }
        clen = tiu_rd32be(d + off);
        type = d + off + 4;
        if ((uint64_t)clen > (uint64_t)(len - off - 12)) {
            tiu_error_set(TIU_E_FORMAT, "png: chunk %.4s declares %lu bytes, %zu follow",
                          (const char *)type, (unsigned long)clen, len - off - 12);
            return TIU_E_FORMAT;
        }
        body = type + 4;
        if (tiu_crc32(type, (size_t)clen + 4) != tiu_rd32be(body + clen)) {
            tiu_error_set(TIU_E_FORMAT, "png: chunk %.4s fails its CRC-32", (const char *)type);
            return TIU_E_FORMAT;
        }
        if (!c->ihdr && memcmp(type, "IHDR", 4) != 0) {
            tiu_error_set(TIU_E_FORMAT, "png: first chunk is %.4s, IHDR must come first",
                          (const char *)type);
            return TIU_E_FORMAT;
        }
        if (memcmp(type, "IHDR", 4) == 0) {
            rc = png_parse_ihdr(body, clen, c);
        } else if (memcmp(type, "IEND", 4) == 0) {
            if (clen != 0) {
                tiu_error_set(TIU_E_FORMAT, "png: IEND carries %lu bytes, PNG fixes it at 0",
                              (unsigned long)clen);
                rc = TIU_E_FORMAT;
            } else if (c->idat.len == 0) {
                tiu_error_set(TIU_E_FORMAT, "png: IEND before any image data");
                rc = TIU_E_FORMAT;
            } else {
                c->iend = true;
            }
        } else if (memcmp(type, "IDAT", 4) == 0) {
            if (c->idat_done) {
                tiu_error_set(TIU_E_FORMAT, "png: IDAT chunks are not consecutive");
                rc = TIU_E_FORMAT;
            } else {
                rc = tiu_buf_append(&c->idat, body, clen);
            }
        } else if (memcmp(type, "PLTE", 4) == 0) {
            if (c->color == 0 || c->color == 4) {
                tiu_error_set(TIU_E_FORMAT, "png: PLTE with colour type %u is prohibited",
                              (unsigned)c->color);
                rc = TIU_E_FORMAT;
            } else if (c->idat.len) {
                tiu_error_set(TIU_E_FORMAT, "png: PLTE must precede the image data");
                rc = TIU_E_FORMAT;
            } else if (clen % 3 != 0 || clen > 768) {
                tiu_error_set(TIU_E_FORMAT, "png: PLTE holds %lu bytes, 3 per entry and at "
                              "most 256 entries", (unsigned long)clen);
                rc = TIU_E_FORMAT;
            } else {
                memcpy(c->pal, body, clen);
                c->pal_n = clen / 3;
            }
        } else if (memcmp(type, "tRNS", 4) == 0) {
            if (c->idat.len) {
                tiu_error_set(TIU_E_FORMAT, "png: tRNS must precede the image data");
                rc = TIU_E_FORMAT;
            } else if (c->color == 0) {
                if (clen != 2) {
                    tiu_error_set(TIU_E_FORMAT, "png: tRNS for grey is %lu bytes, 2 expected",
                                  (unsigned long)clen);
                    rc = TIU_E_FORMAT;
                } else {
                    c->key_gray = tiu_rd16be(body);
                    c->keyed = true;
                }
            } else if (c->color == 2) {
                if (clen != 6) {
                    tiu_error_set(TIU_E_FORMAT, "png: tRNS for RGB is %lu bytes, 6 expected",
                                  (unsigned long)clen);
                    rc = TIU_E_FORMAT;
                } else {
                    c->key_rgb[0] = tiu_rd16be(body);
                    c->key_rgb[1] = tiu_rd16be(body + 2);
                    c->key_rgb[2] = tiu_rd16be(body + 4);
                    c->keyed = true;
                }
            } else if (c->color == 3) {
                if (c->pal_n == 0) {
                    tiu_error_set(TIU_E_FORMAT, "png: tRNS before PLTE");
                    rc = TIU_E_FORMAT;
                } else if (clen > c->pal_n) {
                    tiu_error_set(TIU_E_FORMAT, "png: tRNS holds %lu entries, the palette "
                                  "has %u", (unsigned long)clen, (unsigned)c->pal_n);
                    rc = TIU_E_FORMAT;
                } else {
                    memcpy(c->talpha, body, clen);
                    c->talpha_n = clen;
                }
            } else {
                tiu_error_set(TIU_E_FORMAT, "png: tRNS with colour type %u is prohibited",
                              (unsigned)c->color);
                rc = TIU_E_FORMAT;
            }
        } else if (type[0] & 0x20) {
            /* Ancillary chunk: carry no image data, ignore. */
            if (c->idat.len) c->idat_done = true;
        } else {
            tiu_error_set(TIU_E_FORMAT, "png: unknown critical chunk %.4s", (const char *)type);
            rc = TIU_E_FORMAT;
        }
        if (rc != TIU_OK) return rc;
        off += 12 + (size_t)clen;
    }
    if (c->color == 3 && c->pal_n == 0) {
        tiu_error_set(TIU_E_FORMAT, "png: palette PNG carries no PLTE");
        return TIU_E_FORMAT;
    }
    return TIU_OK;
}

/* Unfilter in place. Each row is one filter byte followed by stride bytes. */
static int png_unfilter(uint8_t *rows, const png_src *c, size_t stride) {
    uint32_t y;
    size_t x;

    for (y = 0; y < c->height; y++) {
        if (rows[y * (stride + 1)] > 4) {
            tiu_error_set(TIU_E_FORMAT, "png: row %lu uses filter %u, outside the PNG set",
                          (unsigned long)y, (unsigned)rows[y * (stride + 1)]);
            return TIU_E_FORMAT;
        }
    }
    for (y = 0; y < c->height; y++) {
        uint8_t *row = rows + (size_t)y * (stride + 1);
        const uint8_t *prev = y ? rows + ((size_t)y - 1) * (stride + 1) + 1 : NULL;
        uint8_t ft = row[0];
        uint8_t *cur = row + 1;

        for (x = 0; x < stride; x++) {
            int a = x >= c->chan ? cur[x - c->chan] : 0;
            int b = prev ? prev[x] : 0;
            int p = (prev && x >= c->chan) ? prev[x - c->chan] : 0;

            switch (ft) {
            case 1: cur[x] = (uint8_t)(cur[x] + a); break;
            case 2: cur[x] = (uint8_t)(cur[x] + b); break;
            case 3: cur[x] = (uint8_t)(cur[x] + ((a + b) >> 1)); break;
            case 4: cur[x] = (uint8_t)(cur[x] + paeth(a, b, p)); break;
            default: break;   /* filter 0 stores the bytes as they are */
            }
        }
    }
    return TIU_OK;
}

static int png_pixels(const png_src *c, tiu_img *out) {
    size_t stride = (size_t)c->width * c->chan;
    size_t rows_len = (size_t)c->height * (stride + 1);
    size_t pixels = (size_t)c->width * c->height;
    const uint8_t *zraw;
    tiu_buf rows;
    uint32_t *px;
    uint32_t y, x;
    int rc;

    tiu_buf_init(&rows);
    if (c->idat.len < 6) {
        tiu_error_set(TIU_E_FORMAT, "png: image stream is %zu bytes, the zlib envelope "
                      "alone needs 6", c->idat.len);
        return TIU_E_FORMAT;
    }
    zraw = c->idat.data;
    if ((zraw[0] & 0x0F) != 8) {
        tiu_error_set(TIU_E_FORMAT, "png: compression method %u in the zlib envelope, "
                      "PNG fixes it at 8", (unsigned)(zraw[0] & 0x0F));
        return TIU_E_FORMAT;
    }
    if (((unsigned)zraw[0] * 256u + zraw[1]) % 31u != 0) {
        tiu_error_set(TIU_E_FORMAT, "png: zlib envelope fails its header check");
        return TIU_E_FORMAT;
    }
    if (zraw[1] & 0x20) {
        tiu_error_set(TIU_E_FORMAT, "png: zlib preset dictionary, PNG never uses one");
        return TIU_E_FORMAT;
    }

    /* Two header bytes in, four adler bytes out; what sits between is the raw
       deflate stream tiu_inflate reads. */
    rc = tiu_inflate(zraw + 2, c->idat.len - 6, rows_len, &rows);
    if (rc != TIU_OK) {
        tiu_buf_free(&rows);
        return rc;
    }
    if (rows.len != rows_len) {
        tiu_error_set(TIU_E_FORMAT, "png: image stream inflates to %zu bytes, the header "
                      "promises %zu", rows.len, rows_len);
        tiu_buf_free(&rows);
        return TIU_E_FORMAT;
    }
    {
        uint32_t want = tiu_rd32be(zraw + c->idat.len - 4);
        uint32_t got = (uint32_t)adler32(0L, Z_NULL, 0);
        got = (uint32_t)adler32(got, rows.data, (uInt)rows.len);
        if (got != want) {
            tiu_error_set(TIU_E_FORMAT, "png: image stream fails its adler32 trailer");
            tiu_buf_free(&rows);
            return TIU_E_FORMAT;
        }
    }
    rc = png_unfilter(rows.data, c, stride);
    if (rc != TIU_OK) {
        tiu_buf_free(&rows);
        return rc;
    }
    /* Palette indices are validated before a pixel is allocated, so a stray
       index is a diagnosis and not a read past the palette. */
    if (c->color == 3) {
        for (y = 0; y < c->height; y++) {
            const uint8_t *row = rows.data + (size_t)y * (stride + 1) + 1;
            for (x = 0; x < c->width; x++) {
                if (row[x] >= c->pal_n) {
                    tiu_error_set(TIU_E_FORMAT, "png: palette index %u exceeds the %u-entry "
                                  "palette", (unsigned)row[x], (unsigned)c->pal_n);
                    tiu_buf_free(&rows);
                    return TIU_E_FORMAT;
                }
            }
        }
    }

    out->rgba = tiu_zalloc(pixels * sizeof *out->rgba);
    if (!out->rgba) {
        tiu_error_set(TIU_E_IO, "img: out of memory for %lu pixels", (unsigned long)pixels);
        tiu_buf_free(&rows);
        return TIU_E_IO;
    }
    out->width = c->width;
    out->height = c->height;
    px = out->rgba;
    for (y = 0; y < c->height; y++) {
        const uint8_t *row = rows.data + (size_t)y * (stride + 1) + 1;
        for (x = 0; x < c->width; x++) {
            uint32_t r, g, b, a = 255;

            switch (c->color) {
            case 0: {
                uint8_t v = row[x];
                r = g = b = v;
                if (c->keyed && v == c->key_gray) a = 0;
                break;
            }
            case 2:
                r = row[3 * x];
                g = row[3 * x + 1];
                b = row[3 * x + 2];
                if (c->keyed && r == c->key_rgb[0] && g == c->key_rgb[1] && b == c->key_rgb[2])
                    a = 0;
                break;
            case 3: {
                uint8_t idx = row[x];
                r = c->pal[3 * idx];
                g = c->pal[3 * idx + 1];
                b = c->pal[3 * idx + 2];
                a = idx < c->talpha_n ? c->talpha[idx] : 255;
                break;
            }
            case 4:
                r = g = b = row[2 * x];
                a = row[2 * x + 1];
                break;
            default:   /* colour type 6, the only one left */
                r = row[4 * x];
                g = row[4 * x + 1];
                b = row[4 * x + 2];
                a = row[4 * x + 3];
                break;
            }
            *px++ = (r << 24) | (g << 16) | (b << 8) | a;
        }
    }
    tiu_buf_free(&rows);
    return TIU_OK;
}

static int png_decode(const void *data, size_t len, tiu_img *out) {
    png_src c;
    int rc;

    memset(&c, 0, sizeof c);
    memset(out, 0, sizeof *out);
    tiu_buf_init(&c.idat);
    rc = png_chunk_walk((const uint8_t *)data, len, &c);
    if (rc == TIU_OK) rc = png_pixels(&c, out);
    tiu_buf_free(&c.idat);
    return rc;
}

/* ---- the verbs ---- */

int tiu_cmd_img_add(int argc, char **argv) {
    imgw_args a;
    char member[TIU_ZIP_NAME];
    tiu_buf file, png_bytes, bmp, out;
    tiu_zip z;
    tiu_img img;
    tiu_zip_item *items = NULL;
    tiu_buf *bufs = NULL;
    size_t total, k;
    uint16_t version;
    bool opened = false;
    int rc;

    tiu_buf_init(&file);
    tiu_buf_init(&png_bytes);
    tiu_buf_init(&bmp);
    tiu_buf_init(&out);
    memset(&z, 0, sizeof z);
    memset(&img, 0, sizeof img);

    rc = parse_args(argc, argv, true, &a);
    if (rc != TIU_OK) return rc;
    rc = member_name(a.name, member, sizeof member);
    if (rc != TIU_OK) return rc;

    rc = tiu_img_open_document(a.file, &file, &z);
    if (rc != TIU_OK) return rc;
    opened = true;

    /* No collision with an existing member, exact or by case: a case-only twin
       would make the next img extract refuse the container. */
    if (tiu_zip_index(&z, member) >= 0) {
        tiu_error_set(TIU_E_USAGE, "entry \"%s\" already exists", member);
        rc = TIU_E_USAGE;
        goto done;
    }
    for (k = 0; k < z.count; k++) {
        if (tiu_stricmp(z.entries[k].name, member) == 0) {
            tiu_error_set(TIU_E_USAGE, "entry \"%s\" already exists (names are "
                          "case-insensitive here)", z.entries[k].name);
            rc = TIU_E_USAGE;
            goto done;
        }
    }

    rc = tiu_img_read_limited(a.png, TIU_IMG_MAX_STANDALONE, &png_bytes);
    if (rc != TIU_OK) goto done;
    rc = png_decode(png_bytes.data, png_bytes.len, &img);
    if (rc != TIU_OK) goto done;
    rc = tiu_img_bmp_encode(&img, &bmp);
    if (rc != TIU_OK) goto done;

    total = z.count + 1;
    if (total > 0xFFFFu) {
        tiu_error_set(TIU_E_USAGE, "%zu entries will not fit in one container", total);
        rc = TIU_E_USAGE;
        goto done;
    }
    items = tiu_zalloc(sizeof *items * total);
    bufs = tiu_zalloc(sizeof *bufs * total);
    if (items == NULL || bufs == NULL) {
        rc = TIU_E_IO;
        goto done;
    }
    for (k = 0; k < z.count; k++) {
        rc = load_one(&z, &z.entries[k], &items[k], &bufs[k]);
        if (rc != TIU_OK) goto done;
    }
    {
        tiu_zip_item *nu = &items[z.count];
        tiu_buf stored;

        tiu_buf_init(&stored);
        copy_name(nu->name, sizeof nu->name, member);
        nu->method = 8;   /* images ride deflate, like every non-XML member */
        nu->crc32 = tiu_crc32(bmp.data, bmp.len);
        nu->usize = (uint32_t)bmp.len;
        tiu_zip_now(&nu->dos_time, &nu->dos_date);
        rc = tiu_deflate(bmp.data, bmp.len, 9, &stored);
        if (rc == TIU_OK) {
            nu->data = stored.data;
            nu->size = stored.len;
            bufs[z.count] = stored;
        } else {
            tiu_buf_free(&stored);
        }
    }
    if (rc != TIU_OK) goto done;

    version = z.version ? z.version : (uint16_t)TIU_TNS_VERSION_DEFAULT;
    rc = tiu_zip_write(items, total, version, &out);
    if (rc == TIU_OK) rc = tiu_check_write(a.file);
    if (rc == TIU_OK && !tiu_g.dry_run) {
        rc = tiu_write_atomic(a.file, out.data, out.len);
    }
    if (rc == TIU_OK && !tiu_g.dry_run) {
        tiu_progress("added image %s to %s (%ux%u pixels)", member, a.file, img.width,
                     img.height);
    }

done:
    if (bufs != NULL) {
        for (k = 0; k < total; k++) tiu_buf_free(&bufs[k]);
    }
    tiu_free(bufs);
    tiu_free(items);
    if (opened) tiu_zip_close(&z);
    tiu_buf_free(&file);
    tiu_buf_free(&png_bytes);
    tiu_buf_free(&bmp);
    tiu_buf_free(&out);
    tiu_img_free(&img);
    return rc;
}

int tiu_cmd_img_rm(int argc, char **argv) {
    imgw_args a;
    char member[TIU_ZIP_NAME];
    tiu_buf file, out;
    tiu_zip z;
    tiu_zip_item *items = NULL;
    tiu_buf *bufs = NULL;
    size_t kept = 0, nimages = 0, k, victim = (size_t)-1;
    uint16_t version;
    bool opened = false;
    int rc;

    rc = parse_args(argc, argv, false, &a);
    if (rc != TIU_OK) return rc;
    rc = member_name(a.name, member, sizeof member);
    if (rc != TIU_OK) return rc;

    /* Removing a member destroys it, so it wants -f or a real confirmation;
       stdin redirected is not a confirmation. -n reports and stops at the
       write check below. */
    if (!a.force && !tiu_g.dry_run && !isatty(STDIN_FILENO)) {
        tiu_error_set(TIU_E_USAGE, "refusing to rewrite %s without -f (stdin is not a tty)",
                      a.file);
        return TIU_E_USAGE;
    }

    tiu_buf_init(&file);
    tiu_buf_init(&out);
    memset(&z, 0, sizeof z);
    rc = tiu_img_open_document(a.file, &file, &z);
    if (rc != TIU_OK) return rc;
    opened = true;

    for (k = 0; k < z.count; k++) {
        if (!is_image_member(z.entries[k].name)) continue;
        if (tiu_stricmp(z.entries[k].name, member) == 0) victim = k;
        nimages++;
    }
    if (victim == (size_t)-1) {
        tiu_error_set(TIU_E_USAGE, "no image named \"%s\" in %s", member, a.file);
        rc = TIU_E_USAGE;
        goto done;
    }
    if (nimages <= 1) {
        tiu_error_set(TIU_E_USAGE, "refusing to remove %s, the last image resource in %s",
                      member, a.file);
        rc = TIU_E_USAGE;
        goto done;
    }

    if (!a.force && !tiu_g.dry_run) {
        char answer[8];

        fprintf(stderr, "remove image %s (member %s) from %s? [y/N] ", a.name, member, a.file);
        fflush(stderr);
        if (!fgets(answer, sizeof answer, stdin) ||
            (answer[0] != 'y' && answer[0] != 'Y')) {
            tiu_error_set(TIU_E_USAGE, "aborted");
            rc = TIU_E_USAGE;
            goto done;
        }
    }

    kept = z.count - 1;
    items = tiu_zalloc(sizeof *items * kept);
    bufs = tiu_zalloc(sizeof *bufs * kept);
    if (items == NULL || bufs == NULL) {
        rc = TIU_E_IO;
        goto done;
    }
    {
        size_t w = 0;
        for (k = 0; k < z.count; k++) {
            if (k == victim) continue;
            rc = load_one(&z, &z.entries[k], &items[w], &bufs[w]);
            if (rc != TIU_OK) goto done;
            w++;
        }
    }
    version = z.version ? z.version : (uint16_t)TIU_TNS_VERSION_DEFAULT;
    rc = tiu_zip_write(items, kept, version, &out);
    if (rc == TIU_OK) rc = tiu_check_write(a.file);
    if (rc == TIU_OK && !tiu_g.dry_run) {
        rc = tiu_write_atomic(a.file, out.data, out.len);
    }
    if (rc == TIU_OK && !tiu_g.dry_run) {
        tiu_progress("removed image %s from %s (%zu entries left)", member, a.file, kept);
    }

done:
    if (items != NULL && bufs != NULL) {
        for (k = 0; k < kept; k++) tiu_buf_free(&bufs[k]);
    }
    tiu_free(bufs);
    tiu_free(items);
    if (opened) tiu_zip_close(&z);
    tiu_buf_free(&file);
    tiu_buf_free(&out);
    return rc;
}
