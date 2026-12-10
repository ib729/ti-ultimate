#ifndef TIU_IMG_H
#define TIU_IMG_H

/* Read-only image resource inspection: the two native TI encodings and the
 * shared container walk behind `ti img list`, `info` and `extract`.
 *
 * The encodings (facts in .scan/plan-img-stubs.md, verified against
 * .scan/resource-merge.md.md and the vendor tools):
 *
 *   TI BMP archive member ("ti-bmp")  "BM", 14 + 40-byte headers, 16 bpp,
 *     one plane, biCompression 0x00010007 (TI-private, not BI_BITFIELDS),
 *     plane 1 little-endian RGB565 at offset 54, plane 2 8-bit alpha at
 *     54+2*w*h, both top-down, no row padding, bfSize = 54 + 3*w*h.
 *   Inline Lua blob ("ti-inline")     20-byte little-endian header
 *     w, h, align=0, flags=0, pad=0, stride=2*w, bpp=16, planes=1, then
 *     top-down A1R5G5B5 words where bit 15 means opaque.
 *
 * An ordinary BMP (BI_RGB) and the 52-byte DIB / RGB565-no-alpha Lua variant
 * are recognized shapes but deliberately rejected with a diagnosis, never
 * decoded by guesswork.
 */
#include "common/buf.h"
#include "tns/zip.h"
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* One decoded pixel, 0xRRGGBBAA, unpremultiplied, rows top-down. */
typedef struct {
    uint32_t  width;  /* pixels, > 0 */
    uint32_t  height; /* pixels, > 0 */
    uint32_t *rgba;   /* width*height pixels; NULL until a decode fills it */
} tiu_img;

/* Caps so a hostile header cannot ask for gigabytes. A 16M-pixel RGBA image
   is 64 MiB; the archive and standalone limits bound what we even read. */
#define TIU_IMG_MAX_PIXELS     (16u * 1024u * 1024u)
#define TIU_IMG_MAX_CONTAINER  ((size_t)256 * 1024 * 1024)
#define TIU_IMG_MAX_STANDALONE ((size_t)64 * 1024 * 1024)

typedef enum {
    TIU_IMG_FMT_NONE = 0,
    TIU_IMG_FMT_BMP,     /* TI private BMP archive member */
    TIU_IMG_FMT_INLINE,  /* 20-byte header Lua blob */
    TIU_IMG_FMT_PNG      /* recognized; decode lives elsewhere */
} tiu_img_format;

const char *tiu_img_format_name(tiu_img_format f);

/* Readers take bytes and fill out. They fully validate before allocating and
   set tiu_err with a specific diagnosis. Returns TIU_OK, TIU_E_USAGE or
   TIU_E_FORMAT. */
int  tiu_img_bmp_decode(const void *data, size_t len, tiu_img *out);
int  tiu_img_inline_decode(const void *data, size_t len, tiu_img *out);

/* Cheap signature tests used to pick a decoder without decoding. */
bool tiu_img_bmp_probe(const void *data, size_t len);
bool tiu_img_inline_probe(const void *data, size_t len);
bool tiu_img_png_probe(const void *data, size_t len);

/* Encoders. out is reset first. The BMP writer reproduces the layout above
   byte for byte; the inline writer floors each channel to its high bits and
   folds alpha to one bit (any value below 255 comes back transparent), which
   is a loss the caller is expected to report, not hide. The PNG writer emits
   a noninterlaced 8-bit RGBA image, filter 0, in one zlib-wrapped IDAT. */
int  tiu_img_bmp_encode(const tiu_img *img, tiu_buf *out);
int  tiu_img_inline_encode(const tiu_img *img, tiu_buf *out);
int  tiu_img_png_encode(const tiu_img *img, tiu_buf *out);

void tiu_img_free(tiu_img *img);

/* Alpha facts of a decoded image: opaque means every pixel is 255. */
int  tiu_img_alpha_stats(const tiu_img *img, bool *opaque, uint8_t *min_alpha);

/* One image candidate found in a container, in archive order. A candidate is
   an entry whose name ends in .bmp (case-insensitive). A candidate that does
   not decode keeps status != TIU_OK and a diagnosis in problem; it is never
   silently dropped. */
typedef struct {
    size_t         index;   /* archive entry index */
    const char    *name;    /* borrowed from the tiu_zip, valid while open */
    int            status;  /* TIU_OK, or the failure code for a bad candidate */
    char           problem[192];
    tiu_img_format format;  /* BMP when status == TIU_OK, else NONE */
    uint32_t       width;   /* pixels */
    uint32_t       height;  /* pixels */
    bool           opaque;
    uint8_t        min_alpha;
    tiu_buf        payload; /* decoded member bytes: the exact TI BMP */
    tiu_img        img;     /* decoded pixels, for PNG output */
} tiu_img_member;

typedef struct {
    tiu_img_member *members;
    size_t          count;  /* candidates found */
    size_t          ok;     /* of those, decoded cleanly */
    uint16_t        version; /* the *TIMLP%04X value */
} tiu_img_inventory;

/* Read path ("-" is stdin) within TIU_IMG_MAX_CONTAINER, insist it is a
   document container whose first entry is Document.xml, and open the ZIP.
   On TIU_OK the caller owns raw and z and closes both. */
int tiu_img_open_document(const char *path, tiu_buf *raw, tiu_zip *z);

/* Same bounded read without the container rules, for standalone image files
   ("-" is stdin). limit is bytes; exceeding it is TIU_E_FORMAT. */
int tiu_img_read_limited(const char *path, size_t limit, tiu_buf *out);

/* Walk an open container and decode every image candidate. Always returns
   TIU_OK unless internal memory runs out: broken candidates are recorded, not
   fatal, so list and extract can report them. */
int tiu_img_scan_container(const tiu_zip *z, tiu_img_inventory *inv);
void tiu_img_inventory_free(tiu_img_inventory *inv);

/* The read-only verbs. Tests and main.c call these with argv[0] being the
   first real argument, the shape main.c produces. */
int tiu_cmd_img_list(int argc, char **argv);
int tiu_cmd_img_info(int argc, char **argv);
int tiu_cmd_img_extract(int argc, char **argv);

#endif
