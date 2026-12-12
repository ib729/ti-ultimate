/* tests/test_img_write.c — the image verbs that write: add, rm and convert.
 *
 * A container built with tiu_zip_write (Document.xml stored, Problem1.xml
 * deflated, one seed image) is edited through the real tiu_cmd_img_add and
 * tiu_cmd_img_rm entry points with the argv shape main.c produces, and every
 * step reopens the file to check the result. add must land N.bmp as a
 * decodable member with every other member byte-identical; rm must take the
 * member out and leave the rest alone; the refusals — unknown name, last
 * image, missing -f on redirected stdin, dry run, duplicate and hostile
 * names, broken or truncated PNG input — must all leave the file untouched.
 * The PNG shapes the add path must decode are hand-built chunks with
 * hand-computed pixels, so the reader is checked against ground truth, not
 * against itself.
 *
 * convert gets its own legs: PNG -> TI BMP -> PNG keeps the RGB565 pixels and
 * the 8-bit alpha byte for byte, TI BMP -> inline -> TI BMP folds alpha to one
 * bit and five bits a channel, stdin and stdout carry what a file would,
 * --json describes the run, and an existing destination or a bad input changes
 * nothing.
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
#include <fcntl.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <zlib.h>

/* The convert verb lives in src/img/cmd_edit.c beside add and rm; its
   prototype joins src/cli/commands.h separately, so the test carries its own. */
int tiu_cmd_img_convert(int argc, char **argv);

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
        printf("FAIL  %s (rc %d, want %d: %s)\n", what, got, want, tiu_error_str());
    }
}

/* ---- files and stdin ---- */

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

static void make_temp(char *out, size_t cap, const char *tag) {
    int fd;

    snprintf(out, cap, "/tmp/ti-imgw-%s-XXXXXX", tag);
    fd = mkstemp(out);
    if (fd < 0) {
        printf("FAIL  mkstemp %s\n", out);
        exit(1);
    }
    close(fd);
    unlink(out);
}

/* The rm refusals must not depend on how the tests were started: a tty on
   stdin would turn them into prompts. /dev/null is never a tty. */
static int saved_stdin = -1;

static void stdin_swap(int fd) {
    saved_stdin = dup(STDIN_FILENO);
    if (saved_stdin < 0 || dup2(fd, STDIN_FILENO) < 0) {
        printf("FAIL  cannot redirect stdin\n");
        exit(1);
    }
    clearerr(stdin);   /* a fresh fd behind a stream that already saw EOF */
}

static void stdin_from_null(void) {
    int fd = open("/dev/null", O_RDONLY);

    if (fd < 0) {
        printf("FAIL  cannot open /dev/null\n");
        exit(1);
    }
    stdin_swap(fd);
    close(fd);
}

static void stdin_from_bytes(const void *data, size_t n) {
    int fds[2];

    if (pipe(fds) != 0) {
        printf("FAIL  pipe\n");
        exit(1);
    }
    if (n && write(fds[1], data, n) != (ssize_t)n) {
        printf("FAIL  pipe write\n");
        exit(1);
    }
    close(fds[1]);
    stdin_swap(fds[0]);
    close(fds[0]);
}

static void stdin_restore(void) {
    if (saved_stdin >= 0) {
        dup2(saved_stdin, STDIN_FILENO);
        close(saved_stdin);
        saved_stdin = -1;
    }
}

/* img convert can put its whole payload on stdout, so the tests catch it the
   same way they feed stdin: a temp file behind a dup2. */
static char cap_path[64];
static int saved_stdout = -1;

static void stdout_capture(void) {
    int fd;

    make_temp(cap_path, sizeof cap_path, "cap");
    fflush(stdout);
    saved_stdout = dup(STDOUT_FILENO);
    fd = open(cap_path, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (saved_stdout < 0 || fd < 0 || dup2(fd, STDOUT_FILENO) < 0) {
        printf("FAIL  cannot redirect stdout\n");
        exit(1);
    }
    close(fd);
}

static void stdout_restore(void) {
    if (saved_stdout >= 0) {
        fflush(stdout);
        dup2(saved_stdout, STDOUT_FILENO);
        close(saved_stdout);
        saved_stdout = -1;
    }
}

static void capture_take(tiu_buf *out) {
    tiu_buf_init(out);
    if (tiu_buf_read_file(cap_path, out) != TIU_OK) {
        printf("FAIL  cannot read the captured stdout\n");
        exit(1);
    }
    unlink(cap_path);
}

/* A name with a useful suffix: convert reads the output format from it, and
   mkstemp only puts its XXXXXX at the very end. */
static void temp_as(char *out, size_t cap, const char *tag, const char *ext) {
    char base[64];
    size_t nb, ne;

    make_temp(base, sizeof base, tag);
    nb = strlen(base);
    ne = strlen(ext);
    /* Joined by hand: snprintf into a fixed cap is a truncation the compiler
       cannot rule out, and this build treats that as an error. */
    if (ne + 1 > cap || nb > cap - ne - 1) {
        out[0] = '\0';
    } else {
        memcpy(out, base, nb);
        memcpy(out + nb, ext, ne + 1);
    }
    unlink(base);
}

/* ---- fixtures ---- */

static void image_from(const tiu_img *shape, const uint32_t *px, tiu_img *out) {
    memset(out, 0, sizeof *out);
    out->width = shape->width;
    out->height = shape->height;
    out->rgba = tiu_zalloc((size_t)shape->width * shape->height * sizeof *out->rgba);
    if (!out->rgba) exit(1);
    memcpy(out->rgba, px, (size_t)shape->width * shape->height * sizeof *out->rgba);
}

static void make_icon(tiu_img *img) {
    static const tiu_img shape = { 3, 2, NULL };
    /* red, fading green, ghost blue; invisible white, dark, mist */
    static const uint32_t px[6] = {
        0xFF0000FFu, 0x00FF0080u, 0x0000FF01u,
        0xFFFFFF00u, 0x123456FFu, 0xAABBCC7Fu
    };

    image_from(&shape, px, img);
}

static void make_seed(tiu_img *img) {
    static const tiu_img shape = { 2, 1, NULL };
    static const uint32_t px[2] = { 0xFF0000FFu, 0x00FF0080u };

    image_from(&shape, px, img);
}

/* The pixels add must reproduce: the source taken through the archive
   encoding once, since RGB565 quantisation is the format, not a bug. */
static void expected_after_add(const tiu_img *src, tiu_img *out) {
    tiu_buf bmp;

    tiu_buf_init(&bmp);
    if (tiu_img_bmp_encode(src, &bmp) != TIU_OK ||
        tiu_img_bmp_decode(bmp.data, bmp.len, out) != TIU_OK) {
        printf("FAIL  cannot build the expected pixels\n");
        exit(1);
    }
    tiu_buf_free(&bmp);
}

static const char DOC[] = "<?xml version=\"1.0\"?><nothing/>";
static uint8_t prob_bytes[300];

static void fill(uint8_t *p, size_t n, unsigned seed) {
    size_t i;
    unsigned x = seed;

    for (i = 0; i < n; i++) {
        x = x * 1103515245u + 12345u;
        p[i] = (uint8_t)(x >> 16);
    }
}

static void build_container(const char *path, const tiu_buf *seed_bmp) {
    tiu_zip_item it[3];
    tiu_buf d1, d2, out;
    size_t n = 0;

    fill(prob_bytes, sizeof prob_bytes, 7);
    memset(it, 0, sizeof it);

    snprintf(it[n].name, sizeof it[n].name, "Document.xml");
    it[n].data = (const uint8_t *)DOC;
    it[n].size = sizeof DOC - 1;
    it[n].method = 0;
    it[n].crc32 = tiu_crc32(it[n].data, it[n].size);
    it[n].usize = (uint32_t)(sizeof DOC - 1);
    it[n].dos_time = 0x55C9;
    it[n].dos_date = 0x5CAA;
    n++;

    tiu_buf_init(&d1);
    if (tiu_deflate(prob_bytes, sizeof prob_bytes, 9, &d1) != TIU_OK) exit(1);
    snprintf(it[n].name, sizeof it[n].name, "Problem1.xml");
    it[n].data = d1.data;
    it[n].size = d1.len;
    it[n].method = 8;
    it[n].crc32 = tiu_crc32(prob_bytes, sizeof prob_bytes);
    it[n].usize = (uint32_t)sizeof prob_bytes;
    it[n].dos_time = 0x55C9;
    it[n].dos_date = 0x5CAA;
    n++;

    if (seed_bmp) {
        tiu_buf_init(&d2);
        if (tiu_deflate(seed_bmp->data, seed_bmp->len, 9, &d2) != TIU_OK) exit(1);
        snprintf(it[n].name, sizeof it[n].name, "seed.bmp");
        it[n].data = d2.data;
        it[n].size = d2.len;
        it[n].method = 8;
        it[n].crc32 = tiu_crc32(seed_bmp->data, seed_bmp->len);
        it[n].usize = (uint32_t)seed_bmp->len;
        it[n].dos_time = 0x55C9;
        it[n].dos_date = 0x5CAA;
        n++;
    }

    tiu_buf_init(&out);
    if (tiu_zip_write(it, n, 0x0900, &out) != TIU_OK) exit(1);
    write_file(path, out.data, out.len);
    tiu_buf_free(&d1);
    tiu_buf_free(&d2);
    tiu_buf_free(&out);
}

/* ---- reading containers back ---- */

static int reopen_container(const char *path, tiu_buf *raw, tiu_zip *z) {
    tiu_buf_init(raw);
    memset(z, 0, sizeof *z);
    if (tiu_buf_read_file(path, raw) != TIU_OK) return 0;
    if (tiu_zip_open(raw->data, raw->len, z) != TIU_OK) {
        tiu_buf_free(raw);
        return 0;
    }
    return 1;
}

static void close_container(tiu_buf *raw, tiu_zip *z) {
    tiu_zip_close(z);
    tiu_buf_free(raw);
}

static int same_bytes(const tiu_buf *a, const tiu_buf *b) {
    return a->len == b->len && memcmp(a->data, b->data, a->len) == 0;
}

static void expect_pixels(const char *what, const tiu_img *got, const tiu_img *want) {
    size_t n;

    ok(got->width == want->width && got->height == want->height, what);
    if (got->width != want->width || got->height != want->height) return;
    n = (size_t)got->width * got->height;
    ok(got->rgba != NULL && want->rgba != NULL &&
       memcmp(got->rgba, want->rgba, n * sizeof *got->rgba) == 0, what);
}

/* The reference container: what an untouched member must still hold. Open for
   the whole run; every comparison borrows from it. */
static tiu_buf ref_raw;
static tiu_zip ref_z;

static void expect_member_same_as_ref(const tiu_zip *z, const char *name) {
    const tiu_zip_entry *er = tiu_zip_find(&ref_z, name);
    const tiu_zip_entry *ee = tiu_zip_find(z, name);
    tiu_buf br, be;
    char what[128];

    ok(er != NULL && ee != NULL, name);
    if (!er || !ee) return;
    tiu_buf_init(&br);
    tiu_buf_init(&be);
    snprintf(what, sizeof what, "%s keeps its stored bytes", name);
    if (tiu_zip_raw(&ref_z, er, &br) == TIU_OK && tiu_zip_raw(z, ee, &be) == TIU_OK) {
        ok(same_bytes(&br, &be), what);
    } else {
        ok(0, what);
    }
    tiu_buf_free(&br);
    tiu_buf_free(&be);
}

static void expect_absent(const tiu_zip *z, const char *name) {
    char what[128];

    snprintf(what, sizeof what, "%s is gone", name);
    ok(tiu_zip_find(z, name) == NULL, what);
}

/* ---- hand-built PNGs ---- */

static uint32_t type_crc(const char *type, const void *data, size_t n) {
    tiu_buf t;
    uint32_t c;

    tiu_buf_init(&t);
    tiu_buf_append(&t, type, 4);
    if (n) tiu_buf_append(&t, data, n);
    c = tiu_crc32(t.data, t.len);
    tiu_buf_free(&t);
    return c;
}

static void png_chunk(tiu_buf *out, const char *type, const void *data, size_t n) {
    uint8_t head[4];

    tiu_wr32be(head, (uint32_t)n);
    tiu_buf_append(out, head, 4);
    tiu_buf_append(out, type, 4);
    if (n) tiu_buf_append(out, data, n);
    tiu_wr32be(head, type_crc(type, data, n));
    tiu_buf_append(out, head, 4);
}

static void png_ihdr(uint8_t *h, uint32_t w, uint32_t hgt, uint8_t depth, uint8_t color,
                     uint8_t inter) {
    tiu_wr32be(h, w);
    tiu_wr32be(h + 4, hgt);
    h[8] = depth;
    h[9] = color;
    h[10] = 0;    /* deflate */
    h[11] = 0;    /* filter method 0 */
    h[12] = inter;
}

static void png_begin(tiu_buf *out, uint32_t w, uint32_t hgt, uint8_t depth, uint8_t color,
                      uint8_t inter) {
    static const uint8_t SIG[8] = { 0x89, 'P', 'N', 'G', 0x0D, 0x0A, 0x1A, 0x0A };
    uint8_t ihdr[13];

    tiu_buf_init(out);
    tiu_buf_append(out, SIG, 8);
    png_ihdr(ihdr, w, hgt, depth, color, inter);
    png_chunk(out, "IHDR", ihdr, sizeof ihdr);
}

/* The IDAT chunk: two zlib envelope bytes, the raw deflate of the rows, the
   adler32 trailer — the same envelope tiu_img_png_encode emits. */
static void png_idat(tiu_buf *png, const void *rows, size_t n) {
    tiu_buf idat, raw;
    uint8_t tr[4];
    uint32_t adler;

    tiu_buf_init(&idat);
    tiu_buf_init(&raw);
    if (tiu_deflate(rows, n, 9, &raw) != TIU_OK) exit(1);
    tiu_buf_put8(&idat, 0x78);
    tiu_buf_put8(&idat, 0x01);
    tiu_buf_append(&idat, raw.data, raw.len);
    adler = (uint32_t)adler32(0L, Z_NULL, 0);
    adler = (uint32_t)adler32(adler, rows, (uInt)n);
    tiu_wr32be(tr, adler);
    tiu_buf_append(&idat, tr, 4);
    png_chunk(png, "IDAT", idat.data, idat.len);
    tiu_buf_free(&raw);
    tiu_buf_free(&idat);
}

/* ---- the files the tests edit ---- */

static char tns_path[64], png_path[64];
static tiu_buf before;

static void snapshot(void) {
    tiu_buf_free(&before);
    tiu_buf_init(&before);
    if (tiu_buf_read_file(tns_path, &before) != TIU_OK) {
        printf("FAIL  cannot read %s\n", tns_path);
        exit(1);
    }
}

static void expect_untouched(const char *what) {
    tiu_buf now;

    tiu_buf_init(&now);
    if (tiu_buf_read_file(tns_path, &now) != TIU_OK) {
        printf("FAIL  cannot reread %s\n", tns_path);
        exit(1);
    }
    ok(same_bytes(&now, &before), what);
    tiu_buf_free(&now);
}

static void fresh_container(int with_seed) {
    tiu_img seed;
    tiu_buf bmp;

    make_seed(&seed);
    tiu_buf_init(&bmp);
    if (tiu_img_bmp_encode(&seed, &bmp) != TIU_OK) exit(1);
    build_container(tns_path, with_seed ? &bmp : NULL);
    tiu_buf_free(&bmp);
    tiu_img_free(&seed);
}

static void write_icon_png(void) {
    tiu_img icon;
    tiu_buf png;

    make_icon(&icon);
    tiu_buf_init(&png);
    if (tiu_img_png_encode(&icon, &png) != TIU_OK) exit(1);
    write_file(png_path, png.data, png.len);
    tiu_buf_free(&png);
    tiu_img_free(&icon);
}

/* ---- 1. add, then reopen and check ---- */

static void test_add_roundtrip(void) {
    tiu_img icon, expect;
    tiu_buf raw;
    tiu_zip z;
    tiu_img_inventory inv;
    char *argv[4];
    size_t i;
    long at = -1;
    int rc;

    write_icon_png();
    fresh_container(1);

    argv[0] = tns_path;
    argv[1] = (char *)"--name";
    argv[2] = (char *)"icon";
    argv[3] = png_path;
    rc = tiu_cmd_img_add(4, argv);
    ok_rc(rc == TIU_OK, "img add succeeds", rc, TIU_OK);

    ok(reopen_container(tns_path, &raw, &z), "container reopens after add");
    ok(z.count == ref_z.count + 1, "add leaves one more entry");
    ok(z.version == 0x0900, "container version survives add");
    ok(strcmp(z.entries[0].name, "Document.xml") == 0, "Document.xml stays entry 0");
    ok(strcmp(z.entries[z.count - 1].name, "icon.bmp") == 0,
       "the new member is icon.bmp, appended last");

    expect_member_same_as_ref(&z, "Document.xml");
    expect_member_same_as_ref(&z, "Problem1.xml");
    expect_member_same_as_ref(&z, "seed.bmp");

    memset(&inv, 0, sizeof inv);
    ok(tiu_img_scan_container(&z, &inv) == TIU_OK, "scan after add");
    for (i = 0; i < inv.count; i++) {
        if (!strcmp(inv.members[i].name, "icon.bmp")) at = (long)i;
    }
    ok(at >= 0, "icon.bmp is an image member");
    if (at >= 0) {
        tiu_img_member *m = &inv.members[at];
        bool opaque = true;
        uint8_t min_alpha = 255;

        ok(m->status == TIU_OK, "icon.bmp decodes");
        make_icon(&icon);
        expected_after_add(&icon, &expect);
        expect_pixels("icon.bmp holds the quantised source pixels", &m->img, &expect);
        tiu_img_alpha_stats(&icon, &opaque, &min_alpha);
        tiu_img_free(&icon);
        ok(m->width == 3 && m->height == 2, "icon.bmp is 3x2");
        if (m->status == TIU_OK) {
            ok(!m->opaque && m->min_alpha == 0, "icon.bmp alpha survives the add");
        }
    }
    tiu_img_inventory_free(&inv);
    close_container(&raw, &z);
    tiu_img_free(&expect);
}

/* ---- 2. rm, then reopen and check ---- */

static void add_image(const char *name) {
    char *argv[4];

    argv[0] = tns_path;
    argv[1] = (char *)"--name";
    argv[2] = (char *)name;
    argv[3] = png_path;
    if (tiu_cmd_img_add(4, argv) != TIU_OK) {
        printf("FAIL  setup add %s failed: %s\n", name, tiu_error_str());
        exit(1);
    }
}

static void add_icon(void) {
    add_image("icon");
}

static void test_rm_roundtrip(void) {
    tiu_buf raw;
    tiu_zip z;
    char *argv[4];
    int rc;

    write_icon_png();
    fresh_container(1);
    add_icon();

    snapshot();
    argv[0] = tns_path;
    argv[1] = (char *)"-f";
    argv[2] = (char *)"--name";
    argv[3] = (char *)"icon";
    rc = tiu_cmd_img_rm(4, argv);
    ok_rc(rc == TIU_OK, "img rm succeeds", rc, TIU_OK);

    ok(reopen_container(tns_path, &raw, &z), "container reopens after rm");
    ok(z.count == ref_z.count, "rm restores the entry count");
    ok(z.version == 0x0900, "container version survives rm");
    ok(strcmp(z.entries[0].name, "Document.xml") == 0, "Document.xml stays entry 0");
    expect_absent(&z, "icon.bmp");
    expect_member_same_as_ref(&z, "Document.xml");
    expect_member_same_as_ref(&z, "Problem1.xml");
    expect_member_same_as_ref(&z, "seed.bmp");
    close_container(&raw, &z);
}

/* ---- 3. the rm refusals, each leaving the file untouched ---- */

static void rm_argv(char **argv, const char *name, const char *force) {
    argv[0] = tns_path;
    argv[1] = (char *)force;
    argv[2] = (char *)"--name";
    argv[3] = (char *)name;
}

static void test_rm_refusals(void) {
    char *argv[4];
    int rc;

    write_icon_png();
    fresh_container(1);
    add_icon();                       /* two images: seed.bmp, icon.bmp */
    snapshot();

    rm_argv(argv, "ghost", "-f");
    rc = tiu_cmd_img_rm(4, argv);
    ok_rc(rc == TIU_E_USAGE, "rm of an unknown name is refused", rc, TIU_E_USAGE);
    expect_untouched("refused rm leaves the file untouched");

    rm_argv(argv, "a/b", "-f");
    rc = tiu_cmd_img_rm(4, argv);
    ok_rc(rc == TIU_E_USAGE, "rm of a name with a separator is refused", rc, TIU_E_USAGE);
    expect_untouched("separator refusal leaves the file untouched");

    {
        char *nf[3];

        nf[0] = tns_path;
        nf[1] = (char *)"--name";
        nf[2] = (char *)"icon";
        stdin_from_null();            /* no -f, stdin is /dev/null: no tty */
        rc = tiu_cmd_img_rm(3, nf);
        stdin_restore();
    }
    ok_rc(rc == TIU_E_USAGE, "rm without -f on redirected stdin is refused", rc, TIU_E_USAGE);
    expect_untouched("unconfirmed rm leaves the file untouched");

    rm_argv(argv, "icon", "-f");      /* removing one of two is allowed */
    rc = tiu_cmd_img_rm(4, argv);
    ok_rc(rc == TIU_OK, "rm of one of two images succeeds", rc, TIU_OK);

    snapshot();
    rm_argv(argv, "seed", "-f");      /* seed.bmp is now the last image */
    rc = tiu_cmd_img_rm(4, argv);
    ok_rc(rc == TIU_E_USAGE, "rm of the last image is refused", rc, TIU_E_USAGE);
    expect_untouched("last-image refusal leaves the file untouched");
}

/* ---- 3b. rm matches the member name case-insensitively ---- */

/* The archive stores a member name as it was written, and the firmware is not
   consistent about the case it uses. rm has to find SPLASH.BMP when asked for
   "splash", the way add already refuses a case-only twin of what is stored. */
static void test_rm_case_insensitive_name(void) {
    tiu_buf raw;
    tiu_zip z;
    char *argv[4];
    int rc;

    write_icon_png();
    fresh_container(1);               /* Document.xml, Problem1.xml, seed.bmp */
    add_image("icon");                /* lower case, must survive the rm */
    add_image("SPLASH.BMP");          /* upper case, what rm is after */

    ok(reopen_container(tns_path, &raw, &z), "container reopens with both images");
    ok(tiu_zip_find(&z, "SPLASH.BMP") != NULL, "the upper-case member is stored as written");
    ok(tiu_zip_find(&z, "icon.bmp") != NULL, "and so is the lower-case one");
    close_container(&raw, &z);

    rm_argv(argv, "splash", "-f");
    rc = tiu_cmd_img_rm(4, argv);
    ok_rc(rc == TIU_OK, "rm finds SPLASH.BMP by the lower-case name", rc, TIU_OK);

    ok(reopen_container(tns_path, &raw, &z), "container reopens after rm");
    expect_absent(&z, "SPLASH.BMP");
    ok(tiu_zip_find(&z, "icon.bmp") != NULL, "the lower-case twin survives");
    ok(z.count == ref_z.count + 1, "exactly one entry went away");
    expect_member_same_as_ref(&z, "Document.xml");
    expect_member_same_as_ref(&z, "Problem1.xml");
    expect_member_same_as_ref(&z, "seed.bmp");
    close_container(&raw, &z);
}

/* ---- 4. the add refusals ---- */

static void test_add_failures(void) {
    char *argv[4];
    int rc;

    write_icon_png();
    fresh_container(1);
    snapshot();

    argv[0] = tns_path;
    argv[1] = (char *)"--name";
    argv[2] = (char *)"new";
    argv[3] = (char *)"/nonexistent/ti-imgw-nope.png";
    rc = tiu_cmd_img_add(4, argv);
    ok_rc(rc == TIU_E_IO, "add of a missing PNG fails", rc, TIU_E_IO);
    expect_untouched("failed add leaves the file untouched");

    write_file(png_path, "this is not a png at all", 24);
    argv[3] = png_path;
    rc = tiu_cmd_img_add(4, argv);
    ok_rc(rc == TIU_E_FORMAT, "add of a non-PNG fails", rc, TIU_E_FORMAT);
    expect_untouched("bad-png refusal leaves the file untouched");

    argv[2] = (char *)"seed";         /* member seed.bmp already exists */
    rc = tiu_cmd_img_add(4, argv);
    ok_rc(rc == TIU_E_USAGE, "add of a duplicate name is refused", rc, TIU_E_USAGE);
    expect_untouched("duplicate refusal leaves the file untouched");

    argv[2] = (char *)"SEED";         /* case-insensitive names, same refusal */
    rc = tiu_cmd_img_add(4, argv);
    ok_rc(rc == TIU_E_USAGE, "add of a case-only twin is refused", rc, TIU_E_USAGE);
    expect_untouched("case-twin refusal leaves the file untouched");

    argv[2] = (char *)"a/b";
    rc = tiu_cmd_img_add(4, argv);
    ok_rc(rc == TIU_E_USAGE, "add with a separator in the name is refused", rc, TIU_E_USAGE);
    expect_untouched("separator refusal leaves the file untouched");

    argv[2] = (char *)"new";
    write_icon_png();                 /* a decodable PNG, so -n is what stops it */
    tiu_g.dry_run = true;
    rc = tiu_cmd_img_add(4, argv);
    tiu_g.dry_run = false;
    ok_rc(rc == TIU_OK, "add under -n reports and does nothing", rc, TIU_OK);
    expect_untouched("dry run leaves the file untouched");
}

/* ---- 5. the PNG shapes add must decode, with hand-computed pixels ---- */

typedef struct {
    const char *name;
    void (*build)(tiu_buf *png);
    const uint32_t *px;
    uint32_t         width;
    uint32_t         height;
} variant;

static void build_grey(tiu_buf *png) {
    static const uint8_t rows[] = { 0, 128, 0 };       /* filter 0 */

    png_begin(png, 2, 1, 8, 0, 0);
    png_idat(png, rows, sizeof rows);
    png_chunk(png, "IEND", "", 0);
}

static void build_palette(tiu_buf *png) {
    static const uint8_t rows[] = { 0, 0, 1 };
    static const uint8_t plte[] = { 10, 20, 30, 200, 100, 50 };
    static const uint8_t trns[] = { 255, 0 };

    png_begin(png, 2, 1, 8, 3, 0);
    png_chunk(png, "PLTE", plte, sizeof plte);
    png_chunk(png, "tRNS", trns, sizeof trns);
    png_idat(png, rows, sizeof rows);
    png_chunk(png, "IEND", "", 0);
}

static void build_sub(tiu_buf *png) {
    static const uint8_t rows[] = { 1, 10, 20, 30, 40, 5, 5, 5, 5 };

    png_begin(png, 2, 1, 8, 6, 0);
    png_idat(png, rows, sizeof rows);
    png_chunk(png, "IEND", "", 0);
}

static void build_up(tiu_buf *png) {
    static const uint8_t rows[] = {
        0, 1, 2, 3, 4, 5, 6,
        2, 10, 10, 10, 20, 20, 20
    };

    png_begin(png, 2, 2, 8, 2, 0);
    png_idat(png, rows, sizeof rows);
    png_chunk(png, "IEND", "", 0);
}

static void build_average(tiu_buf *png) {
    static const uint8_t rows[] = {
        0, 200, 100,
        3, 100, 0
    };

    png_begin(png, 2, 2, 8, 0, 0);
    png_idat(png, rows, sizeof rows);
    png_chunk(png, "IEND", "", 0);
}

static void build_paeth(tiu_buf *png) {
    static const uint8_t rows[] = {
        0, 50,
        4, 200
    };

    png_begin(png, 1, 2, 8, 0, 0);
    png_idat(png, rows, sizeof rows);
    png_chunk(png, "IEND", "", 0);
}

static void build_depth16(tiu_buf *png) {
    static const uint8_t junk[] = { 0x78, 0x01, 0x00, 0x00, 0x00, 0x01 };

    png_begin(png, 1, 1, 16, 0, 0);
    png_chunk(png, "IDAT", junk, sizeof junk);
    png_chunk(png, "IEND", "", 0);
}

static void build_interlaced(tiu_buf *png) {
    static const uint8_t junk[] = { 0x78, 0x01, 0x00, 0x00, 0x00, 0x01 };

    png_begin(png, 1, 1, 8, 6, 1);
    png_chunk(png, "IDAT", junk, sizeof junk);
    png_chunk(png, "IEND", "", 0);
}

/* A chunk whose payload starts with a broken zlib envelope: the chunk CRC is
   valid, so only the envelope check can refuse it. */
static void build_bad_envelope(tiu_buf *png) {
    static const uint8_t rows[] = { 0, 128, 0 };
    tiu_buf raw, idat;
    uint8_t tr[4];
    uint32_t adler;

    png_begin(png, 2, 1, 8, 0, 0);
    tiu_buf_init(&raw);
    if (tiu_deflate(rows, sizeof rows, 9, &raw) != TIU_OK) exit(1);
    tiu_buf_init(&idat);
    tiu_buf_put8(&idat, 0x79);   /* 0x7901 fails the (cmf<<8|flg) % 31 check */
    tiu_buf_put8(&idat, 0x01);
    tiu_buf_append(&idat, raw.data, raw.len);
    adler = (uint32_t)adler32(0L, Z_NULL, 0);
    adler = (uint32_t)adler32(adler, rows, (uInt)sizeof rows);
    tiu_wr32be(tr, adler);
    tiu_buf_append(&idat, tr, 4);
    png_chunk(png, "IDAT", idat.data, idat.len);
    tiu_buf_free(&idat);
    tiu_buf_free(&raw);
    png_chunk(png, "IEND", "", 0);
}

/* A normal PNG with one flipped IDAT byte: the chunk CRC must catch it. */
static void build_bad_crc(tiu_buf *png) {
    size_t at;

    build_grey(png);
    for (at = 8; at + 12 <= png->len; at++) {
        if (!memcmp(png->data + at, "IDAT", 4)) {
            png->data[at + 8] ^= 0xFF;
            return;
        }
    }
}

static const uint32_t PX_GREY[]   = { 0x808080FFu, 0x000000FFu };
static const uint32_t PX_PAL[]    = { 0x0A141EFFu, 0xC8643200u };
static const uint32_t PX_SUB[]    = { 0x0A141E28u, 0x0F19232Du };
static const uint32_t PX_UP[]     = { 0x010203FFu, 0x040506FFu, 0x0B0C0DFFu, 0x18191AFFu };
static const uint32_t PX_AVERAGE[] = { 0xC8C8C8FFu, 0x646464FFu, 0xC8C8C8FFu, 0x969696FFu };
static const uint32_t PX_PAETH[]  = { 0x323232FFu, 0xFAFAFAFFu };

static const variant VARIANTS[] = {
    { "grey",     build_grey,     PX_GREY,    2, 1 },
    { "palette",  build_palette,  PX_PAL,     2, 1 },
    { "sub",      build_sub,      PX_SUB,     2, 1 },
    { "up",       build_up,       PX_UP,      2, 2 },
    { "average",  build_average,  PX_AVERAGE, 2, 2 },
    { "paeth",    build_paeth,    PX_PAETH,   1, 2 },
};

static const struct {
    const char *name;
    void       (*build)(tiu_buf *png);
} REFUSED[] = {
    { "a 16-bit PNG",         build_depth16 },
    { "an interlaced PNG",    build_interlaced },
    { "a corrupt chunk CRC",  build_bad_crc },
    { "a broken zlib envelope", build_bad_envelope },
};

static void test_png_variants(void) {
    size_t v;
    int r;

    for (v = 0; v < sizeof VARIANTS / sizeof VARIANTS[0]; v++) {
        const variant *va = &VARIANTS[v];
        tiu_buf png, raw;
        tiu_zip z;
        tiu_img_inventory inv;
        tiu_img shape, want, raw_want;
        char what[128], mname[64];
        char *argv[4];
        size_t i;
        long at = -1;
        int rc;

        va->build(&png);
        write_file(png_path, png.data, png.len);
        tiu_buf_free(&png);

        fresh_container(1);
        snprintf(mname, sizeof mname, "%zu.bmp", v);
        argv[0] = tns_path;
        argv[1] = (char *)"--name";
        argv[2] = mname;
        argv[3] = png_path;
        rc = tiu_cmd_img_add(4, argv);
        snprintf(what, sizeof what, "add decodes the %s PNG", va->name);
        ok_rc(rc == TIU_OK, what, rc, TIU_OK);

        /* Ground truth: the hand pixels, quantised through the archive format. */
        shape.width = va->width;
        shape.height = va->height;
        shape.rgba = NULL;
        image_from(&shape, va->px, &raw_want);
        expected_after_add(&raw_want, &want);

        ok(reopen_container(tns_path, &raw, &z), "container reopens");
        memset(&inv, 0, sizeof inv);
        ok(tiu_img_scan_container(&z, &inv) == TIU_OK, "scan");
        for (i = 0; i < inv.count; i++) {
            if (strlen(inv.members[i].name) == strlen(mname) &&
                !strcmp(inv.members[i].name, mname)) at = (long)i;
        }
        ok(at >= 0, mname);
        if (at >= 0 && inv.members[at].status == TIU_OK) {
            snprintf(what, sizeof what, "%s pixels match the hand computation", va->name);
            expect_pixels(what, &inv.members[at].img, &want);
        } else {
            ok(0, va->name);
        }
        tiu_img_inventory_free(&inv);
        close_container(&raw, &z);
        tiu_img_free(&want);
        tiu_img_free(&raw_want);
    }

    for (r = 0; r < (int)(sizeof REFUSED / sizeof REFUSED[0]); r++) {
        tiu_buf png;
        tiu_zip z;
        tiu_buf raw;
        char *argv[4];
        char what[128];
        int rc;

        REFUSED[r].build(&png);
        write_file(png_path, png.data, png.len);
        tiu_buf_free(&png);

        fresh_container(1);
        snapshot();
        argv[0] = tns_path;
        argv[1] = (char *)"--name";
        argv[2] = (char *)"nope";
        argv[3] = png_path;
        rc = tiu_cmd_img_add(4, argv);
        snprintf(what, sizeof what, "add refuses %s", REFUSED[r].name);
        ok(rc != TIU_OK, what);
        expect_untouched("refused PNG leaves the container untouched");
        if (reopen_container(tns_path, &raw, &z)) close_container(&raw, &z);
    }
}

/* ---- 6. every truncation of the PNG must be refused, not decoded ---- */

static void test_png_truncation(void) {
    tiu_buf png;
    char *argv[4];
    size_t cut;
    int rejected = 0, total = 0;

    write_icon_png();
    tiu_buf_init(&png);
    if (tiu_buf_read_file(png_path, &png) != TIU_OK) exit(1);

    fresh_container(1);
    snapshot();
    argv[0] = tns_path;
    argv[1] = (char *)"--name";
    argv[2] = (char *)"icon";
    argv[3] = png_path;
    for (cut = 1; cut < png.len; cut++) {
        write_file(png_path, png.data, cut);
        total++;
        if (tiu_cmd_img_add(4, argv) != TIU_OK) rejected++;
    }
    ok(rejected == total, "every truncated PNG is refused");
    expect_untouched("no truncated attempt touched the container");
    tiu_buf_free(&png);
}

/* ---- 7. --name with and without the .bmp suffix ---- */

static void test_name_forms(void) {
    tiu_buf raw;
    tiu_zip z;
    char *argv[4];
    int rc;

    write_icon_png();
    fresh_container(1);

    argv[0] = tns_path;
    argv[1] = (char *)"--name";
    argv[2] = (char *)"badge.bmp";
    argv[3] = png_path;
    rc = tiu_cmd_img_add(4, argv);
    ok_rc(rc == TIU_OK, "add with an explicit .bmp name succeeds", rc, TIU_OK);
    ok(reopen_container(tns_path, &raw, &z), "container reopens");
    ok(tiu_zip_find(&z, "badge.bmp") != NULL, "the member is badge.bmp");
    ok(tiu_zip_find(&z, "badge.bmp.bmp") == NULL, "no doubled suffix");
    close_container(&raw, &z);

    argv[2] = (char *)"badge";        /* rm without the suffix */
    argv[1] = (char *)"-f";
    argv[2] = (char *)"--name";
    argv[3] = (char *)"badge";
    rc = tiu_cmd_img_rm(4, argv);
    ok_rc(rc == TIU_OK, "rm without the suffix finds the member", rc, TIU_OK);
    ok(reopen_container(tns_path, &raw, &z), "container reopens");
    expect_absent(&z, "badge.bmp");
    close_container(&raw, &z);

    argv[0] = tns_path;
    argv[1] = (char *)"--name";
    argv[2] = (char *)"badge2";
    argv[3] = png_path;
    rc = tiu_cmd_img_add(4, argv);
    ok_rc(rc == TIU_OK, "add without the suffix succeeds", rc, TIU_OK);

    argv[0] = tns_path;
    argv[1] = (char *)"-f";
    argv[2] = (char *)"--name";
    argv[3] = (char *)"badge2.bmp";
    rc = tiu_cmd_img_rm(4, argv);
    ok_rc(rc == TIU_OK, "rm with the explicit suffix finds the member", rc, TIU_OK);
    ok(reopen_container(tns_path, &raw, &z), "container reopens");
    expect_absent(&z, "badge2.bmp");
    expect_member_same_as_ref(&z, "seed.bmp");
    close_container(&raw, &z);
}

/* ---- 8. the PNG can arrive on stdin ---- */

static void test_add_stdin(void) {
    tiu_img icon;
    tiu_buf png, raw;
    tiu_zip z;
    tiu_img_inventory inv;
    char *argv[4];
    size_t i;
    long at = -1;
    int rc;

    make_icon(&icon);
    tiu_buf_init(&png);
    ok(tiu_img_png_encode(&icon, &png) == TIU_OK, "icon encodes to PNG");
    tiu_img_free(&icon);

    fresh_container(1);
    stdin_from_bytes(png.data, png.len);
    argv[0] = tns_path;
    argv[1] = (char *)"--name";
    argv[2] = (char *)"piped";
    argv[3] = (char *)"-";
    rc = tiu_cmd_img_add(4, argv);
    stdin_restore();
    ok_rc(rc == TIU_OK, "add reads the PNG from stdin", rc, TIU_OK);
    tiu_buf_free(&png);

    ok(reopen_container(tns_path, &raw, &z), "container reopens");
    memset(&inv, 0, sizeof inv);
    ok(tiu_img_scan_container(&z, &inv) == TIU_OK, "scan");
    for (i = 0; i < inv.count; i++) {
        if (!strcmp(inv.members[i].name, "piped.bmp")) at = (long)i;
    }
    ok(at >= 0 && inv.members[at].status == TIU_OK, "piped.bmp decodes");
    tiu_img_inventory_free(&inv);
    close_container(&raw, &z);
}

/* ---- 9. convert: PNG -> TI BMP -> PNG, with RGB565 precision ---- */

static void test_convert_roundtrip(void) {
    tiu_img icon, got;
    tiu_buf bmp, bmp2, png2, want_bmp;
    char bmp_path[64], png2_path[64], bmp2_path[64];
    char *argv[6];
    int rc;

    temp_as(bmp_path, sizeof bmp_path, "cbmp", ".bmp");
    temp_as(png2_path, sizeof png2_path, "cpng", ".png");
    temp_as(bmp2_path, sizeof bmp2_path, "cbmp2", ".bmp");
    write_icon_png();
    make_icon(&icon);

    /* PNG in, format sniffed from the signature; TI BMP out, format taken
       from the .bmp suffix. */
    argv[0] = png_path;
    argv[1] = (char *)"-o";
    argv[2] = bmp_path;
    rc = tiu_cmd_img_convert(3, argv);
    ok_rc(rc == TIU_OK, "convert png -> bmp succeeds", rc, TIU_OK);

    tiu_buf_init(&bmp);
    ok(tiu_buf_read_file(bmp_path, &bmp) == TIU_OK, "the TI BMP is readable");
    ok(tiu_img_bmp_probe(bmp.data, bmp.len), "the output opens as a TI BMP");
    tiu_buf_init(&want_bmp);
    ok(tiu_img_bmp_encode(&icon, &want_bmp) == TIU_OK, "the reference TI BMP encodes");
    ok(same_bytes(&bmp, &want_bmp), "the TI BMP is exactly what the encoder writes");
    tiu_buf_free(&want_bmp);

    /* RGB565 and the 8-bit alpha plane are what the format holds, so the
       mid-tone 0x12/0x34/0x56 has to arrive quantised, alpha intact. */
    memset(&got, 0, sizeof got);
    ok(tiu_img_bmp_decode(bmp.data, bmp.len, &got) == TIU_OK, "the TI BMP decodes");
    ok(got.width == 3 && got.height == 2, "the TI BMP is 3x2");
    if (got.rgba && got.width == 3 && got.height == 2) {
        ok(got.rgba[4] == 0x103452FFu, "RGB565 turns 0x123456 into 0x103452");
        ok(got.rgba[1] == 0x00FF0080u, "the alpha byte 0x80 survives the colour plane");
    } else {
        ok(0, "the TI BMP has 3x2 pixels");
    }
    tiu_img_free(&got);

    /* And back out: BMP -> PNG, sniffed and derived from the .png suffix. */
    argv[0] = bmp_path;
    argv[1] = (char *)"-o";
    argv[2] = png2_path;
    rc = tiu_cmd_img_convert(3, argv);
    ok_rc(rc == TIU_OK, "convert bmp -> png succeeds", rc, TIU_OK);
    tiu_buf_init(&png2);
    ok(tiu_buf_read_file(png2_path, &png2) == TIU_OK, "the PNG is readable");
    ok(tiu_img_png_probe(png2.data, png2.len), "the output opens as a PNG");

    /* The PNG is lossless, so a second trip through the TI BMP must give the
       same bytes back, not merely similar pixels. */
    argv[0] = png2_path;
    argv[1] = (char *)"-o";
    argv[2] = bmp2_path;
    rc = tiu_cmd_img_convert(3, argv);
    ok_rc(rc == TIU_OK, "convert png -> bmp a second time succeeds", rc, TIU_OK);
    tiu_buf_init(&bmp2);
    ok(tiu_buf_read_file(bmp2_path, &bmp2) == TIU_OK, "the second TI BMP is readable");
    ok(same_bytes(&bmp, &bmp2), "the round trip keeps every pixel byte and every alpha byte");

    tiu_img_free(&icon);
    tiu_buf_free(&bmp);
    tiu_buf_free(&bmp2);
    tiu_buf_free(&png2);
    unlink(bmp_path);
    unlink(png2_path);
    unlink(bmp2_path);
}

/* ---- 10. convert: TI BMP -> inline -> TI BMP, alpha folded to one bit ---- */

static void test_convert_inline(void) {
    tiu_img icon, got;
    tiu_buf blob, back;
    char bmp_path[64], blob_path[64], back_path[64];
    char *argv[6];
    int rc, k, wrong_alpha = 0;

    temp_as(bmp_path, sizeof bmp_path, "ibmp", ".bmp");
    temp_as(blob_path, sizeof blob_path, "iblob", ".lua");
    temp_as(back_path, sizeof back_path, "ibmp2", ".bmp");
    write_icon_png();
    make_icon(&icon);                 /* alphas 255, 128, 1, 0, 255, 127 */

    argv[0] = png_path;
    argv[1] = (char *)"-o";
    argv[2] = bmp_path;
    rc = tiu_cmd_img_convert(3, argv);
    ok_rc(rc == TIU_OK, "the TI BMP for the inline leg converts", rc, TIU_OK);

    /* A raw inline blob is 2 bytes a pixel behind a 20-byte header. .lua names
       no format, so --to has to say which one. */
    argv[0] = bmp_path;
    argv[1] = (char *)"-o";
    argv[2] = blob_path;
    argv[3] = (char *)"--to";
    argv[4] = (char *)"inline";
    rc = tiu_cmd_img_convert(5, argv);
    ok_rc(rc == TIU_OK, "convert bmp -> inline succeeds", rc, TIU_OK);
    tiu_buf_init(&blob);
    ok(tiu_buf_read_file(blob_path, &blob) == TIU_OK, "the inline blob is readable");
    ok(blob.len == 20 + 2 * 6, "the inline blob is a 20-byte header plus 2 bytes a pixel");
    ok(blob.len > 0 && tiu_img_inline_probe(blob.data, blob.len),
       "the inline blob passes the format probe");
    if (blob.len >= 20 + 2 * 6) {
        /* A1R5G5B5: pixel 4 (0x12/0x34/0x56, opaque) packs as 2/6/10 behind
           the opacity bit, and pixel 1 (alpha 0x80) packs 0/31/0 without it. */
        ok(tiu_rd16le(blob.data + 20 + 2 * 4) == 0x88CA,
           "the inline word is 5-5-5 behind the opacity bit");
        ok(tiu_rd16le(blob.data + 20 + 2 * 1) == 0x03E0,
           "a pixel below full alpha packs with the opacity bit clear");
    } else {
        ok(0, "the inline word is 5-5-5 behind the opacity bit");
        ok(0, "a pixel below full alpha packs with the opacity bit clear");
    }

    /* An inline blob carries no signature, so --from must name it. */
    argv[0] = blob_path;
    argv[1] = (char *)"-o";
    argv[2] = back_path;
    argv[3] = (char *)"--from";
    argv[4] = (char *)"inline";
    rc = tiu_cmd_img_convert(5, argv);
    ok_rc(rc == TIU_OK, "convert inline -> bmp succeeds", rc, TIU_OK);
    tiu_buf_init(&back);
    ok(tiu_buf_read_file(back_path, &back) == TIU_OK, "the returned TI BMP is readable");
    memset(&got, 0, sizeof got);
    ok(tiu_img_bmp_decode(back.data, back.len, &got) == TIU_OK, "the returned TI BMP decodes");
    if (got.rgba && got.width == 3 && got.height == 2) {
        for (k = 0; k < 6; k++) {
            uint8_t src = (uint8_t)(icon.rgba[k] & 0xFF);
            uint8_t want = src == 255 ? 255 : 0;

            if ((uint8_t)(got.rgba[k] & 0xFF) != want) wrong_alpha++;
        }
        ok(wrong_alpha == 0, "every alpha came back as the one opacity bit, 0 or 255");
        ok(got.rgba[0] == 0xFF0000FFu, "an opaque pixel keeps its colour and its alpha");
        ok(got.rgba[1] == 0x00FF0000u, "the 0x80 alpha pixel came back fully transparent");
    } else {
        ok(0, "the returned TI BMP has 3x2 pixels");
        ok(0, "the returned TI BMP kept the opaque pixel");
        ok(0, "the returned TI BMP folded the 0x80 alpha pixel");
    }
    tiu_img_free(&got);
    tiu_img_free(&icon);
    tiu_buf_free(&blob);
    tiu_buf_free(&back);
    unlink(bmp_path);
    unlink(blob_path);
    unlink(back_path);
}

/* ---- 11. convert: stdin in, stdout out ---- */

static void test_convert_stdio(void) {
    tiu_buf png, piped, spool;
    char bmp_path[64];
    char *argv[6];
    int rc;

    temp_as(bmp_path, sizeof bmp_path, "sbmp", ".bmp");
    write_icon_png();
    tiu_buf_init(&png);
    if (tiu_buf_read_file(png_path, &png) != TIU_OK) exit(1);

    /* IN is "-": the bytes arrive on stdin, still sniffed. */
    stdin_from_bytes(png.data, png.len);
    argv[0] = (char *)"-";
    argv[1] = (char *)"-o";
    argv[2] = bmp_path;
    rc = tiu_cmd_img_convert(3, argv);
    stdin_restore();
    ok_rc(rc == TIU_OK, "convert reads the image from stdin", rc, TIU_OK);
    tiu_buf_init(&piped);
    ok(tiu_buf_read_file(bmp_path, &piped) == TIU_OK, "the piped conversion is readable");
    ok(tiu_img_bmp_probe(piped.data, piped.len), "the piped input became a TI BMP");

    /* OUT is "-": the bytes are the only thing on stdout, so the format has to
       be named; the result must be the same file the -o run produced. */
    stdout_capture();
    argv[0] = png_path;
    argv[1] = (char *)"-o";
    argv[2] = (char *)"-";
    argv[3] = (char *)"--to=bmp";
    rc = tiu_cmd_img_convert(4, argv);
    stdout_restore();
    ok_rc(rc == TIU_OK, "convert writes the image to stdout", rc, TIU_OK);
    capture_take(&spool);
    ok(same_bytes(&spool, &piped), "stdout carries the same bytes as the file");

    tiu_buf_free(&png);
    tiu_buf_free(&piped);
    tiu_buf_free(&spool);
    unlink(bmp_path);
}

/* ---- 12. convert: --json describes the run ---- */

/* The captured text is a file, so it has no terminator of its own. */
static int has_text(tiu_buf *b, const char *needle) {
    if (tiu_buf_put8(b, '\0') != TIU_OK) return 0;
    return strstr((const char *)b->data, needle) != NULL;
}

static void test_convert_json(void) {
    tiu_buf text;
    char bmp_path[64];
    char *argv[6];
    int rc;

    temp_as(bmp_path, sizeof bmp_path, "jbmp", ".bmp");
    write_icon_png();

    stdout_capture();
    argv[0] = png_path;
    argv[1] = (char *)"-o";
    argv[2] = bmp_path;
    argv[3] = (char *)"--json";
    rc = tiu_cmd_img_convert(4, argv);
    stdout_restore();
    ok_rc(rc == TIU_OK, "convert --json succeeds", rc, TIU_OK);
    capture_take(&text);
    tiu_g.json = false;               /* --json set the global switch */

    ok(text.len > 0 && *text.data == '{', "the JSON document is an object");
    ok(has_text(&text, "\"from\": \"png\""), "the JSON names the sniffed input format");
    ok(has_text(&text, "\"to\": \"ti-bmp\""), "the JSON names the derived output format");
    ok(has_text(&text, "\"width\": 3"), "the JSON carries the width");
    ok(has_text(&text, "\"height\": 2"), "the JSON carries the height");
    ok(has_text(&text, "\"bytes\": 72"), "the JSON carries the 54+3*3*2 byte count");
    ok(!has_text(&text, "dry_run"), "a real write says nothing about a dry run");

    tiu_buf_free(&text);
    unlink(bmp_path);
}

/* ---- 13. convert: an existing destination, and -n ---- */

static const char SENTINEL[] = "not an image";

static int file_holds(const char *path, const void *data, size_t len) {
    tiu_buf b;
    int same;

    tiu_buf_init(&b);
    if (tiu_buf_read_file(path, &b) != TIU_OK) return 0;
    same = b.len == len && (len == 0 || memcmp(b.data, data, len) == 0);
    tiu_buf_free(&b);
    return same;
}

static void test_convert_clobber_and_dry_run(void) {
    tiu_buf back;
    char bmp_path[64], dry_path[64];
    char *argv[6];
    int rc;

    temp_as(bmp_path, sizeof bmp_path, "kbmp", ".bmp");
    temp_as(dry_path, sizeof dry_path, "dbmp", ".bmp");
    write_icon_png();
    write_file(bmp_path, SENTINEL, sizeof SENTINEL - 1);

    /* No -f, and a redirected stdin cannot answer the prompt. */
    stdin_from_null();
    argv[0] = png_path;
    argv[1] = (char *)"-o";
    argv[2] = bmp_path;
    rc = tiu_cmd_img_convert(3, argv);
    stdin_restore();
    ok_rc(rc == TIU_E_USAGE, "convert refuses to clobber without -f", rc, TIU_E_USAGE);
    ok(file_holds(bmp_path, SENTINEL, sizeof SENTINEL - 1),
       "the refused destination keeps its bytes");

    /* -f is the answer. */
    argv[3] = (char *)"-f";
    rc = tiu_cmd_img_convert(4, argv);
    ok_rc(rc == TIU_OK, "convert overwrites with -f", rc, TIU_OK);
    tiu_buf_init(&back);
    ok(tiu_buf_read_file(bmp_path, &back) == TIU_OK && tiu_img_bmp_probe(back.data, back.len),
       "-f replaced the destination with the converted image");
    tiu_buf_free(&back);

    /* -n reports and creates nothing. */
    argv[0] = png_path;
    argv[1] = (char *)"-o";
    argv[2] = dry_path;
    argv[3] = (char *)"-n";
    rc = tiu_cmd_img_convert(4, argv);
    tiu_g.dry_run = false;            /* -n set the global switch */
    ok_rc(rc == TIU_OK, "convert -n reports and does nothing", rc, TIU_OK);
    ok(access(dry_path, F_OK) != 0, "-n created no output file");

    unlink(bmp_path);
}

/* ---- 14. convert: a bad input leaves the destination alone ---- */

static void test_convert_bad_input(void) {
    tiu_buf png;
    char bmp_path[64];
    char *argv[6];
    size_t cut;
    int rc, rejected = 0, total = 0;

    temp_as(bmp_path, sizeof bmp_path, "xbmp", ".bmp");
    write_icon_png();
    tiu_buf_init(&png);
    if (tiu_buf_read_file(png_path, &png) != TIU_OK) exit(1);
    write_file(bmp_path, SENTINEL, sizeof SENTINEL - 1);

    /* A PNG cut in half: a chunk declares more bytes than are left. -f is
       passed, so the format error is the only thing that can refuse it. */
    write_file(png_path, png.data, png.len / 2);
    argv[0] = png_path;
    argv[1] = (char *)"-o";
    argv[2] = bmp_path;
    argv[3] = (char *)"-f";
    rc = tiu_cmd_img_convert(4, argv);
    ok_rc(rc == TIU_E_FORMAT, "a truncated PNG fails with TIU_E_FORMAT", rc, TIU_E_FORMAT);
    ok(file_holds(bmp_path, SENTINEL, sizeof SENTINEL - 1),
       "the truncated attempt left the destination untouched");

    /* Every other cut too: a short image is an error, never a partial decode. */
    for (cut = 1; cut < png.len; cut++) {
        write_file(png_path, png.data, cut);
        total++;
        if (tiu_cmd_img_convert(4, argv) != TIU_OK) rejected++;
    }
    ok(rejected == total, "every truncated PNG is refused");
    ok(file_holds(bmp_path, SENTINEL, sizeof SENTINEL - 1),
       "no truncated attempt touched the destination");

    /* Noise has no signature and --from names none. */
    write_file(png_path, "this is not an image", 20);
    rc = tiu_cmd_img_convert(4, argv);
    ok_rc(rc == TIU_E_FORMAT, "convert refuses input with no known signature", rc,
          TIU_E_FORMAT);
    ok(file_holds(bmp_path, SENTINEL, sizeof SENTINEL - 1),
       "the signature refusal left the destination untouched");

    tiu_buf_free(&png);
    unlink(bmp_path);
}

/* ---- 15. convert: the usage refusals ---- */

static void test_convert_usage(void) {
    char *argv[6];
    int rc;

    write_icon_png();

    argv[0] = png_path;
    rc = tiu_cmd_img_convert(1, argv);
    ok_rc(rc == TIU_E_USAGE, "convert without -o is a usage error", rc, TIU_E_USAGE);

    /* A pipe has no suffix and a raw blob has no signature: --to is required. */
    argv[0] = png_path;
    argv[1] = (char *)"-o";
    argv[2] = (char *)"-";
    rc = tiu_cmd_img_convert(3, argv);
    ok_rc(rc == TIU_E_USAGE, "-o - without --to is a usage error", rc, TIU_E_USAGE);

    argv[3] = (char *)"--to";
    argv[4] = (char *)"bmp";
    argv[5] = (char *)"--json";
    rc = tiu_cmd_img_convert(6, argv);
    tiu_g.json = false;
    ok_rc(rc == TIU_E_USAGE, "--json with -o - is a usage error", rc, TIU_E_USAGE);

    /* An unknown extension names no encoder. */
    argv[0] = png_path;
    argv[1] = (char *)"-o";
    argv[2] = (char *)"/tmp/ti-imgw-unused.xyz";
    rc = tiu_cmd_img_convert(3, argv);
    ok_rc(rc == TIU_E_USAGE, "an unknown output extension is a usage error", rc, TIU_E_USAGE);

    /* A format nobody implements, named on either side. */
    argv[2] = (char *)"/tmp/ti-imgw-unused.bmp";
    argv[3] = (char *)"--to";
    argv[4] = (char *)"webp";
    rc = tiu_cmd_img_convert(5, argv);
    ok_rc(rc == TIU_E_USAGE, "--to webp is a usage error", rc, TIU_E_USAGE);
    argv[3] = (char *)"--from";
    rc = tiu_cmd_img_convert(5, argv);
    ok_rc(rc == TIU_E_USAGE, "--from webp is a usage error", rc, TIU_E_USAGE);

    /* Two inputs. */
    argv[0] = png_path;
    argv[1] = png_path;
    argv[2] = (char *)"-o";
    argv[3] = (char *)"/tmp/ti-imgw-unused.bmp";
    rc = tiu_cmd_img_convert(4, argv);
    ok_rc(rc == TIU_E_USAGE, "two inputs are a usage error", rc, TIU_E_USAGE);

    /* After -- nothing is an option, so -o is a second positional. */
    argv[0] = (char *)"--";
    argv[1] = png_path;
    argv[2] = (char *)"-o";
    argv[3] = (char *)"/tmp/ti-imgw-unused.bmp";
    rc = tiu_cmd_img_convert(4, argv);
    ok_rc(rc == TIU_E_USAGE, "-- ends the options and -o becomes an argument", rc,
          TIU_E_USAGE);

    argv[0] = png_path;
    argv[1] = (char *)"--nonsense";
    rc = tiu_cmd_img_convert(2, argv);
    ok_rc(rc == TIU_E_USAGE, "an unknown option is a usage error", rc, TIU_E_USAGE);
}

int main(void) {
    tiu_img seed;
    tiu_buf bmp;
    static char ref_path[64];

    make_temp(tns_path, sizeof tns_path, "tns");
    make_temp(png_path, sizeof png_path, "png");
    make_temp(ref_path, sizeof ref_path, "ref");

    /* The reference container, open for the whole run. */
    make_seed(&seed);
    tiu_buf_init(&bmp);
    if (tiu_img_bmp_encode(&seed, &bmp) != TIU_OK) exit(1);
    build_container(ref_path, &bmp);
    tiu_buf_free(&bmp);
    tiu_img_free(&seed);
    if (!reopen_container(ref_path, &ref_raw, &ref_z)) {
        printf("FAIL  reference container does not reopen\n");
        return 1;
    }

    test_add_roundtrip();
    test_rm_roundtrip();
    test_rm_refusals();
    test_rm_case_insensitive_name();
    test_add_failures();
    test_png_variants();
    test_png_truncation();
    test_name_forms();
    test_add_stdin();
    test_convert_roundtrip();
    test_convert_inline();
    test_convert_stdio();
    test_convert_json();
    test_convert_clobber_and_dry_run();
    test_convert_bad_input();
    test_convert_usage();

    close_container(&ref_raw, &ref_z);
    unlink(ref_path);
    unlink(tns_path);
    unlink(png_path);
    tiu_buf_free(&before);

    if (failures) {
        printf("test_img_write: %d failure(s) in %d check(s)\n", failures, checks);
        return 1;
    }
    printf("test_img_write: all %d checks passed\n", checks);
    return 0;
}
