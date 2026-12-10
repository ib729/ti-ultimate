/* .tns container reader.
 *
 * Three sources of truth: the real document tns-tool-wasm/convert/plantilla.tns
 * (read only, *TIMLP0900, three entries, entry 0 method 0x0D), containers built
 * byte by byte here so every field can be corrupted on purpose, and every
 * truncation of both. Truncation is checked at every byte offset: a parser that
 * survives the cuts survives the wild.
 */
#include "cli.h"
#include "common/alloc.h"
#include "common/buf.h"
#include "common/endian.h"
#include "common/err.h"
#include "common/zio.h"
#include "tns/zip.h"
#include <stdio.h>
#include <string.h>

#define MAX_ITEMS 4
#define PK_LOCAL  "PK\003\004"
#define PK_EOCD   "PK\005\006"

static int failures;
static int checks;

static void check(int cond, const char *what, int line) {
    checks++;
    if (!cond) {
        failures++;
        printf("FAIL line %d: %s\n", line, what);
    }
}

#define CHECK(cond) check((cond) ? 1 : 0, #cond, __LINE__)

static bool closed(const tiu_zip *z) {
    return z->entries == NULL && z->count == 0 && z->data == NULL && z->size == 0
           && !z->mangled_first && z->version == 0;
}

static bool open_ok(const uint8_t *img, size_t len, tiu_zip *z, int line) {
    int rc = tiu_zip_open(img, len, z);

    checks++;
    if (rc != TIU_OK) {
        failures++;
        printf("FAIL line %d: open failed: %s\n", line, tiu_error_str());
        return false;
    }
    return true;
}

#define OPEN_OK(img, len, z) open_ok((const uint8_t *)(img), (len), (z), __LINE__)

static void must_fail(const uint8_t *img, size_t len, const char *what, int line) {
    tiu_zip z;
    int rc = tiu_zip_open(img, len, &z);

    checks++;
    if (rc == TIU_OK) {
        failures++;
        printf("FAIL line %d: %s was accepted\n", line, what);
        tiu_zip_close(&z);
        return;
    }
    if (tiu_error_str()[0] == '\0') {
        failures++;
        printf("FAIL line %d: %s failed with an empty message\n", line, what);
    }
    if (!closed(&z)) {
        failures++;
        printf("FAIL line %d: %s left a half-open container\n", line, what);
    }
    tiu_zip_close(&z);
}

#define MUST_FAIL(img, len, what) must_fail((const uint8_t *)(img), (len), (what), __LINE__)

/* ---- container builder -------------------------------------------------- */

typedef struct {
    const char *name;
    size_t      name_len;    /* 0: strlen(name) */
    uint16_t    method;
    uint16_t    flags;
    uint16_t    dos_time;
    uint16_t    dos_date;
    uint32_t    crc32;
    uint32_t    usize;
    const char *payload;     /* bytes as stored */
    size_t      payload_len;
} bitem;

typedef struct {
    const char *tag;         /* 10-byte "*TIMLP0900", or NULL for a stock ZIP */
    long        shift;       /* added to every stored local-header offset */
    long        csize_delta; /* added to both declared compressed sizes */
    long        cd_size_delta;
    long        cd_off_delta;
    int         total_delta;
    bool        zip_trailer; /* "PK\5\6" instead of "TIPD" */
    const char *tail;        /* bytes after the trailer */
    long        comment_delta;
} bopts;

typedef struct {
    uint8_t *p;
    size_t   len, cap;
} sink;

static void sink_put(sink *s, const void *p, size_t n) {
    if (n == 0) return;
    if (s->len + n > s->cap) {
        size_t want = s->cap ? s->cap : 256;
        uint8_t *grown;

        while (want < s->len + n) want *= 2;
        grown = tiu_realloc(s->p, want);
        if (!grown) {
            printf("FAIL builder out of memory\n");
            failures++;
            return;
        }
        s->p = grown;
        s->cap = want;
    }
    memcpy(s->p + s->len, p, n);
    s->len += n;
}

static void put16(sink *s, uint16_t v) {
    uint8_t b[2];

    tiu_wr16le(b, v);
    sink_put(s, b, sizeof b);
}

static void put32(sink *s, uint32_t v) {
    uint8_t b[4];

    tiu_wr32le(b, v);
    sink_put(s, b, sizeof b);
}

static size_t item_name_len(const bitem *it) {
    return it->name_len ? it->name_len : strlen(it->name);
}

/* Build a container. The defaults produce the shape a real writer produces:
   "*TIMLP0900" first, true absolute offsets, "TIPD" trailer, no comment. */
static uint8_t *build(const bitem *items, size_t n, const bopts *opt, size_t *len_out) {
    bopts plain;
    const bopts *o = opt;
    sink s;
    size_t off[MAX_ITEMS];
    size_t i, cd_start, cd_size;

    memset(&plain, 0, sizeof plain);
    if (!o) o = &plain;
    memset(&s, 0, sizeof s);
    if (n == 0 || n > MAX_ITEMS) {
        printf("FAIL builder: %zu items\n", n);
        failures++;
        *len_out = 0;
        return NULL;
    }
    for (i = 0; i < n; i++) {
        const bitem *it = &items[i];
        size_t nl = item_name_len(it);

        off[i] = s.len;
        if (i == 0 && o->tag) sink_put(&s, o->tag, 10);
        else sink_put(&s, PK_LOCAL, 4);
        put16(&s, 20);                              /* version needed */
        put16(&s, it->flags);
        put16(&s, it->method);
        put16(&s, it->dos_time);
        put16(&s, it->dos_date);
        put32(&s, it->crc32);
        put32(&s, (uint32_t)((long)it->payload_len + o->csize_delta));
        put32(&s, it->usize);
        put16(&s, (uint16_t)nl);
        put16(&s, 0);                               /* extra length */
        if (nl) sink_put(&s, it->name, nl);
        if (it->payload_len) sink_put(&s, it->payload, it->payload_len);
    }
    cd_start = s.len;
    for (i = 0; i < n; i++) {
        const bitem *it = &items[i];
        size_t nl = item_name_len(it);

        put32(&s, 0x02014B50u);                     /* PK\1\2 */
        put16(&s, 20);                              /* version made by */
        put16(&s, 20);                              /* version needed */
        put16(&s, it->flags);
        put16(&s, it->method);
        put16(&s, it->dos_time);
        put16(&s, it->dos_date);
        put32(&s, it->crc32);
        put32(&s, (uint32_t)((long)it->payload_len + o->csize_delta));
        put32(&s, it->usize);
        put16(&s, (uint16_t)nl);
        put16(&s, 0);                               /* extra */
        put16(&s, 0);                               /* comment */
        put16(&s, 0);                               /* disk start */
        put16(&s, 1);                               /* internal attrs */
        put32(&s, 0x20u);                           /* external attrs */
        {
            /* A writer never stores a negative offset, so the first entry of a
               shifted container keeps 0 and only the later ones move. */
            long stored = (long)off[i] + o->shift;

            put32(&s, (uint32_t)(stored < 0 ? 0 : stored));
        }
        if (nl) sink_put(&s, it->name, nl);
    }
    cd_size = s.len - cd_start;

    sink_put(&s, o->zip_trailer ? PK_EOCD : "TIPD", 4);
    put16(&s, 0);                                   /* this disk */
    put16(&s, 0);                                   /* disk with the directory */
    put16(&s, (uint16_t)n);                         /* entries on this disk */
    put16(&s, (uint16_t)((long)n + o->total_delta));/* entries in total */
    put32(&s, (uint32_t)((long)cd_size + o->cd_size_delta));
    put32(&s, (uint32_t)((long)cd_start + o->cd_off_delta));
    put16(&s, (uint16_t)((o->tail ? (long)strlen(o->tail) : 0L) + o->comment_delta));
    if (o->tail) sink_put(&s, o->tail, strlen(o->tail));

    *len_out = s.len;
    return s.p;
}

/* ---- the real document -------------------------------------------------- */

static int load(const char *const *paths, size_t n, tiu_buf *out) {
    size_t i;

    tiu_buf_init(out);
    for (i = 0; i < n; i++) {
        tiu_buf_free(out);
        tiu_buf_init(out);
        if (tiu_buf_read_file(paths[i], out) == TIU_OK && out->len > 0) return 0;
    }
    tiu_buf_free(out);
    tiu_buf_init(out);
    return -1;
}

static int load_plantilla(tiu_buf *out) {
    static const char *const paths[] = {
        "tns-tool-wasm/convert/plantilla.tns",
        "../tns-tool-wasm/convert/plantilla.tns",
        "../../tns-tool-wasm/convert/plantilla.tns"
    };

    return load(paths, sizeof paths / sizeof paths[0], out);
}

static int load_prg(tiu_buf *out) {
    static const char *const paths[] = {
        "tns-tool-wasm/tests/fixtures/colors_ndless.tns",
        "../tns-tool-wasm/tests/fixtures/colors_ndless.tns",
        "../../tns-tool-wasm/tests/fixtures/colors_ndless.tns"
    };

    return load(paths, sizeof paths / sizeof paths[0], out);
}

static void test_real_document(void) {
    tiu_buf file;
    tiu_zip z;
    tiu_buf stored, plain;
    const tiu_zip_entry *e;
    int rc;

    if (load_plantilla(&file) != 0) {
        /* The real document lives in a gitignored reference checkout. Its
           absence is not a failure of this tree. */
        printf("skip  real document fixture not present\n");
        return;
    }
    if (!OPEN_OK(file.data, file.len, &z)) {
        tiu_buf_free(&file);
        return;
    }

    CHECK(z.mangled_first);
    CHECK(z.version == 0x0900u);
    CHECK(z.count == 3);
    CHECK(z.data == file.data);
    CHECK(z.size == file.len);

    e = &z.entries[0];
    CHECK(strcmp(e->name, "Document.xml") == 0);
    CHECK(e->method == 0x0D);                  /* TI encrypted, stored */
    CHECK(e->csize == 509);
    CHECK(e->usize == 1152);
    CHECK(e->crc32 == 0x6D43D28Cu);
    CHECK(e->data_off == 48);                  /* 10-byte tag + 26 + name */
    CHECK(e->dos_time != 0 && e->dos_date != 0);
    CHECK(e->version_needed == 20);

    e = &z.entries[1];
    CHECK(strcmp(e->name, "Problem1.xml") == 0);
    CHECK(e->method == 0x0D);
    CHECK(e->csize == 322);
    CHECK(e->usize == 701);
    CHECK(e->crc32 == 0x1FDDF213u);
    CHECK(e->data_off == 0x22D + 30 + 12);

    e = &z.entries[2];
    CHECK(strcmp(e->name, "q.py") == 0);
    CHECK(e->method == 8);
    CHECK(e->csize == 2510);
    CHECK(e->usize == 13757);
    CHECK(e->crc32 == 0x0072D542u);

    CHECK(tiu_zip_index(&z, "Document.xml") == 0);
    CHECK(tiu_zip_index(&z, "q.py") == 2);
    CHECK(tiu_zip_index(&z, "q.pz") == -1);
    CHECK(tiu_zip_index(&z, "") == -1);
    CHECK(tiu_zip_find(&z, "Problem1.xml") == &z.entries[1]);
    CHECK(tiu_zip_find(&z, "nope") == NULL);

    /* Raw bytes are the stored bytes: q.py is method 8, so inflating them must
       give exactly the declared plaintext back, CRC and all. */
    tiu_buf_init(&stored);
    tiu_buf_init(&plain);
    rc = tiu_zip_raw(&z, &z.entries[2], &stored);
    CHECK(rc == TIU_OK);
    CHECK(stored.len == 2510);
    if (rc == TIU_OK) {
        rc = tiu_inflate(stored.data, stored.len, z.entries[2].usize, &plain);
        CHECK(rc == TIU_OK);
        CHECK(plain.len == 13757);
        CHECK(tiu_crc32(plain.data, plain.len) == z.entries[2].crc32);
    }
    /* A second call into the same buffer replaces, never appends. */
    rc = tiu_zip_raw(&z, &z.entries[2], &stored);
    CHECK(rc == TIU_OK);
    CHECK(stored.len == 2510);

    /* Method 13 payloads are handed over as stored, still encrypted. */
    rc = tiu_zip_raw(&z, &z.entries[0], &stored);
    CHECK(rc == TIU_OK);
    CHECK(stored.len == 509);
    CHECK(tiu_rd32be(stored.data + 0) == tiu_rd32be(file.data + 0x30));
    CHECK(memcmp(stored.data, file.data + 0x30, 509) == 0);

    tiu_buf_free(&plain);
    tiu_buf_free(&stored);
    tiu_zip_close(&z);
    CHECK(closed(&z));
    tiu_zip_close(&z);                         /* idempotent */
    tiu_buf_free(&file);
}

/* ---- truncation --------------------------------------------------------- */

static void test_real_truncation(void) {
    tiu_buf file;
    size_t cut;
    int accepted = 0, silent = 0, leaked = 0;

    if (load_plantilla(&file) != 0) {
        /* The real document lives in a gitignored reference checkout. Its
           absence is not a failure of this tree. */
        printf("skip  real document fixture not present\n");
        return;
    }
    for (cut = 0; cut < file.len; cut++) {
        tiu_zip z;
        int rc = tiu_zip_open(file.data, cut, &z);

        if (rc == TIU_OK) {
            accepted++;
            tiu_zip_close(&z);
            continue;
        }
        if (tiu_error_str()[0] == '\0') silent++;
        tiu_zip_close(&z);
        if (!closed(&z)) leaked++;
        checks++;
    }
    if (accepted) printf("FAIL  %d truncated prefixes were accepted\n", accepted);
    if (silent) printf("FAIL  %d prefixes failed without a message\n", silent);
    if (leaked) printf("FAIL  %d prefixes left a half-open container\n", leaked);
    failures += accepted + silent + leaked;

    /* The whole file still opens, so the loop above did not just measure a
       reader that rejects everything. */
    {
        tiu_zip z;

        CHECK(tiu_zip_open(file.data, file.len, &z) == TIU_OK);
        CHECK(z.count == 3);
        tiu_zip_close(&z);
    }
    tiu_buf_free(&file);
}

/* ---- things that are not documents -------------------------------------- */

static void test_not_a_document(void) {
    tiu_zip z;
    tiu_buf file;
    uint8_t prg[4] = { 'P', 'R', 'G', 0x00 };
    uint8_t zeros[512];
    uint8_t tag_only[20];
    uint8_t trailer_only[22];
    size_t i;

    CHECK(tiu_zip_open(NULL, 0, &z) == TIU_E_USAGE);
    CHECK(closed(&z));
    tiu_zip_close(&z);

    MUST_FAIL("", 0, "empty file");
    printf("      empty: %s\n", tiu_error_str());

    MUST_FAIL(prg, sizeof prg, "PRG\\0 stub");
    printf("      PRG\\0: %s\n", tiu_error_str());

    memset(zeros, 0, sizeof zeros);
    MUST_FAIL(zeros, sizeof zeros, "512 zero bytes");

    memcpy(tag_only, "*TIMLP0900", 10);
    for (i = 10; i < sizeof tag_only; i++) tag_only[i] = 0;
    MUST_FAIL(tag_only, sizeof tag_only, "tag with no body");

    /* A TIPD trailer whose directory is empty or missing gets its own
       message: the file is a container, just not a usable one. */
    memcpy(trailer_only, "TIPD", 4);
    memset(trailer_only + 4, 0, sizeof trailer_only - 4);
    MUST_FAIL(trailer_only, sizeof trailer_only, "TIPD with no directory");
    printf("      empty directory: %s\n", tiu_error_str());
    CHECK(strstr(tiu_error_str(), "central directory") != NULL);

    if (load_prg(&file) == 0) {
        MUST_FAIL(file.data, file.len, "Ndless PRG fixture");
        printf("      Ndless PRG fixture: %s\n", tiu_error_str());
        tiu_buf_free(&file);
    } else {
        printf("      (skipped the Ndless PRG fixture: not found)\n");
    }
}

/* ---- synthetic containers ----------------------------------------------- */

static const char PAYLOAD0[] = "\x0f\xce\xd8\xd2\x81\x06\x86\x5b";
static const char PAYLOAD1[] = "q.py bytes";

static void item_document(bitem *it) {
    memset(it, 0, sizeof *it);
    it->name = "Document.xml";
    it->method = 0x0D;
    it->payload = PAYLOAD0;
    it->payload_len = 8;
    it->usize = 4242;
    it->crc32 = 0xDEADBEEFu;
    it->dos_time = 0x6A5Cu;
    it->dos_date = 0x5121u;
}

static void item_second(bitem *it) {
    memset(it, 0, sizeof *it);
    it->name = "q.py";
    it->method = 8;
    it->payload = PAYLOAD1;
    it->payload_len = 9;
    it->usize = 700;
    it->crc32 = 0x0000BEEFu;
    it->dos_time = 0x6A5Du;
    it->dos_date = 0x5121u;
}

static void test_synthetic_single(void) {
    bitem it;
    bopts o;
    uint8_t *img;
    size_t len = 0;
    tiu_zip z;
    tiu_buf raw;

    item_document(&it);
    memset(&o, 0, sizeof o);
    o.tag = "*TIMLP0900";
    img = build(&it, 1, &o, &len);
    if (!img) return;

    if (OPEN_OK(img, len, &z)) {
        CHECK(z.count == 1);
        CHECK(z.mangled_first);
        CHECK(z.version == 0x0900u);
        CHECK(strcmp(z.entries[0].name, "Document.xml") == 0);
        CHECK(z.entries[0].method == 0x0D);
        CHECK(z.entries[0].csize == 8);
        CHECK(z.entries[0].usize == 4242);
        CHECK(z.entries[0].crc32 == 0xDEADBEEFu);
        CHECK(z.entries[0].dos_time == 0x6A5Cu);
        CHECK(z.entries[0].dos_date == 0x5121u);
        CHECK(z.entries[0].data_off == 10 + 26 + 12);
        CHECK(z.entries[0].data_off + z.entries[0].csize + 46 + 12 + 22 == len);

        tiu_buf_init(&raw);
        CHECK(tiu_zip_raw(&z, &z.entries[0], &raw) == TIU_OK);
        CHECK(raw.len == 8);
        CHECK(memcmp(raw.data, PAYLOAD0, 8) == 0);
        tiu_buf_free(&raw);
        tiu_zip_close(&z);
        CHECK(closed(&z));
    }
    tiu_free(img);
}

/* The trap: a writer that counted the tag as a standard signature stores every
   offset six bytes away from the truth. Both neighbouring readings are tried
   and the local header wins on the fields the two records share. */
static void test_synthetic_shifted_offsets(void) {
    bitem items[2];
    long shifts[2] = { -6, 6 };
    size_t k;

    item_document(&items[0]);
    item_second(&items[1]);
    for (k = 0; k < 2; k++) {
        bopts o;
        uint8_t *img;
        size_t len = 0;
        tiu_zip z;

        memset(&o, 0, sizeof o);
        o.tag = "*TIMLP0900";
        o.shift = shifts[k];
        img = build(items, 2, &o, &len);
        if (!img) return;
        if (OPEN_OK(img, len, &z)) {
            CHECK(z.count == 2);
            CHECK(z.entries[0].method == 0x0D);
            CHECK(z.entries[1].method == 8);
            CHECK(z.entries[1].data_off == z.entries[0].data_off + 8 + 4 + 26 + 4);
            CHECK(strcmp(z.entries[1].name, "q.py") == 0);
            CHECK(z.entries[1].csize == 9);
            CHECK(z.entries[1].usize == 700);
            tiu_zip_close(&z);
        }
        tiu_free(img);
    }
}

/* A stock ZIP carrying the extension: every local header is PK\3\4, the
   trailer is still TIPD, and mangled_first must say so. */
static void test_synthetic_plain_zip(void) {
    bitem it;
    bopts o;
    uint8_t *img;
    size_t len = 0;
    tiu_zip z;

    item_document(&it);
    memset(&o, 0, sizeof o);
    o.tag = NULL;
    img = build(&it, 1, &o, &len);
    if (!img) return;
    if (OPEN_OK(img, len, &z)) {
        CHECK(!z.mangled_first);
        CHECK(z.version == 0);
        CHECK(z.count == 1);
        CHECK(z.entries[0].data_off == 4 + 26 + 12);
        tiu_zip_close(&z);
    }
    tiu_free(img);

    /* Same bytes with a PK\5\6 trailer: the reader accepts both signatures. */
    o.zip_trailer = true;
    img = build(&it, 1, &o, &len);
    if (!img) return;
    if (OPEN_OK(img, len, &z)) {
        CHECK(!z.mangled_first);
        CHECK(z.count == 1);
        tiu_zip_close(&z);
    }
    tiu_free(img);
}

static void test_synthetic_trailer_variants(void) {
    bitem it;
    bopts o;
    uint8_t *img;
    size_t len = 0;
    tiu_zip z;

    item_document(&it);

    /* A real archive comment after the trailer is skipped, not confused. */
    memset(&o, 0, sizeof o);
    o.tag = "*TIMLP0900";
    o.tail = "TIPD inside a comment PK\005\006";
    img = build(&it, 1, &o, &len);
    if (!img) return;
    if (OPEN_OK(img, len, &z)) {
        CHECK(z.count == 1);
        CHECK(z.version == 0x0900u);
        tiu_zip_close(&z);
    }
    tiu_free(img);

    /* A comment length that lies past the end of the file is not a trailer. */
    o.comment_delta = 40;
    img = build(&it, 1, &o, &len);
    if (!img) return;
    MUST_FAIL(img, len, "comment running past EOF");
    tiu_free(img);

    /* A wrong directory offset is recovered from the declared size. */
    memset(&o, 0, sizeof o);
    o.tag = "*TIMLP0900";
    o.cd_off_delta = 1000;
    img = build(&it, 1, &o, &len);
    if (!img) return;
    if (OPEN_OK(img, len, &z)) {
        CHECK(z.count == 1);
        CHECK(z.entries[0].csize == 8);
        tiu_zip_close(&z);
    }
    tiu_free(img);

    /* A wrong directory size falls back to the stored offset. */
    o.cd_off_delta = 0;
    o.cd_size_delta = 6;
    img = build(&it, 1, &o, &len);
    if (!img) return;
    if (OPEN_OK(img, len, &z)) {
        CHECK(z.count == 1);
        tiu_zip_close(&z);
    }
    tiu_free(img);
}

static void test_synthetic_hostile(void) {
    bitem it;
    bopts o;
    uint8_t *img;
    size_t len = 0;
    tiu_zip z;
    char longname[257];
    char nulseq[4] = { 'a', '\0', 'b', '\0' };

    item_document(&it);
    memset(&o, 0, sizeof o);
    o.tag = "*TIMLP0900";

    /* One entry declared, two recorded. */
    o.total_delta = 1;
    img = build(&it, 1, &o, &len);
    if (!img) return;
    MUST_FAIL(img, len, "entry count larger than the directory");
    tiu_free(img);

    /* A payload that claims far more bytes than the file holds. */
    memset(&o, 0, sizeof o);
    o.tag = "*TIMLP0900";
    o.csize_delta = 100000;
    img = build(&it, 1, &o, &len);
    if (!img) return;
    MUST_FAIL(img, len, "payload past the end of the file");
    tiu_free(img);

    /* A stored offset no local header sits at, nor six bytes either side. */
    o.csize_delta = 0;
    o.shift = 100;
    img = build(&it, 1, &o, &len);
    if (!img) return;
    MUST_FAIL(img, len, "stored offset with no local header");
    tiu_free(img);

    /* A tag whose version digits are not hex is not a .tns. */
    o.shift = 0;
    o.tag = "*TIMLPZZZZ";
    img = build(&it, 1, &o, &len);
    if (!img) return;
    MUST_FAIL(img, len, "*TIMLP with non-hex digits");
    tiu_free(img);

    /* Independent of case, and read rather than assumed. */
    o.tag = "*TIMLPa1b2";
    img = build(&it, 1, &o, &len);
    if (!img) return;
    if (OPEN_OK(img, len, &z)) {
        CHECK(z.version == 0xA1B2u);
        CHECK(z.mangled_first);
        tiu_zip_close(&z);
    }
    tiu_free(img);

    /* Names: empty, NUL inside, and past the 255-byte field. */
    memset(&o, 0, sizeof o);
    o.tag = "*TIMLP0900";
    o.total_delta = 0;

    it.name = "";
    img = build(&it, 1, &o, &len);
    if (!img) return;
    MUST_FAIL(img, len, "empty entry name");
    tiu_free(img);

    it.name = nulseq;
    it.name_len = 3;
    img = build(&it, 1, &o, &len);
    if (!img) return;
    MUST_FAIL(img, len, "NUL inside an entry name");
    tiu_free(img);

    memset(longname, 'n', 256);
    longname[256] = '\0';
    item_document(&it);
    it.name = longname;
    it.name_len = 256;
    img = build(&it, 1, &o, &len);
    if (!img) return;
    MUST_FAIL(img, len, "256-byte entry name");
    tiu_free(img);
}

static void test_synthetic_truncation(void) {
    bitem items[2];
    bopts o;
    uint8_t *img;
    size_t len = 0, cut;
    int accepted = 0;

    item_document(&items[0]);
    item_second(&items[1]);
    memset(&o, 0, sizeof o);
    o.tag = "*TIMLP0900";
    img = build(items, 2, &o, &len);
    if (!img) return;

    for (cut = 0; cut < len; cut++) {
        tiu_zip z;
        int rc = tiu_zip_open(img, cut, &z);

        if (rc == TIU_OK) {
            accepted++;
            tiu_zip_close(&z);
            continue;
        }
        tiu_zip_close(&z);
        if (!closed(&z)) {
            printf("FAIL  %zu-byte prefix left a half-open container\n", cut);
            failures++;
        }
        checks++;
    }
    if (accepted) {
        printf("FAIL  %d truncated synthetic prefixes were accepted\n", accepted);
        failures++;
    }
    {
        tiu_zip z;

        CHECK(tiu_zip_open(img, len, &z) == TIU_OK);
        CHECK(z.count == 2);
        tiu_zip_close(&z);
    }
    tiu_free(img);
}

/* ---- API misuse --------------------------------------------------------- */

static void test_api_misuse(void) {
    bitem it;
    bopts o;
    uint8_t *img;
    size_t len = 0;
    tiu_zip z, other;
    tiu_zip_entry foreign;
    tiu_buf buf;

    item_document(&it);
    memset(&o, 0, sizeof o);
    o.tag = "*TIMLP0900";
    img = build(&it, 1, &o, &len);
    if (!img) return;

    CHECK(tiu_zip_open(img, len, NULL) == TIU_E_USAGE);
    CHECK(tiu_zip_index(NULL, "Document.xml") == -1);
    CHECK(tiu_zip_find(NULL, "Document.xml") == NULL);
    tiu_zip_close(NULL);

    memset(&z, 0, sizeof z);
    CHECK(tiu_zip_index(&z, "Document.xml") == -1);
    CHECK(tiu_zip_find(&z, "Document.xml") == NULL);
    CHECK(tiu_zip_index(&z, NULL) == -1);
    CHECK(tiu_zip_find(&z, NULL) == NULL);

    if (OPEN_OK(img, len, &z)) {
        tiu_buf_init(&buf);
        CHECK(tiu_zip_index(&z, NULL) == -1);

        memset(&foreign, 0, sizeof foreign);
        memset(&other, 0, sizeof other);
        CHECK(tiu_zip_raw(&z, &foreign, &buf) == TIU_E_USAGE);
        CHECK(tiu_zip_raw(&z, NULL, &buf) == TIU_E_USAGE);
        CHECK(tiu_zip_raw(&z, &z.entries[0], NULL) == TIU_E_USAGE);
        CHECK(tiu_zip_raw(NULL, &z.entries[0], &buf) == TIU_E_USAGE);
        CHECK(tiu_zip_raw(&other, &z.entries[0], &buf) == TIU_E_USAGE);

        /* A pointer past the end of the entry array is not an entry. */
        CHECK(tiu_zip_raw(&z, &z.entries[1], &buf) == TIU_E_USAGE);
        tiu_buf_free(&buf);

        {
            tiu_zip_entry *saved = z.entries;

            tiu_zip_close(&z);
            tiu_buf_init(&buf);
            CHECK(tiu_zip_raw(&z, saved, &buf) == TIU_E_USAGE);
            tiu_buf_free(&buf);
        }
    }
    tiu_free(img);
}

int main(void) {
    test_real_document();
    test_real_truncation();
    test_not_a_document();
    test_synthetic_single();
    test_synthetic_shifted_offsets();
    test_synthetic_plain_zip();
    test_synthetic_trailer_variants();
    test_synthetic_hostile();
    test_synthetic_truncation();
    test_api_misuse();

    if (failures) {
        printf("test_zip: %d failures in %d checks\n", failures, checks);
        return 1;
    }
    printf("test_zip: all %d checks passed\n", checks);
    return 0;
}
