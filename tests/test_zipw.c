/* .tns ZIP writer: structural checks with a local parser.
   Deliberately independent of src/tns/zip.c, which is a separate unit. */
#include "cli.h"
#include "common/alloc.h"
#include "common/buf.h"
#include "common/endian.h"
#include "tns/zipw.h"
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

#define MANGLE      10   /* "*TIMLP" + 4 hex digits */
#define LOCAL_BODY  26
#define CENTRAL_REC 46
#define EOCD_LEN    22

static const uint8_t SIG_LOCAL[4]   = { 'P', 'K', 0x03, 0x04 };
static const uint8_t SIG_CENTRAL[4] = { 'P', 'K', 0x01, 0x02 };
static const uint8_t SIG_EOCD[4]    = { 'T', 'I', 'P', 'D' };

typedef struct {
    char     name[256];
    uint16_t method, flags, version_needed, dos_time, dos_date;
    uint32_t crc32, csize, usize, loff;
    size_t   data_off;
} zent;

typedef struct {
    zent     e[8];
    size_t   n;
    uint32_t cd_off, cd_size;
    size_t   eocd_off;
} zarc;

static int g_fail;

static void fail(const char *what, int line) {
    printf("FAIL line %d: %s\n", line, what);
    g_fail++;
}

#define CHECK(cond) do { if (!(cond)) fail(#cond, __LINE__); } while (0)

/* Parse a TI document container. Returns 0 only for a fully consistent file:
   every local header, the central directory and the TIPD trailer agree. */
static int zparse(const uint8_t *d, size_t len, zarc *z) {
    size_t pos = 0, idx = 0, cd_start, k = 0, i;

    if (!d || !z) return -1;
    memset(z, 0, sizeof *z);
    if (len < MANGLE + LOCAL_BODY) return -1;
    if (memcmp(d, "*TIMLP", 6) != 0) return -1;
    for (i = 6; i < MANGLE; i++) {
        if (!((d[i] >= '0' && d[i] <= '9') || (d[i] >= 'A' && d[i] <= 'F'))) return -1;
    }

    for (;;) {
        size_t base = (idx == 0) ? MANGLE : pos + 4;
        size_t name_at, data_at;
        uint16_t namelen, extralen;
        zent *e;

        if (idx > 0) {
            if (len - pos < 4) return -1;
            if (memcmp(d + pos, SIG_LOCAL, 4) != 0) break;
        }
        if (len < base || len - base < LOCAL_BODY) return -1;
        if (z->n >= sizeof z->e / sizeof z->e[0]) return -1;
        namelen  = tiu_rd16le(d + base + 22);
        extralen = tiu_rd16le(d + base + 24);
        if (namelen == 0 || namelen > 255) return -1;
        name_at = base + LOCAL_BODY;
        data_at = name_at + namelen + extralen;
        if (name_at > len || data_at > len) return -1;
        if (memchr(d + name_at, '\0', namelen)) return -1;
        e = &z->e[z->n];
        memcpy(e->name, d + name_at, namelen);
        e->name[namelen] = '\0';
        e->version_needed = tiu_rd16le(d + base + 0);
        e->flags          = tiu_rd16le(d + base + 2);
        e->method         = tiu_rd16le(d + base + 4);
        e->dos_time       = tiu_rd16le(d + base + 6);
        e->dos_date       = tiu_rd16le(d + base + 8);
        e->crc32          = tiu_rd32le(d + base + 10);
        e->csize          = tiu_rd32le(d + base + 14);
        e->usize          = tiu_rd32le(d + base + 18);
        e->loff           = (uint32_t)pos;
        e->data_off       = data_at;
        if ((uint64_t)data_at + e->csize > len) return -1;
        z->n++;
        idx++;
        pos = data_at + e->csize;
    }
    if (z->n == 0) return -1;

    cd_start = pos;
    while (len - pos >= 4 && memcmp(d + pos, SIG_CENTRAL, 4) == 0) {
        const zent *loc;
        size_t name_at;
        uint16_t nlen, xlen, clen;

        if (len - pos < CENTRAL_REC) return -1;
        if (k >= z->n) return -1;
        nlen = tiu_rd16le(d + pos + 28);
        xlen = tiu_rd16le(d + pos + 30);
        clen = tiu_rd16le(d + pos + 32);
        if (nlen == 0 || nlen > 255) return -1;
        name_at = pos + CENTRAL_REC;
        if (name_at > len || len - name_at < (size_t)nlen + xlen + clen) return -1;
        loc = &z->e[k];
        if (nlen != strlen(loc->name) || memcmp(d + name_at, loc->name, nlen) != 0) return -1;
        if (tiu_rd16le(d + pos + 6) != loc->version_needed) return -1;
        if (tiu_rd16le(d + pos + 8) != loc->flags) return -1;
        if (tiu_rd16le(d + pos + 10) != loc->method) return -1;
        if (tiu_rd16le(d + pos + 12) != loc->dos_time) return -1;
        if (tiu_rd16le(d + pos + 14) != loc->dos_date) return -1;
        if (tiu_rd32le(d + pos + 16) != loc->crc32) return -1;
        if (tiu_rd32le(d + pos + 20) != loc->csize) return -1;
        if (tiu_rd32le(d + pos + 24) != loc->usize) return -1;
        if (tiu_rd32le(d + pos + 42) != loc->loff) return -1;
        pos = name_at + nlen + xlen + clen;
        k++;
    }
    if (k != z->n) return -1;

    z->cd_off   = (uint32_t)cd_start;
    z->cd_size  = (uint32_t)(pos - cd_start);
    z->eocd_off = pos;
    if (len - pos != EOCD_LEN) return -1;
    if (memcmp(d + pos, SIG_EOCD, 4) != 0) return -1;
    if (tiu_rd16le(d + pos + 4) != 0 || tiu_rd16le(d + pos + 6) != 0) return -1;
    if (tiu_rd16le(d + pos + 8) != z->n || tiu_rd16le(d + pos + 10) != z->n) return -1;
    if (tiu_rd32le(d + pos + 12) != z->cd_size) return -1;
    if (tiu_rd32le(d + pos + 16) != z->cd_off) return -1;
    if (tiu_rd16le(d + pos + 20) != 0) return -1;
    return 0;
}

static void fill(uint8_t *p, size_t n, unsigned seed) {
    size_t i;
    unsigned x = seed;
    for (i = 0; i < n; i++) {
        x = x * 1103515245u + 12345u;
        p[i] = (uint8_t)(x >> 16);
    }
}

/* Every strict prefix must be rejected, corruption must never crash the parser,
   and no input byte may be read past the end. The buffers below sit flush
   against a PROT_NONE page, so one byte of over-read faults instead of passing. */
typedef struct {
    uint8_t *map, *at;
    size_t span, page;
} guarded;

static int guard_alloc(guarded *g, size_t n) {
    long page = sysconf(_SC_PAGESIZE);
    if (page <= 0) return -1;
    g->page = (size_t)page;
    g->span = ((n + g->page - 1) / g->page) * g->page;
    if (g->span == 0) g->span = g->page;
    g->map = mmap(NULL, g->span + g->page, PROT_READ | PROT_WRITE,
                  MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (g->map == MAP_FAILED) return -1;
    if (mprotect(g->map + g->span, g->page, PROT_NONE) != 0) {
        munmap(g->map, g->span + g->page);
        return -1;
    }
    g->at = g->map + (g->span - n);
    return 0;
}

static void guard_free(guarded *g) { munmap(g->map, g->span + g->page); }

static void hostile(const uint8_t *d, size_t len, const char *what) {
    guarded g;
    zarc z;
    size_t cut, iter;
    unsigned x = 2463534242u;

    if (zparse(d, 0, &z) == 0) fail("empty input parsed as valid", __LINE__);
    for (cut = 1; cut < len; cut++) {
        if (guard_alloc(&g, cut) != 0) { fail("mmap failed", __LINE__); return; }
        memcpy(g.at, d, cut);
        if (zparse(g.at, cut, &z) == 0) {
            printf("  %s truncated to %zu still parsed\n", what, cut);
            fail("truncated archive parsed as valid", __LINE__);
            guard_free(&g);
            return;
        }
        guard_free(&g);
    }
    if (guard_alloc(&g, len) != 0) { fail("mmap failed", __LINE__); return; }
    for (iter = 0; iter < 4000; iter++) {
        size_t hits, j;
        x = x * 1103515245u + 12345u;
        hits = 1 + x % 8;
        memcpy(g.at, d, len);
        for (j = 0; j < hits; j++) {
            x = x * 1103515245u + 12345u;
            g.at[x % len] = (uint8_t)(x >> 13);
        }
        if (zparse(g.at, len, &z) == 0) {
            CHECK(z.n <= 8);
            CHECK((size_t)z.cd_off + z.cd_size == z.eocd_off);
            CHECK(z.eocd_off + EOCD_LEN == len);
        }
    }
    guard_free(&g);
}

/* The document shape the writer is built for: Document.xml first, then the
   problems and scripts. Sizes and CRCs are the caller's job, never ours. */
static void sample_shape(void) {
    uint8_t doc[509], prob[322], py[2510];
    tiu_zip_item it[3];
    tiu_buf out;
    zarc z;

    fill(doc, sizeof doc, 1);
    fill(prob, sizeof prob, 2);
    fill(py, sizeof py, 3);
    memset(it, 0, sizeof it);

    snprintf(it[0].name, sizeof it[0].name, "Document.xml");
    it[0].data = doc;          it[0].size = sizeof doc;   it[0].method = 0x0D;
    it[0].dos_time = 0x55C9;   it[0].dos_date = 0x5CAA;
    it[0].crc32 = 0x6D43D28Cu; it[0].usize = 1152;

    snprintf(it[1].name, sizeof it[1].name, "Problem1.xml");
    it[1].data = prob;         it[1].size = sizeof prob;  it[1].method = 8;
    it[1].dos_time = 0x55C9;   it[1].dos_date = 0x5CAA;
    it[1].crc32 = 0x1FDDF213u; it[1].usize = 701;

    snprintf(it[2].name, sizeof it[2].name, "a.py");
    it[2].data = py;           it[2].size = sizeof py;    it[2].method = 8;
    it[2].dos_time = 0x55C9;   it[2].dos_date = 0x5CAA;
    it[2].crc32 = 0x0072D542u; it[2].usize = 13757;

    tiu_buf_init(&out);
    CHECK(tiu_zip_write(it, 3, 0x0900, &out) == TIU_OK);

    /* Same field values as plantilla.tns, so the same total: 3653 bytes. */
    CHECK(out.len == 3653);
    if (out.len != 3653) { tiu_buf_free(&out); return; }
    hostile(out.data, out.len, "sample");

    CHECK(memcmp(out.data, "*TIMLP0900", MANGLE) == 0);
    CHECK(tiu_rd16le(out.data + 0x0A) == 20);            /* version needed */
    CHECK(tiu_rd16le(out.data + 0x0C) == 0);             /* no flag bits */
    CHECK(tiu_rd16le(out.data + 0x0E) == 0x0D);          /* method */
    CHECK(tiu_rd16le(out.data + 0x10) == 0x55C9);        /* time */
    CHECK(tiu_rd16le(out.data + 0x12) == 0x5CAA);        /* date */
    CHECK(tiu_rd32le(out.data + 0x14) == 0x6D43D28Cu);   /* CRC sits at 0x14, not 0x0E */
    CHECK(tiu_rd32le(out.data + 0x18) == 509);           /* stored size */
    CHECK(tiu_rd32le(out.data + 0x1C) == 1152);          /* real size */
    CHECK(tiu_rd16le(out.data + 0x20) == 12);
    CHECK(tiu_rd16le(out.data + 0x22) == 0);
    CHECK(memcmp(out.data + 0x24, "Document.xml", 12) == 0);
    CHECK(memcmp(out.data + 0x30, doc, sizeof doc) == 0);  /* payload untouched */

    CHECK(memcmp(out.data + 0x22D, SIG_LOCAL, 4) == 0);    /* 10 + 26 + 12 + 509 */
    CHECK(tiu_rd32le(out.data + 0x22D + 14) == 0x1FDDF213u);
    CHECK(memcmp(out.data + 0x399, SIG_LOCAL, 4) == 0);    /* 0x22D + 4 + 26 + 12 + 322 */
    CHECK(tiu_rd32le(out.data + 0x399 + 14) == 0x0072D542u);

    CHECK(memcmp(out.data + 0xD89, SIG_CENTRAL, 4) == 0);  /* 0x399 + 4 + 26 + 4 + 2510 */
    CHECK(memcmp(out.data + 0xE2F, SIG_EOCD, 4) == 0);     /* 0xD89 + 166 */
    CHECK(tiu_rd16le(out.data + 0xE2F + 8) == 3);
    CHECK(tiu_rd16le(out.data + 0xE2F + 10) == 3);
    CHECK(tiu_rd32le(out.data + 0xE2F + 12) == 166);       /* central directory size */
    CHECK(tiu_rd32le(out.data + 0xE2F + 16) == 0xD89);     /* central directory offset */
    CHECK(out.data[out.len - 2] == 0 && out.data[out.len - 1] == 0);  /* no comment */

    CHECK(zparse(out.data, out.len, &z) == 0);
    CHECK(z.n == 3);
    if (z.n == 3) {
        CHECK(strcmp(z.e[0].name, "Document.xml") == 0 && z.e[0].method == 0x0D);
        CHECK(strcmp(z.e[1].name, "Problem1.xml") == 0 && z.e[1].method == 8);
        CHECK(strcmp(z.e[2].name, "a.py") == 0 && z.e[2].method == 8);
        CHECK(z.e[0].csize == 509 && z.e[0].usize == 1152 && z.e[0].crc32 == 0x6D43D28Cu);
        CHECK(z.e[1].csize == 322 && z.e[1].usize == 701 && z.e[1].crc32 == 0x1FDDF213u);
        CHECK(z.e[2].csize == 2510 && z.e[2].usize == 13757 && z.e[2].crc32 == 0x0072D542u);
        CHECK(z.e[0].loff == 0 && z.e[1].loff == 0x22D && z.e[2].loff == 0x399);
        CHECK(z.e[1].data_off == 0x22D + 4 + 26 + 12);
        CHECK(z.e[2].data_off == 0x399 + 4 + 26 + 4);
        CHECK(z.cd_off == 0xD89 && z.cd_size == 166);
        CHECK(memcmp(out.data + z.e[2].data_off, py, sizeof py) == 0);
    }

    /* Single entry, zero bytes of payload: offsets collapse to the minimum. */
    tiu_buf_reset(&out);
    {
        tiu_zip_item one;
        memset(&one, 0, sizeof one);
        snprintf(one.name, sizeof one.name, "Document.xml");
        one.method = 0x0D;
        CHECK(tiu_zip_write(&one, 1, 0x0900, &out) == TIU_OK);
        CHECK(out.len == MANGLE + LOCAL_BODY + 12 + CENTRAL_REC + 12 + EOCD_LEN);
        CHECK(zparse(out.data, out.len, &z) == 0);
        CHECK(z.n == 1 && z.e[0].csize == 0 && z.e[0].data_off == (size_t)MANGLE + LOCAL_BODY + 12);
        CHECK(z.cd_off == z.e[0].data_off && z.cd_size == CENTRAL_REC + 12);
    }
    tiu_buf_free(&out);
}

static const char *REF_PATHS[] = {
    "tns-tool-wasm/convert/plantilla.tns",
    "../tns-tool-wasm/convert/plantilla.tns",
    "../../tns-tool-wasm/convert/plantilla.tns"
};

/* The real file, byte for byte: same names, same fields, same payloads must
   produce the identical 3653 bytes. Skipped when the reference tree is absent. */
static void reference(void) {
    tiu_buf ref, out;
    zarc rz, oz;
    tiu_zip_item it[8];
    size_t i;
    int loaded = 0;

    tiu_buf_init(&ref);
    tiu_buf_init(&out);
    for (i = 0; i < sizeof REF_PATHS / sizeof REF_PATHS[0] && !loaded; i++) {
        if (tiu_buf_read_file(REF_PATHS[i], &ref) == TIU_OK && ref.len > 0) loaded = 1;
    }
    if (!loaded) {
        printf("SKIP reference compare: plantilla.tns not reachable\n");
        tiu_buf_free(&ref);
        return;
    }

    CHECK(ref.len == 3653);
    CHECK(zparse(ref.data, ref.len, &rz) == 0);
    CHECK(rz.n == 3);
    if (rz.n != 3) { tiu_buf_free(&ref); return; }
    /* Values read off the file itself, so a broken parser cannot hide. */
    CHECK(strcmp(rz.e[0].name, "Document.xml") == 0);
    CHECK(rz.e[0].method == 0x0D && rz.e[0].csize == 509 && rz.e[0].usize == 1152);
    CHECK(strcmp(rz.e[1].name, "Problem1.xml") == 0);
    CHECK(rz.e[1].method == 0x0D && rz.e[1].csize == 322 && rz.e[1].usize == 701);
    CHECK(strcmp(rz.e[2].name, "q.py") == 0);
    CHECK(rz.e[2].method == 8 && rz.e[2].csize == 2510 && rz.e[2].usize == 13757);
    CHECK(rz.cd_off == 0xD89 && rz.cd_size == 166 && rz.eocd_off == 0xE2F);

    memset(it, 0, sizeof it);
    for (i = 0; i < rz.n; i++) {
        snprintf(it[i].name, sizeof it[i].name, "%s", rz.e[i].name);
        it[i].data     = ref.data + rz.e[i].data_off;
        it[i].size     = rz.e[i].csize;
        it[i].method   = rz.e[i].method;
        it[i].dos_time = rz.e[i].dos_time;
        it[i].dos_date = rz.e[i].dos_date;
        it[i].crc32    = rz.e[i].crc32;
        it[i].usize    = rz.e[i].usize;
    }
    CHECK(tiu_zip_write(it, rz.n, 0x0900, &out) == TIU_OK);
    CHECK(out.len == ref.len);
    if (out.len == ref.len) CHECK(memcmp(out.data, ref.data, out.len) == 0);
    else printf("  wrote %zu bytes, reference is %zu\n", out.len, ref.len);

    CHECK(zparse(out.data, out.len, &oz) == 0);
    CHECK(oz.n == rz.n && oz.cd_off == rz.cd_off && oz.cd_size == rz.cd_size);

    /* Hostile input handling on the real file and on our duplicate of it. */
    hostile(ref.data, ref.len, "reference");
    hostile(out.data, out.len, "duplicate");

    tiu_buf_free(&out);
    tiu_buf_free(&ref);
}

static void bad_inputs(void) {
    tiu_buf out;
    tiu_zip_item one;
    uint8_t byte = 0xA5;

    tiu_buf_init(&out);
    memset(&one, 0, sizeof one);
    snprintf(one.name, sizeof one.name, "Document.xml");
    one.data = &byte; one.size = 1; one.method = 0x0D; one.usize = 1;

    CHECK(tiu_zip_write(NULL, 1, 0x0900, &out) != TIU_OK);
    CHECK(out.len == 0);
    CHECK(tiu_zip_write(&one, 0, 0x0900, &out) != TIU_OK);
    CHECK(out.len == 0);
    CHECK(tiu_zip_write(&one, 1, 0x0900, NULL) != TIU_OK);

    {
        tiu_zip_item bad = one;
        bad.name[0] = '\0';
        CHECK(tiu_zip_write(&bad, 1, 0x0900, &out) != TIU_OK);
        CHECK(out.len == 0);
    }
    {
        tiu_zip_item bad = one;
        memset(bad.name, 'A', sizeof bad.name);   /* no terminator in 256 bytes */
        CHECK(tiu_zip_write(&bad, 1, 0x0900, &out) != TIU_OK);
        CHECK(out.len == 0);
    }
    {
        tiu_zip_item bad = one;
        bad.data = NULL;
        CHECK(tiu_zip_write(&bad, 1, 0x0900, &out) != TIU_OK);
        CHECK(out.len == 0);
    }
#if SIZE_MAX > 0xFFFFFFFFu
    {
        tiu_zip_item bad = one;
        bad.size = (size_t)0x100000000ull;
        CHECK(tiu_zip_write(&bad, 1, 0x0900, &out) != TIU_OK);
        CHECK(out.len == 0);
    }
#endif
    {
        tiu_zip_item pair[2];
        memset(pair, 0, sizeof pair);
        snprintf(pair[0].name, sizeof pair[0].name, "Document.xml");
        pair[0].data = &byte; pair[0].size = 1; pair[0].method = 0x0D;
        pair[1] = pair[0];
        pair[1].name[0] = '\0';
        CHECK(tiu_zip_write(pair, 2, 0x0900, &out) != TIU_OK);
        CHECK(out.len == 0);          /* a failed write leaves nothing behind */
    }
    {
        tiu_zip_item *many = tiu_zalloc(65536u * sizeof *many);
        CHECK(many != NULL);
        if (many) {
            CHECK(tiu_zip_write(many, 65536, 0x0900, &out) != TIU_OK);
            CHECK(out.len == 0);
            tiu_free(many);
        }
    }
    {
        /* Refuses to append into a buffer that already holds bytes. */
        CHECK(tiu_buf_put8(&out, 0xAA) == TIU_OK);
        CHECK(tiu_zip_write(&one, 1, 0x0900, &out) != TIU_OK);
        CHECK(out.len == 1);
    }
    tiu_buf_free(&out);
}

static void now_pair(void) {
    uint16_t t = 0, d = 0;
    unsigned year, mon, day, hour, min, sec;

    tiu_zip_now(&t, &d);
    year = 1980u + (d >> 9);
    mon  = (d >> 5) & 0x0F;
    day  = d & 0x1F;
    hour = t >> 11;
    min  = (t >> 5) & 0x3F;
    sec  = (t & 0x1F) * 2u;
    CHECK(year >= 1980 && year <= 2107);
    CHECK(mon >= 1 && mon <= 12);
    CHECK(day >= 1 && day <= 31);
    CHECK(hour <= 23 && min <= 59 && sec <= 59);
    tiu_zip_now(NULL, NULL);
    printf("  now -> %04u-%02u-%02u %02u:%02u:%02u\n", year, mon, day, hour, min, sec);
}

int main(void) {
    sample_shape();
    reference();
    bad_inputs();
    now_pair();

    if (g_fail) {
        printf("test_zipw: %d failure(s)\n", g_fail);
        return 1;
    }
    printf("test_zipw: all checks passed\n");
    return 0;
}
