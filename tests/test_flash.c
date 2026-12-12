/* Raw NAND flash image inspection.
 *
 * Every input is built here: window-sized manufacturer areas byte by byte,
 * and full-size images written into the test's own temp directory and then
 * extended to the exact on-disk extents with ftruncate (sparse, so the 33 and
 * 132 MiB cases cost only the bytes actually written). No fixtures, no device.
 *
 * Two layers are tested separately, matching the implementation:
 *   - the bounded manufacturer-window parser, cut at every byte up to the
 *     final recognized field;
 *   - the whole-image contract (exact extents, package/ZIP/data-only/truncated
 *     diagnostics), exercised at a handful of sizes so no quadratic I/O.
 */
#include "cli.h"
#include "cli/commands.h"
#include "common/endian.h"
#include "common/err.h"
#include "flash/flash.h"
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define WINDOW_CAP  2048
#define LEGACY_LEN  0x880 /* covers every legacy field including the CX words */

/* Legacy raw offsets (small and large images use the same raw offsets). */
#define OFF_REVISION_END 0x848
#define OFF_EXT_SIG      0x858
#define OFF_FEATURES     0x85C
#define OFF_FEAT_END     0x860
#define OFF_CX_DIAGS     0x86C
#define OFF_CX_BOOT2     0x870
#define OFF_CX_BOOTDATA  0x874
#define OFF_CX_FS        0x878
#define OFF_CX_END       0x87C

static int failures;
static int checks;

static void ok(int cond, const char *what) {
    checks++;
    if (!cond) {
        failures++;
        printf("FAIL  %s\n", what);
    }
}

static void okf(int cond, const char *what, long arg) {
    char buf[256];
    checks++;
    if (!cond) {
        failures++;
        snprintf(buf, sizeof buf, "%s (cut %ld)", what, arg);
        printf("FAIL  %s\n", buf);
    }
}

/* ---- temp directory and file builders ------------------------------------ */

static char tmpdir[64];
static char k_files[64][192];
static int k_nfiles;

static void remember(const char *path) {
    if (k_nfiles < 64) snprintf(k_files[k_nfiles++], sizeof k_files[0], "%s", path);
}

static void make_tmpdir(void) {
    snprintf(tmpdir, sizeof tmpdir, "/tmp/ti-flash-XXXXXX");
    if (!mkdtemp(tmpdir)) {
        printf("FAIL  cannot create temp directory\n");
        exit(1);
    }
}

static char *tpath(const char *name) {
    static char path[160];
    snprintf(path, sizeof path, "%s/%s", tmpdir, name);
    return path;
}

static int write_file(const char *name, const uint8_t *data, size_t len) {
    const char *path = tpath(name);
    FILE *f = fopen(path, "wb");
    if (!f) return -1;
    if (len && fwrite(data, 1, len, f) != len) { fclose(f); return -1; }
    if (fclose(f) != 0) return -1;
    remember(path);
    return 0;
}

/* Write prefix, then extend the file to exactly `total` bytes with a hole.
   The extension reads back as zeros; the inspector only counts those bytes,
   so the images stay synthetic without writing 132 MiB. */
static int write_image(const char *name, const uint8_t *prefix, size_t plen, uint64_t total) {
    const char *path = tpath(name);
    FILE *f = fopen(path, "wb");
    int fd, rc = 0;
    if (!f) return -1;
    if (plen && fwrite(prefix, 1, plen, f) != plen) rc = -1;
    fd = fileno(f);
    if (rc == 0 && ftruncate(fd, (off_t)total) != 0) rc = -1;
    if (fclose(f) != 0) rc = -1;
    if (rc == 0) remember(path);
    return rc;
}

static void cleanup(void) {
    int i;
    for (i = 0; i < k_nfiles; i++) unlink(k_files[i]);
    rmdir(tmpdir);
}

/* ---- helpers: command outputs -------------------------------------------- */

/* Like ok(), with the model or verb under test as a prefix. */
static void okm(int cond, const char *prefix, const char *what) {
    checks++;
    if (!cond) {
        failures++;
        printf("FAIL  %s: %s\n", prefix, what);
    }
}

/* Entered with tpath()'s static buffer when two paths are alive at once. */
static void path_of(const char *name, char *dst, size_t cap) {
    snprintf(dst, cap, "%s/%s", tmpdir, name);
}

/* One page of an image, instead of loading 33 or 132 MiB to look at it. */
static int read_at(const char *path, uint64_t offset, uint8_t *dst, size_t len) {
    FILE *f = fopen(path, "rb");
    size_t got;
    if (!f) return -1;
    if (fseeko(f, (off_t)offset, SEEK_SET) != 0) { fclose(f); return -1; }
    got = fread(dst, 1, len, f);
    fclose(f);
    return got == len ? 0 : -1;
}

static int file_size(const char *path, uint64_t *size) {
    struct stat st;
    if (stat(path, &st) != 0) return -1;
    *size = (uint64_t)st.st_size;
    return 0;
}

static bool same_content(const char *a, const char *b) {
    static uint8_t ba[65536], bb[65536];
    FILE *fa = fopen(a, "rb"), *fb = fopen(b, "rb");
    bool same = fa != NULL && fb != NULL;
    while (same) {
        size_t na = fread(ba, 1, sizeof ba, fa);
        size_t nb = fread(bb, 1, sizeof bb, fb);
        if (na != nb || memcmp(ba, bb, na) != 0) same = false;
        if (na < sizeof ba) break;
    }
    if (fa) fclose(fa);
    if (fb) fclose(fb);
    return same;
}

/* The create verbs report on stderr; keep this test's own output clean. */
static int k_saved_stderr = -1;

static void mute_stderr(void) {
    int fd = open("/dev/null", O_WRONLY);
    if (fd < 0) return;
    fflush(stderr);
    k_saved_stderr = dup(2);
    if (k_saved_stderr < 0) { close(fd); return; }
    dup2(fd, 2);
    close(fd);
}

static void unmute_stderr(void) {
    fflush(stderr);
    if (k_saved_stderr < 0) return;
    dup2(k_saved_stderr, 2);
    close(k_saved_stderr);
    k_saved_stderr = -1;
}

/* ---- stdout capture (the command prints through fd 1) --------------------- */

static char k_cap_path[192];
static int k_saved_stdout = -1;
static char k_out[16384];
static size_t k_outlen;

static int begin_capture(void) {
    int fd;
    snprintf(k_cap_path, sizeof k_cap_path, "%s/capture.out", tmpdir);
    fflush(stdout);
    k_saved_stdout = dup(1);
    if (k_saved_stdout < 0) return -1;
    fd = open(k_cap_path, O_RDWR | O_CREAT | O_TRUNC, 0600);
    if (fd < 0) { close(k_saved_stdout); k_saved_stdout = -1; return -1; }
    if (dup2(fd, 1) < 0) { close(fd); close(k_saved_stdout); k_saved_stdout = -1; return -1; }
    close(fd);
    return 0;
}

static int end_capture(void) {
    FILE *f;
    fflush(stdout);
    if (k_saved_stdout >= 0) {
        if (dup2(k_saved_stdout, 1) < 0) return -1;
        close(k_saved_stdout);
        k_saved_stdout = -1;
    }
    f = fopen(k_cap_path, "rb");
    if (!f) return -1;
    k_outlen = fread(k_out, 1, sizeof k_out - 1, f);
    fclose(f);
    k_out[k_outlen] = '\0';
    unlink(k_cap_path);
    return 0;
}

static bool out_has(const char *needle) {
    return strstr(k_out, needle) != NULL;
}

/* The writer emits one pretty-printed object; verify the bytes are exactly
   one balanced document and nothing else. */
static bool out_is_one_document(void) {
    size_t i = 0;
    int depth = 0;
    while (i < k_outlen && (k_out[i] == ' ' || k_out[i] == '\n' || k_out[i] == '\t'
                            || k_out[i] == '\r')) i++;
    if (i >= k_outlen || k_out[i] != '{') return false;
    for (; i < k_outlen; i++) {
        char c = k_out[i];
        if (c == '"') {
            i++;
            while (i < k_outlen && k_out[i] != '"') {
                if (k_out[i] == '\\' && i + 1 < k_outlen) i++;
                i++;
            }
            if (i >= k_outlen) return false;
        } else if (c == '{' || c == '[') {
            depth++;
        } else if (c == '}' || c == ']') {
            depth--;
            if (depth < 0) return false;
        }
    }
    return depth == 0;
}

/* ---- synthetic manufacturer windows --------------------------------------- */

/* Legacy window; cx words are in stored order: diags, boot2, bootdata, fs. */
static size_t build_legacy(uint8_t *w, uint16_t product, uint16_t revision,
                           bool ext, uint32_t features, bool cx_words, const uint32_t words[4]) {
    memset(w, 0xFF, LEGACY_LEN);
    w[0] = 0x3C; w[1] = 0xB0; w[2] = 0x6E; w[3] = 0x79;
    tiu_wr16le(w + 0x844, product);
    tiu_wr16le(w + 0x846, revision);
    if (ext) {
        tiu_wr32le(w + OFF_EXT_SIG, 0x4C9E5F91u);
        tiu_wr32le(w + OFF_FEATURES, features);
        if (cx_words) {
            tiu_wr32le(w + OFF_CX_DIAGS, words[0]);
            tiu_wr32le(w + OFF_CX_BOOT2, words[1]);
            tiu_wr32le(w + OFF_CX_BOOTDATA, words[2]);
            tiu_wr32le(w + OFF_CX_FS, words[3]);
        }
    }
    /* length the parser needs to see everything requested */
    if (ext && cx_words) return OFF_CX_END;
    if (ext) return OFF_FEAT_END;
    return OFF_REVISION_END;
}

static size_t cx2_header_len(uint8_t nibble) {
    switch (nibble) {
    case 0xD: return 3;
    case 0xE: return 4;
    case 0xF: return 6;
    default:  return 2;
    }
}

/* Outer tag 0x5000|nibble with `declared` payload bytes, payload copied in. */
static size_t build_cx2(uint8_t *w, size_t cap, uint8_t nibble, uint32_t declared,
                        const uint8_t *payload, size_t payload_len) {
    size_t hdr = cx2_header_len(nibble);
    memset(w, 0xFF, cap);
    tiu_wr16be(w, (uint16_t)(0x5000u | nibble));
    if (nibble == 0xD) w[2] = (uint8_t)declared;
    else if (nibble == 0xE) tiu_wr16be(w + 2, (uint16_t)declared);
    else if (nibble == 0xF) tiu_wr32be(w + 2, declared);
    if (payload_len) memcpy(w + hdr, payload, payload_len);
    return hdr + payload_len;
}

/* Product 0x001D then flags 0x00000002, both inline-length children. */
static const uint8_t k_prod_flags[10] = {
    0x51, 0x02, 0x00, 0x1D, 0x54, 0x04, 0x00, 0x00, 0x00, 0x02
};

/* Default CX II window: outer 0x500E, declared 10, both children complete. */
static size_t build_cx2_default(uint8_t *w) {
    return build_cx2(w, WINDOW_CAP, 0xE, 10, k_prod_flags, sizeof k_prod_flags);
}

/* ---- window parser: legacy sweep ------------------------------------------ */

static void test_legacy_sweep(void) {
    static const uint32_t words[4] = { 0x320000, 0x020000, 0x2C0000, 0x400000 };
    static const uint32_t raw_expect[TIU_FLASH_PARTITIONS] = {
        0x0, 0x21000, 0x2D6000, 0x339000, 0x420000
    };
    static const uint32_t fixed_expect[TIU_FLASH_PARTITIONS] = {
        0x0, 0x4200, 0x15A800, 0x16B000, 0x210000
    };
    uint8_t w[LEGACY_LEN];
    int large;
    long cut;

    build_legacy(w, 0x0010, 0x0002, true, 0x005, true, words);
    for (large = 0; large <= 1; large++) {
        for (cut = 0; cut <= LEGACY_LEN; cut++) {
            tiu_flash_manuf m;
            int rc = tiu_flash_parse_manuf(w, (size_t)cut, large != 0, &m);
            char what[160];
            snprintf(what, sizeof what, "legacy %s-page sweep cut", large ? "large" : "small");
            if (cut < OFF_REVISION_END) {
                okf(rc == TIU_E_FORMAT, what, cut);
                continue;
            }
            okf(rc == TIU_OK, what, cut);
            okf(m.generation == TIU_FLASH_GEN_LEGACY, what, cut);
            okf(m.product_known && m.product == 0x0010 && m.revision == 0x0002, what, cut);
            okf(m.features_present == (cut >= OFF_FEAT_END), what, cut);
            if (cut >= OFF_FEAT_END) okf(m.features == 0x005, what, cut);
            if (!large) {
                int i, good = m.partitions_present;
                for (i = 0; good && i < TIU_FLASH_PARTITIONS; i++)
                    if (m.partition_bytes[i] != fixed_expect[i]) good = 0;
                okf(good, what, cut);
            } else {
                okf(m.partitions_present == (cut >= OFF_CX_END), what, cut);
                if (cut >= OFF_CX_END) {
                    int i, good = 1;
                    for (i = 0; i < TIU_FLASH_PARTITIONS; i++)
                        if (m.partition_bytes[i] != raw_expect[i]) good = 0;
                    okf(good, what, cut);
                }
            }
        }
    }

    /* No extension: small pages still report the fixed starts, large pages
       report nothing partition-shaped. */
    build_legacy(w, 0x000E, 0x0001, false, 0, false, NULL);
    {
        tiu_flash_manuf m;
        ok(tiu_flash_parse_manuf(w, LEGACY_LEN, false, &m) == TIU_OK,
           "legacy small without ext parses");
        ok(m.partitions_present && m.partition_bytes[TIU_FLASH_PART_FILESYSTEM] == 0x210000,
           "legacy small without ext reports fixed partitions");
        ok(!m.features_present, "legacy small without ext has no features");
        ok(tiu_flash_parse_manuf(w, LEGACY_LEN, true, &m) == TIU_OK,
           "legacy large without ext parses");
        ok(!m.partitions_present, "legacy large without ext reports no partitions");
        ok(!m.features_present, "legacy large without ext has no features");
    }
}

/* ---- window parser: CX II sweeps ------------------------------------------ */

static void test_cx2_sweeps(void) {
    uint8_t w[WINDOW_CAP];
    long cut;

    /* Big-endian length in two bytes (nibble E). */
    {
        size_t used = build_cx2_default(w);
        for (cut = 0; cut <= (long)used + 2; cut++) {
            tiu_flash_manuf m;
            int rc = tiu_flash_parse_manuf(w, (size_t)cut, true, &m);
            char what[160];
            snprintf(what, sizeof what, "cx2 sweep cut");
            if (cut < 4) { /* 2 to classify, 4 for the 0x500E header */
                okf(rc == TIU_E_FORMAT, what, cut);
                continue;
            }
            okf(rc == TIU_OK, what, cut);
            okf(m.generation == TIU_FLASH_GEN_CX2, what, cut);
            okf(m.product_known == (cut >= 8), what, cut);
            if (cut >= 8) okf(m.product == 0x001D, what, cut);
            okf(m.features_present == (cut >= 14), what, cut);
            if (cut >= 14) okf(m.features == 0x00000002, what, cut);
        }
        /* Full window: nothing past the container disturbs the fields. */
        {
            tiu_flash_manuf m;
            char model[64];
            ok(tiu_flash_parse_manuf(w, WINDOW_CAP, true, &m) == TIU_OK, "cx2 full window parses");
            ok(m.product_known && m.product == 0x001D, "cx2 full window product");
            ok(m.features_present && m.features == 2, "cx2 full window flags");
            ok(tiu_flash_model_name(&m, model, sizeof model) && !strcmp(model, "CX II"),
               "cx2 model name");
        }
    }

    /* One-byte length (nibble D): header is 3 bytes, product lands at 7. */
    {
        size_t used = build_cx2(w, WINDOW_CAP, 0xD, 10, k_prod_flags, sizeof k_prod_flags);
        for (cut = 0; cut <= (long)used + 2; cut++) {
            tiu_flash_manuf m;
            int rc = tiu_flash_parse_manuf(w, (size_t)cut, true, &m);
            char what[160];
            snprintf(what, sizeof what, "cx2 nibble-D sweep cut");
            if (cut < 4) { /* 4 bytes: classification gate, then the 3-byte header */
                okf(rc == TIU_E_FORMAT, what, cut);
                continue;
            }
            okf(rc == TIU_OK, what, cut);
            okf(m.product_known == (cut >= 7), what, cut);
            okf(m.features_present == (cut >= 13), what, cut);
        }
    }

    /* Four-byte length declaring far more than the window: the outer payload
       may extend beyond the inspection window, children are still found. */
    {
        tiu_flash_manuf m;
        build_cx2(w, WINDOW_CAP, 0xF, 4096, k_prod_flags, sizeof k_prod_flags);
        ok(tiu_flash_parse_manuf(w, WINDOW_CAP, true, &m) == TIU_OK, "cx2 oversized outer parses");
        ok(m.product_known && m.product == 0x001D && m.features_present && m.features == 2,
           "cx2 oversized outer yields both fields");
    }

    /* Outer with an empty payload (nibble 0): classified, nothing to report. */
    {
        tiu_flash_manuf m;
        build_cx2(w, WINDOW_CAP, 0x0, 0, NULL, 0);
        ok(tiu_flash_parse_manuf(w, WINDOW_CAP, true, &m) == TIU_OK, "cx2 empty outer parses");
        ok(m.generation == TIU_FLASH_GEN_CX2 && !m.product_known && !m.features_present,
           "cx2 empty outer reports no fields");
    }
}

static void test_cx2_malformed(void) {
    uint8_t w[WINDOW_CAP];
    tiu_flash_manuf m;

    /* Truncated outer header: 0x500E needs four bytes. */
    build_cx2_default(w);
    ok(tiu_flash_parse_manuf(w, 2, true, &m) == TIU_E_FORMAT, "cx2 cut inside tag rejected");
    ok(tiu_flash_parse_manuf(w, 3, true, &m) == TIU_E_FORMAT, "cx2 cut inside length rejected");

    /* A child that declares more than the remaining bound is rejected before
       any payload is read; what precedes it still parses. */
    {
        static const uint8_t huge_after[6 + 4] = {
            0x51, 0x02, 0x00, 0x1D,                 /* product */
            0x54, 0x0F, 0xFF, 0xFF, 0xFF, 0xFF      /* flags with 32-bit length */
        };
        build_cx2(w, WINDOW_CAP, 0xE, 10, huge_after, sizeof huge_after);
        ok(tiu_flash_parse_manuf(w, WINDOW_CAP, true, &m) == TIU_OK, "cx2 huge child parses");
        ok(m.product_known && !m.features_present, "cx2 huge child stops the walk");

        static const uint8_t huge_first[6 + 4] = {
            0x52, 0x0F, 0xFF, 0xFF, 0xFF, 0xFF,     /* fills the rest */
            0x51, 0x02, 0x00, 0x1D
        };
        build_cx2(w, WINDOW_CAP, 0xE, 10, huge_first, sizeof huge_first);
        ok(tiu_flash_parse_manuf(w, WINDOW_CAP, true, &m) == TIU_OK, "cx2 huge first child parses");
        ok(!m.product_known, "cx2 huge first child hides what follows");
    }

    /* Declared payload shorter than the bytes present: children are bounded
       by the declaration, like the reference parser. */
    {
        build_cx2(w, WINDOW_CAP, 0xE, 4, k_prod_flags, sizeof k_prod_flags);
        ok(tiu_flash_parse_manuf(w, WINDOW_CAP, true, &m) == TIU_OK, "cx2 short outer parses");
        ok(m.product_known && !m.features_present, "cx2 short outer bounds the walk");
    }

    /* A 0x5100-id field with the wrong size is not a product; a later one is
       not consulted (first match wins, as in the reference). */
    {
        static const uint8_t wrong_size[5 + 4] = {
            0x51, 0x03, 0x00, 0x1D, 0x00,           /* id 0x5100, 3 bytes */
            0x51, 0x02, 0x00, 0x1C                  /* never reached */
        };
        build_cx2(w, WINDOW_CAP, 0xE, 9, wrong_size, sizeof wrong_size);
        ok(tiu_flash_parse_manuf(w, WINDOW_CAP, true, &m) == TIU_OK,
           "cx2 wrong-size product parses");
        ok(!m.product_known, "cx2 wrong-size product not reported");
    }

    /* Child tag cut off exactly at the end of the window. */
    {
        static const uint8_t lone_tag[2] = { 0x51, 0x02 };
        build_cx2(w, WINDOW_CAP, 0xE, 2, lone_tag, sizeof lone_tag);
        ok(tiu_flash_parse_manuf(w, 6, true, &m) == TIU_OK, "cx2 tag-only child parses");
        ok(!m.product_known, "cx2 tag-only child reports nothing");
    }
}

/* ---- window parser: legacy partition validation --------------------------- */

static void test_partition_validation(void) {
    static const uint32_t good[4] = { 0x320000, 0x020000, 0x2C0000, 0x400000 };
    uint8_t w[LEGACY_LEN];
    tiu_flash_manuf m;

    build_legacy(w, 0x0010, 0x0000, true, 0x005, true, good);
    ok(tiu_flash_parse_manuf(w, LEGACY_LEN, true, &m) == TIU_OK, "valid cx words parse");
    ok(m.partitions_present, "valid cx words reported");
    ok(m.partition_bytes[TIU_FLASH_PART_BOOT2] == 0x21000, "boot2 word converted");
    ok(m.partition_bytes[TIU_FLASH_PART_BOOTDATA] == 0x2D6000, "bootdata word converted");
    ok(m.partition_bytes[TIU_FLASH_PART_DIAGS] == 0x339000, "diags word converted");
    ok(m.partition_bytes[TIU_FLASH_PART_FILESYSTEM] == 0x420000, "filesystem word converted");

    {
        static const uint32_t unaligned[4] = { 0x320001, 0x020000, 0x2C0000, 0x400000 };
        build_legacy(w, 0x0010, 0x0000, true, 0x005, true, unaligned);
        ok(tiu_flash_parse_manuf(w, LEGACY_LEN, true, &m) == TIU_OK, "unaligned word parses");
        ok(!m.partitions_present, "unaligned word not reported");
    }
    {
        static const uint32_t out_of_range[4] = { 0x320000, 0x020000, 0x2C0000, 0x8000000 };
        build_legacy(w, 0x0010, 0x0000, true, 0x005, true, out_of_range);
        ok(tiu_flash_parse_manuf(w, LEGACY_LEN, true, &m) == TIU_OK, "out-of-range word parses");
        ok(!m.partitions_present, "out-of-range word not reported");
    }
    {
        static const uint32_t wrong_order[4] = { 0x2C0000, 0x020000, 0x320000, 0x400000 };
        build_legacy(w, 0x0010, 0x0000, true, 0x005, true, wrong_order);
        ok(tiu_flash_parse_manuf(w, LEGACY_LEN, true, &m) == TIU_OK, "wrong-order words parse");
        ok(!m.partitions_present, "wrong-order words not reported");
    }
    {
        static const uint32_t zeros[4] = { 0, 0, 0, 0 };
        build_legacy(w, 0x0010, 0x0000, true, 0x005, true, zeros);
        ok(tiu_flash_parse_manuf(w, LEGACY_LEN, true, &m) == TIU_OK, "zero words parse");
        ok(!m.partitions_present, "zero words not reported");
    }
}

/* ---- window parser: lead classification ----------------------------------- */

static void test_lead_classification(void) {
    uint8_t w[16];
    tiu_flash_manuf m;

    ok(tiu_flash_parse_manuf(w, 3, true, &m) == TIU_E_FORMAT, "3-byte window rejected");
    ok(tiu_flash_parse_manuf(w, 0, true, &m) == TIU_E_FORMAT, "empty window rejected");

    memset(w, 0xFF, sizeof w);
    ok(tiu_flash_parse_manuf(w, 4, true, &m) == TIU_OK, "erased window parses");
    ok(m.generation == TIU_FLASH_GEN_UNKNOWN && m.erased, "erased window is a candidate only");

    memcpy(w, "DEADBEEF", 8);
    ok(tiu_flash_parse_manuf(w, 8, true, &m) == TIU_OK, "junk window parses");
    ok(m.generation == TIU_FLASH_GEN_UNKNOWN && !m.erased, "junk window is unknown, not erased");
}

/* ---- display names --------------------------------------------------------- */

static void test_model_names(void) {
    tiu_flash_manuf m;
    char name[64];
    struct { uint16_t product; uint16_t revision; const char *want; } cases[] = {
        { 0x0C, 0, "Clickpad CAS" },
        { 0x0C, 2, "Touchpad CAS" },
        { 0x0D, 0, "Lab Cradle" },
        { 0x0E, 1, "Touchpad" },
        { 0x0F, 0, "CX CAS" },
        { 0x10, 0, "CX" },
        { 0x11, 0, "CM CAS" },
        { 0x12, 0, "CM" },
        { 0x1C, 0, "CX II CAS" },
        { 0x1D, 0, "CX II" },
        { 0x1E, 0, "CX II-T" }
    };
    size_t i;

    memset(&m, 0, sizeof m);
    ok(!tiu_flash_model_name(&m, name, sizeof name), "unknown product has no name");
    for (i = 0; i < sizeof cases / sizeof cases[0]; i++) {
        memset(&m, 0, sizeof m);
        m.product = cases[i].product;
        m.revision = cases[i].revision;
        m.product_known = true;
        ok(tiu_flash_model_name(&m, name, sizeof name) && !strcmp(name, cases[i].want),
           cases[i].want);
    }

    /* Hardware revision names on the CX generation come from the features word. */
    m.product = 0x10;
    m.features_present = true;
    m.features = 0x005;
    ok(tiu_flash_model_name(&m, name, sizeof name) && !strcmp(name, "CX (HW-A)"), "HW-A name");
    m.features = 0x085;
    ok(tiu_flash_model_name(&m, name, sizeof name) && !strcmp(name, "CX (HW-J)"), "HW-J name");
    m.features = 0x185;
    ok(tiu_flash_model_name(&m, name, sizeof name) && !strcmp(name, "CX (HW-W)"), "HW-W name");
    m.features = 0x007;
    ok(tiu_flash_model_name(&m, name, sizeof name) && !strcmp(name, "CX"),
       "unmapped features keep the plain name");
}

/* ---- CLI: full images ------------------------------------------------------ */

static void build_small_prefix(uint8_t *w) {
    build_legacy(w, 0x000E, 0x0001, false, 0, false, NULL);
}

static void build_large_prefix(uint8_t *w) {
    static const uint32_t words[4] = { 0x320000, 0x020000, 0x2C0000, 0x400000 };
    build_legacy(w, 0x0010, 0x0000, true, 0x005, true, words);
}

static void run_ok(const char *name, char **argv, int argc, bool json, const char *what) {
    char *with_json[8];
    int i, rc;

    tiu_g.json = false;
    if (json) {
        for (i = 0; i < argc && i < 7; i++) with_json[i] = argv[i];
        with_json[i++] = (char *)"--json";
        argv = with_json;
        argc = i;
    }
    if (begin_capture() != 0) { ok(0, "capture setup"); return; }
    rc = tiu_cmd_flash_info(argc, argv);
    if (end_capture() != 0) { ok(0, "capture readback"); return; }
    checks++;
    if (rc != TIU_OK) {
        failures++;
        printf("FAIL  %s: command failed: %s\n", what, tiu_error_str());
    }
    if (json) {
        if (!out_is_one_document()) {
            failures++;
            printf("FAIL  %s: stdout is not exactly one JSON document\n", what);
        }
    } else if (k_outlen == 0) {
        failures++;
        printf("FAIL  %s: no text output\n", what);
    }
    if (name && rc == TIU_OK && !out_has(name)) {
        failures++;
        printf("FAIL  %s: output does not mention %s\n", what, name);
    }
}

static void test_cli_images(void) {
    static uint8_t small_prefix[LEGACY_LEN], large_prefix[LEGACY_LEN], cx2_prefix[64];
    uint8_t cx2_window[WINDOW_CAP];
    size_t cx2_used;
    char *one[1];
    int saved_stdin;

    build_small_prefix(small_prefix);
    build_large_prefix(large_prefix);
    cx2_used = build_cx2_default(cx2_window);
    memcpy(cx2_prefix, cx2_window, cx2_used);

    /* A path, text and JSON. */
    if (write_image("small.rom", small_prefix, sizeof small_prefix, TIU_FLASH_SIZE_SMALL) != 0) {
        ok(0, "cannot build small image"); return;
    }
    one[0] = tpath("small.rom");
    run_ok("Touchpad", one, 1, false, "small image path, text");
    run_ok("Touchpad", one, 1, true, "small image path, json");
    ok(out_has("\"size_bytes\": 34603008"), "small json size");
    ok(out_has("\"page_data_bytes\": 512"), "small json page data");
    ok(out_has("\"page_oob_bytes\": 16"), "small json page oob");
    ok(out_has("\"pages_per_block\": 32"), "small json pages per block");
    ok(out_has("\"pages\": 65536"), "small json pages");
    ok(out_has("\"blocks\": 2048"), "small json blocks");
    ok(out_has("\"generation\": \"legacy\""), "small json generation");
    ok(out_has("\"product\": 14"), "small json product");
    ok(out_has("\"revision\": 1"), "small json revision");
    ok(out_has("\"name\": \"boot2\""), "small json partition name");
    ok(out_has("\"offset_bytes\": 16896"), "small json boot2 offset");
    ok(out_has("\"offset_bytes\": 2162688"), "small json filesystem offset");
    ok(!out_has("\"features\""), "small json has no features");

    if (write_image("large.rom", large_prefix, sizeof large_prefix, TIU_FLASH_SIZE_LARGE) != 0) {
        ok(0, "cannot build large image"); return;
    }
    one[0] = tpath("large.rom");
    run_ok("CX (HW-A)", one, 1, false, "large image path, text");
    run_ok("CX (HW-A)", one, 1, true, "large image path, json");
    ok(out_has("\"size_bytes\": 138412032"), "large json size");
    ok(out_has("\"page_data_bytes\": 2048"), "large json page data");
    ok(out_has("\"page_oob_bytes\": 64"), "large json page oob");
    ok(out_has("\"pages_per_block\": 64"), "large json pages per block");
    ok(out_has("\"blocks\": 1024"), "large json blocks");
    ok(out_has("\"product\": 16"), "large json product");
    ok(out_has("\"features\": 5"), "large json features");
    ok(out_has("\"offset_bytes\": 135168"), "large json boot2 offset");
    ok(out_has("\"offset_bytes\": 2973696"), "large json bootdata offset");
    ok(out_has("\"offset_bytes\": 3379200"), "large json diags offset");
    ok(out_has("\"offset_bytes\": 4325376"), "large json filesystem offset");

    if (write_image("cx2.rom", cx2_prefix, cx2_used, TIU_FLASH_SIZE_LARGE) != 0) {
        ok(0, "cannot build cx2 image"); return;
    }
    one[0] = tpath("cx2.rom");
    run_ok("CX II", one, 1, false, "cx2 image path, text");
    run_ok("CX II", one, 1, true, "cx2 image path, json");
    ok(out_has("\"generation\": \"cx2\""), "cx2 json generation");
    ok(out_has("\"product\": 29"), "cx2 json product");
    ok(out_has("\"features\": 2"), "cx2 json features");
    ok(!out_has("\"revision\""), "cx2 json has no revision");
    ok(!out_has("partitions"), "cx2 json has no partitions");

    /* Right size, unrecognized manufacturer bytes: still a full image. */
    {
        static uint8_t junk[64];
        memcpy(junk, "NSPIRE-FAKE-DATA-BUT-VALID-SIZE", 31);
        if (write_image("junk.rom", junk, sizeof junk, TIU_FLASH_SIZE_SMALL) != 0) {
            ok(0, "cannot build junk image"); return;
        }
        one[0] = tpath("junk.rom");
        run_ok(NULL, one, 1, true, "junk manuf image, json");
        ok(out_has("\"generation\": \"unknown\""), "junk json generation");
        ok(out_has("\"model\": null"), "junk json model is null");
        ok(!out_has("\"product\""), "junk json has no product");
    }

    /* Erased leading word: blank image, CAS+ candidate only. */
    {
        static uint8_t blank[16];
        memset(blank, 0xFF, sizeof blank);
        if (write_image("blank.rom", blank, sizeof blank, TIU_FLASH_SIZE_SMALL) != 0) {
            ok(0, "cannot build blank image"); return;
        }
        one[0] = tpath("blank.rom");
        run_ok(NULL, one, 1, true, "erased image, json");
        ok(out_has("\"generation\": \"unknown\""), "erased json generation");
        ok(out_has("\"erased\": true"), "erased json flag");
    }

    /* stdin ("-"), text and JSON. */
    saved_stdin = dup(0);
    one[0] = (char *)"-";
    {
        int fd = open(tpath("small.rom"), O_RDONLY);
        ok(fd >= 0, "open small image for stdin");
        if (fd >= 0) {
            dup2(fd, 0);
            close(fd);
            run_ok("Touchpad", one, 1, false, "small image stdin, text");
            ok(out_has("\"file\": \"-\"") || strstr(k_out, "file") != NULL,
               "stdin text names the input");
            ok(!out_has(tpath("small.rom")), "stdin text does not invent a path");

            fd = open(tpath("small.rom"), O_RDONLY);
            ok(fd >= 0, "reopen small image for stdin");
            if (fd >= 0) {
                dup2(fd, 0);
                close(fd);
                run_ok("Touchpad", one, 1, true, "small image stdin, json");
                ok(out_has("\"file\": \"-\""), "stdin json names the input");
            }
        }
    }
    if (saved_stdin >= 0) {
        dup2(saved_stdin, 0);
        close(saved_stdin);
    }
}

/* ---- CLI: rejections -------------------------------------------------------- */

/* Run expecting a format error; the diagnostic must name `needle` when given. */
static void run_format_error(char **argv, int argc, const char *needle, const char *what) {
    int rc;
    tiu_g.json = false;
    rc = tiu_cmd_flash_info(argc, argv);
    checks++;
    if (rc != TIU_E_FORMAT) {
        failures++;
        printf("FAIL  %s: expected exit 3, got %d (%s)\n", what, rc, tiu_error_str());
        return;
    }
    if (needle && !strstr(tiu_error_str(), needle)) {
        failures++;
        printf("FAIL  %s: diagnostic misses \"%s\": %s\n", what, needle, tiu_error_str());
    }
}

static void test_cli_rejections(void) {
    static uint8_t small_prefix[LEGACY_LEN], cx2_window[WINDOW_CAP];
    static uint8_t blob[96];
    size_t cx2_used;
    char *one[1];

    build_small_prefix(small_prefix);
    cx2_used = build_cx2_default(cx2_window);

    /* Every whole-image length cutoff around both extents. */
    if (write_image("small-minus.rom", small_prefix, sizeof small_prefix,
                    TIU_FLASH_SIZE_SMALL - 1) != 0
        || write_image("small-plus.rom", small_prefix, sizeof small_prefix,
                       TIU_FLASH_SIZE_SMALL + 1) != 0
        || write_image("large-minus.rom", cx2_window, cx2_used, TIU_FLASH_SIZE_LARGE - 1) != 0
        || write_image("large-plus.rom", cx2_window, cx2_used, TIU_FLASH_SIZE_LARGE + 1) != 0) {
        ok(0, "cannot build cutoff images"); return;
    }
    one[0] = tpath("small-minus.rom");
    run_format_error(one, 1, "not a full image", "33 MiB minus one byte");
    one[0] = tpath("small-plus.rom");
    run_format_error(one, 1, "not a full image", "33 MiB plus one byte");
    one[0] = tpath("large-minus.rom");
    run_format_error(one, 1, "not a full image", "132 MiB minus one byte");
    one[0] = tpath("large-plus.rom");
    run_format_error(one, 1, "not a full image", "132 MiB plus one byte");

    /* Data-only extents (page data without OOB) are not full images. */
    if (write_image("dataonly-small.rom", small_prefix, sizeof small_prefix, 0x2000000ULL) != 0
        || write_image("dataonly-large.rom", cx2_window, cx2_used, 0x8000000ULL) != 0) {
        ok(0, "cannot build data-only images"); return;
    }
    one[0] = tpath("dataonly-small.rom");
    run_format_error(one, 1, "data-only", "32 MiB data-only file");
    one[0] = tpath("dataonly-large.rom");
    run_format_error(one, 1, "data-only", "128 MiB data-only file");

    /* A leading excerpt alone is not an image. */
    if (write_file("excerpt.bin", small_prefix, sizeof small_prefix) != 0) {
        ok(0, "cannot build excerpt"); return;
    }
    one[0] = tpath("excerpt.bin");
    run_format_error(one, 1, "not a full image", "excerpt");

    /* Recognized package and archive leading signatures. */
    memcpy(blob, "PK\003\004", 4);
    memset(blob + 4, 0xAB, sizeof blob - 4);
    if (write_file("os.zip", blob, sizeof blob) != 0) { ok(0, "cannot build zip"); return; }
    one[0] = tpath("os.zip");
    run_format_error(one, 1, "ZIP", "zip archive");

    memcpy(blob, "TI-Nspire.tcc 4.55.79\r\n", 23);
    memset(blob + 23, 'x', sizeof blob - 23);
    if (write_file("os.tcc", blob, sizeof blob) != 0) { ok(0, "cannot build package"); return; }
    one[0] = tpath("os.tcc");
    run_format_error(one, 1, "OS update package", "pre-cx-ii package");

    memcpy(blob, "TI-Nspire.tco 5.00.1407\r\n", 25);
    memset(blob + 25, 'x', sizeof blob - 25);
    if (write_file("os.tco", blob, sizeof blob) != 0) { ok(0, "cannot build package 2"); return; }
    one[0] = tpath("os.tco");
    run_format_error(one, 1, "OS update package", "cx package");

    /* Empty and unrelated bytes. */
    if (write_file("empty.bin", (const uint8_t *)"", 0) != 0
        || write_file("text.bin", (const uint8_t *)"hello, world\n", 13) != 0) {
        ok(0, "cannot build junk inputs"); return;
    }
    one[0] = tpath("empty.bin");
    run_format_error(one, 1, "not a TI-Nspire flash image", "empty file");
    one[0] = tpath("text.bin");
    run_format_error(one, 1, "not a TI-Nspire flash image", "text file");

    /* A missing file is an I/O error, not a format verdict. */
    one[0] = tpath("does-not-exist.rom");
    tiu_g.json = false;
    ok(tiu_cmd_flash_info(1, one) == TIU_E_IO, "missing file is an I/O error");

    /* A JSON run that fails prints nothing on stdout. */
    one[0] = tpath("os.zip");
    tiu_g.json = false;
    {
        char *with_json[2];
        with_json[0] = one[0];
        with_json[1] = (char *)"--json";
        if (begin_capture() != 0) { ok(0, "capture setup"); return; }
        ok(tiu_cmd_flash_info(2, with_json) == TIU_E_FORMAT, "json failure exits 3");
        if (end_capture() == 0) ok(k_outlen == 0, "json failure writes no stdout");
    }
}

static void test_usage(void) {
    char *noargs[1] = { NULL };
    char *only_json[1] = { (char *)"--json" };
    char *two[2] = { (char *)"a.rom", (char *)"b.rom" };
    char *badopt[2] = { (char *)"--bogus", (char *)"a.rom" };
    char *opt_after[2] = { (char *)"definitely-missing-flash-image.rom", (char *)"--json" };

    tiu_g.json = false;
    ok(tiu_cmd_flash_info(0, noargs) == TIU_E_USAGE, "no argument is a usage error");
    ok(tiu_cmd_flash_info(1, only_json) == TIU_E_USAGE, "missing image is a usage error");
    ok(tiu_cmd_flash_info(2, two) == TIU_E_USAGE, "two images are a usage error");
    ok(tiu_cmd_flash_info(2, badopt) == TIU_E_USAGE, "unknown option is a usage error");
    ok(tiu_cmd_flash_info(2, opt_after) == TIU_E_IO, "--json after the path still parses");
    ok(tiu_g.json == true, "--json sets the global flag");
    tiu_g.json = false;
}

/* ---- ECC (src/flash/cmd_create.c) ---------------------------------------- */

/* Declared here, not in flash.h: only the test needs to reach the packing. */
void tiu_flash_ecc(const uint8_t *data, uint8_t ecc[3]);

static void test_ecc_vectors(void) {
    static uint8_t chunk[512];
    uint8_t ecc[3];
    unsigned b;
    bool covered = true;

    memset(chunk, 0x00, sizeof chunk);
    tiu_flash_ecc(chunk, ecc);
    ok(ecc[0] == 0xFF && ecc[1] == 0xFF && ecc[2] == 0xFF, "ecc: all 00 -> FF FF FF");

    memset(chunk, 0xFF, sizeof chunk);
    tiu_flash_ecc(chunk, ecc);
    ok(ecc[0] == 0xFF && ecc[1] == 0xFF && ecc[2] == 0xFF, "ecc: all FF -> FF FF FF");

    memset(chunk, 0x00, sizeof chunk);
    chunk[0] = 0x01; /* bit 0 */
    tiu_flash_ecc(chunk, ecc);
    ok(ecc[0] == 0xAA && ecc[1] == 0xAA && ecc[2] == 0xAA, "ecc: bit 0 -> AA AA AA");

    memset(chunk, 0x00, sizeof chunk);
    chunk[511] = 0x80; /* bit 4095 */
    tiu_flash_ecc(chunk, ecc);
    ok(ecc[0] == 0x55 && ecc[1] == 0x55 && ecc[2] == 0x55, "ecc: bit 4095 -> 55 55 55");

    /* Asymmetric inputs pin the six-bit rotation of the three bytes: word 1
       belongs to the upper index group but the same low bit groups. */
    memset(chunk, 0x00, sizeof chunk);
    chunk[4] = 0x01; /* bit 32 */
    tiu_flash_ecc(chunk, ecc);
    ok(ecc[0] == 0x9A && ecc[1] == 0xAA && ecc[2] == 0xAA, "ecc: bit 32 -> 9A AA AA");

    memset(chunk, 0x00, sizeof chunk);
    chunk[0] = 0x12;
    chunk[511] = 0x34;
    tiu_flash_ecc(chunk, ecc);
    ok(ecc[0] == 0x55 && ecc[1] == 0x55 && ecc[2] == 0x59, "ecc: two bytes -> 55 55 59");

    /* Every one of the 4096 bit positions must reach a parity group, or a
       single flipped bit would hash to the erased pattern. */
    memset(chunk, 0x00, sizeof chunk);
    for (b = 0; b < 4096 && covered; b++) {
        chunk[b / 8] = (uint8_t)(1u << (b % 8));
        tiu_flash_ecc(chunk, ecc);
        if (ecc[0] == 0xFF && ecc[1] == 0xFF && ecc[2] == 0xFF) covered = false;
        chunk[b / 8] = 0;
    }
    ok(covered, "ecc: every bit position reaches a parity group");
}

/* ---- CLI: flash create ---------------------------------------------------- */

typedef struct {
    const char *model;
    const char *display;
    uint16_t product;
    uint16_t revision;
    bool large;
} fleet_case;

/* Create each model, then read it back through the inspector: geometry,
   product, features and partitions have to be exactly what flash info reports,
   and the model name has to be the one flash.c prints. */
static void test_create_roundtrip(void) {
    static const fleet_case k_fleet[4] = {
        { "touchpad",     "Touchpad",      0x0E, 0, false },
        { "touchpad-cas", "Touchpad CAS",  0x0C, 2, false },
        { "cx",           "CX (HW-A)",     0x10, 0, true },
        { "cx-cas",       "CX CAS (HW-A)", 0x0F, 0, true }
    };
    /* Raw partition starts flash.c reports, in its own order. */
    static const uint32_t k_small_parts[TIU_FLASH_PARTITIONS] = {
        0x0, 0x4200, 0x15A800, 0x16B000, 0x210000
    };
    static const uint32_t k_large_parts[TIU_FLASH_PARTITIONS] = {
        0x0, 0x21000, 0x2D6000, 0x339000, 0x420000
    };
    size_t c;

    for (c = 0; c < sizeof k_fleet / sizeof k_fleet[0]; c++) {
        const fleet_case *fc = &k_fleet[c];
        char name[64], path[192], prefix[64], model_name[64];
        char *argv[4];
        uint8_t page[0x840], ecc[3];
        tiu_flash_image img;
        uint64_t written = 0;
        uint64_t want = fc->large ? TIU_FLASH_SIZE_LARGE : TIU_FLASH_SIZE_SMALL;
        uint64_t boot_page = fc->large ? 0x2D6000 : 0x15A800;
        uint32_t raw_page = fc->large ? 0x840 : 0x210;
        int i, parts_ok = 1;

        snprintf(name, sizeof name, "create-%s.rom", fc->model);
        path_of(name, path, sizeof path);
        snprintf(prefix, sizeof prefix, "create %s", fc->model);
        argv[0] = (char *)"--model";
        argv[1] = (char *)fc->model;
        argv[2] = (char *)"-o";
        argv[3] = path;

        tiu_g.json = false;
        tiu_g.dry_run = false;
        okm(tiu_cmd_flash_create(4, argv) == TIU_OK, prefix, "creation succeeds");
        okm(file_size(path, &written) == 0 && written == want, prefix, "extent on disk");
        okm(tiu_flash_inspect_file(path, &img) == TIU_OK, prefix, "inspector accepts it");
        okm(img.size_bytes == want, prefix, "size agrees");
        okm(img.page_data_bytes == (fc->large ? 2048u : 512u), prefix, "page data bytes agree");
        okm(img.page_oob_bytes == (fc->large ? 64u : 16u), prefix, "page oob bytes agree");
        okm(img.pages_per_block == (fc->large ? 64u : 32u), prefix, "pages per block agree");
        okm(img.manuf.generation == TIU_FLASH_GEN_LEGACY, prefix, "generation is legacy");
        okm(img.manuf.product_known && img.manuf.product == fc->product, prefix, "product agrees");
        okm(img.manuf.revision == fc->revision, prefix, "revision agrees");
        okm(img.manuf.features_present == fc->large, prefix, "features presence agrees");
        okm(!fc->large || img.manuf.features == 0x005, prefix, "features word is HW-A");
        okm(tiu_flash_model_name(&img.manuf, model_name, sizeof model_name)
            && !strcmp(model_name, fc->display), prefix, "model name agrees with flash.c");
        for (i = 0; i < TIU_FLASH_PARTITIONS; i++) {
            uint32_t want_part = fc->large ? k_large_parts[i] : k_small_parts[i];
            if (img.manuf.partition_bytes[i] != want_part) parts_ok = 0;
        }
        okm(img.manuf.partitions_present && parts_ok, prefix, "partition offsets");

        /* The touched pages carry their own ECC in the spare area. */
        okm(read_at(path, 0, page, raw_page) == 0, prefix, "first page readable");
        tiu_flash_ecc(page, ecc);
        okm(!memcmp(page + (fc->large ? 0x808 : 0x206), ecc, 3), prefix, "magic page ECC");

        okm(read_at(path, 0x840, page, raw_page) == 0, prefix, "manuf page readable");
        tiu_flash_ecc(page, ecc);
        okm(!memcmp(page + (fc->large ? 0x808 : 0x206), ecc, 3), prefix, "manuf page ECC");
        okm(page[raw_page - 1] == 0xFF, prefix, "manuf spare area stays erased");

        okm(read_at(path, boot_page, page, raw_page) == 0, prefix, "bootdata page readable");
        okm(tiu_rd32le(page) == 0x928CC6AAu, prefix, "bootdata signature");
        okm(page[4] == 0x00 && page[0x1FF] == 0x00, prefix, "bootdata zeros");
        okm(!fc->large || page[0x200] == 0xFF, prefix, "rest of a large bootdata page erased");
        tiu_flash_ecc(page, ecc);
        okm(!memcmp(page + (fc->large ? 0x808 : 0x206), ecc, 3), prefix, "bootdata page ECC");

        okm(read_at(path, 0x1100, page, 4) == 0 && page[0] == 0xFF && page[3] == 0xFF,
            prefix, "skeleton body is erased");
        okm(read_at(path, want - 4, page, 4) == 0 && page[0] == 0xFF, prefix, "image ends erased");
        unlink(path);
    }
}

static void test_create_determinism(void) {
    char a[192], b[192];
    char *argv[4];
    uint64_t sa = 0, sb = 0;

    path_of("det-a.rom", a, sizeof a);
    path_of("det-b.rom", b, sizeof b);
    remember(a);
    remember(b);
    argv[0] = (char *)"--model";
    argv[1] = (char *)"touchpad";
    argv[2] = (char *)"-o";
    tiu_g.json = false;
    tiu_g.dry_run = false;
    argv[3] = a;
    ok(tiu_cmd_flash_create(4, argv) == TIU_OK, "determinism: first image");
    argv[3] = b;
    ok(tiu_cmd_flash_create(4, argv) == TIU_OK, "determinism: second image");
    ok(file_size(a, &sa) == 0 && file_size(b, &sb) == 0 && sa == sb, "determinism: same size");
    ok(same_content(a, b), "determinism: byte-identical images");
    unlink(a);
    unlink(b);
}

static void test_create_clobber(void) {
    static const char k_keep[] = "keep me\n";
    char path[192], fresh[192];
    uint8_t back[sizeof k_keep];
    char *argv[5];
    uint64_t size = 0;
    int saved_in, devnull;

    path_of("existing.rom", path, sizeof path);
    path_of("fresh.rom", fresh, sizeof fresh);
    remember(fresh);
    ok(write_file("existing.rom", (const uint8_t *)k_keep, sizeof k_keep - 1) == 0,
       "clobber: sentinel written");

    /* No tty on stdin means no confirmation can be asked for, so -f is
       required; the file must survive the refusal untouched. */
    saved_in = dup(0);
    devnull = open("/dev/null", O_RDONLY);
    if (devnull >= 0) dup2(devnull, 0);
    if (devnull >= 0) close(devnull);
    argv[0] = (char *)"--model";
    argv[1] = (char *)"touchpad";
    argv[2] = (char *)"-o";
    argv[3] = path;
    tiu_g.json = false;
    tiu_g.dry_run = false;
    ok(tiu_cmd_flash_create(4, argv) == TIU_E_USAGE, "clobber: refuses without -f");
    ok(file_size(path, &size) == 0 && size == sizeof k_keep - 1, "clobber: sentinel size kept");
    ok(read_at(path, 0, back, sizeof k_keep - 1) == 0
       && !memcmp(back, k_keep, sizeof k_keep - 1), "clobber: sentinel content kept");

    /* -n reports and writes nothing, whether or not the output exists. */
    argv[4] = (char *)"-n";
    argv[3] = fresh;
    ok(tiu_cmd_flash_create(5, argv) == TIU_OK, "dry run: exits 0");
    ok(tiu_g.dry_run == true, "dry run: -n is recognised");
    ok(file_size(fresh, &size) != 0, "dry run: creates nothing");
    tiu_g.dry_run = false;
    argv[3] = path;
    ok(tiu_cmd_flash_create(5, argv) == TIU_OK, "dry run: existing output exits 0");
    ok(file_size(path, &size) == 0 && size == sizeof k_keep - 1,
       "dry run: existing file untouched");
    ok(read_at(path, 0, back, sizeof k_keep - 1) == 0
       && !memcmp(back, k_keep, sizeof k_keep - 1), "dry run: existing content untouched");
    tiu_g.dry_run = false;

    /* -f replaces it; the long forms of both options name the same target. */
    {
        char longopt[256];
        char *forced[3];
        snprintf(longopt, sizeof longopt, "--output=%s", path);
        forced[0] = (char *)"--model=touchpad";
        forced[1] = (char *)"-f";
        forced[2] = longopt;
        ok(tiu_cmd_flash_create(3, forced) == TIU_OK, "clobber: -f replaces it");
    }
    ok(file_size(path, &size) == 0 && size == TIU_FLASH_SIZE_SMALL, "clobber: image written");
    unlink(path);
    if (saved_in >= 0) {
        dup2(saved_in, 0);
        close(saved_in);
    }
}

static void test_create_json(void) {
    char path[192];
    char *argv[5];
    uint64_t size = 0;
    int rc;

    path_of("json.rom", path, sizeof path);
    remember(path);
    argv[0] = (char *)"--model";
    argv[1] = (char *)"touchpad";
    argv[2] = (char *)"-o";
    argv[3] = path;
    argv[4] = (char *)"--json";
    tiu_g.json = false;
    tiu_g.dry_run = false;
    if (begin_capture() != 0) { ok(0, "json: capture setup"); return; }
    rc = tiu_cmd_flash_create(5, argv);
    if (end_capture() != 0) { ok(0, "json: capture readback"); return; }
    ok(rc == TIU_OK, "json: create succeeds");
    ok(out_is_one_document(), "json: stdout is exactly one document");
    ok(out_has("\"model\": \"Touchpad\""), "json: model");
    ok(out_has("\"product\": 14"), "json: product");
    ok(out_has("\"revision\": 0"), "json: revision");
    ok(out_has("\"size_bytes\": 34603008"), "json: size");
    ok(out_has("\"page_data_bytes\": 512"), "json: page data");
    ok(out_has("\"page_oob_bytes\": 16"), "json: page oob");
    ok(out_has("\"dry_run\": false"), "json: dry run flag");
    ok(!out_has("\"features\""), "json: no features on a small model");
    ok(file_size(path, &size) == 0 && size == TIU_FLASH_SIZE_SMALL, "json: image written");
    tiu_g.json = false;
    unlink(path);
}

static void test_create_stdout(void) {
    char *argv[4];
    const uint8_t *bytes;
    int rc;

    argv[0] = (char *)"--model";
    argv[1] = (char *)"touchpad";
    argv[2] = (char *)"-o";
    argv[3] = (char *)"-";
    tiu_g.json = false;
    tiu_g.dry_run = false;
    if (begin_capture() != 0) { ok(0, "stdout: capture setup"); return; }
    rc = tiu_cmd_flash_create(4, argv);
    if (end_capture() != 0) { ok(0, "stdout: capture readback"); return; }
    ok(rc == TIU_OK, "stdout: -o - succeeds");
    ok(k_outlen > 0x848, "stdout: the image reaches stdout");
    if (k_outlen > 0x848) {
        bytes = (const uint8_t *)k_out;
        ok(tiu_rd32le(bytes) == 0x796EB03Cu, "stdout: manufacturer magic");
        ok(tiu_rd16le(bytes + 0x844) == 0x000E, "stdout: product word");
        ok(tiu_rd16le(bytes + 0x846) == 0x0000, "stdout: revision word");
    }
}

static void test_create_usage(void) {
    char path[192];
    uint64_t size = 0;
    char *noargs[1] = { NULL };
    char *no_model[2];
    char *no_output[2] = { (char *)"--model", (char *)"cx" };
    char *unknown_model[4];
    char *positional[1] = { (char *)"stray" };
    char *badopt[4];
    char *twice[6] = { (char *)"--model", (char *)"cx", (char *)"--model", (char *)"cx-cas",
                       (char *)"-o", NULL };
    char *out_twice[6] = { (char *)"--model", (char *)"cx", (char *)"-o", NULL,
                           (char *)"-o", NULL };
    char *json_stdout[5] = { (char *)"--model", (char *)"cx", (char *)"-o", (char *)"-",
                             (char *)"--json" };

    path_of("usage.rom", path, sizeof path);
    remember(path);
    no_model[0] = (char *)"-o";
    no_model[1] = path;
    unknown_model[0] = (char *)"--model";
    unknown_model[1] = (char *)"nope";
    unknown_model[2] = (char *)"-o";
    unknown_model[3] = path;
    badopt[0] = (char *)"--model";
    badopt[1] = (char *)"cx";
    badopt[2] = (char *)"--bogus";
    badopt[3] = path;
    twice[5] = path;
    out_twice[3] = path;
    out_twice[5] = path;
    tiu_g.json = false;
    tiu_g.dry_run = false;
    ok(tiu_cmd_flash_create(0, noargs) == TIU_E_USAGE, "create: no arguments");
    ok(tiu_cmd_flash_create(2, no_model) == TIU_E_USAGE, "create: -o without --model");
    ok(tiu_cmd_flash_create(2, no_output) == TIU_E_USAGE, "create: --model without -o");
    ok(tiu_cmd_flash_create(4, unknown_model) == TIU_E_USAGE, "create: unknown model");
    ok(tiu_cmd_flash_create(1, positional) == TIU_E_USAGE, "create: positional argument");
    ok(tiu_cmd_flash_create(4, badopt) == TIU_E_USAGE, "create: unknown option");
    ok(tiu_cmd_flash_create(6, twice) == TIU_E_USAGE, "create: model given twice");
    ok(tiu_cmd_flash_create(6, out_twice) == TIU_E_USAGE, "create: output given twice");
    ok(tiu_cmd_flash_create(5, json_stdout) == TIU_E_USAGE, "create: --json needs -o FILE");
    ok(file_size(path, &size) != 0, "create: usage errors write nothing");
    tiu_g.json = false;
    tiu_g.dry_run = false;
}

int main(void) {
    make_tmpdir();

    test_legacy_sweep();
    test_cx2_sweeps();
    test_cx2_malformed();
    test_partition_validation();
    test_lead_classification();
    test_model_names();
    test_cli_images();
    test_cli_rejections();
    test_usage();

    /* Writer: ECC vectors first, then the command itself. It reports on
       stderr and this test's own output has to stay clean. */
    test_ecc_vectors();
    mute_stderr();
    test_create_roundtrip();
    test_create_determinism();
    test_create_clobber();
    test_create_json();
    test_create_stdout();
    test_create_usage();
    unmute_stderr();

    cleanup();
    if (failures) printf("flash: %d of %d checks failed\n", failures, checks);
    return failures ? 1 : 0;
}
