/*
 * Tests for src/ndless/zehn.c: the Zehn v1 container, bare and behind a PRG
 * stub, plus the legacy PRG that has no header at all.
 *
 * Every image is built here, byte by byte, from the layout in zehn.h. No
 * fixtures: the images are ours, so a mutation below always starts from a file
 * that parses and changes exactly one fact.
 *
 * The parser is a borrowed-span reader, so the checks are about what it
 * reports (kind, Zehn-relative sizes, borrowed strings) and about what it
 * refuses: every cut of a good image, hostile 32-bit counts, and the
 * alloc/entry arithmetic that a loader would otherwise trust.
 */
#include "cli.h"
#include "common/endian.h"
#include "common/err.h"
#include "ndless/zehn.h"
#include <stdio.h>
#include <string.h>

#define CAP 40960 /* room for a Zehn at the last scannable offset plus a stub */

#define ZEHN_HDR TIU_NDLESS_ZEHN_HEADER_BYTES

/* The metadata blob every image carries: name, author, notice, in that order,
   with the offsets the flag table below points at. */
static const char EXTRA[] = "demo\0Ada\0no warranty\0";
#define EXTRA_BYTES     (sizeof EXTRA - 1u)
#define OFF_NAME        0u
#define OFF_AUTHOR      5u
#define OFF_NOTICE      9u

#define RELOC_COUNT 2u
#define FLAG_COUNT  4u
#define PAYLOAD_LEN 40u
/* Where each part of the body starts, Zehn-relative. */
#define RELOCS_OFF  ZEHN_HDR
#define FLAGS_OFF   (RELOCS_OFF + RELOC_COUNT * 4u)
#define EXTRA_OFF   (FLAGS_OFF + FLAG_COUNT * 4u)
#define EXEC_OFF    (EXTRA_OFF + EXTRA_BYTES)

static uint8_t buf[CAP];

static int failures;
static int checks;

static void ok(int cond, const char *what) {
    checks++;
    if (!cond) {
        failures++;
        printf("FAIL  %s\n", what);
    }
}

/* A well-formed Zehn written at dst, returned length in bytes. The first reloc
   is the zlib marker when `compressed` asks for it, an ADD_BASE otherwise; the
   last flag has an unknown type, which a reader must ignore. */
static size_t build_zehn(uint8_t *dst, int compressed) {
    size_t total = (size_t)EXEC_OFF + PAYLOAD_LEN;
    size_t i;

    memset(dst, 0, total);
    tiu_wr32le(dst + 0, 0x6e68655au); /* "Zehn" */
    tiu_wr32le(dst + 4, 1u);
    tiu_wr32le(dst + 8, (uint32_t)total);
    tiu_wr32le(dst + 12, RELOC_COUNT);
    tiu_wr32le(dst + 16, FLAG_COUNT);
    tiu_wr32le(dst + 20, (uint32_t)EXTRA_BYTES);
    tiu_wr32le(dst + 24, (uint32_t)total + 64u); /* trailing zero-fill */
    tiu_wr32le(dst + 28, 8u);                    /* entry, inside the payload */

    /* relocs: compression marker or ADD_BASE(0x20), then SET_ZERO(0x14) */
    tiu_wr32le(dst + RELOCS_OFF, compressed ? 0x00000003u : (0x20u << 8) | 0u);
    tiu_wr32le(dst + RELOCS_OFF + 4, (0x14u << 8) | 2u);
    /* flags: name, author, notice, and an unknown type */
    tiu_wr32le(dst + FLAGS_OFF + 0, (OFF_NAME << 8) | 8u);
    tiu_wr32le(dst + FLAGS_OFF + 4, (OFF_AUTHOR << 8) | 9u);
    tiu_wr32le(dst + FLAGS_OFF + 8, (OFF_NOTICE << 8) | 11u);
    tiu_wr32le(dst + FLAGS_OFF + 12, (0x123456u << 8) | 200u);
    memcpy(dst + EXTRA_OFF, EXTRA, EXTRA_BYTES);
    for (i = 0; i < PAYLOAD_LEN; i++) dst[EXEC_OFF + i] = (uint8_t)(0xA0u + i);
    return total;
}

/* A PRG stub of `stub_bytes` bytes (4-aligned, at least 4) with the Zehn
   appended, or 8 bytes of opaque filler when `with_zehn` is 0. The stub body
   is 0x11 so it can never contain the (magic, 1) pair by accident. */
static size_t build_prg(size_t stub_bytes, int with_zehn) {
    size_t total;

    memset(buf, 0x11, stub_bytes);
    buf[0] = 'P';
    buf[1] = 'R';
    buf[2] = 'G';
    buf[3] = '\0';
    if (with_zehn) {
        total = stub_bytes + build_zehn(buf + stub_bytes, 0);
    } else {
        memset(buf + stub_bytes, 0x22, 8);
        total = stub_bytes + 8;
    }
    return total;
}

/* ---- the three container kinds ------------------------------------------ */

static void test_kind_names(void) {
    ok(strcmp(tiu_ndless_kind_name(TIU_NDLESS_ZEHN), "bare-zehn") == 0 &&
       strcmp(tiu_ndless_kind_name(TIU_NDLESS_PRG_ZEHN), "prg-zehn") == 0 &&
       strcmp(tiu_ndless_kind_name(TIU_NDLESS_LEGACY_PRG), "legacy-prg") == 0,
       "kind names: bare-zehn, prg-zehn, legacy-prg");
}

static void test_bare_plain(void) {
    tiu_ndless_image img;
    size_t len = build_zehn(buf, 0);
    int rc = tiu_ndless_parse(buf, len, &img);

    ok(rc == TIU_OK, "bare Zehn: a plain image parses");
    ok(img.kind == TIU_NDLESS_ZEHN, "bare Zehn: kind is TIU_NDLESS_ZEHN");
    ok(img.size_bytes == len, "bare Zehn: size_bytes is the whole input");
    ok(img.zehn_offset == 0, "bare Zehn: the header sits at offset 0");
    ok(img.stored_bytes == len, "bare Zehn: file_size is the stored length");
    ok(img.alloc_bytes == (uint32_t)len + 64u, "bare Zehn: alloc_size is reported as stored");
    ok(img.entry_offset == 8, "bare Zehn: entry_offset is reported");
    ok(img.reloc_count == RELOC_COUNT && img.flag_count == FLAG_COUNT,
       "bare Zehn: both table counts are reported");
    ok(img.extra_bytes == EXTRA_BYTES, "bare Zehn: extra_size is reported");
    ok(img.exec_offset == EXEC_OFF, "bare Zehn: the executable follows the extra data");
    ok(img.exec_bytes == PAYLOAD_LEN, "bare Zehn: the executable is the rest of file_size");
    ok(!img.compressed, "bare Zehn: a plain image is not compressed");
    ok(img.name.ptr != NULL && img.name.len == 4 && memcmp(img.name.ptr, "demo", 4) == 0,
       "bare Zehn: the name flag points at \"demo\"");
    ok(img.author.ptr != NULL && img.author.len == 3 && memcmp(img.author.ptr, "Ada", 3) == 0,
       "bare Zehn: the author flag points at \"Ada\"");
    ok(img.notice.ptr != NULL && img.notice.len == 11 &&
       memcmp(img.notice.ptr, "no warranty", 11) == 0,
       "bare Zehn: the notice flag points at \"no warranty\"");
    ok(img.name.ptr == (const char *)buf + EXTRA_OFF,
       "bare Zehn: strings point into the caller's buffer");
    ok(img.name.ptr[img.name.len] == '\0' && img.author.ptr == img.name.ptr + OFF_AUTHOR &&
       img.notice.ptr == img.name.ptr + OFF_NOTICE,
       "bare Zehn: strings are NUL-terminated and at their declared offsets");
}

static void test_bare_compressed(void) {
    tiu_ndless_image img;
    size_t len = build_zehn(buf, 1);
    int rc = tiu_ndless_parse(buf, len, &img);

    ok(rc == TIU_OK, "bare Zehn: a compressed image parses");
    ok(img.kind == TIU_NDLESS_ZEHN && img.compressed,
       "bare Zehn: reloc 0 type 3 value 0 sets the compression flag");
    ok(img.exec_bytes == PAYLOAD_LEN, "bare Zehn: compressed exec_bytes is the stored stream");
    ok(img.alloc_bytes > img.stored_bytes, "bare Zehn: a compressed image allocates more than it "
       "stores");
}

static void test_compression_marker(void) {
    tiu_ndless_image img;
    size_t len = build_zehn(buf, 0);

    /* Type 3 with an unknown compression value is not the zlib marker. */
    tiu_wr32le(buf + ZEHN_HDR, (2u << 8) | 3u);
    ok(tiu_ndless_parse(buf, len, &img) == TIU_OK && !img.compressed,
       "compression: type 3 with an unknown value is not zlib");

    /* The marker only counts in the first reloc. */
    len = build_zehn(buf, 0);
    tiu_wr32le(buf + ZEHN_HDR + 4, 0x00000003u);
    ok(tiu_ndless_parse(buf, len, &img) == TIU_OK && !img.compressed,
       "compression: a marker after reloc 0 does not count");
}

static void test_prg_zehn(void) {
    tiu_ndless_image img;
    size_t len = build_prg(4, 1);

    ok(tiu_ndless_parse(buf, len, &img) == TIU_OK,
       "prg-zehn: a Zehn right after the stub parses");
    ok(img.kind == TIU_NDLESS_PRG_ZEHN, "prg-zehn: kind is TIU_NDLESS_PRG_ZEHN");
    ok(img.zehn_offset == 4, "prg-zehn: the header is found at offset 4");
    ok(img.size_bytes == len, "prg-zehn: size_bytes is the whole file");
    ok(img.stored_bytes == len - 4, "prg-zehn: file_size stays Zehn-relative");
    ok(img.exec_offset == EXEC_OFF, "prg-zehn: the executable offset stays Zehn-relative");
    ok(img.exec_bytes == PAYLOAD_LEN && !img.compressed,
       "prg-zehn: body facts survive the stub");
    ok(img.name.ptr != NULL && img.name.len == 4 && memcmp(img.name.ptr, "demo", 4) == 0,
       "prg-zehn: metadata is borrowed from the wrapped image");

    len = build_prg(1024, 1);
    ok(tiu_ndless_parse(buf, len, &img) == TIU_OK && img.zehn_offset == 1024,
       "prg-zehn: a Zehn behind a 1 KiB stub is found");

    len = build_prg(TIU_NDLESS_ZEHN_OFFSET_MAX, 1);
    ok(tiu_ndless_parse(buf, len, &img) == TIU_OK &&
       img.zehn_offset == TIU_NDLESS_ZEHN_OFFSET_MAX,
       "prg-zehn: the last offset inside the 20 KiB window is found");

    len = build_prg(TIU_NDLESS_ZEHN_OFFSET_MAX + 4, 1);
    ok(tiu_ndless_parse(buf, len, &img) == TIU_OK && img.kind == TIU_NDLESS_LEGACY_PRG,
       "prg-zehn: a Zehn past the 20 KiB window is not scanned, so the PRG is opaque");

    /* The pair was found but the header behind it is cut. */
    len = build_prg(4, 0);
    tiu_wr32le(buf + 4, 0x6e68655au);
    tiu_wr32le(buf + 8, 1u);
    ok(tiu_ndless_parse(buf, len, &img) == TIU_E_FORMAT,
       "prg-zehn: a pair with no header behind it is refused");
}

static void test_prg_invalid_zehn(void) {
    tiu_ndless_image img;
    size_t len = build_prg(4, 1);

    tiu_wr32le(buf + 4 + 24, 0u); /* alloc_size */
    ok(tiu_ndless_parse(buf, len, &img) == TIU_E_FORMAT,
       "prg-zehn: invalid fields behind a valid pair are refused");
    ok(strstr(tiu_error_str(), "alloc_size") != NULL,
       "prg-zehn: the refusal names alloc_size");

    len = build_prg(8, 1);
    tiu_wr32le(buf + 8 + 8, (uint32_t)(len - 8) + 1u); /* file_size, one past the end */
    ok(tiu_ndless_parse(buf, len, &img) == TIU_E_FORMAT,
       "prg-zehn: file_size past the end of the file is refused");
}

static void test_legacy_prg(void) {
    tiu_ndless_image img;
    size_t len = build_prg(4, 0);

    ok(tiu_ndless_parse(buf, len, &img) == TIU_OK, "legacy PRG: an opaque stub parses");
    ok(img.kind == TIU_NDLESS_LEGACY_PRG, "legacy PRG: kind is TIU_NDLESS_LEGACY_PRG");
    ok(img.size_bytes == len && img.zehn_offset == 0,
       "legacy PRG: only the file size is known");
    ok(img.stored_bytes == 0 && img.alloc_bytes == 0 && img.entry_offset == 0 &&
       img.reloc_count == 0 && img.flag_count == 0 && img.extra_bytes == 0 &&
       img.exec_offset == 0 && img.exec_bytes == 0,
       "legacy PRG: no body facts are invented");
    ok(!img.compressed && img.name.ptr == NULL && img.author.ptr == NULL &&
       img.notice.ptr == NULL, "legacy PRG: no compression, no metadata");

    buf[0] = 'P';
    buf[1] = 'R';
    buf[2] = 'G';
    buf[3] = '\0';
    ok(tiu_ndless_parse(buf, 4, &img) == TIU_E_FORMAT,
       "legacy PRG: a 4-byte PRG with nothing behind it is refused");
}

/* ---- truncation --------------------------------------------------------- */

static void test_truncation(void) {
    tiu_ndless_image img;
    size_t len, cut;
    int refused, messaged;

    len = build_zehn(buf, 0);
    refused = 1;
    messaged = 1;
    for (cut = 0; cut < len; cut++) {
        if (tiu_ndless_parse(buf, cut, &img) != TIU_E_FORMAT) refused = 0;
        else if (tiu_error_str()[0] == '\0') messaged = 0;
    }
    ok(refused, "truncation: every cut of a bare plain Zehn is refused");
    ok(messaged, "truncation: every refusal of a bare plain Zehn carries a message");

    len = build_zehn(buf, 1);
    refused = 1;
    for (cut = 0; cut < len; cut++) {
        if (tiu_ndless_parse(buf, cut, &img) != TIU_E_FORMAT) refused = 0;
    }
    ok(refused, "truncation: every cut of a bare compressed Zehn is refused");

    len = build_prg(8, 1);
    refused = 1;
    for (cut = 0; cut < len; cut++) {
        int rc = tiu_ndless_parse(buf, cut, &img);
        if (rc == TIU_OK) {
            /* A stub whose Zehn is cut away is a legacy program: that is a real
               format, so it may succeed, but nothing may be half-read. */
            if (img.kind != TIU_NDLESS_LEGACY_PRG || img.stored_bytes != 0 ||
                img.name.ptr != NULL) refused = 0;
        } else if (tiu_error_str()[0] == '\0') {
            refused = 0;
        }
    }
    ok(refused, "truncation: every cut of a wrapped Zehn is refused or an opaque PRG");
}

/* ---- hostile headers ---------------------------------------------------- */

static void test_hostile_counts(void) {
    tiu_ndless_image img;
    size_t len;

    len = build_zehn(buf, 0);
    tiu_wr32le(buf + 12, 0xFFFFFFFFu);
    ok(tiu_ndless_parse(buf, len, &img) == TIU_E_FORMAT &&
       strstr(tiu_error_str(), "relocation") != NULL,
       "hostile counts: 4G relocations are refused");

    len = build_zehn(buf, 0);
    tiu_wr32le(buf + 16, 0xFFFFFFFFu);
    ok(tiu_ndless_parse(buf, len, &img) == TIU_E_FORMAT &&
       strstr(tiu_error_str(), "flag") != NULL,
       "hostile counts: 4G flags are refused");

    len = build_zehn(buf, 0);
    tiu_wr32le(buf + 20, 0xFFFFFFFFu);
    ok(tiu_ndless_parse(buf, len, &img) == TIU_E_FORMAT &&
       strstr(tiu_error_str(), "extra_size") != NULL,
       "hostile counts: 4G bytes of extra data are refused");

    /* All three at once: their sum must not wrap into something plausible. */
    len = build_zehn(buf, 0);
    tiu_wr32le(buf + 12, 0xFFFFFFFFu);
    tiu_wr32le(buf + 16, 0xFFFFFFFFu);
    tiu_wr32le(buf + 20, 0xFFFFFFFFu);
    ok(tiu_ndless_parse(buf, len, &img) == TIU_E_FORMAT,
       "hostile counts: all three at 4G still fail cleanly");

    /* A file_size that would make every table fit if it were believed. */
    len = build_zehn(buf, 0);
    tiu_wr32le(buf + 8, 0xFFFFFFFFu);
    ok(tiu_ndless_parse(buf, len, &img) == TIU_E_FORMAT &&
       strstr(tiu_error_str(), "file_size") != NULL,
       "hostile counts: a 4G file_size is refused");
}

static void test_bad_headers(void) {
    tiu_ndless_image img;
    size_t len;
    int rc;

    len = build_zehn(buf, 0);
    tiu_wr32le(buf + 24, (uint32_t)len - 1u); /* alloc_size */
    rc = tiu_ndless_parse(buf, len, &img);
    ok(rc == TIU_E_FORMAT && strstr(tiu_error_str(), "alloc_size") != NULL,
       "bad header: alloc_size below file_size is refused");

    len = build_zehn(buf, 1);
    tiu_wr32le(buf + 24, (uint32_t)len); /* compressed, no zero-fill at all */
    rc = tiu_ndless_parse(buf, len, &img);
    ok(rc == TIU_E_FORMAT && strstr(tiu_error_str(), "compressed") != NULL,
       "bad header: a compressed image needs alloc_size above file_size");

    /* entry_offset: the last executable byte is fine, the next one is not. */
    len = build_zehn(buf, 0);
    tiu_wr32le(buf + 28, (uint32_t)len + 64u - (uint32_t)EXEC_OFF - 1u);
    ok(tiu_ndless_parse(buf, len, &img) == TIU_OK,
       "bad header: entry_offset at the last executable byte is accepted");

    tiu_wr32le(buf + 28, (uint32_t)len + 64u - (uint32_t)EXEC_OFF);
    rc = tiu_ndless_parse(buf, len, &img);
    ok(rc == TIU_E_FORMAT && strstr(tiu_error_str(), "entry_offset") != NULL,
       "bad header: entry_offset one past the executable is refused");

    tiu_wr32le(buf + 28, 0xFFFFFFFFu);
    ok(tiu_ndless_parse(buf, len, &img) == TIU_E_FORMAT,
       "bad header: a 4G entry_offset is refused");

    /* An empty executable cannot hold an entry point, and the check must not
       underflow alloc_size - exec_offset. */
    len = build_prg(4, 1);
    tiu_wr32le(buf + 4 + 8, (uint32_t)EXEC_OFF); /* file_size = tables only */
    tiu_wr32le(buf + 4 + 24, (uint32_t)EXEC_OFF); /* alloc_size the same */
    tiu_wr32le(buf + 4 + 28, 0u);
    rc = tiu_ndless_parse(buf, len, &img);
    ok(rc == TIU_E_FORMAT && strstr(tiu_error_str(), "empty") != NULL,
       "bad header: an executable that alloc_size leaves empty is refused");

    /* Unsupported versions, in a bare and a wrapped container. */
    len = build_zehn(buf, 0);
    tiu_wr32le(buf + 4, 2u);
    rc = tiu_ndless_parse(buf, len, &img);
    ok(rc == TIU_E_FORMAT && strstr(tiu_error_str(), "version") != NULL,
       "bad header: version 2 is refused");

    tiu_wr32le(buf + 4, 0u);
    ok(tiu_ndless_parse(buf, len, &img) == TIU_E_FORMAT,
       "bad header: version 0 is refused");

    len = build_prg(4, 1);
    tiu_wr32le(buf + 4 + 4, 2u); /* the pair no longer matches version 1 */
    ok(tiu_ndless_parse(buf, len, &img) == TIU_OK && img.kind == TIU_NDLESS_LEGACY_PRG,
       "bad header: a wrapped version 2 is not a Zehn pair, so the PRG is opaque");

    /* file_size past the input, then too small to hold its own header. */
    len = build_zehn(buf, 0);
    tiu_wr32le(buf + 8, (uint32_t)len + 1u);
    rc = tiu_ndless_parse(buf, len, &img);
    ok(rc == TIU_E_FORMAT && strstr(tiu_error_str(), "file_size") != NULL,
       "bad header: file_size past the input is refused");

    tiu_wr32le(buf + 8, 16u);
    ok(tiu_ndless_parse(buf, len, &img) == TIU_E_FORMAT,
       "bad header: file_size under its own header is refused");

    /* A bare Zehn owns the whole file; one extra byte breaks that. */
    len = build_zehn(buf, 0);
    rc = tiu_ndless_parse(buf, len + 1, &img);
    ok(rc == TIU_E_FORMAT && strstr(tiu_error_str(), "bare") != NULL,
       "bad header: a bare Zehn must account for every byte");
}

static void test_flag_edges(void) {
    tiu_ndless_image img;
    size_t len = build_zehn(buf, 0);

    /* An offset equal to extra_size has no byte to point at. */
    tiu_wr32le(buf + FLAGS_OFF, (uint32_t)(EXTRA_BYTES << 8) | 8u);
    ok(tiu_ndless_parse(buf, len, &img) == TIU_OK && img.name.ptr == NULL,
       "flags: a name offset at extra_size reports no string");

    len = build_zehn(buf, 0);
    tiu_wr32le(buf + FLAGS_OFF, (0xFFFFFFu << 8) | 8u);
    ok(tiu_ndless_parse(buf, len, &img) == TIU_OK && img.name.ptr == NULL,
       "flags: a name offset far outside the extra data reports no string");

    /* Remove the last NUL and point the name flag at the run: the length must
       stop at extra_size instead of reading on. */
    len = build_zehn(buf, 0);
    buf[EXTRA_OFF + EXTRA_BYTES - 1u] = 'x';
    tiu_wr32le(buf + FLAGS_OFF, (OFF_NOTICE << 8) | 8u);
    ok(tiu_ndless_parse(buf, len, &img) == TIU_OK && img.name.ptr != NULL &&
       img.name.len == EXTRA_BYTES - OFF_NOTICE &&
       memcmp(img.name.ptr, "no warrantyx", 12) == 0,
       "flags: an unterminated string stops at extra_size");
}

/* ---- everything else ---------------------------------------------------- */

static void test_rejections(void) {
    tiu_ndless_image img;

    memset(buf, 0x5A, 128);
    buf[0] = 'P';
    buf[1] = 'K';
    buf[2] = 0x03;
    buf[3] = 0x04;
    ok(tiu_ndless_parse(buf, 128, &img) == TIU_E_FORMAT,
       "reject: a ZIP document is not a native program");

    memset(buf, 0x5A, 128);
    buf[0] = 0x7F;
    buf[1] = 'E';
    buf[2] = 'L';
    buf[3] = 'F';
    ok(tiu_ndless_parse(buf, 128, &img) == TIU_E_FORMAT,
       "reject: an ELF is not a native program");

    memset(buf, 0x5A, 128);
    memcpy(buf, "bFLT", 4);
    ok(tiu_ndless_parse(buf, 128, &img) == TIU_E_FORMAT,
       "reject: a bFLT image is neither Zehn nor PRG");

    memset(buf, 0x5A, 128);
    ok(tiu_ndless_parse(buf, 128, &img) == TIU_E_FORMAT,
       "reject: arbitrary bytes are refused");

    memset(buf, 0, 128);
    tiu_wr32le(buf, 0x6e68655au);
    ok(tiu_ndless_parse(buf, 4, &img) == TIU_E_FORMAT, "reject: a bare 4-byte Zehn magic");
    ok(tiu_ndless_parse(buf, 31, &img) == TIU_E_FORMAT,
       "reject: one byte short of a Zehn header");
    ok(tiu_ndless_parse(buf, 3, &img) == TIU_E_FORMAT, "reject: three bytes");
    ok(tiu_ndless_parse(buf, 0, &img) == TIU_E_FORMAT, "reject: an empty input");
    ok(tiu_ndless_parse(NULL, 128, &img) == TIU_E_FORMAT, "reject: NULL input bytes");
    ok(tiu_ndless_parse(buf, 128, NULL) == TIU_E_FORMAT, "reject: no result structure");
}

int main(void) {
    test_kind_names();
    test_bare_plain();
    test_bare_compressed();
    test_compression_marker();
    test_prg_zehn();
    test_prg_invalid_zehn();
    test_legacy_prg();
    test_truncation();
    test_hostile_counts();
    test_bad_headers();
    test_flag_edges();
    test_rejections();

    printf("test_ndless: %d checks, %d failures\n", checks, failures);
    return failures ? 1 : 0;
}
