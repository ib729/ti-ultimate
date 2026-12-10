/*
 * Tests for src/crypto/des.c and src/crypto/m13.c.
 *
 * DES is checked against known-answer vectors cross-checked with OpenSSL
 * (`openssl enc -des-ecb` / `-des-ede3`). Method 13 is checked against the
 * real method-13 payload of entry 0 in tns-tool-wasm/convert/plantilla.tns,
 * read only, plus round-trips and truncation of every prefix.
 */
#include "common/buf.h"
#include "common/endian.h"
#include "crypto/des.h"
#include "crypto/m13.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Not in the frozen des.h; des.c provides the EDE decrypt direction because
   the method-13 header has to be decrypted on read. */
void tiu_des3_ecb_decrypt(const uint8_t key24[24], const uint8_t in[8], uint8_t out[8]);

static int failures;
static int checks;

static void ok(int cond, const char *what) {
    checks++;
    if (!cond) {
        failures++;
        printf("FAIL  %s\n", what);
    }
}

static void hexdump(const uint8_t *p, size_t n, char *out, size_t cap) {
    size_t i, o = 0;
    if (cap < 3) { if (cap) out[0] = '\0'; return; }
    for (i = 0; i < n && o + 3 <= cap; i++) o += (size_t)snprintf(out + o, cap - o, "%02X", p[i]);
    out[o < cap ? o : cap - 1] = '\0';
}

/* A typo in a hex constant is a test bug, so it stops the run loudly instead
   of quietly leaving part of the buffer uninitialised. */
static void from_hex(const char *s, uint8_t *out, size_t n) {
    size_t i;
    if (strlen(s) != n * 2) {
        printf("FAIL  hex constant '%s' is not %zu bytes\n", s, n);
        exit(1);
    }
    for (i = 0; i < n; i++) {
        unsigned v;
        if (sscanf(s + i * 2, "%2x", &v) != 1) {
            printf("FAIL  hex constant '%s' is not hex\n", s);
            exit(1);
        }
        out[i] = (uint8_t)v;
    }
}

static int hex_eq(const uint8_t *got, size_t n, const char *want) {
    char buf[256];
    hexdump(got, n, buf, sizeof buf);
    return strcmp(buf, want) == 0;
}

static int hdr_equal(const tiu_m13_header *a, const tiu_m13_header *b) {
    return memcmp(a->magic, b->magic, 8) == 0 && a->block_size == b->block_size &&
           a->seed == b->seed && memcmp(a->keymat, b->keymat, 21) == 0 &&
           memcmp(a->reserved, b->reserved, 3) == 0;
}

static unsigned popcount8(uint8_t v) {
    unsigned n = 0;
    while (v) { n += v & 1u; v >>= 1; }
    return n;
}

/* ---- DES ---------------------------------------------------------------- */

static void des_one(const char *key_hex, const char *pt_hex, const char *want) {
    uint8_t key[8], pt[8], out[8];
    char what[160];
    from_hex(key_hex, key, 8);
    from_hex(pt_hex, pt, 8);
    tiu_des_encrypt_block(key, pt, out);
    snprintf(what, sizeof what, "DES(%s, %s) == %s (got %02X%02X%02X%02X%02X%02X%02X%02X)",
             key_hex, pt_hex, want, out[0], out[1], out[2], out[3], out[4], out[5], out[6], out[7]);
    ok(hex_eq(out, 8, want), what);
}

static void test_des_kat(void) {
    /* Required known answers. */
    des_one("133457799BBCDFF1", "0123456789ABCDEF", "85E813540F0AB405");
    des_one("0000000000000000", "0000000000000000", "8CA64DE9C1B123A7");
    /* Cross-checked against openssl enc -des-ecb. */
    des_one("8000000000000000", "0000000000000000", "95A8D72813DAA94D");
    des_one("0123456789ABCDEF", "1111111111111111", "17668DFC7292532D");
    des_one("0E329232EA6D0D73", "8787878787878787", "0000000000000000");
}

static void test_des3(void) {
    uint8_t key24[24], pt[8], out[8], back[8];
    unsigned i;

    /* Required EDE order: openssl enc -des-ede3 on the same input. */
    from_hex("0123456789ABCDEFFEDCBA98765432100011223344556677", key24, 24);
    from_hex("0000000000000000", pt, 8);
    tiu_des3_ecb_encrypt(key24, pt, out);
    ok(hex_eq(out, 8, "CBE6A76F9E351C6F"), "3DES EDE vector");

    /* k1 == k2 == 0 cancels, so EDE must equal single DES with k0. */
    from_hex("133457799BBCDFF100000000000000000000000000000000", key24, 24);
    from_hex("0123456789ABCDEF", pt, 8);
    tiu_des3_ecb_encrypt(key24, pt, out);
    ok(hex_eq(out, 8, "85E813540F0AB405"), "3DES EDE with two zero keys == single DES");

    /* Decrypt must invert encrypt. */
    from_hex("0123456789ABCDEFFEDCBA98765432100011223344556677", key24, 24);
    for (i = 0; i < 16; i++) {
        unsigned j;
        for (j = 0; j < 8; j++) pt[j] = (uint8_t)(i * 17 + j * 29);
        tiu_des3_ecb_encrypt(key24, pt, out);
        tiu_des3_ecb_decrypt(key24, out, back);
        if (memcmp(pt, back, 8) != 0) break;
    }
    ok(i == 16, "3DES decrypt inverts 3DES encrypt");
}

static void test_expand_keymat(void) {
    uint8_t keymat[21], key24[24], again[24];
    unsigned k, j, n;

    /* Zero data -> every expanded byte is the parity bit alone. */
    memset(keymat, 0, sizeof keymat);
    tiu_des_expand_keymat(keymat, key24);
    for (j = 0; j < 24; j++) {
        if (key24[j] != 0x01) break;
    }
    ok(j == 24, "expand_keymat: zero key material becomes 0x01 per byte");

    for (j = 0; j < 21; j++) keymat[j] = (uint8_t)(j * 37 + 11);
    tiu_des_expand_keymat(keymat, key24);

    /* Odd parity on every output byte. */
    for (j = 0; j < 24; j++) {
        if ((popcount8(key24[j]) & 1u) != 1u) break;
    }
    ok(j == 24, "expand_keymat: every key byte has odd parity");

    /* The three 56-bit streams must reconstruct the packed 7-byte keys. */
    n = 0;
    for (k = 0; k < 3; k++) {
        for (j = 0; j < 8; j++) {
            unsigned bit;
            for (bit = 0; bit < 7; bit++) {
                unsigned want = (unsigned)((keymat[n >> 3] >> (7 - (n & 7))) & 1u);
                unsigned got = (unsigned)((key24[k * 8 + j] >> (7 - bit)) & 1u);
                ok(want == got, "expand_keymat: bit 7 of each byte carries the packed stream");
                n++;
            }
        }
    }

    /* Fixed expectation, derived from the real payload in plantilla.tns. */
    from_hex("C36DA11A58B6145FBA6BDF7AA612643ABF6E6E418D", keymat, 21);
    tiu_des_expand_keymat(keymat, key24);
    ok(hex_eq(key24, 24, "C2B66823A4C4D9295EDC9B7AF7D59825641CAEECE673071A"),
       "expand_keymat: plantilla key material");

    /* Idempotent and independent of the destination being pre-filled. */
    memset(again, 0xA5, sizeof again);
    tiu_des_expand_keymat(keymat, again);
    ok(memcmp(key24, again, 24) == 0, "expand_keymat: deterministic");
}

/* ---- method 13 header --------------------------------------------------- */

static void test_header(void) {
    tiu_m13_header h, back;
    uint8_t enc[TIU_M13_HDR];
    uint8_t plain[TIU_M13_HDR];
    size_t i;
    int rc;

    memset(&h, 0, sizeof h);
    rc = tiu_m13_default_header(&h, 0x6D657468u);
    ok(rc == 0, "default_header: returns OK");
    ok(memcmp(h.magic, "TIEN0100", 8) == 0, "default_header: magic is TIEN0100");
    ok(h.block_size == 0x400, "default_header: block size is 0x400");
    ok(h.seed == 0x6D657468u, "default_header: keeps the seed it was given");
    ok(hex_eq(h.keymat, 21, "8D24EF911C6EB62702B538E04B13E0E9D4E03D7516"),
       "default_header: published default key material");
    ok(h.reserved[0] == 0 && h.reserved[1] == 0 && h.reserved[2] == 0,
       "default_header: reserved bytes are zero");

    rc = tiu_m13_build(&h, enc);
    ok(rc == 0, "build: returns OK");
    ok(memcmp(enc, "TIEN0100", 8) != 0, "build: header is stored encrypted, not plain");

    memset(&back, 0, sizeof back);
    rc = tiu_m13_parse(enc, sizeof enc, &back);
    ok(rc == 0, "parse: accepts a built header");
    ok(hdr_equal(&h, &back), "parse(build(h)) round-trips every field");

    /* Writer plaintext form: the parse must fall back only when needed. */
    memcpy(plain, "TIEN0100", 8);
    tiu_wr32le(plain + 8, 0x800);
    tiu_wr32le(plain + 12, 0xDEADBEEFu);
    for (i = 0; i < 21; i++) plain[16 + i] = (uint8_t)(i + 1);
    plain[37] = plain[38] = plain[39] = 0;
    memset(&back, 0, sizeof back);
    rc = tiu_m13_parse(plain, sizeof plain, &back);
    ok(rc == 0, "parse: accepts a plaintext header");
    ok(back.block_size == 0x800 && back.seed == 0xDEADBEEFu, "parse: plaintext fields read little-endian");
    ok(back.keymat[0] == 1 && back.keymat[20] == 21, "parse: plaintext key material copied");
    ok(memcmp(back.magic, "TIEN0100", 8) == 0, "parse: plaintext magic copied");

    /* Truncation at every length below the header size. */
    rc = 0;
    for (i = 0; i < TIU_M13_HDR; i++) {
        memset(&back, 0, sizeof back);
        rc = tiu_m13_parse(enc, i, &back);
        if (rc == 0) break;
        rc = tiu_m13_parse(plain, i, &back);
        if (rc == 0) break;
    }
    ok(i == TIU_M13_HDR, "parse: rejects every length below 40 bytes");

    /* Hostile: garbage, and a zero keystream wrap. */
    for (i = 0; i < TIU_M13_HDR; i++) enc[i] = (uint8_t)(i * 7 + 3);
    ok(tiu_m13_parse(enc, sizeof enc, &back) != 0, "parse: rejects random bytes");
    ok(tiu_m13_parse(NULL, 40, &back) != 0, "parse: rejects NULL data");
    ok(tiu_m13_parse(plain, 40, NULL) != 0, "parse: rejects NULL header");
    ok(tiu_m13_build(NULL, enc) != 0, "build: rejects NULL header");
    ok(tiu_m13_build(&h, NULL) != 0, "build: rejects NULL output");
    ok(tiu_m13_default_header(NULL, 1) != 0, "default_header: rejects NULL");

    tiu_wr32le(plain + 8, 0);
    ok(tiu_m13_parse(plain, sizeof plain, &back) != 0, "parse: rejects zero keystream wrap");
    tiu_wr32le(plain + 8, 0x800);
    rc = tiu_m13_build(&h, enc);
    ok(rc == 0, "build: rebuild default header");
    tiu_wr32le(enc, 0);
    ok(tiu_m13_parse(enc, sizeof enc, &back) != 0, "parse: rejects encrypted header with broken magic");
}

/* ---- method 13 keystream ------------------------------------------------ */

static void test_xor(void) {
    tiu_m13_header h;
    uint8_t buf[64], copy[64], ks1[64], ks2[64];
    size_t i;

    tiu_m13_default_header(&h, 0x6D657468u);
    memset(buf, 0, sizeof buf);
    tiu_m13_xor(buf, sizeof buf, &h);
    memcpy(ks1, buf, sizeof buf);
    tiu_m13_xor(buf, sizeof buf, &h);
    for (i = 0; i < sizeof buf; i++) {
        if (buf[i] != 0) break;
    }
    ok(i == sizeof buf, "xor: self-inverse over a full block multiple");

    for (i = 0; i < 64; i++) copy[i] = (uint8_t)(i * 11 + 5);
    memcpy(buf, copy, sizeof buf);
    tiu_m13_xor(buf, 37, &h);
    tiu_m13_xor(buf, 37, &h);
    ok(memcmp(buf, copy, 64) == 0, "xor: self-inverse for a short final block");
    ok(memcmp(buf + 37, copy + 37, 64 - 37) == 0, "xor: leaves bytes past len alone");

    /* A different seed must give a different keystream. */
    tiu_m13_default_header(&h, 0x6D657469u);
    memset(buf, 0, sizeof buf);
    tiu_m13_xor(buf, 8, &h);
    ok(memcmp(buf, ks1, 8) != 0, "xor: seed changes the keystream");

    /* The keystream restarts every block_size blocks. */
    tiu_m13_default_header(&h, 0x12345678u);
    h.block_size = 4;
    memset(buf, 0, sizeof buf);
    tiu_m13_xor(buf, 64, &h);
    ok(memcmp(buf, buf + 32, 8) == 0, "xor: keystream wraps at block_size");
    ok(memcmp(buf, buf + 8, 8) != 0, "xor: keystream advances inside a period");

    /* Hostile headers must not divide by zero or crash. */
    h.block_size = 0;
    memset(buf, 0x5A, sizeof buf);
    tiu_m13_xor(buf, sizeof buf, &h);
    for (i = 0; i < sizeof buf; i++) {
        if (buf[i] != 0x5A) break;
    }
    ok(i == sizeof buf, "xor: zero block_size leaves data untouched");

    h.block_size = 0xFFFFFFFFu;
    memset(buf, 0, sizeof buf);
    tiu_m13_xor(buf, 64, &h);
    memset(ks2, 0, sizeof ks2);
    tiu_m13_xor(ks2, 64, &h);
    ok(memcmp(buf, ks2, 64) == 0, "xor: huge block_size is stable");
    tiu_m13_xor(NULL, 16, &h);
    tiu_m13_xor(buf, 0, &h);
    ok(1, "xor: NULL data and zero length do not crash");
}

/* ---- the real payload --------------------------------------------------- */

typedef struct {
    uint8_t payload[1024];
    size_t len;
} m13_vector;

static int load_vector(m13_vector *v) {
    static const char *paths[] = {
        "tns-tool-wasm/convert/plantilla.tns",
        "../tns-tool-wasm/convert/plantilla.tns",
        "../../tns-tool-wasm/convert/plantilla.tns"
    };
    tiu_buf file;
    size_t namelen, extralen, csize, usize, start;
    unsigned i;

    tiu_buf_init(&file);
    for (i = 0; i < sizeof paths / sizeof paths[0]; i++) {
        if (tiu_buf_read_file(paths[i], &file) == 0 && file.len >= 0x30) break;
        tiu_buf_free(&file);
    }
    if (i == sizeof paths / sizeof paths[0]) {
        return -1;
    }
    /* First local header: 10-byte *TIMLP#### signature, then standard fields. */
    if (memcmp(file.data, "*TIMLP", 6) != 0) {
        tiu_buf_free(&file);
        printf("FAIL  plantilla.tns does not start with *TIMLP\n");
        return -1;
    }
    ok(tiu_rd16le(file.data + 0x0E) == 13, "vector: entry 0 uses ZIP method 13");
    csize = tiu_rd32le(file.data + 0x18);
    usize = tiu_rd32le(file.data + 0x1C);
    namelen = tiu_rd16le(file.data + 0x20);
    extralen = tiu_rd16le(file.data + 0x22);
    start = 0x24 + namelen + extralen;
    ok(csize == 509, "vector: entry 0 stores 509 bytes");
    ok(usize == 1152, "vector: entry 0 declares 1152 bytes of expanded XML");
    ok(memcmp(file.data + start, "TIEN0100", 8) != 0, "vector: payload header is stored encrypted");
    if (csize > sizeof v->payload || start + csize > file.len) {
        tiu_buf_free(&file);
        printf("FAIL  plantilla.tns entry 0 is out of range\n");
        return -1;
    }
    memcpy(v->payload, file.data + start, csize);
    v->len = csize;
    ok(file.len > start + csize, "vector: the file holds more than one entry");
    tiu_buf_free(&file);
    return 0;
}

static void test_real_payload(void) {
    m13_vector v;
    tiu_m13_header h, wrote;
    tiu_buf plain, again, reenc;
    size_t i, good = 0;
    int rc;

    if (load_vector(&v) != 0) {
        printf("skip  real method-13 vector not present (reference tree is gitignored)\n");
        return;
    }

    memset(&h, 0, sizeof h);
    rc = tiu_m13_parse(v.payload, v.len, &h);
    ok(rc == 0, "vector: header parses");
    ok(memcmp(h.magic, "TIEN0100", 8) == 0, "vector: magic is TIEN0100");
    ok(h.block_size == 0x400, "vector: block size is 0x400");
    ok(h.seed == 0xF34D93B0u, "vector: seed comes from the file, not a constant");
    ok(h.seed != 0x6D657468u && h.seed != 0x6FE21307u, "vector: seed is neither published default");
    ok(hex_eq(h.keymat, 21, "C36DA11A58B6145FBA6BDF7AA612643ABF6E6E418D"), "vector: body key material");
    ok(h.reserved[0] == 0 && h.reserved[1] == 0 && h.reserved[2] == 0, "vector: reserved is zero");

    /* The file stores this very header encrypted, so re-encrypting the parsed
       struct must reproduce its 40 bytes exactly. */
    {
        uint8_t rebuilt[TIU_M13_HDR];
        ok(tiu_m13_build(&h, rebuilt) == 0, "vector: rebuild the header");
        ok(memcmp(rebuilt, v.payload, TIU_M13_HDR) == 0,
           "vector: rebuilt header is byte-identical to the one in the file");
    }

    tiu_buf_init(&plain);
    rc = tiu_m13_decode(v.payload, v.len, &plain);
    ok(rc == 0, "vector: decode returns OK");
    ok(plain.len == 674, "vector: decode yields the 674-byte TIXC stream");
    ok(plain.len > 14 && memcmp(plain.data, "TIXC0100-1.0?>", 14) == 0,
       "vector: decode yields TIXC0100-1.0?>");

    /* Re-encode the same stream with the header read from the file. */
    tiu_buf_init(&reenc);
    rc = tiu_m13_encode(plain.data, plain.len, &h, &reenc);
    ok(rc == 0, "vector: encode returns OK");
    ok(reenc.len >= TIU_M13_HDR, "vector: encode emits a header plus body");
    memset(&wrote, 0, sizeof wrote);
    rc = tiu_m13_parse(reenc.data, reenc.len, &wrote);
    ok(rc == 0, "vector: re-encoded header parses");
    ok(hdr_equal(&h, &wrote), "vector: re-encoded header matches the original struct");
    tiu_buf_init(&again);
    rc = tiu_m13_decode(reenc.data, reenc.len, &again);
    ok(rc == 0, "vector: re-encoded payload decodes");
    ok(again.len == plain.len && memcmp(again.data, plain.data, plain.len) == 0,
       "vector: encode/decode round-trips the TIXC stream");
    tiu_buf_free(&again);

    /* Same stream, our own default header: proves the key material comes from
       the header rather than from a shared constant. */
    tiu_m13_default_header(&wrote, h.seed);
    ok(memcmp(wrote.keymat, h.keymat, 21) != 0, "vector: default key material differs from the file's");
    tiu_buf_reset(&reenc);
    rc = tiu_m13_encode(plain.data, plain.len, &wrote, &reenc);
    ok(rc == 0, "vector: encode with the default header");
    tiu_buf_init(&again);
    rc = tiu_m13_decode(reenc.data, reenc.len, &again);
    ok(rc == 0, "vector: a header written with other key material still decodes");
    ok(again.len == plain.len && memcmp(again.data, plain.data, plain.len) == 0,
       "vector: cross-key-material round-trip matches");
    tiu_buf_free(&again);
    tiu_buf_free(&reenc);

    /* The seed is per file. Take a body encrypted under one seed and hand it
       a header that claims another: a reader with a hardcoded seed would
       decode one of the two blindly, a correct one rejects this. */
    tiu_m13_default_header(&wrote, h.seed);
    tiu_buf_reset(&reenc);
    rc = tiu_m13_encode(plain.data, plain.len, &wrote, &reenc);
    ok(rc == 0, "vector: encode under the file seed");
    wrote.seed = h.seed ^ 0x01010101u;
    {
        uint8_t lie[TIU_M13_HDR];
        ok(tiu_m13_build(&wrote, lie) == 0, "vector: build a header with the wrong seed");
        memcpy(reenc.data, lie, TIU_M13_HDR);
    }
    tiu_buf_init(&again);
    rc = tiu_m13_decode(reenc.data, reenc.len, &again);
    ok(rc != 0, "vector: a body under the wrong seed is rejected");
    tiu_buf_free(&again);
    tiu_buf_free(&reenc);

    /* Truncation at every byte offset must fail cleanly, never crash. A
       prefix that still ends on a deflate block boundary decodes to a shorter
       TIXC stream: tiu_inflate reports TIU_OK because it never checks for the
       final block, and the envelope carries no length or CRC of its own, so a
       payload missing its last bytes can still decode to the whole stream.
       The rule enforced here is "error or a prefix", never different bytes. */
    for (i = 0; i <= v.len; i++) {
        tiu_buf part;
        tiu_buf_init(&part);
        rc = tiu_m13_decode(v.payload, i, &part);
        if (rc == 0) {
            good++;
            if (part.len > plain.len || memcmp(part.data, plain.data, part.len) != 0) {
                failures++;
                printf("FAIL  truncated payload of %zu bytes decoded to something else\n", i);
                tiu_buf_free(&part);
                break;
            }
        }
        tiu_buf_free(&part);
    }
    ok(i > v.len, "vector: every truncated payload errors or yields a prefix");
    printf("note  %zu of %zu truncations still ended on a deflate block boundary\n", good, v.len + 1);
    tiu_buf_free(&plain);
}

static void test_encode_head(void) {
    static const char xml[] = "TIXC0100-1.0?><doc ver=\"1.0\"><sym></sym></doc>";
    tiu_m13_header a, b;
    tiu_buf out_a, out_b, back;
    int rc;

    tiu_m13_default_header(&a, 0x6D657468u);
    tiu_m13_default_header(&b, 0xF34D93B0u);
    tiu_buf_init(&out_a);
    tiu_buf_init(&out_b);
    rc = tiu_m13_encode(xml, sizeof xml - 1, &a, &out_a);
    ok(rc == 0, "encode: returns OK");
    rc = tiu_m13_encode(xml, sizeof xml - 1, &b, &out_b);
    ok(rc == 0, "encode: returns OK with another seed");
    ok(out_a.len > TIU_M13_HDR && out_b.len > TIU_M13_HDR, "encode: emits header and body");
    ok(!(out_a.len == out_b.len && memcmp(out_a.data, out_b.data, out_a.len) == 0),
       "encode: the seed really changes the output");

    tiu_buf_init(&back);
    rc = tiu_m13_decode(out_a.data, out_a.len, &back);
    ok(rc == 0, "decode: own payload");
    ok(back.len == sizeof xml - 1 && memcmp(back.data, xml, sizeof xml - 1) == 0,
       "encode/decode: own payload round-trips");
    tiu_buf_free(&back);

    tiu_buf_init(&back);
    rc = tiu_m13_decode(out_b.data, out_b.len, &back);
    ok(rc == 0, "decode: own payload with the second seed");
    ok(back.len == sizeof xml - 1 && memcmp(back.data, xml, sizeof xml - 1) == 0,
       "encode/decode: second seed round-trips");
    tiu_buf_free(&back);

    /* A header without a body, and a header with a zero wrap, are refused. */
    tiu_buf_init(&back);
    rc = tiu_m13_decode(out_a.data, TIU_M13_HDR, &back);
    ok(rc != 0, "decode: header with no body is refused");
    tiu_buf_free(&back);
    /* A payload whose own header claims a zero keystream wrap: parsing
       rejects it, so no caller can reach a modulo by zero. */
    a.block_size = 0;
    {
        uint8_t zero_wrap[TIU_M13_HDR];
        tiu_buf zero_payload;
        tiu_buf_init(&zero_payload);
        ok(tiu_m13_build(&a, zero_wrap) == 0, "build: writes a zero wrap header");
        ok(tiu_buf_append(&zero_payload, zero_wrap, TIU_M13_HDR) == 0 &&
           tiu_buf_append(&zero_payload, out_a.data + TIU_M13_HDR, out_a.len - TIU_M13_HDR) == 0,
           "test: assemble a zero wrap payload");
        tiu_buf_init(&back);
        ok(tiu_m13_decode(zero_payload.data, zero_payload.len, &back) != 0,
           "decode: zero wrap is refused");
        tiu_buf_free(&back);
        tiu_buf_free(&zero_payload);
    }
    tiu_buf_init(&back);
    ok(tiu_m13_encode(xml, sizeof xml - 1, &a, &back) != 0, "encode: zero wrap is refused");
    tiu_buf_free(&back);
    ok(tiu_m13_decode(NULL, 40, &back) != 0, "decode: rejects NULL payload");
    ok(tiu_m13_encode(NULL, 10, &b, &back) != 0, "encode: rejects NULL input");
    ok(tiu_m13_encode(xml, sizeof xml - 1, &b, NULL) != 0, "encode: rejects NULL output");
    tiu_buf_free(&back);

    tiu_buf_free(&out_a);
    tiu_buf_free(&out_b);
}

/* ---- hostile input ------------------------------------------------------ */

static uint32_t rng_state = 0x12345678u;

static uint32_t rng_next(void) {
    rng_state ^= rng_state << 13;
    rng_state ^= rng_state >> 17;
    rng_state ^= rng_state << 5;
    return rng_state;
}

static int bad_tixc(const tiu_buf *b) {
    return b->len < 4 || memcmp(b->data, "TIXC", 4) != 0;
}

static void test_hostile(void) {
    uint8_t buf[192];
    tiu_m13_header h;
    unsigned round = 0;

    for (; round < 4000; round++) {
        size_t len = rng_next() % sizeof buf;
        size_t i;
        tiu_buf out;
        for (i = 0; i < len; i++) buf[i] = (uint8_t)rng_next();
        (void)tiu_m13_parse(buf, len, &h);
        tiu_buf_init(&out);
        if (tiu_m13_decode(buf, len, &out) == 0 && bad_tixc(&out)) {
            printf("FAIL  hostile: decode accepted a body that is not TIXC\n");
            failures++;
            tiu_buf_free(&out);
            break;
        }
        tiu_buf_free(&out);
    }
    ok(round == 4000, "hostile: 4000 random buffers parse and decode without crashing");

    /* Random bodies behind a structurally valid header. */
    for (round = 0; round < 2000; round++) {
        uint8_t payload[96];
        size_t i;
        tiu_buf out;
        tiu_m13_default_header(&h, rng_next());
        tiu_m13_build(&h, payload);
        for (i = TIU_M13_HDR; i < sizeof payload; i++) payload[i] = (uint8_t)rng_next();
        tiu_buf_init(&out);
        if (tiu_m13_decode(payload, sizeof payload, &out) == 0 && bad_tixc(&out)) {
            printf("FAIL  hostile: decode accepted a body that is not TIXC\n");
            failures++;
            tiu_buf_free(&out);
            break;
        }
        tiu_buf_free(&out);
    }
    ok(round == 2000, "hostile: random bodies behind a valid header stay safe");

    /* Random keystream parameters, including a zero wrap. */
    for (round = 0; round < 500; round++) {
        size_t len = rng_next() % sizeof buf;
        size_t i;
        for (i = 0; i < len; i++) buf[i] = (uint8_t)rng_next();
        memset(&h, 0, sizeof h);
        for (i = 0; i < 21; i++) h.keymat[i] = (uint8_t)rng_next();
        h.block_size = rng_next();
        h.seed = rng_next();
        if ((round & 7u) == 0) h.block_size = 0;
        else if ((round & 7u) == 1) h.block_size = 1;
        else if ((round & 7u) == 2) h.block_size = 0xFFFFFFFFu;
        tiu_m13_xor(buf, len, &h);
        tiu_m13_xor(buf, len, &h);
    }
    ok(round == 500, "hostile: random keystream parameters never divide by zero");
}

int main(void) {
    test_des_kat();
    test_des3();
    test_expand_keymat();
    test_header();
    test_xor();
    test_real_payload();
    test_encode_head();
    test_hostile();

    printf("%d checks, %d failures\n", checks, failures);
    return failures ? 1 : 0;
}
