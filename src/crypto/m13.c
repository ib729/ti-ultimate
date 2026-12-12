/*
 * The TI method-13 entry envelope (ZIP method 0x0D).
 *
 *   payload = E_header (40 bytes) || keystream_XOR(raw_deflate(TIXC stream))
 *
 * Both halves are self-inverse; the only secret inputs are the fixed 24-byte
 * header key and the 21-byte body key material that the header carries. The
 * counter seed is per file and always comes from the header, never from a
 * constant: the two reference implementations disagree on the default, and
 * baking one in is exactly how a reader breaks on a file written by the other.
 */
#include "crypto/m13.h"
#include "crypto/des.h"
#include "common/alloc.h"
#include "common/endian.h"
#include "common/err.h"
#include "common/zio.h"
#include <string.h>

/* Plaintext magic of the 40-byte header. */
static const uint8_t M13_MAGIC[8] = { 'T', 'I', 'E', 'N', '0', '1', '0', '0' };

/* Fixed 3DES-EDE key that encrypts the header block itself, used raw. */
static const uint8_t M13_HEADER_KEY[24] = {
    0x79, 0xc4, 0xe0, 0xf4, 0x5e, 0xef, 0x7a, 0x5b,
    0x70, 0x13, 0x7a, 0x57, 0xc2, 0xfd, 0x3d, 0x2c,
    0xc2, 0x70, 0x7c, 0xc1, 0xad, 0x2f, 0x15, 0x75
};

/* Published default body key material: three 7-byte packed DES keys. */
static const uint8_t M13_DEFAULT_KEYMAT[21] = {
    0x8d, 0x24, 0xef, 0x91, 0x1c, 0x6e, 0xb6,
    0x27, 0x02, 0xb5, 0x38, 0xe0, 0x4b, 0x13,
    0xe0, 0xe9, 0xd4, 0xe0, 0x3d, 0x75, 0x16
};

/* Counter wrap of the keystream, in 8-byte blocks (8 KiB of keystream). */
#define M13_BLOCK_SIZE 0x400u

/* Raw-deflate level for the encoder; TI's own writer compresses hard. */
#define M13_DEFLATE_LEVEL 9

/* des.h is frozen: the encrypt direction only. m13 needs the inverse to read a
   header that is already encrypted. Defined in des.c. */
void tiu_des3_ecb_decrypt(const uint8_t key24[24], const uint8_t in[8], uint8_t out[8]);

static void m13_unpack(const uint8_t raw[TIU_M13_HDR], tiu_m13_header *h) {
    memcpy(h->magic, raw, 8);
    h->block_size = tiu_rd32le(raw + 8);
    h->seed = tiu_rd32le(raw + 12);
    memcpy(h->keymat, raw + 16, 21);
    memcpy(h->reserved, raw + 37, 3);
}

static void m13_pack(const tiu_m13_header *h, uint8_t raw[TIU_M13_HDR]) {
    memcpy(raw, h->magic, 8);
    tiu_wr32le(raw + 8, h->block_size);
    tiu_wr32le(raw + 12, h->seed);
    memcpy(raw + 16, h->keymat, 21);
    memcpy(raw + 37, h->reserved, 3);
}

int tiu_m13_parse(const void *data, size_t size, tiu_m13_header *h) {
    const uint8_t *p = data;
    uint8_t raw[TIU_M13_HDR];
    size_t i;

    if (!data || !h) {
        tiu_error_set(TIU_E_USAGE, "method 13: null argument");
        return TIU_E_USAGE;
    }
    if (size < TIU_M13_HDR) {
        tiu_error_set(TIU_E_FORMAT, "method 13 header truncated (%zu of %d bytes)", size, TIU_M13_HDR);
        return TIU_E_FORMAT;
    }
    if (memcmp(p, M13_MAGIC, 8) == 0) {
        memcpy(raw, p, TIU_M13_HDR);
    } else {
        for (i = 0; i < TIU_M13_HDR; i += 8) tiu_des3_ecb_decrypt(M13_HEADER_KEY, p + i, raw + i);
        if (memcmp(raw, M13_MAGIC, 8) != 0) {
            tiu_error_set(TIU_E_FORMAT, "method 13: not a TIEN0100 header (plain or encrypted)");
            return TIU_E_FORMAT;
        }
    }
    m13_unpack(raw, h);
    if (h->block_size == 0) {
        tiu_error_set(TIU_E_FORMAT, "method 13: keystream wrap is zero");
        return TIU_E_FORMAT;
    }
    return TIU_OK;
}

int tiu_m13_build(const tiu_m13_header *h, uint8_t out[TIU_M13_HDR]) {
    uint8_t raw[TIU_M13_HDR];
    size_t i;

    if (!h || !out) {
        tiu_error_set(TIU_E_USAGE, "method 13: null argument");
        return TIU_E_USAGE;
    }
    m13_pack(h, raw);
    for (i = 0; i < TIU_M13_HDR; i += 8) tiu_des3_ecb_encrypt(M13_HEADER_KEY, raw + i, out + i);
    return TIU_OK;
}

int tiu_m13_default_header(tiu_m13_header *h, uint32_t seed) {
    if (!h) {
        tiu_error_set(TIU_E_USAGE, "method 13: null argument");
        return TIU_E_USAGE;
    }
    memcpy(h->magic, M13_MAGIC, 8);
    h->block_size = M13_BLOCK_SIZE;
    h->seed = seed;
    memcpy(h->keymat, M13_DEFAULT_KEYMAT, 21);
    memset(h->reserved, 0, sizeof h->reserved);
    return TIU_OK;
}

void tiu_m13_xor(uint8_t *data, size_t len, const tiu_m13_header *h) {
    uint8_t key24[24];
    uint8_t counter[8];
    uint8_t ks[8];
    size_t off;

    if (!data || !h) return;
    if (len == 0) return;
    if (h->block_size == 0) {
        /* Silently doing nothing here would write cleartext and call it
           encrypted. Say so. */
        tiu_error_set(TIU_E_FORMAT, "method 13: header declares a zero block size");
        return;
    }
    tiu_des_expand_keymat(h->keymat, key24);
    for (off = 0; off < len; off += 8) {
        size_t n = len - off < 8 ? len - off : 8;
        size_t i;
        tiu_wr32le(counter, 0);
        tiu_wr32le(counter + 4, h->seed + (uint32_t)((off / 8) % (size_t)h->block_size));
        tiu_des3_ecb_encrypt(key24, counter, ks);
        for (i = 0; i < n; i++) data[off + i] ^= ks[i];
    }
}

int tiu_m13_decode(const void *entry, size_t size, tiu_buf *plain) {
    tiu_m13_header h;
    uint8_t *body;
    size_t blen;
    size_t start;
    int rc;

    if (!entry || !plain) {
        tiu_error_set(TIU_E_USAGE, "method 13: null argument");
        return TIU_E_USAGE;
    }
    rc = tiu_m13_parse(entry, size, &h);
    if (rc != TIU_OK) return rc;
    blen = size - TIU_M13_HDR;
    if (blen == 0) {
        tiu_error_set(TIU_E_FORMAT, "method 13: payload has no body");
        return TIU_E_FORMAT;
    }
    body = tiu_alloc(blen);
    if (!body) return TIU_E_IO;
    memcpy(body, (const uint8_t *)entry + TIU_M13_HDR, blen);
    tiu_m13_xor(body, blen, &h);
    /* The buffer belongs to the caller and may already hold data: inflate
       appends, so only the bytes this call added may be judged or dropped. */
    start = plain->len;
    rc = tiu_inflate(body, blen, TIU_M13_MAX_PLAIN, plain);
    tiu_free(body);
    if (rc != TIU_OK) {
        plain->len = start;
        return rc;
    }
    if (plain->len - start < 4 || memcmp(plain->data + start, "TIXC", 4) != 0) {
        tiu_error_set(TIU_E_FORMAT, "method 13: body is not a TIXC stream");
        plain->len = start;
        return TIU_E_FORMAT;
    }
    return TIU_OK;
}

int tiu_m13_encode(const void *xml, size_t size, const tiu_m13_header *h, tiu_buf *out) {
    tiu_buf def;
    uint8_t hdr[TIU_M13_HDR];
    size_t start;
    int rc;

    if (!xml || !h || !out) {
        tiu_error_set(TIU_E_USAGE, "method 13: null argument");
        return TIU_E_USAGE;
    }
    if (h->block_size == 0) {
        tiu_error_set(TIU_E_FORMAT, "method 13: keystream wrap is zero");
        return TIU_E_FORMAT;
    }
    rc = tiu_m13_build(h, hdr);
    if (rc != TIU_OK) return rc;

    tiu_buf_init(&def);
    rc = tiu_deflate(xml, size, M13_DEFLATE_LEVEL, &def);
    if (rc != TIU_OK) {
        tiu_buf_free(&def);
        return rc;
    }
    tiu_m13_xor(def.data, def.len, h);

    start = out->len;
    rc = tiu_buf_append(out, hdr, TIU_M13_HDR);
    if (rc == TIU_OK) rc = tiu_buf_append(out, def.data, def.len);
    if (rc != TIU_OK) out->len = start;
    tiu_buf_free(&def);
    return rc;
}
