/*
 * DES and 3DES-EDE (single block, ECB) for the TI method-13 envelope.
 *
 * Written from FIPS 46-3. The tables below are the published permutation and
 * S-box constants of the algorithm; bit 1 of a permutation table is the most
 * significant bit of the big-endian 64-bit block.
 */
#include "crypto/des.h"
#include "common/endian.h"

/* des.h is frozen and offers only the encrypt direction, but the method-13
   header has to be 3DES-decrypted on read. This is the inverse of
   tiu_des3_ecb_encrypt; m13.c declares it too. */
void tiu_des3_ecb_decrypt(const uint8_t key24[24], const uint8_t in[8], uint8_t out[8]);

/* ---- published constants ------------------------------------------------ */

static const uint8_t PERM_IP[64] = {
    58, 50, 42, 34, 26, 18, 10, 2,
    60, 52, 44, 36, 28, 20, 12, 4,
    62, 54, 46, 38, 30, 22, 14, 6,
    64, 56, 48, 40, 32, 24, 16, 8,
    57, 49, 41, 33, 25, 17, 9, 1,
    59, 51, 43, 35, 27, 19, 11, 3,
    61, 53, 45, 37, 29, 21, 13, 5,
    63, 55, 47, 39, 31, 23, 15, 7
};

static const uint8_t PERM_FP[64] = {
    40, 8, 48, 16, 56, 24, 64, 32,
    39, 7, 47, 15, 55, 23, 63, 31,
    38, 6, 46, 14, 54, 22, 62, 30,
    37, 5, 45, 13, 53, 21, 61, 29,
    36, 4, 44, 12, 52, 20, 60, 28,
    35, 3, 43, 11, 51, 19, 59, 27,
    34, 2, 42, 10, 50, 18, 58, 26,
    33, 1, 41, 9, 49, 17, 57, 25
};

static const uint8_t PERM_E[48] = {
    32, 1, 2, 3, 4, 5,
    4, 5, 6, 7, 8, 9,
    8, 9, 10, 11, 12, 13,
    12, 13, 14, 15, 16, 17,
    16, 17, 18, 19, 20, 21,
    20, 21, 22, 23, 24, 25,
    24, 25, 26, 27, 28, 29,
    28, 29, 30, 31, 32, 1
};

static const uint8_t PERM_P[32] = {
    16, 7, 20, 21,
    29, 12, 28, 17,
    1, 15, 23, 26,
    5, 18, 31, 10,
    2, 8, 24, 14,
    32, 27, 3, 9,
    19, 13, 30, 6,
    22, 11, 4, 25
};

static const uint8_t PERM_PC1[56] = {
    57, 49, 41, 33, 25, 17, 9,
    1, 58, 50, 42, 34, 26, 18,
    10, 2, 59, 51, 43, 35, 27,
    19, 11, 3, 60, 52, 44, 36,
    63, 55, 47, 39, 31, 23, 15,
    7, 62, 54, 46, 38, 30, 22,
    14, 6, 61, 53, 45, 37, 29,
    21, 13, 5, 28, 20, 12, 4
};

static const uint8_t PERM_PC2[48] = {
    14, 17, 11, 24, 1, 5,
    3, 28, 15, 6, 21, 10,
    23, 19, 12, 4, 26, 8,
    16, 7, 27, 20, 13, 2,
    41, 52, 31, 37, 47, 55,
    30, 40, 51, 45, 33, 48,
    44, 49, 39, 56, 34, 53,
    46, 42, 50, 36, 29, 32
};

/* Left-rotation count per round. */
static const uint8_t SHIFTS[16] = { 1, 1, 2, 2, 2, 2, 2, 2, 1, 2, 2, 2, 2, 2, 2, 1 };

/* Eight S-boxes, each as four rows of sixteen nibbles. */
static const uint8_t SBOX[8][64] = {
    {
        14, 4, 13, 1, 2, 15, 11, 8, 3, 10, 6, 12, 5, 9, 0, 7,
        0, 15, 7, 4, 14, 2, 13, 1, 10, 6, 12, 11, 9, 5, 3, 8,
        4, 1, 14, 8, 13, 6, 2, 11, 15, 12, 9, 7, 3, 10, 5, 0,
        15, 12, 8, 2, 4, 9, 1, 7, 5, 11, 3, 14, 10, 0, 6, 13
    },
    {
        15, 1, 8, 14, 6, 11, 3, 4, 9, 7, 2, 13, 12, 0, 5, 10,
        3, 13, 4, 7, 15, 2, 8, 14, 12, 0, 1, 10, 6, 9, 11, 5,
        0, 14, 7, 11, 10, 4, 13, 1, 5, 8, 12, 6, 9, 3, 2, 15,
        13, 8, 10, 1, 3, 15, 4, 2, 11, 6, 7, 12, 0, 5, 14, 9
    },
    {
        10, 0, 9, 14, 6, 3, 15, 5, 1, 13, 12, 7, 11, 4, 2, 8,
        13, 7, 0, 9, 3, 4, 6, 10, 2, 8, 5, 14, 12, 11, 15, 1,
        13, 6, 4, 9, 8, 15, 3, 0, 11, 1, 2, 12, 5, 10, 14, 7,
        1, 10, 13, 0, 6, 9, 8, 7, 4, 15, 14, 3, 11, 5, 2, 12
    },
    {
        7, 13, 14, 3, 0, 6, 9, 10, 1, 2, 8, 5, 11, 12, 4, 15,
        13, 8, 11, 5, 6, 15, 0, 3, 4, 7, 2, 12, 1, 10, 14, 9,
        10, 6, 9, 0, 12, 11, 7, 13, 15, 1, 3, 14, 5, 2, 8, 4,
        3, 15, 0, 6, 10, 1, 13, 8, 9, 4, 5, 11, 12, 7, 2, 14
    },
    {
        2, 12, 4, 1, 7, 10, 11, 6, 8, 5, 3, 15, 13, 0, 14, 9,
        14, 11, 2, 12, 4, 7, 13, 1, 5, 0, 15, 10, 3, 9, 8, 6,
        4, 2, 1, 11, 10, 13, 7, 8, 15, 9, 12, 5, 6, 3, 0, 14,
        11, 8, 12, 7, 1, 14, 2, 13, 6, 15, 0, 9, 10, 4, 5, 3
    },
    {
        12, 1, 10, 15, 9, 2, 6, 8, 0, 13, 3, 4, 14, 7, 5, 11,
        10, 15, 4, 2, 7, 12, 9, 5, 6, 1, 13, 14, 0, 11, 3, 8,
        9, 14, 15, 5, 2, 8, 12, 3, 7, 0, 4, 10, 1, 13, 11, 6,
        4, 3, 2, 12, 9, 5, 15, 10, 11, 14, 1, 7, 6, 0, 8, 13
    },
    {
        4, 11, 2, 14, 15, 0, 8, 13, 3, 12, 9, 7, 5, 10, 6, 1,
        13, 0, 11, 7, 4, 9, 1, 10, 14, 3, 5, 12, 2, 15, 8, 6,
        1, 4, 11, 13, 12, 3, 7, 14, 10, 15, 6, 8, 0, 5, 9, 2,
        6, 11, 13, 8, 1, 4, 10, 7, 9, 5, 0, 15, 14, 2, 3, 12
    },
    {
        13, 2, 8, 4, 6, 15, 11, 1, 10, 9, 3, 14, 5, 0, 12, 7,
        1, 15, 13, 8, 10, 3, 7, 4, 12, 5, 6, 11, 0, 14, 9, 2,
        7, 11, 4, 1, 9, 12, 14, 2, 0, 6, 10, 13, 15, 3, 5, 8,
        2, 1, 14, 7, 4, 10, 8, 13, 15, 12, 9, 0, 3, 5, 6, 11
    }
};

/* ---- primitives --------------------------------------------------------- */

/* Big-endian block <-> integer, via the shared endian helpers. */
static uint64_t load_be64(const uint8_t *p) {
    return ((uint64_t)tiu_rd32be(p) << 32) | tiu_rd32be(p + 4);
}

static void store_be64(uint8_t *p, uint64_t v) {
    tiu_wr32be(p, (uint32_t)(v >> 32));
    tiu_wr32be(p + 4, (uint32_t)(v & 0xFFFFFFFFu));
}

/* Take bits tab[0..n) of v (tab entries are 1-based, bit 1 = MSB of a
   `width`-bit big-endian value) and pack them MSB-first into the result. */
static uint64_t permute(uint64_t v, unsigned width, const uint8_t *tab, unsigned n) {
    uint64_t out = 0;
    unsigned i;
    for (i = 0; i < n; i++) {
        unsigned bit = (unsigned)((v >> (width - tab[i])) & 1u);
        out = (out << 1) | bit;
    }
    return out;
}

typedef struct { uint64_t sub[16]; } des_keymat;

static void des_schedule(const uint8_t key[8], des_keymat *ks) {
    uint64_t cd = permute(load_be64(key), 64, PERM_PC1, 56);
    uint32_t c = (uint32_t)(cd >> 28) & 0x0FFFFFFFu;
    uint32_t d = (uint32_t)(cd & 0x0FFFFFFFu);
    unsigned i;
    for (i = 0; i < 16; i++) {
        unsigned s = SHIFTS[i];
        c = ((c << s) | (c >> (28 - s))) & 0x0FFFFFFFu;
        d = ((d << s) | (d >> (28 - s))) & 0x0FFFFFFFu;
        ks->sub[i] = permute(((uint64_t)c << 28) | d, 56, PERM_PC2, 48);
    }
}

static uint32_t des_feistel(uint32_t r, uint64_t subkey) {
    uint64_t x = permute(r, 32, PERM_E, 48) ^ subkey;
    uint32_t s = 0;
    unsigned i;
    for (i = 0; i < 8; i++) {
        unsigned six = (unsigned)((x >> (42 - 6 * i)) & 0x3Fu);
        unsigned row = ((six >> 4) & 2u) | (six & 1u);
        unsigned col = (six >> 1) & 0x0Fu;
        s = (s << 4) | SBOX[i][row * 16 + col];
    }
    return (uint32_t)permute(s, 32, PERM_P, 32);
}

static void des_block(const des_keymat *ks, const uint8_t in[8], uint8_t out[8], int decrypt) {
    uint64_t v = permute(load_be64(in), 64, PERM_IP, 64);
    uint32_t l = (uint32_t)(v >> 32);
    uint32_t r = (uint32_t)(v & 0xFFFFFFFFu);
    unsigned i;
    for (i = 0; i < 16; i++) {
        uint32_t t = l ^ des_feistel(r, ks->sub[decrypt ? 15 - i : i]);
        l = r;
        r = t;
    }
    store_be64(out, permute(((uint64_t)r << 32) | l, 64, PERM_FP, 64));
}

/* ---- public API --------------------------------------------------------- */

void tiu_des_encrypt_block(const uint8_t key[8], const uint8_t in[8], uint8_t out[8]) {
    des_keymat ks;
    des_schedule(key, &ks);
    des_block(&ks, in, out, 0);
}

void tiu_des3_ecb_encrypt(const uint8_t key24[24], const uint8_t in[8], uint8_t out[8]) {
    des_keymat k0, k1, k2;
    uint8_t tmp[8];
    des_schedule(key24, &k0);
    des_schedule(key24 + 8, &k1);
    des_schedule(key24 + 16, &k2);
    des_block(&k0, in, tmp, 0);
    des_block(&k1, tmp, tmp, 1);
    des_block(&k2, tmp, out, 0);
}

/* EDE in the decrypt direction: DES-decrypt k2, DES-encrypt k1, DES-decrypt k0. */
void tiu_des3_ecb_decrypt(const uint8_t key24[24], const uint8_t in[8], uint8_t out[8]) {
    des_keymat k0, k1, k2;
    uint8_t tmp[8];
    des_schedule(key24, &k0);
    des_schedule(key24 + 8, &k1);
    des_schedule(key24 + 16, &k2);
    des_block(&k2, in, tmp, 1);
    des_block(&k1, tmp, tmp, 0);
    des_block(&k0, tmp, out, 1);
}

/* One bit of odd parity in the low bit of an otherwise 7-bit value. */
static uint8_t odd_parity7(unsigned v) {
    unsigned ones = 0;
    unsigned i;
    for (i = 0; i < 7; i++) ones += (v >> i) & 1u;
    return (uint8_t)((v << 1) | ((ones & 1u) ? 0u : 1u));
}

void tiu_des_expand_keymat(const uint8_t keymat[21], uint8_t key24[24]) {
    unsigned k;
    for (k = 0; k < 3; k++) {
        const uint8_t *src = keymat + k * 7;
        unsigned j;
        for (j = 0; j < 8; j++) {
            unsigned v = 0;
            unsigned n;
            for (n = 0; n < 7; n++) {
                unsigned bit = j * 7 + n; /* 0..55, most significant first */
                v = (v << 1) | ((src[bit >> 3] >> (7 - (bit & 7))) & 1u);
            }
            key24[k * 8 + j] = odd_parity7(v);
        }
    }
}
