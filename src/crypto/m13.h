#ifndef TIU_CRYPTO_M13_H
#define TIU_CRYPTO_M13_H
#include "common/buf.h"
#include <stdint.h>
#include <stddef.h>

#define TIU_M13_HDR 40

/* Ceiling on the expanded payload. A deflate bomb inside a hostile container
   otherwise turns a one megabyte file into a gigabyte of RSS. Real documents
   are kilobytes; this is three orders of magnitude above them. */
#define TIU_M13_MAX_PLAIN (64u * 1024u * 1024u)

typedef struct {
    uint8_t  magic[8];
    uint32_t block_size;
    uint32_t seed;
    uint8_t  keymat[21];
    uint8_t  reserved[3];
} tiu_m13_header;

int  tiu_m13_parse(const void *data, size_t size, tiu_m13_header *h);
int  tiu_m13_build(const tiu_m13_header *h, uint8_t out[TIU_M13_HDR]);
int  tiu_m13_default_header(tiu_m13_header *h, uint32_t seed);

/* Self-inverse keystream XOR over data in place. */
void tiu_m13_xor(uint8_t *data, size_t len, const tiu_m13_header *h);

/* Entry payload -> TIXC token stream (strip header, XOR, inflate). The plain
   XML only appears after tiu_tixc_decode. */
int  tiu_m13_decode(const void *entry, size_t size, tiu_buf *plain);
/* TIXC token stream -> entry payload (deflate + XOR + header). */
int  tiu_m13_encode(const void *xml, size_t size, const tiu_m13_header *h, tiu_buf *out);
#endif
