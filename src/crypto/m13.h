#ifndef TI_CRYPTO_M13_H
#define TI_CRYPTO_M13_H
#include "common/buf.h"
#include <stdint.h>
#include <stddef.h>

#define TI_M13_HDR 40

/* Ceiling on the expanded payload. A deflate bomb inside a hostile container
   otherwise turns a one megabyte file into a gigabyte of RSS. Real documents
   are kilobytes; this is three orders of magnitude above them. */
#define TI_M13_MAX_PLAIN (64u * 1024u * 1024u)

typedef struct {
    uint8_t  magic[8];
    uint32_t block_size;
    uint32_t seed;
    uint8_t  keymat[21];
    uint8_t  reserved[3];
} ti_m13_header;

int  ti_m13_parse(const void *data, size_t size, ti_m13_header *h);
int  ti_m13_build(const ti_m13_header *h, uint8_t out[TI_M13_HDR]);
int  ti_m13_default_header(ti_m13_header *h, uint32_t seed);

/* Self-inverse keystream XOR over data in place. */
void ti_m13_xor(uint8_t *data, size_t len, const ti_m13_header *h);

/* Entry payload -> TIXC token stream (strip header, XOR, inflate). The plain
   XML only appears after ti_tixc_decode. */
int  ti_m13_decode(const void *entry, size_t size, ti_buf *plain);
/* TIXC token stream -> entry payload (deflate + XOR + header). */
int  ti_m13_encode(const void *xml, size_t size, const ti_m13_header *h, ti_buf *out);
#endif
