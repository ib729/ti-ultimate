#ifndef TI_DEV_LINK_H
#define TI_DEV_LINK_H
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define TI_LINK_MAGIC 0x54FD
#define TI_LINK_HDR 16
#define TI_LINK_MAX_SMALL 254
#define TI_LINK_MAX_BIG 1440

/* 16-byte big-endian header. Checksums are NOT CRC. */
typedef struct {
    uint16_t magic;
    uint16_t src_addr;
    uint16_t src_sid;
    uint16_t dst_addr;
    uint16_t dst_sid;
    uint16_t data_checksum;
    uint8_t  data_size;      /* 0xFF means big-data framing */
    uint8_t  ack;
    uint8_t  seq;
    uint8_t  header_checksum;
} ti_link_hdr;

uint8_t  ti_link_header_checksum(const uint8_t *hdr_first15);
uint16_t ti_link_data_checksum(const void *data, size_t n);
size_t   ti_link_frame_size(size_t data_len);
size_t   ti_link_encode(const ti_link_hdr *h, const void *data, size_t n,
                         void *out, size_t cap);
int      ti_link_decode(const void *in, size_t n, ti_link_hdr *h,
                         const uint8_t **data, size_t *dlen);
int      ti_link_validate(const void *in, size_t n);
bool     ti_link_is_ack(const ti_link_hdr *h);
void     ti_link_make_ack(const ti_link_hdr *in, ti_link_hdr *out);
#endif
