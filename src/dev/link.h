#ifndef TIU_DEV_LINK_H
#define TIU_DEV_LINK_H
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define TIU_LINK_MAGIC 0x54FD
#define TIU_LINK_HDR 16
#define TIU_LINK_MAX_SMALL 254
#define TIU_LINK_MAX_BIG 1440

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
} tiu_link_hdr;

uint8_t  tiu_link_header_checksum(const uint8_t *hdr_first15);
uint16_t tiu_link_data_checksum(const void *data, size_t n);
size_t   tiu_link_frame_size(size_t data_len);
size_t   tiu_link_encode(const tiu_link_hdr *h, const void *data, size_t n,
                         void *out, size_t cap);
int      tiu_link_decode(const void *in, size_t n, tiu_link_hdr *h,
                         const uint8_t **data, size_t *dlen);
int      tiu_link_validate(const void *in, size_t n);
bool     tiu_link_is_ack(const tiu_link_hdr *h);
void     tiu_link_make_ack(const tiu_link_hdr *in, tiu_link_hdr *out);
#endif
