#ifndef TIU_DEV_NAVNET_H
#define TIU_DEV_NAVNET_H
#include <stddef.h>
#include <stdint.h>

/* NavNet SE: the layer a CX II speaks where a CX speaks raw Link frames.
 *
 * The calculator, not the host, drives discovery.  Every message is a 12-byte
 * big-endian header followed by a payload; the length field counts the header.
 * Link frames travel inside a Stream message, one frame per message, so the
 * classic handshake above this layer runs unchanged.
 *
 * Wire facts (derived from the public protocol notes and the reference
 * implementations, see .scan/):
 *   - the checksum is a 16-bit ones-complement sum over big-endian words; an
 *     odd trailing byte counts as its high byte.  A message is valid when the
 *     sum over the whole message, checksum field included, is 0xFFFF.
 *   - a message with req_ack bit 0 set wants an ack: same service with 0x80
 *     added, source and destination swapped, empty payload, sequence echoed.
 *   - the host answers as 0xFE; the calculator is 0x01 and 0xFF is broadcast.
 */

#define TIU_NN_HDR         12
/* The public notes say 1472, and a CX II in the middle of a screenshot
 * transfer sends 1473, so the ceiling is what the device has been seen to use
 * with room to spare rather than the documented figure. */
#define TIU_NN_MAX_PAYLOAD 4096

#define TIU_NN_ADDR_ALL  0xFF
#define TIU_NN_ADDR_HOST 0xFE
#define TIU_NN_ADDR_CALC 0x01

#define TIU_NN_SVC_ADDR     0x01
#define TIU_NN_SVC_TIME     0x02
#define TIU_NN_SVC_ECHO     0x03
#define TIU_NN_SVC_STREAM   0x04
#define TIU_NN_SVC_TRANSMIT 0x05
#define TIU_NN_SVC_LOOPBACK 0x06
#define TIU_NN_SVC_STATS    0x07
#define TIU_NN_SVC_UNKNOWN  0x08
#define TIU_NN_ACK          0x80

typedef struct {
    uint8_t  misc;
    uint8_t  service;
    uint8_t  src;
    uint8_t  dest;
    uint8_t  unknown;
    uint8_t  req_ack;
    uint16_t length;   /* header plus payload, host byte order once decoded */
    uint16_t seqno;
    uint16_t csum;
} tiu_nn_hdr;

/* 16-bit ones-complement sum with end-around carry, not complemented.  An odd
   trailing byte counts as its high byte, so a lone 0x01 contributes 0x0100. */
uint16_t tiu_nn_checksum(const void *data, size_t n);

/* Builds one message: fills in length and csum, leaves every other header
   field as the caller set it.  Returns the total size, or 0 when the payload
   does not fit the cap or exceeds TIU_NN_MAX_PAYLOAD. */
size_t tiu_nn_encode(const tiu_nn_hdr *h, const void *payload, size_t plen,
                     void *out, size_t cap);

/* Decodes the message at the front of n bytes.  On success *payload points
   inside in and *used is the message size, so a caller draining a byte queue
   can advance by it.  Rejects a short buffer, a length that does not fit, a
   length below the header, and a bad checksum. */
int tiu_nn_decode(const void *in, size_t n, tiu_nn_hdr *h,
                  const uint8_t **payload, size_t *plen, size_t *used);

#endif
