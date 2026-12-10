/* NavNet SE framing layer: the 12-byte header a CX II puts in front of every
 * message.  Big-endian throughout:
 *
 *   off  size field
 *    0    1   misc
 *    1    1   service         bit 0x80 marks an ack
 *    2    1   src
 *    3    1   dest
 *    4    1   unknown
 *    5    1   req_ack         bit 0 asks the peer for an ack
 *    6    2   length          header plus payload, so 12 + payload
 *    8    2   seqno
 *   10    2   csum
 *   12    ..  payload
 *
 * The checksum is the Internet checksum, not one of the Link-layer sums: a
 * 16-bit ones-complement sum over the message read as big-endian words, an odd
 * trailing byte counted as its high byte, the carry folded back end-around, and
 * no complement taken.  On the wire csum holds the complement, so a message is
 * valid when the sum over all of it, csum included, is 0xFFFF.
 */
#include <string.h>

#include "common/endian.h"
#include "common/err.h"
#include "dev/navnet.h"

/* Sum of a message whose csum field is right. */
#define NN_SUM_VALID 0xFFFFu

/* One end-around carry fold: 0x1_FFFE becomes 0xFFFF, not 0x0001.  Repeating
 * matters, since 0x1_FFFF folds to 0x1_0000 and then to 0x0001. */
static uint32_t fold(uint32_t acc) {
    while (acc >> 16) acc = (acc >> 16) + (acc & 0xFFFFu);
    return acc;
}

uint16_t tiu_nn_checksum(const void *data, size_t n) {
    const uint8_t *p = data;
    uint32_t acc = 0;
    size_t i;

    if (!p) {
        tiu_error_set(TIU_E_USAGE, "navnet: no data to sum");
        return 0;
    }
    /* Folding after every word keeps acc within 17 bits, so the odd byte below
     * needs one more fold at most. */
    for (i = 0; i + 1 < n; i += 2) acc = fold(acc + tiu_rd16be(p + i));
    if (n & 1u) acc = fold(acc + ((uint32_t)p[n - 1] << 8));
    return (uint16_t)acc;
}

/* Build a message in `out`.  length and csum are derived here and whatever the
 * caller left in h->length or h->csum is ignored; every other header field is
 * copied verbatim.  Returns the message size, or 0 with tiu_err set.  `payload`
 * and `out` must not overlap. */
size_t tiu_nn_encode(const tiu_nn_hdr *h, const void *payload, size_t plen,
                     void *out, size_t cap) {
    uint8_t *o = out;
    const uint8_t *d = payload;
    size_t total;

    if (!h || !o) {
        tiu_error_set(TIU_E_USAGE, "navnet: encode needs a header and an output buffer");
        return 0;
    }
    if (plen > 0 && !d) {
        tiu_error_set(TIU_E_USAGE, "navnet: encode called with %zu bytes and no payload", plen);
        return 0;
    }
    if (plen > TIU_NN_MAX_PAYLOAD) {
        tiu_error_set(TIU_E_FORMAT, "navnet: payload of %zu bytes exceeds %d",
                      plen, TIU_NN_MAX_PAYLOAD);
        return 0;
    }
    total = (size_t)TIU_NN_HDR + plen;
    if (cap < total) {
        tiu_error_set(TIU_E_USAGE, "navnet: need %zu bytes for the message, have %zu",
                      total, cap);
        return 0;
    }

    o[0] = h->misc;
    o[1] = h->service;
    o[2] = h->src;
    o[3] = h->dest;
    o[4] = h->unknown;
    o[5] = h->req_ack;
    tiu_wr16be(o + 6, (uint16_t)total); /* the length field counts the header */
    tiu_wr16be(o + 8, h->seqno);
    tiu_wr16be(o + 10, 0);              /* patched below, and covered by the sum */
    if (plen > 0) memcpy(o + TIU_NN_HDR, d, plen);

    /* sum(rest) + csum cannot carry out of 16 bits, so the sum over the whole
     * message is exactly 0xFFFF whatever the payload parity is. */
    tiu_wr16be(o + 10, (uint16_t)(NN_SUM_VALID - tiu_nn_checksum(o, total)));
    return total;
}

/* Parse the message at the front of `n` bytes.  A buffer holding more than one
 * message is normal and not an error: only h->length bytes are read, and *used
 * reports them so a caller can advance.  h, payload, plen and used are each
 * optional; on failure they are left NULL/zero. */
int tiu_nn_decode(const void *in, size_t n, tiu_nn_hdr *h,
                  const uint8_t **payload, size_t *plen, size_t *used) {
    const uint8_t *p = in;
    tiu_nn_hdr hdr;
    size_t len;

    if (payload) *payload = NULL;
    if (plen) *plen = 0;
    if (used) *used = 0;
    if (h) memset(h, 0, sizeof *h);

    if (!p) {
        tiu_error_set(TIU_E_FORMAT, "navnet: no message to decode");
        return TIU_E_FORMAT;
    }
    if (n < (size_t)TIU_NN_HDR) {
        tiu_error_set(TIU_E_FORMAT, "navnet: %zu bytes is shorter than the %d-byte header",
                      n, TIU_NN_HDR);
        return TIU_E_FORMAT;
    }

    hdr.misc = p[0];
    hdr.service = p[1];
    hdr.src = p[2];
    hdr.dest = p[3];
    hdr.unknown = p[4];
    hdr.req_ack = p[5];
    hdr.length = tiu_rd16be(p + 6);
    hdr.seqno = tiu_rd16be(p + 8);
    hdr.csum = tiu_rd16be(p + 10);

    /* Checked before the sum is taken: length < TIU_NN_HDR would underflow the
     * payload count below, and length > n would read past the buffer. */
    len = hdr.length;
    if (len < (size_t)TIU_NN_HDR) {
        tiu_error_set(TIU_E_FORMAT, "navnet: length %zu is below the %d-byte header",
                      len, TIU_NN_HDR);
        return TIU_E_FORMAT;
    }
    if (len > n) {
        tiu_error_set(TIU_E_FORMAT, "navnet: message claims %zu bytes, %zu readable",
                      len, n);
        return TIU_E_FORMAT;
    }
    if (len - (size_t)TIU_NN_HDR > (size_t)TIU_NN_MAX_PAYLOAD) {
        tiu_error_set(TIU_E_FORMAT, "navnet: payload of %zu bytes exceeds %d",
                      len - (size_t)TIU_NN_HDR, TIU_NN_MAX_PAYLOAD);
        return TIU_E_FORMAT;
    }
    {
        uint16_t sum = tiu_nn_checksum(p, len);
        if (sum != (uint16_t)NN_SUM_VALID) {
            tiu_error_set(TIU_E_FORMAT, "navnet: message sums to 0x%04X, want 0x%04X",
                          (unsigned)sum, (unsigned)NN_SUM_VALID);
            return TIU_E_FORMAT;
        }
    }

    if (h) *h = hdr;
    if (payload) *payload = p + TIU_NN_HDR;
    if (plen) *plen = len - (size_t)TIU_NN_HDR;
    if (used) *used = len;
    return TIU_OK;
}
