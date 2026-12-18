/* Link framing layer: the 16-byte header that every Nspire USB packet carries.
 *
 * Layout (big-endian, from hackspire.org/USB_Protocol, recorded in
 * .scan/hackspire-docs.md.md 5.1):
 *
 *   off  size field
 *    0    2   magic 0x54FD
 *    2    2   src_addr
 *    4    2   src_sid
 *    6    2   dst_addr
 *    8    2   dst_sid
 *   10    2   data_checksum      over the data part (big: incl. its 4-byte length)
 *   12    1   data_size          0x00..0xFE = length, 0xFF = big framing
 *   13    1   ack                0x0A on ACK and NACK packets
 *   14    1   seq
 *   15    1   header_checksum    sum of bytes 0..14, mod 256
 *
 * Small framing: 16 header bytes then data_size bytes of payload.
 * Big framing:   16 header bytes, a 4-byte big-endian length, then the payload;
 *                data_size is 0xFF and the 4-byte length is covered by the data
 *                checksum. Selectable only from 255 bytes upwards.
 *
 * Neither checksum is a CRC: the header one is a plain 8-bit sum and the data
 * one is a bespoke linear (XOR) 16-bit sum.
 */
#include <stdbool.h>
#include <string.h>

#include "common/endian.h"
#include "common/err.h"
#include "dev/link.h"

/* Wire constants that the frozen header does not name. */
#define LINK_SIZE_BIG   0xFFu   /* data_size marker selecting the big framing */
#define LINK_SID_ACK    0x00FFu /* ACK of a packet whose seq != 0 */
#define LINK_SID_ACK0   0x00FEu /* ACK of a packet whose seq == 0 */
#define LINK_SID_NACK   0x00D3u /* destination service not available */
#define LINK_ACK_FLAG   0x0Au   /* AK byte carried by ACK and NACK packets */
#define LINK_ACK_DATA   2u      /* ACK/NACK payload: the acked packet's dst_sid */
#define LINK_BIG_PREFIX 4u      /* big-endian length in front of a big payload */

uint8_t ti_link_header_checksum(const uint8_t *hdr_first15) {
    unsigned sum = 0;
    int i;
    if (!hdr_first15) return 0;
    for (i = 0; i < TI_LINK_HDR - 1; i++) sum += hdr_first15[i];
    return (uint8_t)(sum & 0xFFu);
}

/* Bespoke 16-bit byte-serial linear sum. Not CRC-16/XMODEM: no standard
 * {poly, init, refin, refout, xorout} reproduces it, so the recurrence is
 * implemented as published instead of being folded into a table. Each step
 * mixes the pending low byte back through a nibble swap and XORs it with the
 * incoming byte, so the function is linear over GF(2). */
uint16_t ti_link_data_checksum(const void *data, size_t n) {
    const uint8_t *p = data;
    uint16_t acc = 0;
    size_t i;

    if (!p) n = 0; /* NULL with a length is not worth crashing over */
    for (i = 0; i < n; i++) {
        uint16_t low = (uint16_t)(acc & 0xFFu);
        uint16_t in = (uint16_t)(((uint16_t)p[i] << 8) | (acc >> 8));
        uint16_t mix = (uint16_t)((((low & 0x0Fu) << 4) ^ low) << 8);
        uint16_t bits = (uint16_t)(mix >> 5);
        acc = (uint16_t)(bits >> 7);
        acc = (uint16_t)(acc ^ in ^ mix ^ bits);
    }
    return acc;
}

/* Wire length of a frame carrying data_len payload bytes, or 0 when it does not
 * fit in one frame (over TI_LINK_MAX_BIG). Selects the framing: 254 or less is
 * small, 255 or more is big. */
size_t ti_link_frame_size(size_t data_len) {
    if (data_len > TI_LINK_MAX_BIG) return 0;
    if (data_len <= TI_LINK_MAX_SMALL) return (size_t)TI_LINK_HDR + data_len;
    return (size_t)TI_LINK_HDR + LINK_BIG_PREFIX + data_len;
}

/* Build a frame in `out`. magic, data_size, data_checksum and header_checksum
 * are computed here; whatever the caller left in those fields is ignored. A
 * non-zero h->magic must be the real magic, so a half-initialised header is
 * caught rather than silently corrected. Returns the frame length, or 0 with
 * ti_err set (cap too small, payload over TI_LINK_MAX_BIG, NULL arguments).
 * `data` and `out` must not overlap. */
size_t ti_link_encode(const ti_link_hdr *h, const void *data, size_t n,
                       void *out, size_t cap) {
    uint8_t *o = out;
    const uint8_t *d = data;
    size_t total, off;
    bool big;

    if (!h || !o) {
        ti_error_set(TI_E_USAGE, "link: encode needs a header and an output buffer");
        return 0;
    }
    if (n > 0 && !d) {
        ti_error_set(TI_E_USAGE, "link: encode called with %zu bytes and no data", n);
        return 0;
    }
    if (h->magic != 0 && h->magic != TI_LINK_MAGIC) {
        ti_error_set(TI_E_FORMAT, "link: refusing to encode magic 0x%04X", (unsigned)h->magic);
        return 0;
    }
    total = ti_link_frame_size(n);
    if (total == 0) {
        ti_error_set(TI_E_FORMAT, "link: payload of %zu bytes exceeds %d",
                      n, TI_LINK_MAX_BIG);
        return 0;
    }
    if (cap < total) {
        ti_error_set(TI_E_USAGE, "link: need %zu bytes for the frame, have %zu", total, cap);
        return 0;
    }

    big = n > (size_t)TI_LINK_MAX_SMALL;
    ti_wr16be(o + 0, TI_LINK_MAGIC);
    ti_wr16be(o + 2, h->src_addr);
    ti_wr16be(o + 4, h->src_sid);
    ti_wr16be(o + 6, h->dst_addr);
    ti_wr16be(o + 8, h->dst_sid);
    ti_wr16be(o + 10, 0); /* patched once the data part is on the wire */
    o[12] = big ? (uint8_t)LINK_SIZE_BIG : (uint8_t)n;
    o[13] = h->ack;
    o[14] = h->seq;

    off = (size_t)TI_LINK_HDR;
    if (big) {
        ti_wr32be(o + off, (uint32_t)n);
        off += LINK_BIG_PREFIX;
    }
    if (n > 0) memcpy(o + off, d, n);

    /* The data part starts at offset 16, so the length prefix is covered by
     * construction in the big framing. */
    ti_wr16be(o + 10, ti_link_data_checksum(o + TI_LINK_HDR, total - (size_t)TI_LINK_HDR));
    o[15] = ti_link_header_checksum(o);
    return total;
}

/* Parse one frame. `n` is how much of the buffer is readable: a frame shorter
 * than that is fine (a stream read may hand over more than one frame), a frame
 * longer than that is a truncation error. `h`, `data` and `dlen` are all
 * optional; h->data_size keeps its wire value (0xFF for the big framing) and
 * *dlen is the payload length without the 4-byte prefix. */
int ti_link_decode(const void *in, size_t n, ti_link_hdr *h,
                    const uint8_t **data, size_t *dlen) {
    const uint8_t *p = in;
    ti_link_hdr hdr;
    size_t dstart, len;

    if (data) *data = NULL;
    if (dlen) *dlen = 0;
    if (h) memset(h, 0, sizeof *h);

    if (!p) {
        ti_error_set(TI_E_FORMAT, "link: no frame to decode");
        return TI_E_FORMAT;
    }
    if (n < (size_t)TI_LINK_HDR) {
        ti_error_set(TI_E_FORMAT, "link: %zu bytes is shorter than the %d-byte header",
                      n, TI_LINK_HDR);
        return TI_E_FORMAT;
    }

    hdr.magic = ti_rd16be(p + 0);
    hdr.src_addr = ti_rd16be(p + 2);
    hdr.src_sid = ti_rd16be(p + 4);
    hdr.dst_addr = ti_rd16be(p + 6);
    hdr.dst_sid = ti_rd16be(p + 8);
    hdr.data_checksum = ti_rd16be(p + 10);
    hdr.data_size = p[12];
    hdr.ack = p[13];
    hdr.seq = p[14];
    hdr.header_checksum = p[15];

    if (hdr.magic != TI_LINK_MAGIC) {
        ti_error_set(TI_E_FORMAT, "link: bad magic 0x%04X", (unsigned)hdr.magic);
        return TI_E_FORMAT;
    }
    {
        uint8_t sum = ti_link_header_checksum(p);
        if (hdr.header_checksum != sum) {
            ti_error_set(TI_E_FORMAT, "link: header checksum 0x%02X, computed 0x%02X",
                          (unsigned)hdr.header_checksum, (unsigned)sum);
            return TI_E_FORMAT;
        }
    }

    dstart = (size_t)TI_LINK_HDR;
    if (hdr.data_size != (uint8_t)LINK_SIZE_BIG) {
        len = hdr.data_size;
    } else {
        uint32_t declared;
        if (n < dstart + LINK_BIG_PREFIX) {
            ti_error_set(TI_E_FORMAT, "link: big framing without its length prefix");
            return TI_E_FORMAT;
        }
        declared = ti_rd32be(p + dstart);
        dstart += LINK_BIG_PREFIX;
        /* Reject before using the value for anything: a hostile peer can
         * declare 4 GiB and there is no allocation here to absorb it. */
        if (declared > TI_LINK_MAX_BIG) {
            ti_error_set(TI_E_FORMAT, "link: big payload of %lu bytes exceeds %d",
                          (unsigned long)declared, TI_LINK_MAX_BIG);
            return TI_E_FORMAT;
        }
        len = declared;
    }
    if (n - dstart < len) {
        ti_error_set(TI_E_FORMAT, "link: truncated data part (%zu of %zu bytes)",
                      n - dstart, len);
        return TI_E_FORMAT;
    }
    {
        /* The data part runs from offset 16 to the end of the payload, so in
         * the big framing the length prefix is included, as the protocol
         * requires. */
        uint16_t want = ti_link_data_checksum(p + TI_LINK_HDR,
                                               (dstart + len) - (size_t)TI_LINK_HDR);
        if (want != hdr.data_checksum) {
            ti_error_set(TI_E_FORMAT, "link: data checksum 0x%04X, computed 0x%04X",
                          (unsigned)hdr.data_checksum, (unsigned)want);
            return TI_E_FORMAT;
        }
    }

    if (h) *h = hdr;
    if (data) *data = p + dstart;
    if (dlen) *dlen = len;
    return TI_OK;
}

int ti_link_validate(const void *in, size_t n) {
    return ti_link_decode(in, n, NULL, NULL, NULL);
}

/* True for both flavours of acknowledgment: ACK (src_sid 0xFF, or 0xFE when the
 * acked packet had seq 0) and NACK (0xD3). The protocol classifies them by
 * source SID, never by the ack byte, so this does too; compare h->src_sid to
 * tell an ACK from a NACK. */
bool ti_link_is_ack(const ti_link_hdr *h) {
    if (!h) return false;
    return h->src_sid == LINK_SID_ACK || h->src_sid == LINK_SID_ACK0
        || h->src_sid == LINK_SID_NACK;
}

/* Fill `out` with the header of the ACK for one received packet `in`:
 * addresses swapped, source SID 0xFF (0xFE when `in` had seq 0), destination
 * SID = the acked packet's source SID, seq echoed, ack 0x0A, data_size 2. The
 * 2-byte payload is `in`'s destination SID big-endian, so data_checksum is
 * filled in as well; header_checksum needs the wire bytes and stays 0 until
 * ti_link_encode runs. NACKs (src_sid 0xD3) have no builder here. */
void ti_link_make_ack(const ti_link_hdr *in, ti_link_hdr *out) {
    uint8_t echo[LINK_ACK_DATA];

    if (!out) return;
    memset(out, 0, sizeof *out);
    if (!in) return;

    out->magic = TI_LINK_MAGIC;
    out->src_addr = in->dst_addr;
    out->src_sid = (in->seq == 0) ? LINK_SID_ACK0 : LINK_SID_ACK;
    out->dst_addr = in->src_addr;
    out->dst_sid = in->src_sid;
    out->data_size = (uint8_t)LINK_ACK_DATA;
    out->ack = (uint8_t)LINK_ACK_FLAG;
    out->seq = in->seq;
    ti_wr16be(echo, in->dst_sid);
    out->data_checksum = ti_link_data_checksum(echo, LINK_ACK_DATA);
    out->header_checksum = 0;
}
