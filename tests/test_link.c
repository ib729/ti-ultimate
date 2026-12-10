/* Tests for the link framing layer and the mock transport.
 *
 * Build and run (from the repo root):
 *   env -u LD_LIBRARY_PATH gcc -std=c11 -D_POSIX_C_SOURCE=200809L \
 *       -Wall -Wextra -Wpedantic -Werror -Wno-unused-parameter -Isrc \
 *       -o /tmp/t_link tests/test_link.c src/dev/link.c src/dev/mock.c \
 *       src/dev/transport.c src/dev/usb.c src/common/alloc.c \
 *       src/common/buf.c src/common/err.c && /tmp/t_link
 *
 * src/dev/usb.c is here only so that tiu_transport_select("usb") has the real
 * symbol to call; without libusb it answers NULL and the selector must fail
 * cleanly. common/json.c is deliberately not linked: it needs tiu_pretty_json
 * from src/cli/main.c, which owns main().
 */
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "cli.h"
#include "common/endian.h"
#include "dev/link.h"
#include "dev/transport.h"

static int g_checks;
static int g_fails;

#define CHECK(cond, what)                                                     \
    do {                                                                      \
        g_checks++;                                                           \
        if (!(cond)) {                                                        \
            g_fails++;                                                        \
            printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, (what));           \
        }                                                                     \
    } while (0)

#define CHECK_MSG(cond, fmt, ...)                                             \
    do {                                                                      \
        g_checks++;                                                           \
        if (!(cond)) {                                                        \
            g_fails++;                                                        \
            printf("FAIL %s:%d: ", __FILE__, __LINE__);                       \
            printf((fmt), __VA_ARGS__);                                       \
            printf("\n");                                                     \
        }                                                                     \
    } while (0)

static uint8_t g_payload[1442];
static uint8_t g_frame[1600];
static uint8_t g_frame2[1600];
static uint8_t g_rbuf[512];

/* Deterministic junk payload; an LCG so a rerun compares equal. */
static void fill_pattern(uint8_t *p, size_t n) {
    uint32_t x = 0x12345678u;
    size_t i;
    for (i = 0; i < n; i++) {
        x = x * 1664525u + 1013904223u;
        p[i] = (uint8_t)(x >> 24);
    }
}

/* The fields the caller owns; magic, data_size and both checksums are derived
   by tiu_link_encode and checked separately. */
static bool owner_same(const tiu_link_hdr *a, const tiu_link_hdr *b) {
    return a->src_addr == b->src_addr && a->src_sid == b->src_sid
        && a->dst_addr == b->dst_addr && a->dst_sid == b->dst_sid
        && a->ack == b->ack && a->seq == b->seq;
}

static void fill_hdr(tiu_link_hdr *h, uint16_t src_sid, uint16_t dst_sid,
                     uint8_t seq) {
    memset(h, 0, sizeof *h);
    h->src_addr = 0x6400;
    h->src_sid = src_sid;
    h->dst_addr = 0x6401;
    h->dst_sid = dst_sid;
    h->seq = seq;
}

/* ---- data checksum: every conformance vector in the scan reports ---------- */

static const struct {
    uint8_t b[12];
    size_t n;
    uint16_t want;
} VEC[] = {
    /* hackspire published vectors (.scan/hackspire-docs.md.md 5.3) */
    {{0x00, 0xFF}, 2, 0xFF00},
    {{0x05, 0x00, 0x00}, 3, 0x57AD},
    {{0x20, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x05, 0x01, 0x00}, 11, 0xA095},
    /* derived vectors shared by both implementations */
    {{0x00}, 0, 0x0000},
    {{0x00}, 1, 0x0000},
    {{0x01}, 1, 0x0100},
    {{0xFF}, 1, 0xFF00},
    {{0x64, 0x01, 0xFF, 0x00}, 4, 0x1343},
    {{0x01, 0x02, 0x03, 0x04}, 4, 0x3EC9},
    {{0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09}, 10, 0xE879},
    {{0xAA, 0x55, 0xAA, 0x55}, 4, 0x020D}
};

static const uint8_t ORDER_A[] = { 0xAA, 0x55 };
static const uint8_t ORDER_B[] = { 0x55, 0xAA };

static void test_data_checksum_vectors(void) {
    size_t i;
    for (i = 0; i < sizeof VEC / sizeof VEC[0]; i++) {
        uint16_t got = tiu_link_data_checksum(VEC[i].b, VEC[i].n);
        CHECK_MSG(got == VEC[i].want, "vector %zu: got 0x%04X want 0x%04X",
                  i, (unsigned)got, (unsigned)VEC[i].want);
    }
    CHECK(tiu_link_data_checksum(NULL, 0) == 0x0000, "NULL data sums to zero");
    CHECK(tiu_link_data_checksum(NULL, 5) == 0x0000, "NULL data with a length does not crash");
    /* Byte order matters: the checksum is not symmetric. */
    CHECK(tiu_link_data_checksum(ORDER_A, 2) != tiu_link_data_checksum(ORDER_B, 2),
          "checksum is order sensitive");
}

/* ---- header checksum and the exact bytes of a known frame ---------------- */

/* The address-assignment packet (.scan/hackspire-docs.md.md 5.4):
 * 6400:4003 -> 6401:4003, seq 1, data "64 01 FF 00". */
static const uint8_t ASSIGN[] = {
    0x54, 0xFD, 0x64, 0x00, 0x40, 0x03, 0x64, 0x01, 0x40, 0x03,
    0x13, 0x43, 0x04, 0x00, 0x01, 0xFB,
    0x64, 0x01, 0xFF, 0x00
};

static void test_frame_layout(void) {
    tiu_link_hdr h;
    uint8_t out[64];

    CHECK(tiu_link_header_checksum(ASSIGN) == 0xFB, "header checksum of the assignment frame");
    CHECK(tiu_link_header_checksum(NULL) == 0, "header checksum of nothing");
    CHECK(tiu_link_data_checksum(ASSIGN + 16, 4) == 0x1343, "data checksum of 64 01 FF 00");

    fill_hdr(&h, 0x4003, 0x4003, 1);
    CHECK(tiu_link_encode(&h, ASSIGN + 16, 4, out, sizeof out) == sizeof ASSIGN,
          "assignment frame is 20 bytes");
    CHECK(memcmp(out, ASSIGN, sizeof ASSIGN) == 0, "assignment frame matches the documented bytes");
    CHECK(tiu_link_validate(ASSIGN, sizeof ASSIGN) == TIU_OK, "assignment frame validates");
    CHECK(tiu_link_validate(ASSIGN, sizeof ASSIGN - 1) == TIU_E_FORMAT,
          "assignment frame without its last byte is rejected");
    /* The frame carries no payload, so a decode of the header alone is not
       enough: the 4-byte data part must be present. */
    CHECK(tiu_link_validate(ASSIGN, 16) == TIU_E_FORMAT, "header without its data part is rejected");
}

static void test_frame_size(void) {
    CHECK(tiu_link_frame_size(0) == 16, "empty frame is 16 bytes");
    CHECK(tiu_link_frame_size(1) == 17, "one byte is 17");
    CHECK(tiu_link_frame_size(253) == 269, "253 stays small");
    CHECK(tiu_link_frame_size(254) == 270, "254 is the small ceiling");
    CHECK(tiu_link_frame_size(255) == 275, "255 switches to big framing");
    CHECK(tiu_link_frame_size(1440) == 1460, "1440 is the big ceiling");
    CHECK(tiu_link_frame_size(1441) == 0, "1441 is over the cap");
    CHECK(tiu_link_frame_size((size_t)-1) == 0, "an absurd size is over the cap");
}

/* ---- round trip ---------------------------------------------------------- */

static const size_t RT_SIZES[] = { 0, 1, 253, 254, 255, 1440 };

static void test_roundtrip(size_t n) {
    tiu_link_hdr h, back, again;
    const uint8_t *d = NULL;
    size_t dlen = 0, flen, flen2;
    bool big = n > (size_t)TIU_LINK_MAX_SMALL;

    memset(&back, 0, sizeof back);
    memset(&again, 0, sizeof again);
    fill_hdr(&h, 0x8001, 0x4060, (uint8_t)(n % 255u + 1u));
    fill_pattern(g_payload, n);
    memset(g_frame, 0xA5, sizeof g_frame);

    flen = tiu_link_encode(&h, g_payload, n, g_frame, sizeof g_frame);
    CHECK_MSG(flen == tiu_link_frame_size(n), "n=%zu: encode returned %zu", n, flen);
    CHECK_MSG(flen == (size_t)TIU_LINK_HDR + (big ? 4u + n : n),
              "n=%zu: framing chosen at 255 bytes", n);
    CHECK_MSG(g_frame[12] == (big ? 0xFF : (uint8_t)n), "n=%zu: data_size on the wire", n);
    if (big) {
        CHECK_MSG(tiu_rd32be(g_frame + 16) == (uint32_t)n, "n=%zu: big length prefix", n);
    }
    CHECK(tiu_link_validate(g_frame, flen) == TIU_OK, "fresh frame validates");

    CHECK(tiu_link_decode(g_frame, flen, &back, &d, &dlen) == TIU_OK, "decode succeeds");
    CHECK_MSG(dlen == n, "n=%zu: decoded %zu bytes", n, dlen);
    CHECK(d != NULL, "a successful decode reports a payload pointer");
    CHECK(d == NULL || n == 0 || memcmp(d, g_payload, n) == 0, "decoded payload bytes");
    CHECK_MSG(owner_same(&h, &back), "n=%zu: header survives the round trip", n);
    CHECK_MSG(back.magic == TIU_LINK_MAGIC, "n=%zu: decoded magic", n);
    CHECK_MSG(back.data_size == (big ? 0xFF : (uint8_t)n), "n=%zu: decoded size field", n);
    CHECK_MSG(back.data_checksum == tiu_link_data_checksum(g_frame + 16, flen - 16),
              "n=%zu: data checksum covers the whole data part", n);
    CHECK_MSG(back.header_checksum == tiu_link_header_checksum(g_frame),
              "n=%zu: header checksum on the wire", n);

    /* Re-encoding the decoded header must reproduce the same bytes. */
    memset(g_frame2, 0x5A, sizeof g_frame2);
    flen2 = tiu_link_encode(&back, d, dlen, g_frame2, sizeof g_frame2);
    CHECK_MSG(flen2 == flen && memcmp(g_frame2, g_frame, flen) == 0,
              "n=%zu: re-encode is byte identical", n);
    CHECK(tiu_link_decode(g_frame, flen, &again, NULL, NULL) == TIU_OK,
          "decode tolerates NULL payload outputs");

    /* A stream read may hand over more than one frame: extra bytes are not an
       error, the reported payload length still says where this frame ends. */
    g_frame[flen] = 0x00;
    CHECK_MSG(tiu_link_validate(g_frame, flen + 1) == TIU_OK,
              "n=%zu: trailing bytes are tolerated", n);
}

/* ---- corruption ---------------------------------------------------------- */

static void test_corruption(void) {
    tiu_link_hdr h;
    size_t flen;
    uint8_t *f = g_frame;

    fill_hdr(&h, 0x8001, 0x4020, 5);
    fill_pattern(g_payload, 301);

    /* small frame, 8-byte payload */
    flen = tiu_link_encode(&h, g_payload, 8, g_frame, sizeof g_frame);
    CHECK(flen == 24, "small frame is 24 bytes");
    CHECK(tiu_link_validate(g_frame, flen) == TIU_OK, "baseline small frame");

    f[3] ^= 0x01; /* low byte of src_addr */
    CHECK(tiu_link_validate(g_frame, flen) == TIU_E_FORMAT, "corrupted header byte is rejected");
    f[3] ^= 0x01;
    CHECK(tiu_link_validate(g_frame, flen) == TIU_OK, "restored header byte passes");

    f[16] ^= 0x01; /* first payload byte */
    CHECK(tiu_link_validate(g_frame, flen) == TIU_E_FORMAT, "corrupted payload byte is rejected");
    CHECK(tiu_link_decode(g_frame, flen, NULL, NULL, NULL) == TIU_E_FORMAT,
          "decode reports the same");
    f[16] ^= 0x01;
    CHECK(tiu_link_validate(g_frame, flen) == TIU_OK, "restored payload byte passes");

    /* Wrong magic with a checksum that still adds up: only the magic check can
       catch this, so it must be a separate test from the checksum. */
    f[0] = 0x55;
    f[15] = tiu_link_header_checksum(f);
    CHECK(tiu_link_validate(g_frame, flen) == TIU_E_FORMAT,
          "bad magic is rejected even when the header checksum is valid");
    f[0] = 0x54;
    f[15] = tiu_link_header_checksum(f);
    CHECK(tiu_link_validate(g_frame, flen) == TIU_OK, "restored magic passes");

    f[15] ^= 0x01;
    CHECK(tiu_link_validate(g_frame, flen) == TIU_E_FORMAT, "wrong header checksum is rejected");
    f[15] ^= 0x01;

    /* big frame: the data checksum covers the 4-byte length prefix too */
    flen = tiu_link_encode(&h, g_payload, 300, g_frame, sizeof g_frame);
    CHECK(flen == 320, "big frame is 320 bytes");
    CHECK(tiu_link_validate(g_frame, flen) == TIU_OK, "baseline big frame");

    f[19] ^= 0x01; /* low byte of the big length: 300 becomes 301 */
    CHECK(tiu_link_validate(g_frame, flen) == TIU_E_FORMAT, "corrupted big length is rejected");
    f[19] ^= 0x01;

    f[300] ^= 0x80; /* a payload byte past the small ceiling */
    CHECK(tiu_link_validate(g_frame, flen) == TIU_E_FORMAT, "corrupted big payload is rejected");
    f[300] ^= 0x80;
    CHECK(tiu_link_validate(g_frame, flen) == TIU_OK, "restored big frame passes");
}

/* ---- truncation at every byte offset ------------------------------------- */

static void truncation_sweep(size_t n) {
    tiu_link_hdr h;
    size_t flen, i;

    fill_hdr(&h, 0x8001, 0x4020, 3);
    fill_pattern(g_payload, n);
    flen = tiu_link_encode(&h, g_payload, n, g_frame, sizeof g_frame);
    CHECK_MSG(flen == tiu_link_frame_size(n), "n=%zu: frame for the truncation sweep", n);
    for (i = 0; i < flen; i++) {
        int rc = tiu_link_validate(g_frame, i);
        CHECK_MSG(rc == TIU_E_FORMAT, "n=%zu: %zu-byte prefix accepted (rc %d)", n, i, rc);
        if (rc != TIU_E_FORMAT) break;
    }
}

static void test_truncation(void) {
    truncation_sweep(0);
    truncation_sweep(1);
    truncation_sweep(254);
    truncation_sweep(255);
    truncation_sweep(1440);
    CHECK(tiu_link_validate(NULL, 0) == TIU_E_FORMAT, "NULL frame is rejected");
    CHECK(tiu_link_validate(NULL, 64) == TIU_E_FORMAT, "NULL frame with a length is rejected");
    CHECK(tiu_link_decode(NULL, 64, NULL, NULL, NULL) == TIU_E_FORMAT, "decode of NULL fails");
}

/* ---- hostile declared lengths -------------------------------------------- */

static void test_hostile_length(void) {
    tiu_link_hdr h;
    size_t flen;

    fill_hdr(&h, 0x8001, 0x4080, 1);
    fill_pattern(g_payload, 300);
    flen = tiu_link_encode(&h, g_payload, 300, g_frame, sizeof g_frame);
    CHECK(flen == 320, "big frame for the hostile tests");

    tiu_wr32be(g_frame + 16, 0xFFFFFFFFu);
    g_frame[15] = tiu_link_header_checksum(g_frame);
    CHECK(tiu_link_validate(g_frame, flen) == TIU_E_FORMAT, "4 GiB declared length is rejected");

    tiu_wr32be(g_frame + 16, 1441u);
    g_frame[15] = tiu_link_header_checksum(g_frame);
    CHECK(tiu_link_validate(g_frame, flen) == TIU_E_FORMAT, "one byte over the cap is rejected");

    tiu_wr32be(g_frame + 16, 0xFFFFFF00u);
    g_frame[15] = tiu_link_header_checksum(g_frame);
    CHECK(tiu_link_validate(g_frame, 20) == TIU_E_FORMAT,
          "a 20-byte frame declaring 4 GiB is rejected");

    /* A declared length that would fit in the buffer but is over the protocol
       cap: only the cap check can reject this one. */
    {
        fill_hdr(&h, 0x8001, 0x4080, 1);
        fill_pattern(g_payload, 1440);
        flen = tiu_link_encode(&h, g_payload, 1440, g_frame, sizeof g_frame);
        CHECK(flen == 1460, "the largest legal frame is 1460 bytes");
        tiu_wr32be(g_frame + 16, 1450u);
        fill_pattern(g_frame + 20, 1460);
        tiu_wr16be(g_frame + 10, tiu_link_data_checksum(g_frame + 16, 1454));
        g_frame[15] = tiu_link_header_checksum(g_frame);
        CHECK(tiu_link_validate(g_frame, 1470) == TIU_E_FORMAT,
              "a 1450-byte length is over the cap even when the bytes are there");
    }

    /* Big marker with no room for its length prefix. The declared length is
       legal here, so only the truncation check can reject these two. */
    tiu_wr32be(g_frame + 16, 1440u);
    g_frame[12] = 0xFF;
    g_frame[15] = tiu_link_header_checksum(g_frame);
    CHECK(tiu_link_validate(g_frame, 16) == TIU_E_FORMAT, "big marker without its prefix is rejected");
    CHECK(tiu_link_validate(g_frame, 19) == TIU_E_FORMAT, "a 3-byte length prefix is rejected");
}

/* ---- encode refusals ----------------------------------------------------- */

static void test_encode_refusals(void) {
    tiu_link_hdr h;

    fill_hdr(&h, 0x8001, 0x4060, 1);
    fill_pattern(g_payload, sizeof g_payload);

    CHECK(tiu_link_encode(&h, g_payload, 1, g_frame, 16) == 0, "a buffer one byte short is refused");
    CHECK(tiu_link_encode(&h, g_payload, 254, g_frame, 269) == 0, "small frame needs 270 for 254");
    CHECK(tiu_link_encode(&h, g_payload, 255, g_frame, 274) == 0, "big frame needs 275 for 255");
    CHECK(tiu_link_encode(&h, g_payload, 1441, g_frame, sizeof g_frame) == 0,
          "a payload over the cap is refused");
    CHECK(tiu_link_encode(NULL, g_payload, 1, g_frame, sizeof g_frame) == 0, "a NULL header is refused");
    CHECK(tiu_link_encode(&h, g_payload, 1, NULL, 64) == 0, "a NULL output is refused");
    CHECK(tiu_link_encode(&h, NULL, 4, g_frame, sizeof g_frame) == 0,
          "NULL data with a length is refused");
    CHECK(tiu_link_encode(&h, NULL, 0, g_frame, sizeof g_frame) == 16,
          "NULL data with no length is an empty frame");
    CHECK(tiu_link_encode(&h, g_payload, 254, g_frame, 270) == 270, "an exactly sized buffer works");
    CHECK(tiu_link_encode(&h, g_payload, 1440, g_frame, 1460) == 1460,
          "an exactly sized big buffer works");
    CHECK(h.magic == 0, "encode does not modify the caller's header");
    h.magic = 0x1234;
    CHECK(tiu_link_encode(&h, g_payload, 1, g_frame, sizeof g_frame) == 0,
          "a header with the wrong magic is refused");
}

/* ---- ACK / NACK ---------------------------------------------------------- */

static void test_ack(void) {
    tiu_link_hdr in, ack, back;
    const uint8_t *d = NULL;
    size_t dlen = 0, flen;
    uint8_t echo[2];
    static const uint8_t ACK_DATA[] = { 0x40, 0x60 };

    memset(&back, 0, sizeof back);
    fill_hdr(&in, 0x8001, 0x4060, 2);
    in.data_size = 4;
    CHECK(!tiu_link_is_ack(&in), "a data packet is not an acknowledgment");
    CHECK(!tiu_link_is_ack(NULL), "NULL is not an acknowledgment");

    tiu_link_make_ack(&in, &ack);
    CHECK(tiu_link_is_ack(&ack), "the ACK of a data packet is an acknowledgment");
    CHECK(ack.src_addr == 0x6401 && ack.dst_addr == 0x6400, "the ACK swaps the addresses");
    CHECK(ack.src_sid == 0x00FF, "a normal ACK comes from src sid 0xFF");
    CHECK(ack.dst_sid == 0x8001, "the ACK is addressed to the acked source sid");
    CHECK(ack.ack == 0x0A, "the ACK carries AK 0x0A");
    CHECK(ack.seq == 2, "the ACK echoes the sequence number");
    CHECK(ack.data_size == 2, "the ACK data part is two bytes");
    tiu_wr16be(echo, in.dst_sid);
    CHECK(ack.data_checksum == tiu_link_data_checksum(echo, 2),
          "the ACK data checksum covers the echoed sid");

    /* The documented example: 6401:00FF -> 6400:8001, AK 0A, SQ 02, data 40 60 */
    flen = tiu_link_encode(&ack, ACK_DATA, 2, g_frame, sizeof g_frame);
    CHECK(flen == 18, "an ACK frame is 18 bytes");
    CHECK(tiu_link_validate(g_frame, flen) == TIU_OK, "the ACK frame validates");
    CHECK(tiu_link_decode(g_frame, flen, &back, &d, &dlen) == TIU_OK, "the ACK frame decodes");
    CHECK(d != NULL && dlen == 2 && memcmp(d, ACK_DATA, 2) == 0,
          "the ACK payload echoes the destination sid");
    CHECK(tiu_link_is_ack(&back), "the decoded ACK is an acknowledgment");
    CHECK(memcmp(g_frame + 4, "\x00\xFF", 2) == 0, "the ACK source sid on the wire");

    in.seq = 0;
    tiu_link_make_ack(&in, &ack);
    CHECK(ack.src_sid == 0x00FE, "the ACK of a seq-0 packet comes from 0xFE");
    CHECK(ack.seq == 0, "that ACK keeps seq 0");

    memset(&in, 0, sizeof in);
    in.src_sid = 0x00D3;
    CHECK(tiu_link_is_ack(&in), "a NACK (src sid 0xD3) is an acknowledgment");
    in.src_sid = 0x00D2;
    CHECK(!tiu_link_is_ack(&in), "0xD2 is not an acknowledgment");
    in.src_sid = 0x40DE;
    CHECK(!tiu_link_is_ack(&in), "a normal service sid is not an acknowledgment");
    in.src_sid = 0x8001;
    CHECK(!tiu_link_is_ack(&in), "0x8001 is not an acknowledgment");

    tiu_link_make_ack(NULL, &ack); /* must not crash, must leave out cleared */
    CHECK(ack.magic == 0 && ack.src_sid == 0, "make_ack of NULL yields a cleared header");
    tiu_link_make_ack(&in, NULL);  /* must not crash */
}

/* ---- mock transport ------------------------------------------------------ */

static void test_mock_transport(void) {
    const tiu_transport_ops *mock, *usb, *active;
    void *ctx = NULL;
    uint8_t buf[8];
    size_t got = 99;
    uint16_t vid = 0, pid = 0;
    static const uint8_t C1[] = { 0x11, 0x22, 0x33, 0x44 };
    static const uint8_t C2[] = { 0x99, 0x88, 0x77 };
    static const uint8_t HELLO[] = { 'a', 'b', 'c' };

    tiu_mock_reset();
    CHECK(tiu_mock_sent() != NULL, "the sent log always exists");
    CHECK(tiu_mock_sent()->len == 0, "the sent log starts empty");
    CHECK(tiu_transport_active() == NULL, "no transport is active before select");

    mock = tiu_transport_mock();
    CHECK(mock != NULL, "the mock backend exists");
    CHECK(mock->name != NULL && strcmp(mock->name, "mock") == 0, "the mock backend is named mock");
    CHECK(mock->open && mock->close && mock->read && mock->write, "the mock backend is complete");

    CHECK(tiu_transport_select("mock") == TIU_OK, "select mock");
    CHECK(tiu_transport_active() == mock, "mock is the active transport");
    CHECK(tiu_transport_select("nope") == TIU_E_USAGE, "an unknown backend fails");
    CHECK(tiu_transport_active() == NULL, "a failed select clears the active transport");
    CHECK(tiu_transport_select(NULL) == TIU_E_USAGE, "a NULL name fails");
    CHECK(tiu_transport_select("") == TIU_E_USAGE, "an empty name fails");
    CHECK(tiu_transport_select("mock") == TIU_OK, "select mock again");

    /* usb is another agent's backend: selecting it must work or fail cleanly,
       never crash and never leave a half-selected transport behind. */
    usb = tiu_transport_usb();
    if (usb == NULL) {
        CHECK(tiu_transport_select("usb") == TIU_E_DEVICE, "usb without a backend fails cleanly");
        CHECK(tiu_transport_active() == NULL, "a failed usb select leaves nothing active");
    } else {
        CHECK(tiu_transport_select("usb") == TIU_OK, "the usb backend selects");
        active = tiu_transport_active();
        CHECK(active == usb, "usb is the active transport");
        CHECK(active->name != NULL && strcmp(active->name, "usb") == 0, "usb is named usb");
    }
    CHECK(tiu_transport_select("mock") == TIU_OK, "back to mock");

    /* nothing is open yet */
    CHECK(mock->read(&vid, buf, sizeof buf, &got) == TIU_E_DEVICE, "a read with a bogus ctx fails");
    CHECK(mock->write(NULL, HELLO, 3, &got) == TIU_E_DEVICE, "a write with no ctx fails");

    CHECK(mock->open(&ctx) == TIU_OK, "mock open");
    CHECK(ctx != NULL, "open hands back a context");
    CHECK(mock->open(NULL) == TIU_E_USAGE, "open without a context pointer fails");
    CHECK(mock->ids(ctx, &vid, &pid) == TIU_OK, "ids works");
    CHECK(vid == 0x0451 && pid == 0xE012, "ids reports a classic Nspire");
    CHECK(mock->ids(ctx, NULL, NULL) == TIU_OK, "ids may be ignored");

    /* reads hand back one queued chunk at a time, short reads included */
    CHECK(tiu_mock_queue_response(C1, sizeof C1) == TIU_OK, "queue the first chunk");
    CHECK(tiu_mock_queue_response(C2, sizeof C2) == TIU_OK, "queue the second chunk");
    CHECK(tiu_mock_queue_response(NULL, 4) == TIU_E_USAGE, "queueing no bytes fails");
    CHECK(tiu_mock_queue_response(C1, 0) == TIU_E_USAGE, "queueing an empty chunk fails");

    got = 99;
    CHECK(mock->read(ctx, buf, sizeof buf, &got) == TIU_OK, "read the first chunk");
    CHECK(got == sizeof C1 && memcmp(buf, C1, sizeof C1) == 0,
          "the first read stops at the chunk boundary");
    CHECK(mock->read(ctx, buf, 2, &got) == TIU_OK, "a short read");
    CHECK(got == 2 && memcmp(buf, C2, 2) == 0, "a short read takes a prefix of the chunk");
    CHECK(mock->read(ctx, buf, sizeof buf, &got) == TIU_OK, "the rest of the second chunk");
    CHECK(got == 1 && buf[0] == C2[2], "the remainder of the chunk is one byte");
    got = 99;
    CHECK(mock->read(ctx, buf, sizeof buf, &got) == TIU_OK, "a read on an empty queue is an idle wire");
    CHECK(got == 0, "an idle read reports zero bytes");
    CHECK(mock->read(ctx, NULL, 4, &got) == TIU_E_USAGE, "a read into nothing fails");

    /* writes accumulate in the log, in order */
    CHECK(mock->write(ctx, HELLO, 3, &got) == TIU_OK && got == 3, "write the first chunk");
    CHECK(mock->write(ctx, "def", 3, &got) == TIU_OK && got == 3, "write the second chunk");
    CHECK(tiu_mock_sent()->len == 6, "six bytes are logged");
    CHECK(tiu_mock_sent()->len == 6 && memcmp(tiu_mock_sent()->data, "abcdef", 6) == 0,
          "the log holds the written bytes in order");
    CHECK(mock->write(ctx, NULL, 0, &got) == TIU_OK && got == 0, "a zero-length write is a no-op");
    CHECK(mock->write(ctx, NULL, 4, &got) == TIU_E_USAGE, "a write from nothing fails");

    /* a whole frame through the transport, big framing on purpose */
    {
        tiu_link_hdr h, back;
        const uint8_t *d = NULL;
        size_t dlen = 0, flen;

        tiu_mock_reset();
        CHECK(tiu_mock_sent()->len == 0, "reset clears the write log");
        memset(&back, 0, sizeof back);
        fill_hdr(&h, 0x8001, 0x4080, 9);
        fill_pattern(g_payload, 300);
        flen = tiu_link_encode(&h, g_payload, 300, g_frame, sizeof g_frame);
        CHECK(flen == 320, "the frame under test is 320 bytes");
        CHECK(mock->write(ctx, g_frame, flen, &got) == TIU_OK && got == flen, "write the frame");
        CHECK(tiu_mock_sent()->len == flen, "the frame is in the log");
        CHECK(tiu_mock_sent()->len == flen && memcmp(tiu_mock_sent()->data, g_frame, flen) == 0,
              "the logged bytes are the frame");
        CHECK(tiu_mock_queue_response(g_frame, flen) == TIU_OK, "queue the frame as a response");
        memset(g_rbuf, 0, sizeof g_rbuf);
        CHECK(mock->read(ctx, g_rbuf, sizeof g_rbuf, &got) == TIU_OK && got == flen,
              "the whole frame comes back in one read");
        CHECK(tiu_link_decode(g_rbuf, got, &back, &d, &dlen) == TIU_OK, "the read frame decodes");
        CHECK(d != NULL && dlen == 300 && memcmp(d, g_payload, 300) == 0,
              "the payload survived the transport");
        CHECK(owner_same(&h, &back), "the decoded header matches what was sent");
        CHECK(back.magic == TIU_LINK_MAGIC && back.data_size == 0xFF,
              "the decoded header is a big frame");
    }

    mock->close(ctx);
    CHECK(mock->read(ctx, buf, sizeof buf, &got) == TIU_E_DEVICE, "a read after close fails");
    CHECK(mock->write(ctx, HELLO, 3, &got) == TIU_E_DEVICE, "a write after close fails");
    CHECK(mock->ids(ctx, &vid, &pid) == TIU_E_DEVICE, "ids after close fails");
    mock->close(ctx); /* double close must be harmless */

    /* reset drops queued responses, not just the log */
    CHECK(mock->open(&ctx) == TIU_OK, "reopen the mock");
    CHECK(tiu_mock_queue_response(C1, sizeof C1) == TIU_OK, "queue a chunk before reset");
    tiu_mock_reset();
    CHECK(mock->read(ctx, buf, sizeof buf, &got) == TIU_OK && got == 0,
          "reset drops queued responses");
    mock->close(ctx);
    tiu_mock_reset();
}

int main(void) {
    size_t i;

    test_data_checksum_vectors();
    test_frame_layout();
    test_frame_size();
    for (i = 0; i < sizeof RT_SIZES / sizeof RT_SIZES[0]; i++) test_roundtrip(RT_SIZES[i]);
    test_corruption();
    test_truncation();
    test_hostile_length();
    test_encode_refusals();
    test_ack();
    test_mock_transport();

    printf("%d checks, %d failures\n", g_checks, g_fails);
    return g_fails == 0 ? 0 : 1;
}
