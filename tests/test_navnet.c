/* Tests for the NavNet SE framing layer.
 *
 * Build and run (from the repo root):
 *   env -u LD_LIBRARY_PATH gcc -std=c11 -D_POSIX_C_SOURCE=200809L \
 *       -Wall -Wextra -Wpedantic -Werror -Wno-unused-parameter -Isrc \
 *       -o /tmp/t_navnet tests/test_navnet.c src/dev/navnet.c src/common/err.c \
 *       && /tmp/t_navnet
 *
 * src/common/err.c is here because navnet.c reports failures through tiu_err.
 * Every expected checksum below was derived independently from the wire rule,
 * not from the implementation under test.
 */
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "cli.h"
#include "common/err.h"
#include "dev/navnet.h"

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

static uint8_t g_payload[TIU_NN_MAX_PAYLOAD + 8];
static uint8_t g_msg[TIU_NN_MAX_PAYLOAD + TIU_NN_HDR + 64];

/* Deterministic junk payload; an LCG so a rerun compares equal. */
static void fill_pattern(uint8_t *p, size_t n) {
    uint32_t x = 0x12345678u;
    size_t i;
    for (i = 0; i < n; i++) {
        x = x * 1664525u + 1013904223u;
        p[i] = (uint8_t)(x >> 24);
    }
}

/* The fields the caller owns; length and csum are derived by tiu_nn_encode and
   checked separately. */
static void fill_hdr(tiu_nn_hdr *h, uint8_t service, uint16_t seqno) {
    memset(h, 0, sizeof *h);
    h->misc = 0x00;
    h->service = service;
    h->src = TIU_NN_ADDR_HOST;
    h->dest = TIU_NN_ADDR_CALC;
    h->unknown = 0x00;
    h->req_ack = 0x01;
    h->seqno = seqno;
}

/* ---- the sum itself ------------------------------------------------------ */

static const struct {
    uint8_t b[12];
    size_t n;
    uint16_t want;
} VEC[] = {
    {{0x00}, 0, 0x0000},
    /* A lone byte is the high byte of its word, so it is not the same as the
       same byte in low position. */
    {{0x01}, 1, 0x0100},
    {{0x00, 0x01}, 2, 0x0001},
    {{0xFF}, 1, 0xFF00},
    {{0x00, 0xFF}, 2, 0x00FF},
    {{0x12, 0x34, 0x56}, 3, 0x6834},
    {{0x05, 0x00, 0x00}, 3, 0x0500},
    {{0xAA, 0x55, 0xAA, 0x55}, 4, 0x54AB},
    {{0xFF, 0xFF}, 2, 0xFFFF},
    /* End-around carry: 0xFFFF + 0x0001 and 0xFFFE + 0x0002 both wrap. */
    {{0xFF, 0xFF, 0x00, 0x01}, 4, 0x0001},
    {{0xFF, 0xFE, 0x00, 0x02}, 4, 0x0001},
    /* Wraps twice: 0xFFFF + 0xFFFF + 0x0001 = 0x1FFFF -> 0x10000 -> 0x0001. */
    {{0xFF, 0xFF, 0xFF, 0xFF, 0x00, 0x01}, 6, 0x0001}
};

static void test_checksum_vectors(void) {
    size_t i;

    for (i = 0; i < sizeof VEC / sizeof VEC[0]; i++) {
        uint16_t got = tiu_nn_checksum(VEC[i].b, VEC[i].n);
        CHECK_MSG(got == VEC[i].want, "vector %zu (%zu bytes): got 0x%04X want 0x%04X",
                  i, VEC[i].n, (unsigned)got, (unsigned)VEC[i].want);
    }
    /* Every other entry point in navnet.c refuses a NULL buffer with an error,
       so the sum does too rather than quietly returning a value. */
    tiu_error_clear();
    CHECK(tiu_nn_checksum(NULL, 0) == 0x0000, "NULL data sums to zero");
    CHECK(tiu_err.code == TIU_E_USAGE, "and says why");
    tiu_error_clear();
    CHECK(tiu_nn_checksum(NULL, 5) == 0x0000, "NULL data with a length does not crash");
    CHECK(tiu_err.code == TIU_E_USAGE, "and says why there too");
    /* Byte order matters: the sum reads big-endian words. */
    {
        static const uint8_t AB[] = { 0x12, 0x34 };
        static const uint8_t BA[] = { 0x34, 0x12 };
        CHECK(tiu_nn_checksum(AB, 2) == 0x1234 && tiu_nn_checksum(BA, 2) == 0x3412,
              "the sum reads each word big-endian");
    }
}

/* ---- exact bytes of known messages --------------------------------------- */

/* Address request from the calculator: service 1, src 0x01, dest 0xFE, the ack
   bit wanted, seqno 1, no payload.  12 + 0 = 0x000C, and the header words sum to
   0x020D, so csum is 0xFFFF - 0x020D = 0xFDF2. */
static const uint8_t ADDRREQ[] = {
    0x00, 0x01, 0x01, 0xFE, 0x00, 0x01, 0x00, 0x0C, 0x00, 0x01, 0xFD, 0xF2
};

/* Unknown service (8) from the host with the payload 01 02 03: length 0x000F,
   csum 0xFFFF - 0x0223 = 0xFDDC.  The odd tail makes the message 15 bytes. */
static const uint8_t UNKNOWN3[] = {
    0x00, 0x08, 0xFE, 0x01, 0x00, 0x01, 0x00, 0x0F, 0x00, 0x07, 0xFD, 0xDC,
    0x01, 0x02, 0x03
};

/* ACK of the address request: service 1 | 0x80, addresses swapped, seqno
   echoed, ack bit clear, no payload.  csum 0xFFFF - 0xFE8F = 0x0170. */
static const uint8_t ACK_ADDRREQ[] = {
    0x00, 0x81, 0xFE, 0x01, 0x00, 0x00, 0x00, 0x0C, 0x00, 0x01, 0x01, 0x70
};

static void test_known_messages(void) {
    tiu_nn_hdr h, back;
    const uint8_t *pay = NULL;
    size_t plen = 0, used = 0, n;

    fill_hdr(&h, TIU_NN_SVC_ADDR, 0x0001);
    h.src = TIU_NN_ADDR_CALC;
    h.dest = TIU_NN_ADDR_HOST;
    memset(g_msg, 0xAA, sizeof g_msg);
    n = tiu_nn_encode(&h, NULL, 0, g_msg, sizeof g_msg);
    CHECK(n == sizeof ADDRREQ, "the address request is 12 bytes");
    CHECK(n == sizeof ADDRREQ && memcmp(g_msg, ADDRREQ, sizeof ADDRREQ) == 0,
          "the address request is byte for byte what the wire expects");
    CHECK(tiu_nn_checksum(ADDRREQ, sizeof ADDRREQ) == 0xFFFF,
          "the address request sums to 0xFFFF");

    memset(&back, 0, sizeof back);
    CHECK(tiu_nn_decode(ADDRREQ, sizeof ADDRREQ, &back, &pay, &plen, &used) == TIU_OK,
          "the address request decodes");
    CHECK(back.misc == 0x00 && back.service == TIU_NN_SVC_ADDR, "service 1 survives");
    CHECK(back.src == TIU_NN_ADDR_CALC && back.dest == TIU_NN_ADDR_HOST,
          "the addresses survive");
    CHECK(back.unknown == 0x00 && back.req_ack == 0x01, "unknown and req_ack survive");
    CHECK(back.length == 12 && back.seqno == 0x0001, "length and seqno are host-order");
    CHECK(back.csum == 0xFDF2, "the decoded csum is 0xFDF2");
    CHECK(pay == ADDRREQ + TIU_NN_HDR && plen == 0 && used == 12,
          "an empty payload points at the end of the header");

    {
        static const uint8_t THREE[] = { 0x01, 0x02, 0x03 };
        fill_hdr(&h, TIU_NN_SVC_UNKNOWN, 0x0007);
        n = tiu_nn_encode(&h, THREE, sizeof THREE, g_msg, sizeof g_msg);
        CHECK(n == sizeof UNKNOWN3, "the 3-byte message is 15 bytes");
        CHECK(n == sizeof UNKNOWN3 && memcmp(g_msg, UNKNOWN3, sizeof UNKNOWN3) == 0,
              "the odd-length message is byte for byte what the wire expects");
        CHECK(tiu_nn_decode(UNKNOWN3, sizeof UNKNOWN3, &back, &pay, &plen, &used) == TIU_OK,
              "the odd-length message decodes");
        CHECK(pay == UNKNOWN3 + TIU_NN_HDR && plen == 3 && used == 15,
              "the 3 payload bytes are reported");
        CHECK(plen == 3 && memcmp(pay, THREE, 3) == 0, "the payload is intact");
        CHECK(back.length == 15 && back.csum == 0xFDDC, "length 15 and csum 0xFDDC");
    }

    fill_hdr(&h, (uint8_t)(TIU_NN_SVC_ADDR | TIU_NN_ACK), 0x0001);
    h.req_ack = 0x00;
    n = tiu_nn_encode(&h, NULL, 0, g_msg, sizeof g_msg);
    CHECK(n == sizeof ACK_ADDRREQ, "the ack is 12 bytes");
    CHECK(n == sizeof ACK_ADDRREQ && memcmp(g_msg, ACK_ADDRREQ, sizeof ACK_ADDRREQ) == 0,
          "the ack is byte for byte what the wire expects");
    CHECK(tiu_nn_decode(ACK_ADDRREQ, sizeof ACK_ADDRREQ, &back, &pay, &plen, &used) == TIU_OK,
          "the ack decodes");
    CHECK((back.service & TIU_NN_ACK) != 0 && (back.service & 0x7F) == TIU_NN_SVC_ADDR,
          "the ack bit marks service 1 as an ack");
    CHECK(back.req_ack == 0x00, "an ack does not ask to be acked");
    CHECK(back.csum == 0x0170, "the ack csum is 0x0170");

    /* A valid message may carry csum 0x0000: that is the complement of a sum of
       0xFFFF, not a missing checksum.  Header words 0x000C + 0xFFF3 = 0xFFFF. */
    memset(&h, 0, sizeof h);
    h.seqno = 0xFFF3;
    n = tiu_nn_encode(&h, NULL, 0, g_msg, sizeof g_msg);
    CHECK(n == 12 && g_msg[10] == 0x00 && g_msg[11] == 0x00, "csum 0x0000 is written as is");
    CHECK(tiu_nn_checksum(g_msg, 12) == 0xFFFF, "a csum of zero still seals the message");
    CHECK(tiu_nn_decode(g_msg, 12, &back, &pay, &plen, &used) == TIU_OK,
          "a message whose csum is 0x0000 is valid");
    CHECK(back.csum == 0x0000 && used == 12, "the zero csum round trips");

    /* Caller-supplied length and csum are overwritten, not trusted. */
    fill_hdr(&h, TIU_NN_SVC_ADDR, 0x0001);
    h.src = TIU_NN_ADDR_CALC;
    h.dest = TIU_NN_ADDR_HOST;
    h.length = 999;
    h.csum = 0x1234;
    n = tiu_nn_encode(&h, NULL, 0, g_msg, sizeof g_msg);
    CHECK(n == 12 && memcmp(g_msg, ADDRREQ, sizeof ADDRREQ) == 0,
          "encode ignores the caller's length and csum");
}

/* ---- round trips --------------------------------------------------------- */

static void test_roundtrip(size_t plen, uint16_t want_csum) {
    tiu_nn_hdr h, back;
    const uint8_t *pay = NULL;
    size_t got_plen = 0, used = 0, total, n;

    fill_hdr(&h, TIU_NN_SVC_STREAM, 0x1234);
    fill_pattern(g_payload, plen);
    memset(g_msg, 0xAA, sizeof g_msg);

    total = (size_t)TIU_NN_HDR + plen;
    n = tiu_nn_encode(&h, plen > 0 ? g_payload : NULL, plen, g_msg, sizeof g_msg);
    CHECK_MSG(n == total, "payload %zu: encoded %zu bytes, want %zu", plen, n, total);
    CHECK_MSG(g_msg[6] == (uint8_t)(total >> 8) && g_msg[7] == (uint8_t)(total & 0xFF),
              "payload %zu: the length field is %zu", plen, total);
    CHECK_MSG(g_msg[8] == 0x12 && g_msg[9] == 0x34, "payload %zu: the seqno is on the wire", plen);
    CHECK_MSG(g_msg[10] == (uint8_t)(want_csum >> 8) && g_msg[11] == (uint8_t)(want_csum & 0xFF),
              "payload %zu: csum is 0x%04X, wire has 0x%02X%02X", plen, (unsigned)want_csum,
              (unsigned)g_msg[10], (unsigned)g_msg[11]);
    CHECK_MSG(tiu_nn_checksum(g_msg, total) == 0xFFFF,
              "payload %zu: the sealed message sums to 0xFFFF", plen);
    CHECK_MSG(memcmp(g_msg + TIU_NN_HDR, g_payload, plen) == 0,
              "payload %zu: the payload is copied verbatim", plen);

    memset(&back, 0, sizeof back);
    CHECK_MSG(tiu_nn_decode(g_msg, total, &back, &pay, &got_plen, &used) == TIU_OK,
              "payload %zu: the message decodes", plen);
    CHECK_MSG(back.length == total && back.csum == want_csum,
              "payload %zu: length %u and csum 0x%04X decode", plen,
              (unsigned)back.length, (unsigned)back.csum);
    CHECK_MSG(back.misc == h.misc && back.service == h.service && back.src == h.src
                  && back.dest == h.dest && back.unknown == h.unknown
                  && back.req_ack == h.req_ack && back.seqno == h.seqno,
              "payload %zu: every caller-owned header field survives", plen);
    CHECK_MSG(pay == g_msg + TIU_NN_HDR, "payload %zu: the payload points into the input", plen);
    CHECK_MSG(got_plen == plen && used == total, "payload %zu: plen %zu and used %zu",
              plen, got_plen, used);
    CHECK_MSG(memcmp(pay, g_payload, plen) == 0, "payload %zu: the payload round trips", plen);
}

/* ---- rejection ----------------------------------------------------------- */

static void test_corruption(void) {
    tiu_nn_hdr h, back;
    const uint8_t *pay = NULL;
    size_t plen = 0, used = 0, total;
    uint8_t bad;

    fill_hdr(&h, TIU_NN_SVC_STREAM, 0x0002);
    fill_pattern(g_payload, 5);
    total = tiu_nn_encode(&h, g_payload, 5, g_msg, sizeof g_msg);
    CHECK(total == 17, "the message under test is 17 bytes");
    CHECK(tiu_nn_decode(g_msg, total, &back, &pay, &plen, &used) == TIU_OK,
          "the message under test starts out valid");

    /* Corrupt the csum field itself. */
    bad = (uint8_t)(g_msg[11] ^ 0x01);
    g_msg[11] = bad;
    CHECK(tiu_nn_decode(g_msg, total, &back, &pay, &plen, &used) == TIU_E_FORMAT,
          "a corrupted csum is rejected");
    CHECK(plen == 0 && used == 0 && pay == NULL, "a rejected message reports nothing");
    g_msg[11] = (uint8_t)(bad ^ 0x01);

    /* Corrupt a header byte. */
    bad = (uint8_t)(g_msg[2] ^ 0x40);
    g_msg[2] = bad;
    CHECK(tiu_nn_decode(g_msg, total, &back, &pay, &plen, &used) == TIU_E_FORMAT,
          "a corrupted src is rejected");
    g_msg[2] = (uint8_t)(bad ^ 0x40);

    /* Corrupt a payload byte; the odd tail is covered too. */
    bad = (uint8_t)(g_msg[16] ^ 0x80);
    g_msg[16] = bad;
    CHECK(tiu_nn_decode(g_msg, total, &back, &pay, &plen, &used) == TIU_E_FORMAT,
          "a corrupted last payload byte is rejected");
    g_msg[16] = (uint8_t)(bad ^ 0x80);

    /* A zeroed csum field is not a pass. */
    g_msg[10] = 0x00;
    g_msg[11] = 0x00;
    CHECK(tiu_nn_decode(g_msg, total, &back, &pay, &plen, &used) == TIU_E_FORMAT,
          "a zeroed csum field is rejected");
    fill_pattern(g_payload, 5);
    (void)tiu_nn_encode(&h, g_payload, 5, g_msg, sizeof g_msg);
    CHECK(tiu_nn_decode(g_msg, total, &back, &pay, &plen, &used) == TIU_OK,
          "re-encoding restores a valid message");
}

static void test_length_errors(void) {
    tiu_nn_hdr h, back;
    const uint8_t *pay = NULL;
    size_t plen = 99, used = 99, total;

    fill_hdr(&h, TIU_NN_SVC_STREAM, 0x0003);
    total = tiu_nn_encode(&h, NULL, 0, g_msg, sizeof g_msg);
    CHECK(total == 12, "a bare header is 12 bytes");

    CHECK(tiu_nn_decode(NULL, 12, &back, &pay, &plen, &used) == TIU_E_FORMAT,
          "decoding nothing is rejected");

    /* length below the header: 11 in a 12-byte buffer. */
    g_msg[6] = 0x00;
    g_msg[7] = 0x0B;
    CHECK(tiu_nn_decode(g_msg, 12, &back, &pay, &plen, &used) == TIU_E_FORMAT,
          "a length of 11 is below the header");
    g_msg[7] = 0x00;
    CHECK(tiu_nn_decode(g_msg, 12, &back, &pay, &plen, &used) == TIU_E_FORMAT,
          "a length of 0 is below the header");

    /* length larger than the buffer: claims 316 of the 312 available. */
    fill_pattern(g_payload, 300);
    total = tiu_nn_encode(&h, g_payload, 300, g_msg, sizeof g_msg);
    CHECK(total == 312, "the message under test is 312 bytes");
    g_msg[6] = 0x01;
    g_msg[7] = 0x3C;
    CHECK(tiu_nn_decode(g_msg, total, &back, &pay, &plen, &used) == TIU_E_FORMAT,
          "a length past the end of the buffer is rejected");

    /* A sealed 4109-byte message: the sum is right, the payload is over the cap
       (4097 > 4096), so the cap alone must reject it.  csum 0x87EB for the LCG
       payload. */
    {
        size_t big = (size_t)TIU_NN_HDR + TIU_NN_MAX_PAYLOAD + 1;
        fill_hdr(&h, TIU_NN_SVC_STREAM, 0x0001);
        fill_pattern(g_payload, TIU_NN_MAX_PAYLOAD + 1);
        g_msg[0] = h.misc;
        g_msg[1] = h.service;
        g_msg[2] = h.src;
        g_msg[3] = h.dest;
        g_msg[4] = h.unknown;
        g_msg[5] = h.req_ack;
        g_msg[6] = (uint8_t)(big >> 8);
        g_msg[7] = (uint8_t)(big & 0xFF);
        g_msg[8] = 0x00;
        g_msg[9] = 0x01;
        g_msg[10] = 0x87;
        g_msg[11] = 0xEB;
        memcpy(g_msg + TIU_NN_HDR, g_payload, TIU_NN_MAX_PAYLOAD + 1);
        CHECK(big == 4109, "the oversized message is 4109 bytes");
        CHECK(tiu_nn_checksum(g_msg, big) == 0xFFFF,
              "the oversized message has a correct csum");
        CHECK(tiu_nn_decode(g_msg, big, &back, &pay, &plen, &used) == TIU_E_FORMAT,
              "a 4097-byte payload is rejected even with a correct csum");
    }
}

/* Every byte offset a message can be cut at, not a chosen few: below the header
   the header itself is incomplete, above it the length field asks for bytes the
   buffer does not hold.  Both are a clean refusal, and a refusal reports
   nothing, so a caller cannot mistake a half message for a whole one. */
static void test_truncation(void) {
    tiu_nn_hdr h, back;
    const uint8_t *pay = NULL;
    size_t plen = 99, used = 99, total, cut;
    int rc = TIU_OK;

    /* A bare header: 0..11 cut the header itself. */
    fill_hdr(&h, TIU_NN_SVC_STREAM, 0x0005);
    total = tiu_nn_encode(&h, NULL, 0, g_msg, sizeof g_msg);
    CHECK(total == 12, "the bare message to truncate is 12 bytes");
    for (cut = 0; cut < total; cut++) {
        rc = tiu_nn_decode(g_msg, cut, &back, &pay, &plen, &used);
        if (rc != TIU_E_FORMAT || plen != 0 || used != 0 || pay != NULL) break;
    }
    CHECK_MSG(cut == total, "bare header: every cut refused, first bad one at %zu (rc %d)",
              cut, rc);

    /* And a message with a payload: 0..311, of which 0..11 cut the header and
       12..311 leave the declared 312 bytes unreachable. */
    fill_hdr(&h, TIU_NN_SVC_STREAM, 0x0006);
    fill_pattern(g_payload, 300);
    total = tiu_nn_encode(&h, g_payload, 300, g_msg, sizeof g_msg);
    CHECK(total == 312, "the message to truncate is 312 bytes");
    CHECK(tiu_nn_decode(g_msg, total, &back, &pay, &plen, &used) == TIU_OK,
          "the untruncated message still decodes");
    for (cut = 0; cut < total; cut++) {
        rc = tiu_nn_decode(g_msg, cut, &back, &pay, &plen, &used);
        if (rc != TIU_E_FORMAT || plen != 0 || used != 0 || pay != NULL) break;
    }
    CHECK_MSG(cut == total, "payload: every cut refused, first bad one at %zu (rc %d)",
              cut, rc);

    /* The largest message a link can carry is cut at its two ends too: the cap
       is where an off-by-one would hide. */
    fill_hdr(&h, TIU_NN_SVC_STREAM, 0x0007);
    fill_pattern(g_payload, TIU_NN_MAX_PAYLOAD);
    total = tiu_nn_encode(&h, g_payload, TIU_NN_MAX_PAYLOAD, g_msg, sizeof g_msg);
    CHECK(total == (size_t)TIU_NN_HDR + TIU_NN_MAX_PAYLOAD, "the largest message is 4108 bytes");
    for (cut = 0; cut < total; cut++) {
        rc = tiu_nn_decode(g_msg, cut, &back, &pay, &plen, &used);
        if (rc != TIU_E_FORMAT || plen != 0 || used != 0 || pay != NULL) break;
    }
    CHECK_MSG(cut == total, "largest message: every cut refused, first bad one at %zu (rc %d)",
              cut, rc);
}

static void test_trailing_bytes(void) {
    tiu_nn_hdr h, back;
    const uint8_t *pay = NULL;
    size_t plen = 0, used = 0, total, padded;

    fill_hdr(&h, TIU_NN_SVC_STREAM, 0x1234);
    fill_pattern(g_payload, 300);
    total = tiu_nn_encode(&h, g_payload, 300, g_msg, sizeof g_msg);
    CHECK(total == 312, "the message under test is 312 bytes");

    /* Nine junk bytes behind it, picked so the sum over the padded buffer is
       no longer 0xFFFF. */
    memset(g_msg + total, 0xFF, 9);
    padded = total + 9;
    CHECK(tiu_nn_checksum(g_msg, padded) == 0xFF00,
          "the padded buffer no longer sums to 0xFFFF");

    CHECK(tiu_nn_decode(g_msg, padded, &back, &pay, &plen, &used) == TIU_OK,
          "trailing bytes do not break the message in front");
    CHECK(used == total, "used is just this message");
    CHECK(plen == 300 && back.length == 312, "the payload is 300 bytes of a 312-byte message");
    CHECK(pay == g_msg + TIU_NN_HDR && memcmp(pay, g_payload, 300) == 0,
          "the payload still points at the right bytes");

    /* Draining a queue by *used reaches the junk, which is not a message. */
    CHECK(tiu_nn_decode(g_msg + used, padded - used, &back, &pay, &plen, &used) == TIU_E_FORMAT,
          "the junk behind the message is rejected");
}

static void test_encode_refusals(void) {
    tiu_nn_hdr h;
    size_t total;

    fill_hdr(&h, TIU_NN_SVC_STREAM, 0x0004);

    CHECK(tiu_nn_encode(&h, NULL, 0, NULL, 0) == 0, "encoding into nothing fails");
    CHECK(tiu_nn_encode(NULL, NULL, 0, g_msg, sizeof g_msg) == 0, "encoding a NULL header fails");
    CHECK(tiu_nn_encode(&h, NULL, 4, g_msg, sizeof g_msg) == 0,
          "a non-zero length with a NULL payload fails");
    CHECK(tiu_nn_encode(&h, NULL, 0, g_msg, sizeof g_msg) == 12,
          "a zero-length payload may be NULL");

    total = (size_t)TIU_NN_HDR + TIU_NN_MAX_PAYLOAD;
    CHECK(total == 4108, "the largest message is 4108 bytes");
    CHECK(tiu_nn_encode(&h, g_payload, TIU_NN_MAX_PAYLOAD, g_msg, total) == total,
          "the largest payload fits in exactly 4108 bytes");
    CHECK(tiu_nn_encode(&h, g_payload, TIU_NN_MAX_PAYLOAD, g_msg, total - 1) == 0,
          "one byte short of the largest message fails");
    CHECK(tiu_nn_encode(&h, g_payload, TIU_NN_MAX_PAYLOAD + 1, g_msg, sizeof g_msg) == 0,
          "a payload over the cap fails");
    CHECK(tiu_nn_encode(&h, NULL, 0, g_msg, TIU_NN_HDR) == 12,
          "a bare header needs exactly 12 bytes");
    CHECK(tiu_nn_encode(&h, NULL, 0, g_msg, TIU_NN_HDR - 1) == 0,
          "11 bytes cannot hold a bare header");
}

int main(void) {
    test_checksum_vectors();
    test_known_messages();
    /* Expected csums for the LCG payload, seqno 0x1234, header 00 04 FE 01 00 01. */
    test_roundtrip(0, 0xEFB8);
    test_roundtrip(1, 0x7AB7);
    test_roundtrip(5, 0xD09A);
    test_roundtrip(300, 0x9FE8);
    test_roundtrip(TIU_NN_MAX_PAYLOAD, 0x39BA);
    test_corruption();
    test_length_errors();
    test_truncation();
    test_trailing_bytes();
    test_encode_refusals();

    printf("%d checks, %d failures\n", g_checks, g_fails);
    return g_fails == 0 ? 0 : 1;
}
