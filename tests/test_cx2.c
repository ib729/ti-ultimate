/* Tests for the CX II (NavNet SE) host-side server, driven through the mock
 * transport.  A fake calculator is assembled from raw NavNet messages: it asks
 * for an address, asks for the time, acks what the host sends, and pushes
 * tunnelled frames of its own.
 *
 * Build and run (from the repo root):
 *   env -u LD_LIBRARY_PATH gcc -std=c11 -D_POSIX_C_SOURCE=200809L \
 *       -Wall -Wextra -Wpedantic -Werror -Wno-unused-parameter -Isrc \
 *       -o /tmp/t_cx2 tests/test_cx2.c src/dev/cx2.c src/dev/navnet.c \
 *       src/dev/mock.c src/dev/transport.c src/dev/usb.c \
 *       src/common/alloc.c src/common/buf.c src/common/err.c \\
 *       src/common/path.c && /tmp/t_cx2
 *
 * src/dev/usb.c is here only so that tiu_transport_select("usb") has the real
 * symbol to call; common/json.c is deliberately not linked, it needs main().
 */
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <time.h>

#include "common/buf.h"
#include "common/endian.h"
#include "common/err.h"
#include "dev/cx2.h"
#include "dev/link.h"
#include "dev/navnet.h"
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

/* One message read back out of the mock's write log, payload copied out so a
   later write cannot make the assertion read its own output. */
typedef struct {
    tiu_nn_hdr h;
    uint8_t pl[TIU_NN_MAX_PAYLOAD];
    size_t plen;
} wire_msg;

#define MSG_MAX 12

/* The words mock.c puts on an injected read failure, so a check can tell "the
 * tunnel passed them on" from "the tunnel wrote its own". */
#define MOCK_FAIL_TEXT "mock: the wire failed on request"
static wire_msg g_msg[MSG_MAX];
static uint8_t g_raw[TIU_NN_HDR + TIU_NN_MAX_PAYLOAD];

/* ---- building the calculator's side -------------------------------------- */

/* Encodes one raw message into g_raw and returns its length. */
static size_t build_msg(uint8_t misc, uint8_t service, uint8_t src, uint8_t dest,
                        uint8_t unknown, uint8_t req_ack, uint16_t seqno,
                        const void *pl, size_t n) {
    tiu_nn_hdr h;

    memset(&h, 0, sizeof h);
    h.misc = misc;
    h.service = service;
    h.src = src;
    h.dest = dest;
    h.unknown = unknown;
    h.req_ack = req_ack;
    h.seqno = seqno;
    return tiu_nn_encode(&h, pl, n, g_raw, sizeof g_raw);
}

/* Queues one message ready for the device to read, exactly as a calculator
   would put it on the wire. */
static void queue_raw(uint8_t misc, uint8_t service, uint8_t src, uint8_t dest,
                      uint8_t unknown, uint8_t req_ack, uint16_t seqno,
                      const void *pl, size_t n) {
    size_t len = build_msg(misc, service, src, dest, unknown, req_ack, seqno, pl, n);

    if (len == 0) {
        CHECK(false, "the test message encodes");
        return;
    }
    CHECK(tiu_mock_queue_response(g_raw, len) == TIU_OK, "queue the test message");
}

/* A question from the calculator to the host that does not ask for an ack. */
static void queue_from_calc(uint8_t service, uint16_t seqno, const void *pl, size_t n) {
    queue_raw(0, service, TIU_NN_ADDR_CALC, TIU_NN_ADDR_HOST, 0, 0, seqno, pl, n);
}

/* An ack the calculator sends after taking one of the host's messages. */
static void queue_ack(uint8_t service, uint16_t seqno) {
    queue_raw(0, (uint8_t)(service | TIU_NN_ACK), TIU_NN_ADDR_CALC, TIU_NN_ADDR_HOST,
              0, 0, seqno, NULL, 0);
}

/* ---- reading the host's side back ---------------------------------------- */

/* Decodes the mock's write log from byte `from` onwards as a run of NavNet
   messages and returns how many were found. */
static size_t collect_sent(size_t from, wire_msg *out, size_t cap) {
    const tiu_buf *sent = tiu_mock_sent();
    size_t off = from;
    size_t count = 0;

    while (off < sent->len && count < cap) {
        tiu_nn_hdr h;
        const uint8_t *pl = NULL;
        size_t plen = 0, used = 0;

        if (tiu_nn_decode(sent->data + off, sent->len - off, &h, &pl, &plen, &used) != TIU_OK
            || used == 0) {
            CHECK_MSG(false, "the write log at offset %zu does not decode", off);
            break;
        }
        memset(&out[count], 0, sizeof out[count]);
        out[count].h = h;
        out[count].plen = plen;
        if (plen > 0 && plen <= sizeof out[count].pl) memcpy(out[count].pl, pl, plen);
        count++;
        off += used;
    }
    return count;
}

/* ---- fixtures ------------------------------------------------------------ */

/* A device over a freshly reset mock transport. */
static tiu_cx2 *fresh(void) {
    tiu_cx2 *c = NULL;
    void *ctx = NULL;

    tiu_mock_reset();
    CHECK(tiu_transport_mock()->open(&ctx) == TIU_OK, "open the mock transport");
    CHECK(tiu_cx2_open(&c, tiu_transport_mock(), ctx) == TIU_OK, "open the device");
    return c;
}

static const uint8_t ZERO = 0x00;

/* A device the calculator has already brought up.  The handshake writes three
   messages, so the next sequence number the host will use is 3. */
static tiu_cx2 *live_dev(void) {
    tiu_cx2 *c = fresh();

    queue_from_calc(TIU_NN_SVC_ADDR, 0, &ZERO, 1);
    queue_from_calc(TIU_NN_SVC_TIME, 1, &ZERO, 1);
    CHECK(tiu_cx2_ready(c) == TIU_OK, "the tunnel comes up");
    return c;
}

/* ---- opening and arguments ----------------------------------------------- */

static void test_open_and_arguments(void) {
    tiu_cx2 *c = NULL;
    void *ctx = NULL;
    uint8_t buf[8];
    size_t got = 0;

    tiu_mock_reset();
    CHECK(tiu_transport_mock()->open(&ctx) == TIU_OK, "open the mock transport");

    CHECK(tiu_cx2_open(NULL, tiu_transport_mock(), ctx) == TIU_E_USAGE,
          "open without a handle to fill in fails");
    CHECK(tiu_cx2_open(&c, NULL, ctx) == TIU_E_USAGE, "open without a transport fails");
    CHECK(c == NULL, "a failed open leaves no handle behind");
    CHECK(tiu_cx2_open(&c, tiu_transport_mock(), ctx) == TIU_OK, "open wraps the transport");
    CHECK(c != NULL, "a successful open hands back a handle");
    CHECK(tiu_mock_sent()->len == 0, "opening does not talk to the device");

    CHECK(tiu_cx2_ready(NULL) == TIU_E_USAGE, "ready on no device fails");
    CHECK(tiu_cx2_write(NULL, buf, 1) == TIU_E_USAGE, "write on no device fails");
    CHECK(tiu_cx2_read(NULL, buf, sizeof buf, &got) == TIU_E_USAGE, "read on no device fails");
    CHECK(tiu_cx2_read(c, NULL, sizeof buf, &got) == TIU_E_USAGE,
          "read into no buffer fails");
    CHECK(tiu_cx2_write(c, NULL, 4) == TIU_E_USAGE, "write from no buffer fails");
    CHECK(tiu_mock_sent()->len == 0, "the argument checks write nothing");

    tiu_cx2_close(c);
    tiu_cx2_close(NULL); /* must not crash */
    tiu_mock_reset();
}

/* ---- the handshake ------------------------------------------------------- */

static void test_handshake(void) {
    tiu_cx2 *c = fresh();
    size_t n, i, before;

    queue_from_calc(TIU_NN_SVC_ADDR, 0, &ZERO, 1);
    queue_from_calc(TIU_NN_SVC_TIME, 1, &ZERO, 1);
    CHECK(tiu_cx2_ready(c) == TIU_OK, "ready answers the handshake and succeeds");

    n = collect_sent(0, g_msg, MSG_MAX);
    CHECK(n == 3, "the handshake writes three messages");
    if (n == 3) {
        CHECK(g_msg[0].h.service == TIU_NN_SVC_ADDR, "the first message is an address reply");
        CHECK(g_msg[1].h.service == TIU_NN_SVC_ADDR, "the second message is an address reply");
        CHECK(g_msg[0].plen == 1 && g_msg[0].pl[0] == 0x80, "the address handed out is 0x80");
        CHECK(g_msg[1].plen == 1 && g_msg[1].pl[0] == 0x80,
              "the address reply goes out twice, with 0x80 both times");
        CHECK(g_msg[0].h.seqno == 0 && g_msg[1].h.seqno == 1 && g_msg[2].h.seqno == 2,
              "one counter, starting at 0, one step per message sent");
        CHECK(g_msg[0].plen == 1 && g_msg[1].plen == 1
              && memcmp(g_msg[0].pl, g_msg[1].pl, 1) == 0,
              "both address replies carry the same byte");
        CHECK(g_msg[2].h.service == TIU_NN_SVC_TIME, "the third message is the time reply");
        CHECK(g_msg[2].h.length == 29, "the time reply length counts the 12-byte header");
        CHECK(g_msg[2].plen == 17, "the time reply carries 17 payload bytes");
        CHECK(g_msg[2].plen == 17 && g_msg[2].pl[0] == 0x80,
              "the time reply starts with its 0x80 marker");
        if (g_msg[2].plen == 17) {
            uint32_t secs = tiu_rd32be(g_msg[2].pl + 1);
            uint32_t now = (uint32_t)time(NULL);
            bool zeros = true;

            CHECK(now - secs <= 5u, "the seconds field is the current time, big-endian");
            for (i = 5; i < 17; i++) {
                if (g_msg[2].pl[i] != 0) zeros = false;
            }
            CHECK(zeros, "the twelve trailing bytes are zero");
        }
        for (i = 0; i < n; i++) {
            CHECK(g_msg[i].h.src == TIU_NN_ADDR_HOST, "replies come from the host 0xFE");
            CHECK(g_msg[i].h.dest == TIU_NN_ADDR_CALC, "replies go to the calculator 0x01");
            CHECK(g_msg[i].h.req_ack == 0, "replies want no ack");
            CHECK(g_msg[i].h.misc == 0 && g_msg[i].h.unknown == 0, "replies carry no flags");
        }
    }

    /* Once the tunnel is live, ready must not re-handshake it. */
    before = tiu_mock_sent()->len;
    CHECK(tiu_cx2_ready(c) == TIU_OK, "ready on a live tunnel succeeds again");
    CHECK(tiu_mock_sent()->len == before, "ready on a live tunnel writes nothing");

    tiu_cx2_close(c);
    tiu_mock_reset();
}

/* The address answer is sent twice because the calculator ignores the first
   packet after a reconnect.  Both must be separate messages with their own
   sequence numbers, so a calculator that drops one still sees the other. */
static void test_address_reply_twice(void) {
    tiu_cx2 *c = fresh();
    size_t n;

    queue_from_calc(TIU_NN_SVC_ADDR, 0, &ZERO, 1);
    queue_from_calc(TIU_NN_SVC_ADDR, 1, &ZERO, 1);
    queue_from_calc(TIU_NN_SVC_TIME, 2, &ZERO, 1);
    CHECK(tiu_cx2_ready(c) == TIU_OK, "a calculator that asks twice still comes up");

    n = collect_sent(0, g_msg, MSG_MAX);
    CHECK(n == 5, "two address questions get four address replies plus the time reply");
    if (n == 5) {
        CHECK(g_msg[0].h.seqno == 0 && g_msg[1].h.seqno == 1, "the first pair is 0, 1");
        CHECK(g_msg[2].h.seqno == 2 && g_msg[3].h.seqno == 3, "the second pair is 2, 3");
        CHECK(g_msg[4].h.seqno == 4 && g_msg[4].h.service == TIU_NN_SVC_TIME,
              "the time reply takes the fifth number");
    }

    tiu_cx2_close(c);
    tiu_mock_reset();
}

/* The handshake loop must give up instead of waiting forever. */
static void test_ready_is_bounded(void) {
    tiu_cx2 *c = fresh();

    CHECK(tiu_cx2_ready(c) != TIU_OK, "ready fails when the calculator says nothing");
    CHECK(tiu_mock_sent()->len == 0, "and writes nothing");
    tiu_cx2_close(c);

    /* An address question alone is answered but does not finish the handshake:
       the tunnel is live only once the calculator has asked for the time. */
    c = fresh();
    queue_from_calc(TIU_NN_SVC_ADDR, 0, &ZERO, 1);
    CHECK(tiu_cx2_ready(c) != TIU_OK, "an address question alone does not bring the tunnel up");
    CHECK(tiu_mock_sent()->len > 0, "but the question is answered");
    tiu_cx2_close(c);
    tiu_mock_reset();
}

/* ---- acks ---------------------------------------------------------------- */

static void test_ack_before_reply(void) {
    tiu_cx2 *c = fresh();
    size_t n;

    /* req_ack bit 0 set on the address question. */
    queue_raw(0, TIU_NN_SVC_ADDR, TIU_NN_ADDR_CALC, TIU_NN_ADDR_HOST, 0, 0x01, 5, &ZERO, 1);
    queue_from_calc(TIU_NN_SVC_TIME, 6, &ZERO, 1);
    CHECK(tiu_cx2_ready(c) == TIU_OK, "ready with an ack-worthy question");

    n = collect_sent(0, g_msg, MSG_MAX);
    CHECK(n == 4, "an ack, two address replies and the time reply");
    if (n == 4) {
        CHECK(g_msg[0].h.service == (TIU_NN_SVC_ADDR | TIU_NN_ACK),
              "the ack goes out before the question is handled");
        CHECK(g_msg[0].h.seqno == 5, "the ack echoes the question's sequence number");
        CHECK(g_msg[0].h.length == 12 && g_msg[0].plen == 0, "the ack carries no payload");
        CHECK(g_msg[0].h.req_ack == 0, "the ack no longer asks for an ack");
        CHECK(g_msg[0].h.src == TIU_NN_ADDR_HOST && g_msg[0].h.dest == TIU_NN_ADDR_CALC,
              "the ack goes back to the calculator");
        CHECK(g_msg[1].h.service == TIU_NN_SVC_ADDR && g_msg[2].h.service == TIU_NN_SVC_ADDR,
              "then both address replies");
        CHECK(g_msg[3].h.service == TIU_NN_SVC_TIME, "then the time reply");
        CHECK(g_msg[1].h.seqno == 0 && g_msg[2].h.seqno == 1 && g_msg[3].h.seqno == 2,
              "the ack took no sequence number from the one counter");
    }

    tiu_cx2_close(c);
    tiu_mock_reset();
}

/* The ack of a request the host otherwise ignores: every header field is copied
   or transformed exactly as the reference behaviour says. */
static void test_ack_of_ignored_service(void) {
    tiu_cx2 *c = live_dev();
    size_t base = tiu_mock_sent()->len;
    uint8_t buf[8];
    size_t got = 99;
    size_t n;

    /* Echo is a service the host has no answer for, so only the ack can appear.
       A broadcast destination makes the source/destination swap visible. */
    queue_raw(0x5Au, TIU_NN_SVC_ECHO, TIU_NN_ADDR_CALC, TIU_NN_ADDR_ALL, 0x3Cu, 0x03, 7,
              NULL, 0);
    CHECK(tiu_cx2_read(c, buf, sizeof buf, &got) == TIU_OK, "read drives the message through");
    CHECK(got == 0, "an ignored request yields no tunnelled bytes");

    n = collect_sent(base, g_msg, MSG_MAX);
    CHECK(n == 1, "exactly one ack is written");
    if (n == 1) {
        CHECK(g_msg[0].h.service == (TIU_NN_SVC_ECHO | TIU_NN_ACK),
              "the ack or-s 0x80 into the service byte");
        CHECK(g_msg[0].h.src == TIU_NN_ADDR_ALL && g_msg[0].h.dest == TIU_NN_ADDR_CALC,
              "the ack swaps source and destination");
        CHECK(g_msg[0].h.misc == 0x5A, "misc is copied");
        CHECK(g_msg[0].h.unknown == 0x3C, "unknown is copied");
        CHECK(g_msg[0].h.req_ack == 0x02, "req_ack loses bit 0 and keeps the rest");
        CHECK(g_msg[0].h.seqno == 7, "the sequence number is echoed verbatim");
        CHECK(g_msg[0].h.length == 12 && g_msg[0].plen == 0, "the ack has an empty payload");
    }

    tiu_cx2_close(c);
    tiu_mock_reset();
}

/* An ack must never be acked: that would be an endless exchange. */
static void test_ack_is_not_acked(void) {
    tiu_cx2 *c = live_dev();
    size_t base = tiu_mock_sent()->len;
    uint8_t buf[8];
    size_t got = 99;

    /* a reply that also has req_ack bit 0 set */
    queue_raw(0, (uint8_t)(TIU_NN_SVC_ECHO | TIU_NN_ACK), TIU_NN_ADDR_CALC,
              TIU_NN_ADDR_HOST, 0, 0x01, 9, NULL, 0);
    CHECK(tiu_cx2_read(c, buf, sizeof buf, &got) == TIU_OK, "read swallows the ack");
    CHECK(got == 0, "an ack yields no bytes");
    CHECK(tiu_mock_sent()->len == base, "an ack is not itself acked");

    tiu_cx2_close(c);
    tiu_mock_reset();
}

/* ---- the stream write ---------------------------------------------------- */

static void test_stream_write(void) {
    tiu_cx2 *c = live_dev();
    size_t base = tiu_mock_sent()->len;
    uint8_t frame[20];
    size_t n, i;

    for (i = 0; i < sizeof frame; i++) frame[i] = (uint8_t)(0x40u + i);

    /* The handshake used 0, 1 and 2, so this message is number 3. */
    queue_ack(TIU_NN_SVC_STREAM, 3);
    CHECK(tiu_cx2_write(c, frame, sizeof frame) == TIU_OK, "an acked stream write succeeds");

    n = collect_sent(base, g_msg, MSG_MAX);
    CHECK(n == 1, "one Stream message is written");
    if (n == 1) {
        CHECK(g_msg[0].h.service == TIU_NN_SVC_STREAM, "the message is service 0x04");
        CHECK(g_msg[0].h.req_ack == 0x01, "the message asks for an ack");
        CHECK(g_msg[0].h.src == TIU_NN_ADDR_HOST && g_msg[0].h.dest == TIU_NN_ADDR_CALC,
              "the message goes from the host to the calculator");
        CHECK(g_msg[0].h.seqno == 3, "the message takes the next sequence number");
        CHECK(g_msg[0].h.length == TIU_NN_HDR + sizeof frame, "the length counts the header");
        CHECK(g_msg[0].plen == sizeof frame, "the payload is the whole frame");
        CHECK(g_msg[0].plen == sizeof frame && memcmp(g_msg[0].pl, frame, sizeof frame) == 0,
              "the payload is the frame byte for byte");
        CHECK(g_msg[0].h.misc == 0 && g_msg[0].h.unknown == 0, "the message carries no flags");
    }

    tiu_cx2_close(c);
    tiu_mock_reset();
}

static void test_unacked_write_fails(void) {
    tiu_cx2 *c = live_dev();
    size_t base = tiu_mock_sent()->len;
    static const uint8_t FRAME[4] = { 0x54, 0xFD, 0x64, 0x00 };

    CHECK(tiu_cx2_write(c, FRAME, sizeof FRAME) != TIU_OK,
          "a write nobody acks fails instead of hanging");
    CHECK(tiu_err.code != TIU_OK, "the failure is explained");
    CHECK(tiu_mock_sent()->len > base, "the message was still put on the wire");

    /* The device stays usable: the next message is number 4 because 3 went
       unanswered. */
    queue_ack(TIU_NN_SVC_STREAM, 4);
    CHECK(tiu_cx2_write(c, FRAME, sizeof FRAME) == TIU_OK, "a later acked write goes through");

    tiu_cx2_close(c);
    tiu_mock_reset();
}

/* A frame the calculator pushes while the host waits for its ack must still be
   readable afterwards: the byte queue guarantee. */
static void test_stream_during_ack_wait(void) {
    tiu_cx2 *c = live_dev();
    uint8_t frame[20];
    uint8_t buf[32];
    size_t got = 99;
    size_t i;

    for (i = 0; i < sizeof frame; i++) frame[i] = (uint8_t)(0x54u + i);

    queue_raw(0, TIU_NN_SVC_STREAM, TIU_NN_ADDR_CALC, TIU_NN_ADDR_HOST, 0, 0, 2,
              frame, sizeof frame);
    queue_ack(TIU_NN_SVC_STREAM, 3);
    CHECK(tiu_cx2_write(c, "Q", 1) == TIU_OK, "the write is acked while a frame arrives");

    CHECK(tiu_cx2_read(c, buf, 8, &got) == TIU_OK, "the first read");
    CHECK(got == 8 && memcmp(buf, frame, 8) == 0,
          "the frame that arrived during the wait comes out first");
    got = 99;
    CHECK(tiu_cx2_read(c, buf, sizeof buf, &got) == TIU_OK, "the second read");
    CHECK(got == 12 && memcmp(buf, frame + 8, 12) == 0, "the rest of the frame survived");
    got = 99;
    CHECK(tiu_cx2_read(c, buf, sizeof buf, &got) == TIU_OK, "the third read");
    CHECK(got == 0, "and then the wire is idle");

    tiu_cx2_close(c);
    tiu_mock_reset();
}

/* One Stream message carries one Link frame at most: a 16-byte header, the
   4-byte big-data length and 1440 payload bytes, so 1460.  A NavNet message on
   the wire is 12 bytes more than that, which is what h.length counts. */
#define MAX_STREAM ((size_t)TIU_LINK_HDR + 4u + (size_t)TIU_LINK_MAX_BIG)

static void test_write_size_limit(void) {
    tiu_cx2 *c = live_dev();
    size_t base = tiu_mock_sent()->len;
    size_t most = MAX_STREAM;
    static uint8_t big[MAX_STREAM + 1];
    size_t n;

    CHECK(MAX_STREAM == 1460, "the largest Link frame is 1460 bytes");
    memset(big, 0x5A, sizeof big);
    CHECK(tiu_cx2_write(c, big, most + 1) != TIU_OK, "one byte over one message fails");
    CHECK(tiu_mock_sent()->len == base, "and nothing is written");

    queue_ack(TIU_NN_SVC_STREAM, 3);
    CHECK(tiu_cx2_write(c, big, most) == TIU_OK, "the largest payload fits one message");
    n = collect_sent(base, g_msg, 2);
    CHECK(n == 1, "one message is written");
    if (n == 1) {
        CHECK(g_msg[0].plen == most, "the payload is the full size");
        CHECK(g_msg[0].plen == most && memcmp(g_msg[0].pl, big, most) == 0,
              "the full-size payload rides verbatim");
        CHECK(g_msg[0].h.length == TIU_NN_HDR + MAX_STREAM,
              "a 12-byte header plus 1460 bytes on the wire");
    }

    tiu_cx2_close(c);
    tiu_mock_reset();
}

/* A message whose payload was damaged on the wire still has an honest length
   field, so the receive path can step over it instead of stalling in front of
   it for the rest of the session. */
static void test_resyncs_past_a_corrupt_message(void) {
    tiu_cx2 *c = live_dev();
    uint8_t buf[32];
    size_t got = 0;
    size_t len;

    len = build_msg(0, TIU_NN_SVC_STREAM, TIU_NN_ADDR_CALC, TIU_NN_ADDR_HOST,
                    0, 0, 7, "BAD!", 4);
    CHECK(len > 0, "the damaged message encodes");
    g_raw[TIU_NN_HDR] ^= 0x01;      /* one flipped bit in the payload */
    CHECK(tiu_mock_queue_response(g_raw, len) == TIU_OK, "queue the damaged message");

    queue_raw(0, TIU_NN_SVC_STREAM, TIU_NN_ADDR_CALC, TIU_NN_ADDR_HOST,
              0, 0, 8, "GOOD", 4);

    CHECK(tiu_cx2_read(c, buf, sizeof buf, &got) == TIU_OK, "the read survives the damage");
    CHECK(got == 4 && memcmp(buf, "GOOD", 4) == 0,
          "the message behind the damaged one is delivered");

    /* The tunnel is still usable, not wedged: another message goes through. */
    queue_raw(0, TIU_NN_SVC_STREAM, TIU_NN_ADDR_CALC, TIU_NN_ADDR_HOST,
              0, 0, 9, "MORE", 4);
    got = 0;
    CHECK(tiu_cx2_read(c, buf, sizeof buf, &got) == TIU_OK, "the tunnel still reads");
    CHECK(got == 4 && memcmp(buf, "MORE", 4) == 0, "and delivers what came after it");

    tiu_cx2_close(c);
    tiu_mock_reset();
}

/* ---- reads --------------------------------------------------------------- */

static void test_read_is_idle_on_an_empty_wire(void) {
    tiu_cx2 *c = live_dev();
    uint8_t buf[8];
    size_t got = 99;

    CHECK(tiu_cx2_read(c, buf, sizeof buf, &got) == TIU_OK,
          "a read on an idle wire is not an error");
    CHECK(got == 0, "an idle read reports no bytes");
    CHECK(tiu_cx2_read(c, buf, sizeof buf, NULL) == TIU_OK, "a NULL got pointer is tolerated");

    tiu_cx2_close(c);
    tiu_mock_reset();
}

/* ---- messages the host ignores ------------------------------------------- */

static void test_ignored_messages(void) {
    static const uint8_t ONE = 0x01;
    static const uint8_t TWO = 0x02;
    tiu_cx2 *c = live_dev();
    size_t base = tiu_mock_sent()->len;
    uint8_t buf[8];
    size_t got = 99;

    /* addressed to neither the host nor broadcast */
    queue_raw(0, TIU_NN_SVC_ADDR, 0x05, 0x02, 0, 0, 0, &ZERO, 1);
    /* an address question whose payload byte is not 0 */
    queue_raw(0, TIU_NN_SVC_ADDR, TIU_NN_ADDR_CALC, TIU_NN_ADDR_HOST, 0, 0, 0, &ONE, 1);
    /* a time question with no payload at all */
    queue_raw(0, TIU_NN_SVC_TIME, TIU_NN_ADDR_CALC, TIU_NN_ADDR_HOST, 0, 0, 0, NULL, 0);
    /* a service the host has nothing to say about */
    queue_raw(0, TIU_NN_SVC_TRANSMIT, TIU_NN_ADDR_CALC, TIU_NN_ADDR_HOST, 0, 0, 0, NULL, 0);
    /* the unknown-service question with the wrong payload byte */
    queue_raw(0, TIU_NN_SVC_UNKNOWN, TIU_NN_ADDR_CALC, TIU_NN_ADDR_HOST, 0, 0, 0, &TWO, 1);

    CHECK(tiu_cx2_read(c, buf, sizeof buf, &got) == TIU_OK, "read over ignored messages");
    CHECK(got == 0, "ignored messages hand back nothing");
    CHECK(tiu_mock_sent()->len == base, "ignored messages draw no reply");

    tiu_cx2_close(c);
    tiu_mock_reset();
}

static void test_unknown_service(void) {
    static const uint8_t ONE = 0x01;
    tiu_cx2 *c = live_dev();
    size_t base = tiu_mock_sent()->len;
    uint8_t buf[8];
    size_t got = 99;
    size_t n;

    queue_raw(0, TIU_NN_SVC_UNKNOWN, TIU_NN_ADDR_CALC, TIU_NN_ADDR_HOST, 0, 0, 4, &ONE, 1);
    CHECK(tiu_cx2_read(c, buf, sizeof buf, &got) == TIU_OK, "read over the unknown service");

    n = collect_sent(base, g_msg, MSG_MAX);
    CHECK(n == 1, "the unknown-service question is answered once");
    if (n == 1) {
        CHECK(g_msg[0].h.service == TIU_NN_SVC_UNKNOWN, "the answer keeps service 0x08");
        CHECK(g_msg[0].plen == 2 && g_msg[0].pl[0] == 0x81 && g_msg[0].pl[1] == 0x03,
              "the answer payload is 81 03");
        CHECK(g_msg[0].h.src == TIU_NN_ADDR_HOST && g_msg[0].h.dest == TIU_NN_ADDR_CALC,
              "the answer goes from the host to the calculator");
    }

    tiu_cx2_close(c);
    tiu_mock_reset();
}

/* ---- how bytes arrive ---------------------------------------------------- */

/* The transport is a byte stream, not a message stream: two messages can turn
   up in one read and one message can be split over two. */
static void test_messages_packed_in_one_read(void) {
    tiu_cx2 *c = fresh();
    uint8_t both[256];
    size_t a, b;

    a = build_msg(0, TIU_NN_SVC_ADDR, TIU_NN_ADDR_CALC, TIU_NN_ADDR_HOST, 0, 0, 0, &ZERO, 1);
    CHECK(a > 0, "the address question encodes");
    if (a == 0) {
        tiu_cx2_close(c);
        return;
    }
    memcpy(both, g_raw, a);
    b = build_msg(0, TIU_NN_SVC_TIME, TIU_NN_ADDR_CALC, TIU_NN_ADDR_HOST, 0, 0, 1, &ZERO, 1);
    CHECK(b > 0, "the time question encodes");
    if (b == 0) {
        tiu_cx2_close(c);
        return;
    }
    memcpy(both + a, g_raw, b);
    CHECK(tiu_mock_queue_response(both, a + b) == TIU_OK, "queue both messages in one read");
    CHECK(tiu_cx2_ready(c) == TIU_OK, "two messages in one read still bring the tunnel up");
    tiu_cx2_close(c);
    tiu_mock_reset();
}

static void test_message_split_over_two_reads(void) {
    tiu_cx2 *c = fresh();
    uint8_t split[64];
    size_t a;

    a = build_msg(0, TIU_NN_SVC_ADDR, TIU_NN_ADDR_CALC, TIU_NN_ADDR_HOST, 0, 0, 0, &ZERO, 1);
    CHECK(a > 5 && a <= sizeof split, "the address question encodes and fits the split buffer");
    if (a <= 5 || a > sizeof split) {
        tiu_cx2_close(c);
        return;
    }
    memcpy(split, g_raw, a);
    CHECK(tiu_mock_queue_response(split, 5) == TIU_OK, "queue the first five bytes");
    CHECK(tiu_mock_queue_response(split + 5, a - 5) == TIU_OK, "queue the rest separately");
    queue_from_calc(TIU_NN_SVC_TIME, 1, &ZERO, 1);
    CHECK(tiu_cx2_ready(c) == TIU_OK, "a message split over two reads is reassembled");
    tiu_cx2_close(c);
    tiu_mock_reset();
}

/* The shared mock reports what it handed out, never the capacity it was
   offered, and the capacity is the number that has to stay inside the receive
   buffer.  A copy of the mock vtable with one replaced read is enough to see
   it, and the wire underneath stays the real mock. */
#define CAP_RECORDED ((size_t)8)

static size_t g_cap[CAP_RECORDED];
static size_t g_reads;

static int recording_read(void *ctx, void *buf, size_t cap, size_t *got) {
    if (g_reads < CAP_RECORDED) g_cap[g_reads] = cap;
    g_reads++;
    return tiu_transport_mock()->read(ctx, buf, cap, got);
}

static tiu_transport_ops recording_ops(void) {
    tiu_transport_ops ops = *tiu_transport_mock();

    ops.name = "mock-recording";
    ops.read = recording_read;
    return ops;
}

/* The receive buffer is one whole message wide, the number the transport is
   asked for when nothing is pending. */
#define CX2_RX_BYTES ((size_t)TIU_NN_HDR + (size_t)TIU_NN_MAX_PAYLOAD)

/* A message split over two reads leaves its first bytes in the receive buffer
   between them, so the capacity offered for the second read has to shrink by
   that much.  Asking for a whole message again on top of what is already there
   writes past the end of the buffer and into the transmit scratch behind it. */
#define SPLIT_AT 5u

static void test_split_read_fits_the_receive_buffer(void) {
    tiu_transport_ops ops = recording_ops();
    tiu_cx2 *c = NULL;
    void *ctx = NULL;
    uint8_t buf[16];
    uint8_t split[64];
    size_t got = 99;
    size_t a;

    tiu_mock_reset();
    CHECK(ops.open(&ctx) == TIU_OK, "open the recording transport");
    CHECK(tiu_cx2_open(&c, &ops, ctx) == TIU_OK, "open the device over it");
    queue_from_calc(TIU_NN_SVC_ADDR, 0, &ZERO, 1);
    queue_from_calc(TIU_NN_SVC_TIME, 1, &ZERO, 1);
    CHECK(tiu_cx2_ready(c) == TIU_OK, "the tunnel comes up");

    a = build_msg(0, TIU_NN_SVC_STREAM, TIU_NN_ADDR_CALC, TIU_NN_ADDR_HOST, 0, 0, 2,
                  "SPLIT", 5);
    CHECK(a > SPLIT_AT && a <= sizeof split, "the stream message encodes and fits the split");
    if (a > SPLIT_AT && a <= sizeof split) {
        memcpy(split, g_raw, a);
        g_reads = 0;
        CHECK(tiu_mock_queue_response(split, SPLIT_AT) == TIU_OK,
              "queue the first five bytes");
        CHECK(tiu_mock_queue_response(split + SPLIT_AT, a - SPLIT_AT) == TIU_OK,
              "queue the rest separately");
        CHECK(tiu_cx2_read(c, buf, sizeof buf, &got) == TIU_OK, "the split stream reads cleanly");
        CHECK(got == 5 && memcmp(buf, "SPLIT", 5) == 0, "and hands back the whole payload");

        CHECK(g_reads == 2, "the message took two transport reads");
        if (g_reads == 2) {
            CHECK_MSG(g_cap[0] == CX2_RX_BYTES, "an empty buffer is offered %zu bytes, got %zu",
                      CX2_RX_BYTES, g_cap[0]);
            CHECK_MSG(g_cap[1] + SPLIT_AT <= CX2_RX_BYTES,
                      "the second read asks for %zu bytes with %u already buffered, the buffer "
                      "holds %zu", g_cap[1], SPLIT_AT, CX2_RX_BYTES);
        }
    }

    tiu_cx2_close(c);
    tiu_mock_reset();
}

/* ---- a broken wire is not a quiet one ------------------------------------ */

/* The read contract: an idle wire reports TIU_OK and no bytes, a broken
 * transport reports its own error code.  A tunnel that folded the second into
 * the first would leave a caller polling for ever on a cable that is gone. */
static void test_read_failure_is_not_idle(void) {
    tiu_cx2 *c;
    uint8_t buf[8];
    size_t got = 99;

    /* An armed failure does not survive a reset.  live_dev() resets the mock, so
       the read it makes has to be idle rather than carry what was just armed. */
    tiu_mock_fail_next_read(TIU_E_IO);
    c = live_dev();
    CHECK(tiu_cx2_read(c, buf, sizeof buf, &got) == TIU_OK,
          "a reset disarms an injected failure");
    CHECK(got == 0, "so the read is idle, not broken");

    tiu_mock_fail_next_read(TIU_E_IO);
    CHECK(tiu_cx2_read(c, buf, sizeof buf, &got) == TIU_E_IO,
          "a failed read hands back the transport's code, not TIU_OK");
    CHECK(got == 0, "and reports no bytes");
    CHECK(strcmp(tiu_error_str(), MOCK_FAIL_TEXT) == 0,
          "the transport's own error text survives the tunnel");

    /* TIU_E_DEVICE is exactly what the USB backend reports for an unplugged
       calculator, and the tunnel used to swallow it as "nothing to read".  It
       has to come through like any other failure. */
    tiu_mock_reset();
    c = live_dev();
    tiu_mock_fail_next_read(TIU_E_DEVICE);
    got = 99;
    CHECK(tiu_cx2_read(c, buf, sizeof buf, &got) == TIU_E_DEVICE,
          "an unplugged calculator is not reported as an idle wire");
    CHECK(got == 0, "and carries no bytes");
    CHECK(strcmp(tiu_error_str(), MOCK_FAIL_TEXT) == 0,
          "the unplugged message reaches the caller");

    /* One shot: the same wire is idle on the next read, not broken for ever. */
    got = 99;
    CHECK(tiu_cx2_read(c, buf, sizeof buf, &got) == TIU_OK, "the next read is idle again");
    CHECK(got == 0, "and still reports no bytes");

    /* A write that is never acked reads the wire too, and has to say the same. */
    tiu_mock_fail_next_read(TIU_E_IO);
    CHECK(tiu_cx2_write(c, "x", 1) == TIU_E_IO,
          "a write waiting for its ack reports the broken wire");
    CHECK(strcmp(tiu_error_str(), MOCK_FAIL_TEXT) == 0, "and keeps the transport's text");

    tiu_cx2_close(c);
    tiu_mock_reset();
}

int main(void) {
    test_open_and_arguments();
    test_handshake();
    test_address_reply_twice();
    test_ready_is_bounded();
    test_ack_before_reply();
    test_ack_of_ignored_service();
    test_ack_is_not_acked();
    test_stream_write();
    test_unacked_write_fails();
    test_stream_during_ack_wait();
    test_write_size_limit();
    test_read_is_idle_on_an_empty_wire();
    test_read_failure_is_not_idle();
    test_ignored_messages();
    test_unknown_service();
    test_messages_packed_in_one_read();
    test_message_split_over_two_reads();
    test_split_read_fits_the_receive_buffer();
    test_resyncs_past_a_corrupt_message();

    printf("%d checks, %d failures\n", g_checks, g_fails);
    return g_fails == 0 ? 0 : 1;
}
