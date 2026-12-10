/* The CX II bring-up end to end: one real tiu_session on a mock that reports
 * 0xE022, with a scripted calculator on the other end of the wire.
 *
 * The calculator drives.  It asks for an address and then for the time, and
 * from then on every classic Link frame rides inside a service 0x04 Stream
 * message: the frames the session writes come back as Stream payloads, and
 * every frame the calculator answers with is wrapped the same way and first
 * acks the host message it answers.  So the whole classic handshake - address
 * assignment, refused login, dropped login service, echo round trip - has to
 * complete without one unframed byte reaching the transport.
 *
 * Wire facts this file relies on (dev/session.c, dev/cx2.c, dev/navnet.h):
 *   - the host answers the address request twice with 0x80 and the time
 *     request with a 29-byte message, so three of its own sequence numbers are
 *     spent before the first Stream message goes out.
 *   - the host originates exactly one message per Link frame it sends, each
 *     wanting an ack: service 0x04 | 0x80, no payload, the sequence number
 *     echoed.  A number that does not match is what makes tiu_cx2_write give
 *     up, so the tunnel acks below have to track the host's own counter.
 *   - the calculator's own messages want no ack, so the host never answers
 *     them with one.
 *   - a Stream payload is one whole Link frame, so the bytes the classic wire
 *     would carry and the bytes inside the tunnel are the same bytes.
 *
 * Two things beyond the happy path are checked here.  A wire that goes away
 * once the tunnel is live has to reach the session as the transport's own error
 * and not as an idle poll, or a caller cannot tell a dead cable from silence.
 * And an open that fails with the tunnel already up is the only path through
 * sk_free that has to release the tunnel and the transport together, so the
 * mock counts its closes and the test insists on exactly one.
 *
 * Nothing here is a stand-in for a module: session.c, cx2.c, navnet.c, link.c
 * and mock.c are the real ones.
 */
#include "common/buf.h"
#include "common/endian.h"
#include "common/err.h"
#include "dev/link.h"
#include "dev/navnet.h"
#include "dev/session.h"
#include "dev/transport.h"
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#define HOST_ADDR 0x6400
#define DEV_ADDR  0x6401
#define SID_ECHO  0x4002
#define SID_ADDR  0x4003
#define SID_LOGIN 0x4050
#define SID_DROP  0x40DE
#define SID_DEV   0x8013      /* the calculator's own SID for its LOGIN call */
#define SID_ACK   0x00FF      /* ACK of a packet whose sequence is not 0 */

/* The service id the session hands itself for the echo bring-up. */
#define HOST_SID_1 0x8001

#define PID_CLASSIC 0xE012
#define PID_CX2     0xE022

/* The two probes the session sends; the echo service answers in kind. */
static const uint8_t ECHO_PROBE[] = { 0x00, 'r', 'e', 'a', 'd', 'y', 0x00 };
static const uint8_t PING_PROBE[] = { 0x00, 'p', 'i', 'n', 'g', 0x00 };
static const uint8_t LOGIN_CALL[] = { 0x02, 0x00, 0x00, 0x00, 0x00, 0x00 };
static const uint8_t LOGIN_DROP[] = { 0x80, 0x00 };

/* Host messages per exchange: three handshake replies, then one per Link frame
 * the host sends, plus the disconnect on close. */
#define MSG_MAX 16

/* The words mock.c puts on an injected read failure, so a check can tell "the
   session passed them on" from "the session wrote its own". */
#define MOCK_FAIL_TEXT "mock: the wire failed on request"

static int checks;
static int fails;

static void check_impl(int ok, const char *expr, int line) {
    checks++;
    if (!ok) {
        fails++;
        printf("FAIL line %d: %s\n", line, expr);
    }
}

#define CHECK(cond) check_impl((cond) != 0, #cond, __LINE__)

static void dump(const void *p, size_t n) {
    const uint8_t *b = p;
    size_t i;
    for (i = 0; i < n; i++) printf(" %02x", b[i]);
    printf("\n");
}

static void check_bytes(const void *got, size_t n, const void *want, size_t wantn,
                        const char *what, int line) {
    checks++;
    if (n == wantn && (n == 0 || memcmp(got, want, n) == 0)) return;
    fails++;
    printf("FAIL line %d: %s\n  got  %zu:", line, what, n);
    dump(got, n);
    printf("  want %zu:", wantn);
    dump(want, wantn);
}

#define CHECK_BYTES(got, n, want, wantn) \
    check_bytes((got), (n), (want), (wantn), #got, __LINE__)

/* The Link bytes the tunnelled run carried, concatenated, so the classic run
 * can be held against them byte for byte. */
static tiu_buf g_tunnel_frames;

/* ------------------------------------------------------------------ */
/* The scripted calculator.                                            */

typedef struct {
    bool     tunnel;   /* the Link frames ride Stream messages */
    uint16_t seq;      /* the next NavNet sequence number it uses itself */
    uint16_t host_seq; /* the next sequence number the host will allocate */
    unsigned acks;     /* Stream acks queued, one per host message */
} calculator;

/* Queues one whole NavNet message for the host to read, built with the real
 * encoder so length and checksum are the wire ones. */
static void calc_navnet(calculator *c, uint8_t service, uint16_t seqno,
                        const void *payload, size_t n) {
    uint8_t msg[TIU_NN_HDR + TIU_NN_MAX_PAYLOAD];
    tiu_nn_hdr h;
    size_t len;

    memset(&h, 0, sizeof h);
    h.service = service;
    h.src = TIU_NN_ADDR_CALC;
    h.dest = TIU_NN_ADDR_HOST;
    /* req_ack stays 0: the calculator's own messages want no ack, and a host
     * ack here would be a message neither side reads. */
    h.seqno = seqno;
    len = tiu_nn_encode(&h, payload, n, msg, sizeof msg);
    if (len == 0) {
        checks++;
        fails++;
        printf("FAIL: service 0x%02X message does not encode: %s\n",
               (unsigned)service, tiu_error_str());
        return;
    }
    if (tiu_mock_queue_response(msg, len) != TIU_OK) {
        checks++;
        fails++;
        printf("FAIL: cannot queue a service 0x%02X message: %s\n",
               (unsigned)service, tiu_error_str());
    }
}

/* Queues one Link frame from the calculator: raw on a classic wire, inside a
 * Stream message when the wire is the CX II tunnel. */
static void calc_frame(calculator *c, uint16_t src_addr, uint16_t dst_addr,
                       uint16_t src_sid, uint16_t dst_sid, uint8_t ack, uint8_t seq,
                       const void *data, size_t n) {
    uint8_t frame[TIU_LINK_HDR + TIU_LINK_MAX_BIG];
    tiu_link_hdr h;
    size_t len;

    memset(&h, 0, sizeof h);
    h.magic = TIU_LINK_MAGIC;
    h.src_addr = src_addr;
    h.src_sid = src_sid;
    h.dst_addr = dst_addr;
    h.dst_sid = dst_sid;
    h.ack = ack;
    h.seq = seq;
    h.data_size = (uint8_t)n;
    h.data_checksum = tiu_link_data_checksum(data, n);
    len = tiu_link_encode(&h, data, n, frame, sizeof frame);
    if (len == 0) {
        checks++;
        fails++;
        printf("FAIL: cannot encode a %zu-byte calculator frame: %s\n", n, tiu_error_str());
        return;
    }
    if (!c->tunnel) {
        if (tiu_mock_queue_response(frame, len) != TIU_OK) {
            checks++;
            fails++;
            printf("FAIL: cannot queue a calculator frame: %s\n", tiu_error_str());
        }
        return;
    }
    calc_navnet(c, TIU_NN_SVC_STREAM, c->seq++, frame, len);
}

/* Acks the Stream message the host is about to send.  The host allocates one
 * number per message it originates and checks the echo, so the calculator has
 * to know that number before the message exists: the counter starts after the
 * replies its own two questions earn and steps once per host frame.
 * shortcut: the number is predicted from that rule, not read back off the
 * wire, so a host that answered one frame with two messages would fail here
 * instead of being followed; upgrade if the mock ever grows an interactive
 * read rather than a queue. */
static void calc_ack_next(calculator *c) {
    calc_navnet(c, TIU_NN_SVC_STREAM | TIU_NN_ACK, c->host_seq++, NULL, 0);
    c->acks++;
}

/* The two questions a CX II asks before anything is tunnelled.  The three host
 * replies they earn are the numbers the first Stream ack has to echo, so the
 * counter is advanced here and nowhere else. */
static void calc_tunnel_up(calculator *c) {
    static const uint8_t zero = 0x00;

    calc_navnet(c, TIU_NN_SVC_ADDR, c->seq++, &zero, 1);
    c->host_seq += 2;   /* the address answer goes out twice, on purpose */
    calc_navnet(c, TIU_NN_SVC_TIME, c->seq++, &zero, 1);
    c->host_seq += 1;   /* and the time answer once */
}

/* The NavNet bring-up alone: the tunnel comes up and the calculator then says
 * nothing, so the classic handshake has nothing to work with. */
static calculator build_tunnel_up(void) {
    calculator c;

    memset(&c, 0, sizeof c);
    c.tunnel = true;
    calc_tunnel_up(&c);
    return c;
}

/* The whole conversation, in the order session.c asks for it.  Tunnelled, the
 * NavNet bring-up comes first and every host frame gets a Stream ack; raw, the
 * same frames follow each other directly.  `ping_and_close` queues the answers
 * to what a caller does after a successful open, so a test that wants the wire
 * to go quiet there can leave them out. */
static calculator build_script(bool tunnel, bool ping_and_close) {
    uint8_t echo_sid[2];
    calculator c;

    memset(&c, 0, sizeof c);
    c.tunnel = tunnel;
    tiu_wr16be(echo_sid, SID_ECHO);

    if (tunnel) calc_tunnel_up(&c);

    /* The classic bring-up, unchanged inside the tunnel. */
    calc_frame(&c, 0, 0, SID_ADDR, SID_ADDR, 0, 1, NULL, 0);
    if (tunnel) calc_ack_next(&c);          /* the host assigns 0x6401 */
    calc_frame(&c, DEV_ADDR, HOST_ADDR, SID_DEV, SID_LOGIN, 0, 1,
               LOGIN_CALL, sizeof LOGIN_CALL);
    if (tunnel) calc_ack_next(&c);          /* the host refuses the login */
    calc_frame(&c, DEV_ADDR, HOST_ADDR, SID_DROP, SID_LOGIN, 0, 1,
               LOGIN_DROP, sizeof LOGIN_DROP);
    if (tunnel) calc_ack_next(&c);          /* the host acks the dropped service */
    if (tunnel) calc_ack_next(&c);          /* and sends the echo probe */
    calc_frame(&c, DEV_ADDR, HOST_ADDR, SID_ACK, HOST_SID_1, 0x0A, 1,
               echo_sid, sizeof echo_sid);
    calc_frame(&c, DEV_ADDR, HOST_ADDR, SID_ECHO, HOST_SID_1, 0, 1,
               ECHO_PROBE, sizeof ECHO_PROBE);
    if (tunnel) calc_ack_next(&c);          /* the host acks the echo reply */
    if (!ping_and_close) return c;

    /* A ping on the link the handshake just opened: the tunnel has to carry a
     * real exchange, not only the bring-up. */
    if (tunnel) calc_ack_next(&c);          /* the ping probe */
    calc_frame(&c, DEV_ADDR, HOST_ADDR, SID_ACK, HOST_SID_1, 0x0A, 2,
               echo_sid, sizeof echo_sid);
    calc_frame(&c, DEV_ADDR, HOST_ADDR, SID_ECHO, HOST_SID_1, 0, 1,
               PING_PROBE, sizeof PING_PROBE);
    if (tunnel) calc_ack_next(&c);          /* the host acks the ping reply */

    /* And the service disconnect tiu_session_close writes. */
    if (tunnel) calc_ack_next(&c);
    return c;
}

/* ------------------------------------------------------------------ */

/* A mock reset with its identity back at the default, and selected.  The
 * backend has to be selected because tiu_session_open only picks one itself
 * when nothing is selected yet. */
static void use_mock(void) {
    tiu_mock_reset();
    if (tiu_transport_select("mock") != TIU_OK) {
        checks++;
        fails++;
        printf("FAIL: cannot select the mock transport: %s\n", tiu_error_str());
    }
}

/* One host message, read back out of the write log. */
typedef struct {
    tiu_nn_hdr     h;
    const uint8_t *pl;
    size_t         plen;
} wire_msg;

/* Decodes the write log as a run of NavNet messages and returns how many.  Any
 * byte that is not part of a message is reported here, which is also the check
 * that no raw Link frame ever reached the transport. */
static size_t tunnel_msgs(const tiu_buf *log, wire_msg *v, size_t cap) {
    size_t off = 0, n = 0;

    while (off < log->len) {
        size_t used = 0;

        if (n == cap) {
            checks++;
            fails++;
            printf("FAIL: more than %zu messages on the wire\n", cap);
            return n;
        }
        if (tiu_nn_decode(log->data + off, log->len - off, &v[n].h, &v[n].pl,
                          &v[n].plen, &used) != TIU_OK || used == 0) {
            checks++;
            fails++;
            printf("FAIL: the write log at offset %zu is not a NavNet message (%zu bytes "
                   "left): %s\n", off, log->len - off, tiu_error_str());
            printf("  from there:");
            dump(log->data + off, log->len - off);
            return n;
        }
        off += used;
        n++;
    }
    return n;
}

/* Walks the write log as raw Link frames.  *off is left at the first byte that
 * is not part of one, so the caller can insist on full coverage. */
static size_t link_frames(const tiu_buf *log, size_t *off) {
    size_t n = 0;

    *off = 0;
    while (*off < log->len) {
        tiu_link_hdr h;
        size_t dlen = 0, size;

        if (tiu_link_decode(log->data + *off, log->len - *off, &h, NULL, &dlen) != TIU_OK)
            break;
        size = tiu_link_frame_size(dlen);
        if (size == 0 || *off + size > log->len) break;
        *off += size;
        n++;
    }
    return n;
}

/* ------------------------------------------------------------------ */
/* 1. The CX II path: the session drives the tunnel and opens on it.    */

static void test_cx2_session(void) {
    calculator c;
    tiu_session *s = NULL;
    const tiu_buf *log;
    wire_msg v[MSG_MAX];
    size_t n, i, streamed = 0, expect_seq = 3;

    use_mock();
    tiu_mock_set_pid(PID_CX2);
    c = build_script(true, true);

    /* The assertion this file exists for: with the mock reporting 0xE022 the
     * session has to bring the tunnel up and then finish the classic handshake
     * inside it.  A failure here names the step from the session's own error. */
    if (tiu_session_open(&s) != TIU_OK) {
        checks++;
        fails++;
        printf("FAIL: tiu_session_open on a 0x%04X mock: %s\n", (unsigned)PID_CX2,
               tiu_error_str());
        printf("  the calculator queued %u Stream acks; the host wrote %zu bytes:\n",
               c.acks, tiu_mock_sent()->len);
        dump(tiu_mock_sent()->data, tiu_mock_sent()->len);
        tiu_mock_reset();
        return;
    }
    CHECK(s != NULL);
    CHECK(tiu_session_ping(s) == TIU_OK);
    tiu_session_close(s);
    log = tiu_mock_sent();

    /* Eight host messages needed an ack, and the calculator queued one each. */
    CHECK(c.acks == 8);

    /* Every byte on the wire is a NavNet message, and nothing is left over:
       two address answers, the time answer, then one Stream message for each
       of the eight Link frames the host sent. */
    n = tunnel_msgs(log, v, MSG_MAX);
    CHECK(n == 11);
    if (n != 11) return;

    /* The tunnel really was brought up: two address answers of 0x80, then the
     * 29-byte time reply. */
    CHECK(v[0].h.service == TIU_NN_SVC_ADDR);
    CHECK(v[0].h.length == TIU_NN_HDR + 1);
    CHECK(v[0].plen == 1 && v[0].pl[0] == 0x80);
    CHECK(v[1].h.service == TIU_NN_SVC_ADDR);
    CHECK(v[1].plen == 1 && v[1].pl[0] == 0x80);
    CHECK(v[2].h.service == TIU_NN_SVC_TIME);
    CHECK(v[2].h.length == 29);
    CHECK(v[2].plen == 17 && v[2].pl[0] == 0x80);

    /* And every message after it carries one whole Link frame, acking the
     * number the host allocated in the order it allocated them. */
    for (i = 0; i < n; i++) {
        CHECK(v[i].h.src == TIU_NN_ADDR_HOST);
        CHECK(v[i].h.dest == TIU_NN_ADDR_CALC);
        if (v[i].h.service != TIU_NN_SVC_STREAM) {
            CHECK(v[i].h.req_ack == 0);
            continue;
        }
        streamed++;
        CHECK(v[i].h.req_ack == 0x01);   /* the calculator has to confirm the frame */
        CHECK(v[i].h.seqno == expect_seq);
        expect_seq++;
        CHECK(v[i].plen >= (size_t)TIU_LINK_HDR);
        CHECK(tiu_link_validate(v[i].pl, v[i].plen) == TIU_OK);
        if (tiu_buf_append(&g_tunnel_frames, v[i].pl, v[i].plen) != TIU_OK) {
            checks++;
            fails++;
            printf("FAIL: cannot keep the tunnelled frames: %s\n", tiu_error_str());
        }
    }
    CHECK(streamed == 8);

    tiu_mock_reset();
}

/* ------------------------------------------------------------------ */
/* 2. The classic path still opens on the same bytes, unframed.         */

static void test_classic_session(void) {
    calculator c;
    tiu_session *s = NULL;
    const tiu_buf *log;
    size_t off = 0, frames;

    /* No tiu_mock_set_pid here on purpose: tiu_mock_reset has to put the
     * identity back to 0xE012, or tests would inherit each other's model. */
    use_mock();
    c = build_script(false, true);

    if (tiu_session_open(&s) != TIU_OK) {
        checks++;
        fails++;
        printf("FAIL: tiu_session_open on a 0x%04X mock: %s\n", (unsigned)PID_CLASSIC,
               tiu_error_str());
        tiu_mock_reset();
        return;
    }
    CHECK(c.acks == 0);            /* a classic wire has no acks to send */
    CHECK(tiu_session_ping(s) == TIU_OK);
    tiu_session_close(s);
    log = tiu_mock_sent();

    /* The log is raw Link framing end to end: eight frames, nothing between
     * them and no NavNet header in front. */
    frames = link_frames(log, &off);
    CHECK(frames == 8);
    CHECK(off == log->len);

    /* And the same bytes the tunnel carried, in the same order: the branch
     * changes the byte layer only, never the frames. */
    CHECK(g_tunnel_frames.len > 0);
    CHECK_BYTES(log->data, log->len, g_tunnel_frames.data, g_tunnel_frames.len);

    tiu_mock_reset();
}

/* ------------------------------------------------------------------ */
/* 3. The tunnel is not optional: raw frames are not a CX II link.      */

/* A CX II speaks NavNet SE before it speaks Link, so the classic bytes alone
 * must not get a session opened.  Without this, the branch could be "try
 * NavNet, fall back to raw" and no test would notice. */
static void test_unframed_link_is_rejected(void) {
    tiu_session *s = NULL;

    use_mock();
    tiu_mock_set_pid(PID_CX2);
    (void)build_script(false, true);   /* the frames, with no tunnel around them */

    CHECK(tiu_session_open(&s) != TIU_OK);
    CHECK(s == NULL);
    CHECK(strstr(tiu_error_str(), "cx2:") != NULL);
    CHECK(tiu_mock_sent()->len == 0);   /* nothing was worth answering */

    tiu_mock_reset();
}

/* ------------------------------------------------------------------ */
/* 4. A wire that breaks after the tunnel is live is not a quiet one.   */

/* The tunnel must hand the transport's own code up, not report an idle read:
 * a session that cannot tell a dead cable from silence polls it for ever. */
static void test_broken_wire_is_not_idle(void) {
    calculator c;
    tiu_session *s = NULL;

    use_mock();
    tiu_mock_set_pid(PID_CX2);
    /* The bring-up only: nothing is queued to answer what follows the open. */
    c = build_script(true, false);

    if (tiu_session_open(&s) != TIU_OK) {
        checks++;
        fails++;
        printf("FAIL: tiu_session_open on a 0x%04X mock: %s\n", (unsigned)PID_CX2,
               tiu_error_str());
        tiu_mock_reset();
        return;
    }

    /* The ping's own Stream message is still acked, so the injected failure
       lands on the read that would otherwise have reported an idle wire. */
    calc_ack_next(&c);
    tiu_mock_fail_next_read(TIU_E_IO);
    CHECK(tiu_session_ping(s) == TIU_E_IO);
    CHECK(strcmp(tiu_error_str(), MOCK_FAIL_TEXT) == 0);

    tiu_session_close(s);   /* its disconnect has no ack either; close swallows that */
    CHECK(tiu_mock_closes() == 1);
    tiu_mock_reset();
}

/* ------------------------------------------------------------------ */
/* 5. Tunnel up, Link handshake failed: the path that has to let go of  */
/*    the tunnel and the transport together.                            */

/* Nothing but the NavNet bring-up is queued, so the classic handshake cannot
 * get past its first write.  That is the only open that fails with a live
 * tunnel under it, so it is where sk_free has to release both. */
static void test_failed_handshake_releases_everything(void) {
    tiu_session *s = NULL;
    const tiu_buf *log;
    wire_msg v[MSG_MAX];
    size_t n;

    use_mock();
    tiu_mock_set_pid(PID_CX2);
    (void)build_tunnel_up();
    CHECK(tiu_mock_closes() == 0);   /* the count starts from the reset, not older */

    CHECK(tiu_session_open(&s) != TIU_OK);
    CHECK(s == NULL);

    /* Both releases happened, once each.  A silent leak of the session and the
       tunnel structs is invisible from here; a double close is not. */
    CHECK(tiu_mock_closes() == 1);

    /* The tunnel really was live when the handshake gave up: three handshake
       replies, then the Link address assignment as a Stream message that no
       calculator ever acked. */
    log = tiu_mock_sent();
    n = tunnel_msgs(log, v, MSG_MAX);
    CHECK(n == 4);
    if (n == 4) {
        CHECK(v[0].h.service == TIU_NN_SVC_ADDR);
        CHECK(v[1].h.service == TIU_NN_SVC_ADDR);
        CHECK(v[2].h.service == TIU_NN_SVC_TIME);
        CHECK(v[3].h.service == TIU_NN_SVC_STREAM);
        CHECK(v[3].h.seqno == 3);                  /* after those three replies */
        CHECK(v[3].plen == (size_t)TIU_LINK_HDR + 4);
        CHECK(tiu_link_validate(v[3].pl, v[3].plen) == TIU_OK);
        CHECK(tiu_rd16be(v[3].pl + 8) == SID_ADDR); /* dst_sid of the assignment */
    }

    tiu_mock_reset();
}

/* ------------------------------------------------------------------ */
int main(void) {
    tiu_buf_init(&g_tunnel_frames);
    test_cx2_session();
    test_classic_session();
    test_unframed_link_is_rejected();
    test_broken_wire_is_not_idle();
    test_failed_handshake_releases_everything();
    tiu_buf_free(&g_tunnel_frames);

    printf("%s: %d checks, %d failures\n", fails ? "FAILED" : "ok", checks, fails);
    return fails ? 1 : 0;
}
