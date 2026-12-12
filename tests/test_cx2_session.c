/* The CX II bring-up end to end: one real tiu_session on a mock that reports
 * 0xE022, with a scripted calculator on the other end of the wire.
 *
 * What it models is a conversation traced on a real CX II CAS (0451:e022):
 *
 * Tunnel (NavNet SE).  The calculator asks for an address with a broadcast
 * service 0x01 message, asks about an unknown service (0x08, wanting an ack),
 * then asks for the time (0x02).  The host answers 0x80 twice, 81 03, and the
 * 29-byte time reply, and the tunnel is up; from then on every Stream message
 * the host sends is acked with service 0x04 | 0x80 and the same sequence
 * number.
 *
 * Link, inside the tunnel.  The CX II was already discovered in the tunnel, so
 * it never sends a Link address request and never logs in: the host assigns the
 * address it already has and proves the link with the echo probe, which the
 * device answers with the same payload.  The device sends no control frames of
 * its own, and the host acks every payload frame it receives: without those
 * acks a screenshot transfer stalls after one chunk.  NACKs stay suppressed,
 * because sending one provokes the calculator into refusing the answer and the
 * two sides then exchange NACKs until the traffic guard trips.
 *
 * The classic wire (0xE012) is untouched by all of that and still runs the whole
 * sequence: address request, assignment, refused login, dropped login service,
 * echo round trip, every frame acked at the Link layer.
 *
 * Wire facts this file relies on (dev/session.c, dev/cx2.c, dev/navnet.h):
 *   - the host allocates one NavNet sequence number per message it originates,
 *     starting at 0: two address answers, the unknown-service answer, the time
 *     answer, then one per Stream message.  An ack takes no number of its own;
 *     it echoes the one it answers, so numbers repeat in the log.
 *   - a host Stream message wants an ack (req_ack bit 0); the calculator's own
 *     messages want none, except the unknown-service question.
 *   - a Stream payload is one whole Link frame, framed exactly as it would be on
 *     a classic wire.
 *   - a Link ack echoes the sequence number of the frame it answers, points at
 *     that frame's source service id, carries the acknowledged destination
 *     service id as a two-byte payload and sets the 0x0A ack byte.  It rides in
 *     a Stream message of its own, so it spends a NavNet number but no Link one.
 *   - a Link control frame's payload is the destination SID of the packet it
 *     answers, big-endian.
 *
 * Two things beyond the happy path are checked too.  A wire that goes away once
 * the tunnel is live has to reach the session as the transport's own error and
 * not as an idle poll.  And an open that fails with the tunnel already up is the
 * only path through sk_free that has to release the tunnel and the transport
 * together, so the mock counts its closes and the test insists on exactly one.
 *
 * The last three cases run the whole OS transfer ("ti dev sendos") over the same
 * mock: 1439 image bytes per 0x05 packet, a verdict that overtakes the Stream ack
 * of the packet that earned it, a Stream ack that never arrives and the two
 * retransmits it earns, a refusal in mid-flight, and 06 64 -> 06 65 as the only
 * completion.
 *
 * Nothing here is a stand-in for a module: session.c, cx2.c, navnet.c, link.c,
 * cmd_sendos.c and mock.c are the real ones.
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
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define HOST_ADDR 0x6400
#define DEV_ADDR  0x6401
#define SID_ECHO  0x4002
#define SID_ADDR  0x4003
#define SID_LOGIN 0x4050
#define SID_DROP  0x40DE
#define SID_DEV   0x8013      /* the calculator's own SID for its LOGIN call */
#define SID_ACK   0x00FF      /* ACK of a packet whose sequence is not 0 */
#define SID_NACK  0x00D3      /* refuse: the destination service is not there */

/* The service id the session hands itself for the echo service. */
#define HOST_SID_1 0x8001

#define PID_CLASSIC 0xE012
#define PID_CX2     0xE022

/* The two probes the session sends; the echo service answers in kind. */
static const uint8_t ECHO_PROBE[] = { 0x00, 'r', 'e', 'a', 'd', 'y', 0x00 };
static const uint8_t PING_PROBE[] = { 0x00, 'p', 'i', 'n', 'g', 0x00 };
static const uint8_t LOGIN_CALL[] = { 0x02, 0x00, 0x00, 0x00, 0x00, 0x00 };
static const uint8_t LOGIN_DROP[] = { 0x80, 0x00 };

/* Host messages the longest conversation needs: the tunnel bring-up, then one
 * per host message, plus the frames the calculator pushes.  The OS transfer is
 * the long one, so this is sized for it. */
#define MSG_MAX 48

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

/* ------------------------------------------------------------------ */
/* What the host is supposed to put on the wire, frame by frame.        */

/* The assignment payload: the device address 0x6401, then 0xFF 0x00. */
static const uint8_t ASSIGN_PAYLOAD[] = { 0x64, 0x01, 0xFF, 0x00 };

/* A Link control frame's payload: the destination SID of the packet it answers,
   big-endian.  Here the login service the classic calculator called. */
static const uint8_t LOGIN_SID[] = { 0x40, 0x50 };

/* The echo service's host SID, big-endian: the payload of a control frame that
   acknowledges it, and of the service disconnect that retires it. */
static const uint8_t ECHO_HOST_SID[] = { 0x80, 0x01 };

typedef struct {
    uint16_t src_sid, dst_sid;
    uint8_t  ack, seq;
    const uint8_t *data;
    size_t   len;
} frame_expect;

typedef struct {
    tiu_link_hdr   hd;
    const uint8_t *data;
    size_t         len;
} wire_frame;

/* One Link frame from the host, held against what the calculator expects to
   receive.  Only the fields the wire fixes are compared; the magic and both
   checksums were already validated by the decoder. */
static void check_frame(const wire_frame *got, const frame_expect *want, int line) {
    check_impl(got->hd.src_addr == HOST_ADDR, "frame src_addr is the host", line);
    check_impl(got->hd.dst_addr == DEV_ADDR, "frame dst_addr is the device", line);
    check_impl(got->hd.src_sid == want->src_sid, "frame src_sid", line);
    check_impl(got->hd.dst_sid == want->dst_sid, "frame dst_sid", line);
    check_impl(got->hd.ack == want->ack, "frame ack byte", line);
    check_impl(got->hd.seq == want->seq, "frame seq", line);
    check_bytes(got->data, got->len, want->data, want->len, "frame payload", line);
}

#define CHECK_FRAME(got, want) check_frame((got), (want), __LINE__)

/* The classic conversation: assignment, the refused login, the login service
 * dropped, an echo round trip and a ping, each acknowledged at the Link layer,
 * then the disconnect.  The host sends sequence 1 until the first payload its
 * peer acknowledges, then one per payload.  A control frame carries the
 * sequence number of the frame it answers, and the calculator sends every data
 * frame with 1, so both acknowledgements echo 1. */
static const frame_expect CLASSIC_WIRE[] = {
    { SID_ADDR,   SID_ADDR, 0x00, 1, ASSIGN_PAYLOAD, sizeof ASSIGN_PAYLOAD },
    { SID_NACK,   SID_DEV,  0x0A, 1, LOGIN_SID,      sizeof LOGIN_SID },
    { SID_ACK,    SID_DROP, 0x0A, 1, LOGIN_SID,      sizeof LOGIN_SID },
    { HOST_SID_1, SID_ECHO, 0x00, 1, ECHO_PROBE,     sizeof ECHO_PROBE },
    { SID_ACK,    SID_ECHO, 0x0A, 1, ECHO_HOST_SID,  sizeof ECHO_HOST_SID },
    { HOST_SID_1, SID_ECHO, 0x00, 2, PING_PROBE,     sizeof PING_PROBE },
    { SID_ACK,    SID_ECHO, 0x0A, 1, ECHO_HOST_SID,  sizeof ECHO_HOST_SID },
    { SID_DROP,   SID_ECHO, 0x00, 3, ECHO_HOST_SID,  sizeof ECHO_HOST_SID },
};

/* The CX II conversation: the two Link frames the host sends, each followed by
 * its acknowledgement of the answer that frame earned, then the disconnect.  No
 * address request is answered here and no login is refused; the 0x0A ack byte
 * appears on the two acknowledgements and nowhere else, and both of those echo
 * the device's own frame sequence number, which is 1. */
static const frame_expect CX2_WIRE[] = {
    { SID_ADDR,   SID_ADDR, 0x00, 1, ASSIGN_PAYLOAD, sizeof ASSIGN_PAYLOAD },
    { HOST_SID_1, SID_ECHO, 0x00, 1, ECHO_PROBE,     sizeof ECHO_PROBE },
    { SID_ACK,    SID_ECHO, 0x0A, 1, ECHO_HOST_SID,  sizeof ECHO_HOST_SID },
    { HOST_SID_1, SID_ECHO, 0x00, 2, PING_PROBE,     sizeof PING_PROBE },
    { SID_ACK,    SID_ECHO, 0x0A, 1, ECHO_HOST_SID,  sizeof ECHO_HOST_SID },
    { SID_DROP,   SID_ECHO, 0x00, 3, ECHO_HOST_SID,  sizeof ECHO_HOST_SID },
};

#define CLASSIC_FRAMES (sizeof CLASSIC_WIRE / sizeof CLASSIC_WIRE[0])
#define CX2_FRAMES     (sizeof CX2_WIRE / sizeof CX2_WIRE[0])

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
static void calc_navnet_at(calculator *c, uint8_t service, uint8_t src, uint8_t dest,
                           uint8_t req_ack, uint16_t seqno,
                           const void *payload, size_t n) {
    uint8_t msg[TIU_NN_HDR + TIU_NN_MAX_PAYLOAD];
    tiu_nn_hdr h;
    size_t len;

    memset(&h, 0, sizeof h);
    h.service = service;
    h.src = src;
    h.dest = dest;
    h.req_ack = req_ack;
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

/* A message the calculator addresses to the host, wanting no ack. */
static void calc_navnet(calculator *c, uint8_t service, uint16_t seqno,
                        const void *payload, size_t n) {
    calc_navnet_at(c, service, TIU_NN_ADDR_CALC, TIU_NN_ADDR_HOST, 0, seqno, payload, n);
}

/* A discovery question, which the calculator broadcasts: source and destination
   are both 0xFF, so the ack the host sends copies those addresses swapped. */
static void calc_discovery(calculator *c, uint8_t service, uint8_t req_ack,
                           uint16_t seqno, const void *payload, size_t n) {
    calc_navnet_at(c, service, TIU_NN_ADDR_ALL, TIU_NN_ADDR_ALL, req_ack, seqno,
                   payload, n);
}

/* Queues one Link frame from the calculator: raw on a classic wire, inside a
 * Stream message when the wire is the CX II tunnel.  On the tunnel the
 * calculator never asks for an ack: it sends data frames, and the host's own
 * Stream messages are the ones that get confirmed. */
static void calc_frame(calculator *c, uint16_t src_addr, uint16_t dst_addr,
                       uint16_t src_sid, uint16_t dst_sid, uint8_t ack, uint8_t seq,
                       const void *data, size_t n) {
    uint8_t frame[TIU_LINK_HDR + 4 + TIU_LINK_MAX_BIG];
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
 * replies its own questions earn and steps once per host frame.
 * shortcut: the number is predicted from that rule, not read back off the
 * wire, so a host that answered one frame with two messages would fail here
 * instead of being followed; upgrade if the mock ever grows an interactive
 * read rather than a queue. */
static void calc_ack_next(calculator *c) {
    calc_navnet_at(c, TIU_NN_SVC_STREAM | TIU_NN_ACK, TIU_NN_ADDR_CALC, TIU_NN_ADDR_HOST,
                   0, c->host_seq++, NULL, 0);
    c->acks++;
}

/* The tunnel only: the three questions a CX II asks before anything is Link
 * framed, in the order a CX II CAS was traced asking them.  The four host
 * replies they earn are the numbers the first Stream ack has to echo, so the
 * counter is advanced here and nowhere else; the ack of the unknown-service
 * question takes no number of its own. */
static void calc_tunnel_up(calculator *c) {
    static const uint8_t zero = 0x00;
    static const uint8_t one = 0x01;

    calc_discovery(c, TIU_NN_SVC_ADDR, 0, c->seq++, &zero, 1);
    c->host_seq += 2;   /* the address answer goes out twice, on purpose */

    /* A question the host answers with 81 03, and which wants an ack first. */
    calc_discovery(c, TIU_NN_SVC_UNKNOWN, 1, c->seq++, &one, 1);
    c->host_seq += 1;   /* the answer, after the ack that echoed this number */

    calc_discovery(c, TIU_NN_SVC_TIME, 0, c->seq++, &zero, 1);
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

/* A CX II's whole conversation.  The tunnel first, then the two Link frames the
 * host is answered for: the assignment, which is not preceded by any address
 * request, and the echo round trip.  No Link control frames either way.
 * `ping_and_close` queues the answers to what a caller does after a successful
 * open, so a test that wants the wire to go quiet there can leave them out. */
static calculator build_cx2(bool ping_and_close) {
    calculator c = build_tunnel_up();

    calc_ack_next(&c);                              /* the host assigns 0x6401 */
    calc_ack_next(&c);                              /* the host sends the echo probe */
    calc_frame(&c, DEV_ADDR, HOST_ADDR, SID_ECHO, HOST_SID_1, 0, 1,
               ECHO_PROBE, sizeof ECHO_PROBE);
    calc_ack_next(&c);                              /* the host acks the echo reply */

    if (!ping_and_close) return c;

    calc_ack_next(&c);                              /* the ping probe */
    calc_frame(&c, DEV_ADDR, HOST_ADDR, SID_ECHO, HOST_SID_1, 0, 1,
               PING_PROBE, sizeof PING_PROBE);
    calc_ack_next(&c);                              /* the host acks the ping reply */
    calc_ack_next(&c);                              /* and the closing disconnect */
    return c;
}

/* A classic calculator's whole conversation, raw on the wire: it asks for an
 * address, logs in, drops the login service again, and answers the echo at the
 * Link layer the way an OS before the CX II does. */
static calculator build_classic(void) {
    uint8_t echo_sid[2];
    calculator c;

    memset(&c, 0, sizeof c);
    c.tunnel = false;
    tiu_wr16be(echo_sid, SID_ECHO);

    calc_frame(&c, 0, 0, SID_ADDR, SID_ADDR, 0, 1, NULL, 0);
    calc_frame(&c, DEV_ADDR, HOST_ADDR, SID_DEV, SID_LOGIN, 0, 1,
               LOGIN_CALL, sizeof LOGIN_CALL);
    calc_frame(&c, DEV_ADDR, HOST_ADDR, SID_DROP, SID_LOGIN, 0, 1,
               LOGIN_DROP, sizeof LOGIN_DROP);
    calc_frame(&c, DEV_ADDR, HOST_ADDR, SID_ACK, HOST_SID_1, 0x0A, 1,
               echo_sid, sizeof echo_sid);          /* link ack of the echo probe */
    calc_frame(&c, DEV_ADDR, HOST_ADDR, SID_ECHO, HOST_SID_1, 0, 1,
               ECHO_PROBE, sizeof ECHO_PROBE);

    calc_frame(&c, DEV_ADDR, HOST_ADDR, SID_ACK, HOST_SID_1, 0x0A, 2,
               echo_sid, sizeof echo_sid);          /* link ack of the ping probe */
    calc_frame(&c, DEV_ADDR, HOST_ADDR, SID_ECHO, HOST_SID_1, 0, 1,
               PING_PROBE, sizeof PING_PROBE);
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

/* Decodes one Link frame at the front of a buffer. */
static int frame_of(const uint8_t *p, size_t n, wire_frame *f) {
    size_t dlen = 0;

    memset(f, 0, sizeof *f);
    if (tiu_link_decode(p, n, &f->hd, &f->data, &dlen) != TIU_OK) return 0;
    f->len = dlen;
    return 1;
}

/* Walks the write log as raw Link frames.  Returns 0 at the end of the log and
 * at the first byte that does not start a frame, so the caller can insist on
 * full coverage. */
static int link_next(const tiu_buf *log, size_t *off, wire_frame *f) {
    size_t size;

    if (*off >= log->len) return 0;
    if (!frame_of(log->data + *off, log->len - *off, f)) return 0;
    size = tiu_link_frame_size(f->len);
    if (size == 0 || *off + size > log->len) return 0;
    *off += size;
    return 1;
}

/* ------------------------------------------------------------------ */
/* 1. The CX II path: the session drives the tunnel and opens on it.    */

static void test_cx2_session(void) {
    calculator c;
    tiu_session *s = NULL;
    const tiu_buf *log;
    wire_msg v[MSG_MAX];
    size_t n, i, streamed = 0, acked = 0, expect_seq = 4;

    use_mock();
    tiu_mock_set_pid(PID_CX2);
    c = build_cx2(true);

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

    /* One Stream ack per Stream message the host sent: six, no more. */
    CHECK(c.acks == 6);

    /* Every byte on the wire is a NavNet message, and nothing is left over. */
    n = tunnel_msgs(log, v, MSG_MAX);
    /* Two address answers, the ack and the answer to the unknown-service
       question, the time answer, then one Stream message for each of the six
       Link frames the host sends: the assignment, the echo probe, the ack of
       the echo reply, the ping probe, the ack of the ping reply, the
       disconnect. */
    CHECK(n == 11);
    if (n != 11) return;

    /* The tunnel really was brought up: the address answer goes out twice, on
     * numbers 0 and 1, with 0x80 in both. */
    CHECK(v[0].h.service == TIU_NN_SVC_ADDR);
    CHECK(v[0].h.length == TIU_NN_HDR + 1);
    CHECK(v[0].h.seqno == 0);
    CHECK(v[0].plen == 1 && v[0].pl[0] == 0x80);
    CHECK(v[1].h.service == TIU_NN_SVC_ADDR);
    CHECK(v[1].h.seqno == 1);
    CHECK(v[1].plen == 1 && v[1].pl[0] == 0x80);

    /* The unknown-service question wanted an ack, which echoes its number and
     * takes none of its own; the answer is therefore number 2. */
    CHECK(v[2].h.service == (uint8_t)(TIU_NN_SVC_UNKNOWN | TIU_NN_ACK));
    CHECK(v[2].h.seqno == 1);
    CHECK(v[2].plen == 0);
    CHECK(v[3].h.service == TIU_NN_SVC_UNKNOWN);
    CHECK(v[3].h.seqno == 2);
    CHECK(v[3].plen == 2 && v[3].pl[0] == 0x81 && v[3].pl[1] == 0x03);

    /* And the 29-byte time reply, which is the last step of the calculator's
     * own bring-up. */
    CHECK(v[4].h.service == TIU_NN_SVC_TIME);
    CHECK(v[4].h.length == 29);
    CHECK(v[4].h.seqno == 3);
    CHECK(v[4].plen == 17 && v[4].pl[0] == 0x80);

    /* Replies come from 0xFE and go to the calculator; the one ack the host
     * sends copies the broadcast question's addresses, swapped. */
    for (i = 0; i < n; i++) {
        if (v[i].h.service == (uint8_t)(TIU_NN_SVC_UNKNOWN | TIU_NN_ACK)) {
            acked++;
            CHECK(v[i].h.src == TIU_NN_ADDR_ALL);
            CHECK(v[i].h.dest == TIU_NN_ADDR_ALL);
            CHECK(v[i].h.req_ack == 0);
            continue;
        }
        CHECK(v[i].h.src == TIU_NN_ADDR_HOST);
        CHECK(v[i].h.dest == TIU_NN_ADDR_CALC);
        if (v[i].h.service != TIU_NN_SVC_STREAM) {
            CHECK(v[i].h.req_ack == 0);
            continue;
        }
        /* Every Stream message carries one whole Link frame and asks the
         * calculator to confirm it, on numbers 4 to 9 in order. */
        streamed++;
        CHECK(v[i].h.req_ack == 0x01);
        CHECK(v[i].h.seqno == expect_seq);
        expect_seq++;
        if (streamed <= CX2_FRAMES) {
            wire_frame f;
            CHECK(frame_of(v[i].pl, v[i].plen, &f));
            CHECK_FRAME(&f, &CX2_WIRE[streamed - 1]);
        }
    }
    CHECK(acked == 1);
    CHECK(streamed == CX2_FRAMES);

    tiu_mock_reset();
}

/* ------------------------------------------------------------------ */
/* 2. The classic path still opens, on raw frames and control frames.    */

static void test_classic_session(void) {
    calculator c;
    tiu_session *s = NULL;
    const tiu_buf *log;
    size_t off = 0, i;
    wire_frame f;

    /* No tiu_mock_set_pid here on purpose: tiu_mock_reset has to put the
     * identity back to 0xE012, or tests would inherit each other's model. */
    use_mock();
    c = build_classic();

    if (tiu_session_open(&s) != TIU_OK) {
        checks++;
        fails++;
        printf("FAIL: tiu_session_open on a 0x%04X mock: %s\n", (unsigned)PID_CLASSIC,
               tiu_error_str());
        tiu_mock_reset();
        return;
    }
    CHECK(c.acks == 0);            /* a classic wire has no tunnel acks to send */
    CHECK(tiu_session_ping(s) == TIU_OK);
    tiu_session_close(s);
    log = tiu_mock_sent();

    /* Raw Link framing end to end, frame for frame what a classic calculator
     * expects: assignment, refused login, login service dropped, the echo round
     * trip with its acknowledgements, then the disconnect. */
    for (i = 0; i < CLASSIC_FRAMES; i++) {
        CHECK(link_next(log, &off, &f));
        CHECK_FRAME(&f, &CLASSIC_WIRE[i]);
    }
    CHECK(!link_next(log, &off, &f));     /* nothing was sent after the disconnect */
    CHECK(off == log->len);              /* and no byte of the log was skipped */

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
    (void)build_classic();         /* the frames, with no tunnel around them */

    CHECK(tiu_session_open(&s) != TIU_OK);
    CHECK(s == NULL);
    /* The refusal is the tunnel's, not a transport that never opened: the
       session opened the transport, released it again, and never got as far as
       writing a Link frame for the calculator to ignore. */
    CHECK(tiu_mock_closes() == 1);
    CHECK(tiu_mock_sent()->len == 0);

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
    c = build_cx2(false);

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
    wire_frame f;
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

    /* The tunnel really was live when the handshake gave up: the five handshake
       replies, then the assignment as a Stream message nobody ever acked - three
       times, because an unacked Stream frame is retransmitted twice on the same
       sequence number before the write gives up. */
    log = tiu_mock_sent();
    n = tunnel_msgs(log, v, MSG_MAX);
    CHECK(n == 8);
    if (n == 8) {
        CHECK(v[0].h.service == TIU_NN_SVC_ADDR);
        CHECK(v[1].h.service == TIU_NN_SVC_ADDR);
        CHECK(v[2].h.service == (uint8_t)(TIU_NN_SVC_UNKNOWN | TIU_NN_ACK));
        CHECK(v[3].h.service == TIU_NN_SVC_UNKNOWN);
        CHECK(v[4].h.service == TIU_NN_SVC_TIME);
        CHECK(v[5].h.service == TIU_NN_SVC_STREAM);
        CHECK(v[5].h.seqno == 4);                  /* after those four replies */
        CHECK(frame_of(v[5].pl, v[5].plen, &f));
        CHECK_FRAME(&f, &CX2_WIRE[0]);             /* the assignment, and nothing else */
        CHECK(v[6].h.service == TIU_NN_SVC_STREAM && v[6].h.seqno == 4);
        CHECK(v[7].h.service == TIU_NN_SVC_STREAM && v[7].h.seqno == 4);
        CHECK(v[6].plen == v[5].plen && v[7].plen == v[5].plen);
        CHECK(v[6].plen == v[5].plen && memcmp(v[6].pl, v[5].pl, v[5].plen) == 0);
        CHECK(v[7].plen == v[5].plen && memcmp(v[7].pl, v[5].pl, v[5].plen) == 0);
    }

    tiu_mock_reset();
}

/* ------------------------------------------------------------------ */
/* 6. "ti dev sendos" on a CX II: 1439-byte data packets, verdicts     */
/*    that overtake the Stream ack, a lost ack with its retransmit, a  */
/*    refusal in mid-flight and the 06 64 -> 06 65 completion.         */

/* The service ids and host ids the session hands out on the way: two link
 * frames reach the calculator, so 0x8001 is the echo service, 0x8002 the device
 * info service the preflight reads, and 0x8003 the OS service. */
#define SID_INFO 0x4020
#define SID_OS   0x4080
#define HOST_SID_2 0x8002
#define HOST_SID_3 0x8003

/* The largest image chunk a CX II packet carries: its 1440-byte Link payload
 * less the 0x05 opcode byte. */
#define OS_CHUNK_CX2 1439u

int tiu_cmd_dev_sendos(int argc, char **argv);

/* device-info command 03 on a CX II CAS: the document extension, then the OS
 * one, which is what decides the packet size. */
static const uint8_t EXT_TCO2[] = { 0x03, '.', 't', 'n', 's', 0x00,
                                    '.', 't', 'c', 'o', '2', 0x00 };
static const uint8_t BEGIN_OK[1] = { 0x04 };
static const uint8_t VERDICT_OK[2] = { 0xFF, 0x00 };
static const uint8_t REFUSED[2] = { 0xFF, 0x04 };
static const uint8_t PCT_100[2] = { 0x06, 0x64 };
static const uint8_t PCT_101[2] = { 0x06, 0x65 };

/* The 110-byte descriptor record, laid out the way session.c reads it. */
static void info_record(uint8_t *rec, uint8_t run_level, uint8_t battery, uint8_t hw_type) {
    memset(rec, 0, 110);
    rec[0] = 0x01;              /* the echoed command byte */
    rec[1 + 32] = battery;      /* percentage, 0x7F for "fine" */
    rec[1 + 34] = 0;            /* not charging */
    rec[1 + 53] = run_level;    /* 2: the OS, not boot code */
    rec[1 + 64] = hw_type;
}

/* One payload frame from the calculator, plus the Link acknowledgement the host
 * owes it: the host answers every frame it reads, and that answer is a Stream
 * message of its own, so its Stream ack has to be queued behind it too. */
static void script_reply(calculator *c, uint16_t dev_sid, uint16_t host_sid,
                         const void *reply, size_t n) {
    calc_frame(c, DEV_ADDR, HOST_ADDR, dev_sid, host_sid, 0, 1, reply, n);
    calc_ack_next(c);
}

/* The descriptor round trips the preflight reads before anything is sent: the
 * info record, the name, and the extension answer that names the bundle family.
 * The echo service is retired in front of them. */
static void script_preflight(calculator *c, const void *ext, size_t extn) {
    static const uint8_t name[] = { 0x02, 'T', 'I', '-', 'N', 's', 'p', 'i', 'r', 'e', 0x00 };
    uint8_t rec[110];

    info_record(rec, 2, 0x7F, 0x0E);
    calc_ack_next(c);                                   /* the echo service retired */
    calc_ack_next(c);                                   /* device info, command 0x01 */
    script_reply(c, SID_INFO, HOST_SID_2, rec, sizeof rec);
    calc_ack_next(c);                                   /* the name, command 0x02 */
    script_reply(c, SID_INFO, HOST_SID_2, name, sizeof name);
    calc_ack_next(c);                                   /* the extensions, command 0x03 */
    script_reply(c, SID_INFO, HOST_SID_2, ext, extn);
}

/* The begin packet and the 04 it earns, with the service switch in front. */
static void script_begin(calculator *c) {
    calc_ack_next(c);                                   /* the info service retired */
    calc_ack_next(c);                                   /* the begin packet */
    script_reply(c, SID_OS, HOST_SID_3, BEGIN_OK, sizeof BEGIN_OK);
}

/* One data packet and, when there is one, the verdict the calculator has for it.
 * A CX II can have that verdict queued in front of the Stream ack of the very
 * packet that earned it, which is what reply_first models. */
static void script_chunk(calculator *c, bool reply_first, const void *reply, size_t rn) {
    if (reply && reply_first)
        calc_frame(c, DEV_ADDR, HOST_ADDR, SID_OS, HOST_SID_3, 0, 1, reply, rn);
    calc_ack_next(c);                                   /* the data packet */
    if (reply && !reply_first)
        calc_frame(c, DEV_ADDR, HOST_ADDR, SID_OS, HOST_SID_3, 0, 1, reply, rn);
    if (reply) calc_ack_next(c);                        /* the host's ack of it */
}

/* A bundle on disk, so the command's own local checks run for real. */
static char g_dir[] = "/tmp/ti-cx2-sendos-XXXXXX";
static tiu_buf g_img;

static int make_image(size_t size_bytes) {
    size_t i;

    tiu_buf_free(&g_img);
    if (tiu_buf_reserve(&g_img, size_bytes) != TIU_OK) return 0;
    for (i = 0; i < size_bytes; i++) g_img.data[i] = (uint8_t)(i * 7 + 3);
    g_img.len = size_bytes;
    return 1;
}

static int write_bundle(const char *name, char *path, size_t cap) {
    FILE *f;
    int rc;

    snprintf(path, cap, "%s/%s", g_dir, name);
    f = fopen(path, "wb");
    if (!f) return 0;
    if (fwrite(g_img.data, 1, g_img.len, f) != g_img.len) {
        fclose(f);
        return 0;
    }
    rc = (fclose(f) == 0);
    return rc;
}

/* Runs one forced send with its stdout thrown away: the receipt has its own
 * tests, and here the wire is what matters. */
static int run_sendos(const char *path) {
    char *argv[3];
    uint8_t sink[256];
    int fds[2], saved, rc;
    ssize_t got;

    argv[0] = (char *)path;
    argv[1] = (char *)"-f";
    argv[2] = NULL;
    if (pipe(fds) != 0) {
        checks++;
        fails++;
        printf("FAIL: cannot capture stdout\n");
        return -1;
    }
    fflush(stdout);
    saved = dup(STDOUT_FILENO);
    if (saved < 0 || dup2(fds[1], STDOUT_FILENO) < 0) {
        close(fds[0]);
        close(fds[1]);
        return -1;
    }
    close(fds[1]);
    rc = tiu_cmd_dev_sendos(2, argv);
    fflush(stdout);
    dup2(saved, STDOUT_FILENO);
    close(saved);
    while ((got = read(fds[0], sink, sizeof sink)) > 0) { }
    close(fds[0]);
    return rc;
}

/* One data packet the host pointed at the OS service, with the Stream message
 * that carried it: dst_sid 0x4080, no ack byte, and the opcode first. */
typedef struct {
    size_t     msg;
    wire_frame f;
} os_packet;

static size_t os_packets(const wire_msg *v, size_t n, uint8_t opcode, os_packet *out,
                         size_t cap) {
    size_t i, seen = 0;

    for (i = 0; i < n; i++) {
        wire_frame f;

        if (v[i].h.service != TIU_NN_SVC_STREAM) continue;
        if (!frame_of(v[i].pl, v[i].plen, &f)) continue;
        if (f.hd.dst_sid != SID_OS || f.hd.ack != 0 || f.hd.src_sid == SID_DROP) continue;
        if (f.len < 1 || f.data[0] != opcode) continue;
        if (seen < cap) {
            out[seen].msg = i;
            out[seen].f = f;
        }
        seen++;
    }
    return seen;
}

/* The happy path: 1439 image bytes per packet (1440 in one Stream message), the
 * header verdict queued in front of the Stream ack that triggered it, then 06 64
 * -> 06 65 as the only completion. */
static void test_cx2_sendos_chunks(void) {
    static uint8_t want[1 + OS_CHUNK_CX2];
    calculator c;
    wire_msg v[MSG_MAX];
    os_packet pkt[4];
    char path[128];
    size_t n, packets;

    if (!make_image(2 * OS_CHUNK_CX2 + 10) || !write_bundle("bundle.tco2", path, sizeof path)) {
        checks++;
        fails++;
        printf("FAIL: cannot write the test bundle\n");
        return;
    }
    use_mock();
    tiu_mock_set_pid(PID_CX2);
    c = build_cx2(false);                    /* tunnel up, Link handshake inside it */
    script_preflight(&c, EXT_TCO2, sizeof EXT_TCO2);
    script_begin(&c);
    script_chunk(&c, true, VERDICT_OK, sizeof VERDICT_OK);   /* FF 00 before the ack */
    script_chunk(&c, false, NULL, 0);        /* the rest draws no reply at all */
    script_chunk(&c, false, NULL, 0);
    script_reply(&c, SID_OS, HOST_SID_3, PCT_100, sizeof PCT_100);
    script_reply(&c, SID_OS, HOST_SID_3, PCT_101, sizeof PCT_101);
    calc_ack_next(&c);                       /* and the OS service retired on close */

    {
        int rc = run_sendos(path);
        if (rc != TIU_OK) printf("  last error: %s\n", tiu_error_str());
        CHECK(rc == TIU_OK);
    }
    CHECK(tiu_mock_closes() == 1);

    n = tunnel_msgs(tiu_mock_sent(), v, MSG_MAX);
    packets = os_packets(v, n, 0x05, pkt, 4);
    /* Three packets: 1439 + 1439 + the 10 bytes left, never 253-byte ones. */
    CHECK(packets == 3);
    if (packets == 3) {
        /* Each full packet is a whole 1440-byte Link payload in a single Stream
         * message: big-data framing with the 4-byte length, 1472 bytes on the
         * wire. */
        want[0] = 0x05;
        memcpy(want + 1, g_img.data, OS_CHUNK_CX2);
        CHECK(pkt[0].f.len == 1 + OS_CHUNK_CX2);
        CHECK(pkt[0].f.hd.data_size == 0xFF);
        check_bytes(pkt[0].f.data, pkt[0].f.len, want, 1 + OS_CHUNK_CX2,
                    "the first data packet", __LINE__);
        CHECK(v[pkt[0].msg].h.length
              == TIU_NN_HDR + TIU_LINK_HDR + 4 + 1 + OS_CHUNK_CX2);

        memcpy(want + 1, g_img.data + OS_CHUNK_CX2, OS_CHUNK_CX2);
        CHECK(pkt[1].f.len == 1 + OS_CHUNK_CX2);
        CHECK(pkt[1].f.hd.data_size == 0xFF);
        check_bytes(pkt[1].f.data, pkt[1].f.len, want, 1 + OS_CHUNK_CX2,
                    "the second data packet", __LINE__);

        /* The tail is small framing again: 11 bytes is under the 255-byte
         * threshold, so no big-data escape fits here. */
        memcpy(want + 1, g_img.data + 2 * OS_CHUNK_CX2, 10);
        CHECK(pkt[2].f.len == 11);
        CHECK(pkt[2].f.hd.data_size == 11);
        check_bytes(pkt[2].f.data, pkt[2].f.len, want, 11, "the last data packet", __LINE__);
    }

    /* The begin packet announces the whole bundle, big-endian. */
    packets = os_packets(v, n, 0x03, pkt, 4);
    CHECK(packets == 1);
    if (packets == 1) {
        static const uint8_t want_begin[5] = { 0x03, 0x00, 0x00, 0x0B, 0x48 };
        CHECK_BYTES(pkt[0].f.data, pkt[0].f.len, want_begin, sizeof want_begin);
    }
    tiu_mock_reset();
}

/* A refusal in mid-flight.  FF 04 arrives in front of the Stream ack of the
 * second data packet, so it is the packet just written that is refused: nothing
 * follows it, and the command ends on a device error with the link closed. */
static void test_cx2_sendos_refusal(void) {
    calculator c;
    wire_msg v[MSG_MAX];
    os_packet pkt[4];
    char path[128];
    size_t n, packets;

    if (!make_image(2 * OS_CHUNK_CX2 + 10) || !write_bundle("bundle.tco2", path, sizeof path)) {
        checks++;
        fails++;
        printf("FAIL: cannot write the test bundle\n");
        return;
    }
    use_mock();
    tiu_mock_set_pid(PID_CX2);
    c = build_cx2(false);
    script_preflight(&c, EXT_TCO2, sizeof EXT_TCO2);
    script_begin(&c);
    script_chunk(&c, false, VERDICT_OK, sizeof VERDICT_OK);  /* the header is accepted */
    script_chunk(&c, true, REFUSED, sizeof REFUSED);         /* FF 04 before its ack */

    CHECK(run_sendos(path) == TIU_E_DEVICE);
    CHECK(tiu_mock_closes() == 1);

    n = tunnel_msgs(tiu_mock_sent(), v, MSG_MAX);
    packets = os_packets(v, n, 0x05, pkt, 4);
    /* Two packets went out and not three: nothing follows a refusal. */
    CHECK(packets == 2);
    tiu_mock_reset();
}

/* The other CX II habit: the Stream ack of a data packet is lost.  The write
 * repeats the identical frame on the identical sequence number, twice, and then
 * gives up instead of looping; no packet after it is ever written. */
static void test_cx2_sendos_lost_ack(void) {
    calculator c;
    wire_msg v[MSG_MAX];
    os_packet pkt[8];
    char path[128];
    size_t n, packets, i;

    if (!make_image(2 * OS_CHUNK_CX2 + 1122) || !write_bundle("bundle.tco2", path, sizeof path)) {
        checks++;
        fails++;
        printf("FAIL: cannot write the test bundle\n");
        return;
    }
    use_mock();
    tiu_mock_set_pid(PID_CX2);
    c = build_cx2(false);
    script_preflight(&c, EXT_TCO2, sizeof EXT_TCO2);
    script_begin(&c);
    /* Nothing for the first data packet: its Stream ack is the one that goes
     * missing. */

    CHECK(run_sendos(path) == TIU_E_DEVICE);
    CHECK(tiu_mock_closes() == 1);

    n = tunnel_msgs(tiu_mock_sent(), v, MSG_MAX);
    packets = os_packets(v, n, 0x05, pkt, 8);
    /* The same packet three times: the write and its two retries. */
    CHECK(packets == 3);
    if (packets == 3) {
        for (i = 1; i < packets; i++) {
            CHECK(v[pkt[i].msg].h.seqno == v[pkt[0].msg].h.seqno);
            CHECK(pkt[i].f.hd.seq == pkt[0].f.hd.seq);
            check_bytes(v[pkt[i].msg].pl, v[pkt[i].msg].plen,
                        v[pkt[0].msg].pl, v[pkt[0].msg].plen,
                        "the retransmit is the same Stream frame", __LINE__);
        }
    }
    /* Only one data packet was ever attempted, whatever the retries did. */
    CHECK(os_packets(v, n, 0x03, pkt, 8) == 1);
    tiu_mock_reset();
}

/* ------------------------------------------------------------------ */
int main(void) {
    bool have_dir = mkdtemp(g_dir) != NULL;

    test_cx2_session();
    test_classic_session();
    test_unframed_link_is_rejected();
    test_broken_wire_is_not_idle();
    test_failed_handshake_releases_everything();

    if (have_dir) {
        test_cx2_sendos_chunks();
        test_cx2_sendos_refusal();
        test_cx2_sendos_lost_ack();
        {
            char path[128];
            snprintf(path, sizeof path, "%s/bundle.tco2", g_dir);
            unlink(path);
        }
        rmdir(g_dir);
    } else {
        printf("test_cx2_session: no temp dir, the OS transfer cases were skipped\n");
    }

    printf("%s: %d checks, %d failures\n", fails ? "FAILED" : "ok", checks, fails);
    return fails ? 1 : 0;
}
