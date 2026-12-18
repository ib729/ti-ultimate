/* CX II host side: the NavNet SE server the calculator talks to.
 *
 * The calculator brings the tunnel up on its own.  It asks for an address
 * (service 0x01) with a single zero byte as the payload; the host answers 0x80,
 * twice, because a reconnecting calculator ignores the first answer.  It then
 * asks for the time (service 0x02), the host answers with a tick count, and the
 * tunnel is live.  Link frames travel in Stream messages (service 0x04)
 * afterwards, one frame per message.
 *
 * Wire facts this file relies on (dev/navnet.h):
 *   - a message is a 12-byte big-endian header plus a payload; the length field
 *     counts the header.
 *   - service | 0x80 marks a reply or an ack.  A message whose req_ack bit 0 is
 *     set is acked before it is handled: source and destination swapped, the
 *     service byte or-ed with 0x80, everything else copied, and the sequence
 *     number echoed rather than allocated.
 *   - the host is 0xFE, the calculator 0x01, 0xFF is broadcast; a message
 *     addressed to neither 0xFE nor 0xFF is not ours and is ignored.
 *   - the address handed out is 0x80, not the calculator's own 0x01, and the
 *     Time answer is 17 payload bytes: marker, four big-endian seconds, then
 *     twelve zero bytes the firmware expects to see.
 *   - exactly one sequence counter per instance advances for every message the
 *     host opens, starting at 0.  An ack is not one of them: it echoes the
 *     sequence number it answers and takes none of its own, and a stub rather
 *     than a real number is what the field-tested firmware is used to.
 *   - a Stream frame is only known to have arrived once its ack does.  That ack
 *     can be lost while the frame was taken, so the frame is repeated unchanged
 *     on its original sequence number, a bounded number of times, and a device
 *     that answers a duplicate answers it with the same ack.
 *
 * All state lives in struct ti_cx2: no globals, no shared counter.
 */
#include <stdbool.h>
#include <string.h>
#include <time.h>
#include <stdio.h>
#include <stdlib.h>

#include "common/alloc.h"
#include "common/endian.h"
#include "common/err.h"
#include "dev/cx2.h"
#include "dev/navnet.h"

/* A long read on a live link always returned something within ten attempts;
 * these bounds turn a dead or half-open endpoint into an error instead of a
 * hang. */
#define CX2_ATTEMPTS 10u

/* A Stream ack does get lost, and the calculator silently drops the frame when
 * it does.  The same bytes on the same sequence number are safe to send again
 * (a device that did take the first copy answers the duplicate with the ack it
 * would have answered the original), but only twice: a dead link has to stay an
 * error, not become a loop. */
#define CX2_RETRIES 2u

/* Tunnelled bytes held for ti_cx2_read.  A wired link asks for the next frame
 * right after the ack, so a handful of full frames is plenty; overflowing it is
 * reported, never silently dropped. */
#define CX2_QUEUE_CAP 8192u

/* Returned by the receive path when the transport had nothing to give.  It has
 * to be a value no transport can return, because TI_E_DEVICE is a real failure
 * (an unplugged calculator) and must not be mistaken for a quiet wire. */
#define CX2_IDLE (-1)

/* What the host will put in one Stream message: a whole Link frame, which is
 * a 16-byte header, a 4-byte big-data length and at most 1440 payload bytes. */
#define CX2_STREAM_MAX 1460u

/* Largest message on the wire: a full header plus a full payload. */
#define CX2_MSG_MAX ((size_t)TI_NN_HDR + (size_t)TI_NN_MAX_PAYLOAD)

/* Wire tracing for hardware bring-up: TI_TRACE=1 in the environment prints
 * every message in both directions to stderr.  A protocol that can only be
 * checked against a real calculator is worth being able to watch.  The setting
 * is read once and never changes, which is the only state in this file that is
 * not per-device. */
static int tracing(void) {
    static int on = -1;

    if (on < 0) {
        const char *v = getenv("TI_TRACE");
        on = (v != NULL && strcmp(v, "0") != 0);
    }
    return on;
}

static void trace_msg(const char *dir, const ti_nn_hdr *h, const uint8_t *pl, size_t n) {
    size_t i;

    if (!tracing()) return;
    fprintf(stderr, "%s svc=%02x %02x->%02x req=%02x seq=%u len=%zu ", dir,
            (unsigned)h->service, (unsigned)h->src, (unsigned)h->dest,
            (unsigned)h->req_ack, (unsigned)h->seqno, n);
    for (i = 0; i < n && i < 32; i++) fprintf(stderr, "%02x", pl[i]);
    if (n > 24) fputs("..", stderr);
    fputc('\n', stderr);
}


/* What the calculator asks for, and the only byte an address question may
 * carry. */
#define CX2_PAYLOAD_ADDR 0x00u
#define CX2_PAYLOAD_TIME 0x00u
#define CX2_ANSWER_ADDR  0x80u
#define CX2_ANSWER_TIME  0x80u

/* Lengths the firmware checks. */
#define CX2_TIME_PAYLOAD    17u /* marker + 4 seconds + 8 zeros + 4 zeros */
#define CX2_TIME_LENGTH     29u /* 12-byte header plus the payload above */
#define CX2_UNKNOWN_LENGTH  13u /* header plus the single 0x01 question byte */

/* One received message, as the pump reports it. */
enum cx2_evt_kind {
    CX2_EV_NONE = 0, /* handled here, nothing for the caller to look at */
    CX2_EV_ACK,      /* the calculator acked something we sent */
    CX2_EV_STREAM    /* tunnelled bytes were queued for ti_cx2_read */
};

typedef struct {
    enum cx2_evt_kind kind;
    uint8_t service; /* as received, the 0x80 ack bit included */
    uint16_t seqno;
} cx2_evt;

/* Ring of tunnelled bytes.  head is the first unread byte, len how many are
 * held; both indices stay below CX2_QUEUE_CAP. */
typedef struct {
    uint8_t b[CX2_QUEUE_CAP];
    size_t head;
    size_t len;
} cx2_queue;

struct ti_cx2 {
    const ti_transport_ops *ops;
    void *ctx;
    uint16_t seq;  /* sequence number of the next message we send */
    bool live;     /* the calculator has asked for the time */
    cx2_queue q;   /* payloads waiting for ti_cx2_read */
    /* Always a whole message wide: asking for less than the device has queued
     * makes the USB stack report an overflow instead of handing the bytes over,
     * which is how a screenshot transfer died at the first big chunk. */
    uint8_t rx[CX2_MSG_MAX]; /* bytes read off the wire, not yet a message */
    size_t rx_len;
    uint8_t tx[CX2_MSG_MAX]; /* scratch for the message being encoded */
};

/* ---- queues ------------------------------------------------------------- */

/* Appends n bytes.  A full queue is an error: the caller must see that bytes
 * were not taken rather than lose them without a word. */
static int queue_put(ti_cx2 *c, const uint8_t *p, size_t n) {
    size_t tail, first;

    if (n > CX2_QUEUE_CAP - c->q.len) {
        ti_error_set(TI_E_IO,
                      "cx2: %zu tunnelled bytes do not fit the %u-byte queue "
                      "(holding %zu); read before writing",
                      n, (unsigned)CX2_QUEUE_CAP, c->q.len);
        return TI_E_IO;
    }
    tail = (c->q.head + c->q.len) % CX2_QUEUE_CAP;
    first = CX2_QUEUE_CAP - tail;
    if (first > n) first = n;
    memcpy(c->q.b + tail, p, first);
    if (n > first) memcpy(c->q.b, p + first, n - first);
    c->q.len += n;
    return TI_OK;
}

/* Removes min(cap, queued) bytes into out and returns how many. */
static size_t queue_take(ti_cx2 *c, uint8_t *out, size_t cap) {
    size_t n, first;

    if (!out || cap == 0) return 0;
    n = c->q.len < cap ? c->q.len : cap;
    first = CX2_QUEUE_CAP - c->q.head;
    if (first > n) first = n;
    memcpy(out, c->q.b + c->q.head, first);
    if (n > first) memcpy(out + first, c->q.b, n - first);
    c->q.head = (c->q.head + n) % CX2_QUEUE_CAP;
    c->q.len -= n;
    return n;
}

/* ---- sending ------------------------------------------------------------ */

/* The shape of every reply the host originates: from the host to the
 * calculator, no ack wanted, no flags, next sequence number.  length and csum
 * are filled in by ti_nn_encode. */
static void reply_hdr(ti_cx2 *c, uint8_t service, ti_nn_hdr *h) {
    memset(h, 0, sizeof *h);
    h->service = service;
    h->src = TI_NN_ADDR_HOST;
    h->dest = TI_NN_ADDR_CALC;
    h->seqno = c->seq;
}

/* Writes the whole buffer; a transport that accepts a short write is driven
 * until the message is out. */
static int write_all(ti_cx2 *c, const uint8_t *buf, size_t n) {
    size_t off = 0;

    while (off < n) {
        size_t done = 0;
        int rc = c->ops->write(c->ctx, buf + off, n - off, &done);
        if (rc != TI_OK) return rc;
        if (done == 0 || done > n - off) {
            ti_error_set(TI_E_IO, "cx2: transport accepted none of %zu bytes", n - off);
            return TI_E_IO;
        }
        off += done;
    }
    return TI_OK;
}

/* Encodes and writes one message and advances the sequence counter.  Only a
 * message that opens an exchange gets a new number; see send_ack. */
static int send_msg(ti_cx2 *c, const ti_nn_hdr *h, const void *payload, size_t n) {
    size_t total = ti_nn_encode(h, payload, n, c->tx, sizeof c->tx);
    int rc;

    if (total == 0) {
        /* ti_nn_encode already said why; this only adds the context. */
        ti_error_set(TI_E_FORMAT, "cx2: a %zu-byte service 0x%02X message does not encode",
                      n, (unsigned)h->service);
        return TI_E_FORMAT;
    }
    trace_msg("TX", h, payload, n);
    /* Burnt before the write, not after: a half-written message must not leave
     * its number free to be handed out again on a later message. */
    c->seq++;
    rc = write_all(c, c->tx, total);
    return rc;
}

/* An ack carries no number of its own: it echoes the sequence number of the
 * message it answers, so the counter is left alone. */
static int send_ack(ti_cx2 *c, const ti_nn_hdr *h) {
    size_t total = ti_nn_encode(h, NULL, 0, c->tx, sizeof c->tx);

    if (total == 0) {
        ti_error_set(TI_E_FORMAT, "cx2: a service 0x%02X ack does not encode",
                      (unsigned)h->service);
        return TI_E_FORMAT;
    }
    trace_msg("TX", h, NULL, 0);
    return write_all(c, c->tx, total);
}

/* Encodes and writes a message that already has its number: a retransmitted
 * Stream frame has to carry the sequence of the write it repeats, so the
 * counter is not touched.  h and payload must not live in c->tx. */
static int resend_msg(ti_cx2 *c, const ti_nn_hdr *h, const void *payload, size_t n) {
    size_t total = ti_nn_encode(h, payload, n, c->tx, sizeof c->tx);

    if (total == 0) {
        ti_error_set(TI_E_FORMAT, "cx2: a %zu-byte service 0x%02X message does not encode",
                      n, (unsigned)h->service);
        return TI_E_FORMAT;
    }
    trace_msg("TX", h, payload, n);
    return write_all(c, c->tx, total);
}

/* ---- receiving ---------------------------------------------------------- */

/* Queues and dispatches one message.  Ordering matters: a question that wants
 * an ack is acked before it is answered, and an ack is never itself acked. */
static int dispatch(ti_cx2 *c, const ti_nn_hdr *h, const uint8_t *pl, size_t n,
                    cx2_evt *ev) {
    int rc;

    trace_msg("RX", h, pl, n);
    ev->kind = CX2_EV_NONE;
    ev->service = 0;
    ev->seqno = 0;

    if (h->dest != TI_NN_ADDR_HOST && h->dest != TI_NN_ADDR_ALL) return TI_OK;

    ev->service = h->service;
    ev->seqno = h->seqno;

    if (h->service & TI_NN_ACK) {
        ev->kind = CX2_EV_ACK;
        return TI_OK;
    }

    if (h->req_ack & 0x01u) {
        ti_nn_hdr out;
        memset(&out, 0, sizeof out);
        out.misc = h->misc;
        out.service = (uint8_t)(h->service | TI_NN_ACK);
        out.src = h->dest;
        out.dest = h->src;
        out.unknown = h->unknown;
        out.req_ack = (uint8_t)(h->req_ack & ~0x01u);
        out.seqno = h->seqno;
        rc = send_ack(c, &out);
        if (rc != TI_OK) return rc;
    }

    switch (h->service) {
    case TI_NN_SVC_ADDR: {
        static const uint8_t answer[1] = { CX2_ANSWER_ADDR };
        ti_nn_hdr out;
        unsigned round;

        if (n < 1 || pl[0] != CX2_PAYLOAD_ADDR) break;
        /* Twice on purpose: after a reconnect the calculator drops the first
         * answer, so a single one leaves it unable to bring the link up. */
        for (round = 0; round < 2u; round++) {
            reply_hdr(c, TI_NN_SVC_ADDR, &out);
            rc = send_msg(c, &out, answer, sizeof answer);
            if (rc != TI_OK) return rc;
        }
        break;
    }
    case TI_NN_SVC_TIME: {
        uint8_t answer[CX2_TIME_PAYLOAD];
        ti_nn_hdr out;
        time_t now;

        if (n < 1 || pl[0] != CX2_PAYLOAD_TIME) break;
        now = time(NULL);
        answer[0] = CX2_ANSWER_TIME;
        ti_wr32be(answer + 1, now == (time_t)-1 ? 0u : (uint32_t)now);
        memset(answer + 5, 0, sizeof answer - 5);
        reply_hdr(c, TI_NN_SVC_TIME, &out);
        rc = send_msg(c, &out, answer, sizeof answer);
        if (rc != TI_OK) return rc;
        /* The time question is the calculator's last bring-up step. */
        c->live = true;
        break;
    }
    case TI_NN_SVC_UNKNOWN: {
        static const uint8_t answer[2] = { 0x81u, 0x03u };
        ti_nn_hdr out;

        if (h->length != CX2_UNKNOWN_LENGTH || n != 1 || pl[0] != 0x01u) break;
        reply_hdr(c, TI_NN_SVC_UNKNOWN, &out);
        rc = send_msg(c, &out, answer, sizeof answer);
        if (rc != TI_OK) return rc;
        break;
    }
    case TI_NN_SVC_STREAM:
        rc = queue_put(c, pl, n);
        if (rc != TI_OK) return rc;
        ev->kind = CX2_EV_STREAM;
        break;
    default:
        /* Echo, Transmit, Loopback, Stats: the host has nothing to say. */
        break;
    }
    return TI_OK;
}

/* Reads until exactly one message has been decoded and dispatched.
 *
 * A message may arrive split across transport reads, so a buffer that does not
 * decode yet only means "read more".  Once the buffer is full and still does
 * not hold a message the leading byte cannot start one, so a byte is dropped
 * and the scan restarted; that keeps a stray byte from wedging the link for
 * good.  Returns CX2_IDLE when the transport had nothing, and the queue is
 * only ever written to, so the caller cannot lose bytes.
 */
static int pump(ti_cx2 *c, cx2_evt *ev) {
    ev->kind = CX2_EV_NONE;
    ev->service = 0;
    ev->seqno = 0;

    for (;;) {
        size_t got = 0;
        int rc;

        if (c->rx_len >= (size_t)TI_NN_HDR) {
            ti_nn_hdr h;
            const uint8_t *pl = NULL;
            size_t plen = 0, used = 0;

            if (ti_nn_decode(c->rx, c->rx_len, &h, &pl, &plen, &used) == TI_OK
                && used > 0 && used <= c->rx_len) {
                rc = dispatch(c, &h, pl, plen, ev);
                /* The message is off the wire either way; leaving it in the
                 * buffer would replay it on the next pump. */
                memmove(c->rx, c->rx + used, c->rx_len - used);
                c->rx_len -= used;
                return rc;
            }

            /* Nothing decodes at the front, which is what a stray byte looks
             * like.  Drop what the length field claims when that many bytes are
             * already here; a destroyed length field falls back to dropping one
             * byte; and a length beyond what has arrived means a message still
             * on its way, so read more.  Without this a single bad byte stalls
             * the link for the rest of the session. */
            {
                size_t want = ti_rd16be(c->rx + 6);
                if (want < (size_t)TI_NN_HDR || want > sizeof c->rx) {
                    memmove(c->rx, c->rx + 1, c->rx_len - 1);
                    c->rx_len--;
                    continue;
                }
                if (want <= c->rx_len) {
                    memmove(c->rx, c->rx + want, c->rx_len - want);
                    c->rx_len -= want;
                    continue;
                }
            }
        }

        rc = c->ops->read(c->ctx, c->rx + c->rx_len, sizeof c->rx - c->rx_len, &got);
        if (rc != TI_OK) return rc;    /* the transport says what actually broke */
        if (got == 0) return CX2_IDLE;      /* nothing arrived: a quiet wire */
        if (got > sizeof c->rx - c->rx_len) {
            ti_error_set(TI_E_IO, "cx2: transport returned more bytes than asked");
            return TI_E_IO;
        }
        c->rx_len += got;
    }
}

/* ---- public API --------------------------------------------------------- */

int ti_cx2_open(ti_cx2 **out, const ti_transport_ops *ops, void *ctx) {
    ti_cx2 *c;

    if (!out) {
        ti_error_set(TI_E_USAGE, "cx2: open needs a handle to fill in");
        return TI_E_USAGE;
    }
    *out = NULL;
    if (!ops || !ops->read || !ops->write) {
        ti_error_set(TI_E_USAGE, "cx2: open needs a transport with read and write");
        return TI_E_USAGE;
    }
    c = ti_zalloc(sizeof *c);
    if (!c) {
        ti_error_set(TI_E_IO, "cx2: no memory for the device state");
        return TI_E_IO;
    }
    c->ops = ops;
    c->ctx = ctx;
    c->seq = 0;
    c->live = false;
    c->q.head = 0;
    c->q.len = 0;
    c->rx_len = 0;
    *out = c;
    return TI_OK;
}

void ti_cx2_close(ti_cx2 *c) {
    ti_free(c);
}

int ti_cx2_ready(ti_cx2 *c) {
    unsigned attempt;

    if (!c) {
        ti_error_set(TI_E_USAGE, "cx2: ready on no device");
        return TI_E_USAGE;
    }
    if (c->live) return TI_OK;

    for (attempt = 0; attempt < CX2_ATTEMPTS; attempt++) {
        cx2_evt ev;
        int rc = pump(c, &ev);
        if (rc == TI_OK) {
            if (c->live) return TI_OK;
            continue;
        }
        if (rc != CX2_IDLE) return rc;      /* the wire itself failed */
    }
    ti_error_set(TI_E_DEVICE,
                  "cx2: the calculator did not ask for the time within %u reads; "
                  "nothing to answer", CX2_ATTEMPTS);
    return TI_E_DEVICE;
}

int ti_cx2_write(ti_cx2 *c, const void *buf, size_t n) {
    ti_nn_hdr out;
    const uint8_t *p = buf;
    uint16_t seq;
    unsigned attempt, retries = 0;
    int rc;

    if (!c) {
        ti_error_set(TI_E_USAGE, "cx2: write on no device");
        return TI_E_USAGE;
    }
    if (n > CX2_STREAM_MAX) {
        ti_error_set(TI_E_FORMAT,
                      "cx2: %zu bytes do not fit one Stream message (%zu at most)",
                      n, CX2_STREAM_MAX);
        return TI_E_FORMAT;
    }
    if (n > 0 && !p) {
        ti_error_set(TI_E_USAGE, "cx2: write of %zu bytes with no buffer", n);
        return TI_E_USAGE;
    }

    rc = ti_cx2_ready(c);
    if (rc != TI_OK) return rc;

    reply_hdr(c, TI_NN_SVC_STREAM, &out);
    out.req_ack = 0x01u; /* the calculator must confirm it took the frame */
    seq = out.seqno;
    rc = send_msg(c, &out, p, n);
    if (rc != TI_OK) return rc;

    for (attempt = 0; attempt < CX2_ATTEMPTS; attempt++) {
        cx2_evt ev;
        rc = pump(c, &ev);
        if (rc == CX2_IDLE) {
            /* An empty wire where the ack belongs: the frame was dropped or its
             * ack was.  Sending the identical message on the identical number is
             * what the firmware expects of a retransmit, and anything it pushed
             * in the meantime is already queued for ti_cx2_read. */
            if (retries < CX2_RETRIES) {
                retries++;
                rc = resend_msg(c, &out, p, n);
                if (rc != TI_OK) return rc;
            }
            continue;
        }
        if (rc != TI_OK) return rc;        /* a broken transport, not a quiet one */
        if (ev.kind == CX2_EV_ACK
            && ev.service == (uint8_t)(TI_NN_SVC_STREAM | TI_NN_ACK)
            && ev.seqno == seq) {
            return TI_OK;
        }
    }
    ti_error_set(TI_E_DEVICE,
                  "cx2: the calculator did not ack Stream message %u within %u reads",
                  (unsigned)seq, CX2_ATTEMPTS);
    return TI_E_DEVICE;
}

size_t ti_cx2_queued(const ti_cx2 *c) {
    return c ? c->q.len : 0;
}

int ti_cx2_read(ti_cx2 *c, void *buf, size_t cap, size_t *got) {
    unsigned attempt;
    int rc;

    if (got) *got = 0;
    if (!c) {
        ti_error_set(TI_E_USAGE, "cx2: read on no device");
        return TI_E_USAGE;
    }
    if (cap > 0 && !buf) {
        ti_error_set(TI_E_USAGE, "cx2: read of %zu bytes into no buffer", cap);
        return TI_E_USAGE;
    }

    rc = ti_cx2_ready(c);
    if (rc != TI_OK) return rc;

    /* Bytes that arrived while a write waited are handed over first. */
    if (c->q.len > 0) {
        if (got) *got = queue_take(c, buf, cap);
        return TI_OK;
    }

    for (attempt = 0; attempt < CX2_ATTEMPTS; attempt++) {
        cx2_evt ev;
        rc = pump(c, &ev);
        if (rc != TI_OK) {
            if (rc != CX2_IDLE) return rc;      /* not an idle wire */
            break;  /* the caller polls; retrying here only multiplies the wait */
        }
        if (c->q.len > 0) {
            if (got) *got = queue_take(c, buf, cap);
            return TI_OK;
        }
    }
    /* An idle wire is not an error: a transport read says the same. */
    ti_error_clear();
    if (got) *got = 0;
    return TI_OK;
}
