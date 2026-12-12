/* Session: bringing the classic TI-Nspire link up and making raw service calls.
 *
 * The link is not "connected", it is negotiated.  In order: the calculator asks
 * for an address, the host assigns one, the calculator asks to log in (from OS
 * 1.2; it is refused because the host has no login service), it may then drop
 * the login service again (OS 1.4 and later), and finally an echo round trip
 * proves the link carries data.  Skipping the middle steps leaves a link that
 * answers twice and then wedges the calculator.
 *
 * A CX II carries the same frames inside a NavNet SE tunnel, so only the byte
 * layer below the framing differs: everything here runs on either wire.
 *
 * Wire facts used here (from the public USB protocol notes and both reference
 * implementations, see .scan/):
 *   - 16-byte big-endian frame header, magic 0x54FD, header checksum over the
 *     first 15 bytes, data checksum over the payload; data_size 0xFF means a
 *     4-byte big-endian length follows.
 *   - ACK frames carry source service id 0xFF (0xFE when the acknowledged
 *     packet used sequence 0), NACK frames 0xD3; both echo the received
 *     sequence and carry the acknowledged or refused SID as a 2-byte payload.
 *   - There is no connect packet: a service is selected by addressing its SID.
 *     A host service id may not be reused before the link is reset, so each
 *     selection takes the next one.
 */
#include "dev/session.h"
#include <stdlib.h>
#include "common/alloc.h"
#include "common/endian.h"
#include "common/err.h"
#include "dev/cx2.h"
#include "dev/link.h"
#include "dev/transport.h"
#include <string.h>

/* Service ids (Link "sid" values). */
#define TIU_SID_ECHO        0x4002
#define TIU_SID_ADDRESS     0x4003
#define TIU_SID_INFO        0x4020
#define TIU_SID_LOGIN       0x4050
#define TIU_SID_OS          0x4080
#define TIU_SID_DISCONNECT  0x40DE
#define TIU_SID_ACK         0x00FF
#define TIU_SID_ACK_ZERO    0x00FE
#define TIU_SID_NACK        0x00D3

#define TIU_HOST_ADDR 0x6400
#define TIU_DEV_ADDR  0x6401

#define TIU_ACK_FLAG 0x0A

/* One frame plus the big-data escape. */
#define TIU_FRAME_MAX (TIU_LINK_HDR + 4 + TIU_LINK_MAX_BIG)
/* Idle reads tolerated while waiting for the calculator to speak.  How long
   that is in wall-clock time depends on the transport's read timeout; four
   polls cover the documented three-second LOGIN delay. */
#define TIU_IDLE_POLLS 4
/* Foreign packets tolerated inside one exchange before giving up. */
#define TIU_TRAFFIC_MAX 32
/* Host service ids start here and climb; the calculator refuses a reused id. */
#define TIU_SID_FIRST 0x8001
#define TIU_SID_LAST  0x80FF
/* Fixed part of the device-info record, after the echoed command byte. */
#define TIU_INFO_RECORD 109

struct tiu_session {
    const tiu_transport_ops *ops;
    void     *ctx;
    uint16_t  host_addr, dev_addr;
    uint16_t  host_sid;   /* host service id in use, 0 when none */
    uint16_t  dev_sid;    /* device service id in use, 0 when none */
    uint16_t  next_sid;
    uint8_t   seq;        /* next outgoing sequence number, never 0 */
    int       cx2;        /* the bytes below the frame ride a NavNet SE tunnel */
    tiu_cx2  *nn;         /* that tunnel, NULL on a classic link */
    uint8_t   raw[TIU_FRAME_MAX];
};

typedef struct {
    tiu_link_hdr   hd;
    const uint8_t *data;
    size_t         len;
} sk_packet;

static uint64_t rd64be(const uint8_t *p) {
    return ((uint64_t)tiu_rd32be(p) << 32) | tiu_rd32be(p + 4);
}

static void copy_field(char *dst, size_t cap, const uint8_t *src, size_t n) {
    size_t i;
    if (cap == 0) return;
    for (i = 0; i + 1 < cap && i < n && src[i] != 0; i++) dst[i] = (char)src[i];
    dst[i] = '\0';
}

/* The two byte-level primitives every frame goes through.  On a CX II the
   transport bytes are tunnelled, so the call lands in the NavNet SE layer
   instead; both keep the transport contract, idle reads included. */
static int wire_read(tiu_session *s, void *dst, size_t n, size_t *got) {
    if (s->cx2) return tiu_cx2_read(s->nn, dst, n, got);
    return s->ops->read(s->ctx, dst, n, got);
}

static int wire_write(tiu_session *s, const void *src, size_t n, size_t *done) {
    int rc;

    if (!s->cx2) return s->ops->write(s->ctx, src, n, done);
    /* A tunnelled write carries the whole buffer in one message or fails. */
    rc = tiu_cx2_write(s->nn, src, n);
    if (rc != 0) return rc;
    *done = n;
    return TIU_OK;
}

/* Reads exactly n bytes.  *idle is set only when the transport had nothing at
   all to give; a stall halfway through is a broken link, not an idle one. */
static int sk_read_exact(tiu_session *s, void *dst, size_t n, bool *idle) {
    uint8_t *p = dst;
    size_t done = 0;
    *idle = false;
    while (done < n) {
        size_t got = 0;
        int rc = wire_read(s, p + done, n - done, &got);
        if (rc != 0) return rc;         /* a broken wire is not a quiet one */
        if (got == 0) {
            if (done == 0) {
                *idle = true;
                return TIU_OK;
            }
            tiu_error_set(TIU_E_DEVICE, "link: short read, %zu of %zu bytes", done, n);
            return TIU_E_DEVICE;
        }
        if (got > n - done) {
            tiu_error_set(TIU_E_IO, "link: transport returned more bytes than asked");
            return TIU_E_IO;
        }
        done += got;
    }
    return TIU_OK;
}

static int sk_truncated(void) {
    tiu_error_set(TIU_E_DEVICE, "link: frame ended in the middle of its payload");
    return TIU_E_DEVICE;
}

/* Reads one frame and verifies both checksums.  With got == NULL the caller
   wants a frame and an idle wire is an error; with got != NULL an idle wire
   returns TIU_OK with *got == false. */
static int sk_frame(tiu_session *s, sk_packet *f, bool *got) {
    size_t body, prefix = 0;
    bool idle = false;
    int rc;

    if (got) *got = false;
    rc = sk_read_exact(s, s->raw, TIU_LINK_HDR, &idle);
    if (rc) return rc;
    if (idle) {
        if (got) return TIU_OK;
        tiu_error_set(TIU_E_DEVICE, "link: the device stopped responding");
        return TIU_E_DEVICE;
    }
    if (tiu_rd16be(s->raw) != TIU_LINK_MAGIC) {
        tiu_error_set(TIU_E_DEVICE, "link: bad frame magic 0x%04X", tiu_rd16be(s->raw));
        return TIU_E_FORMAT;
    }
    /* Before the length field is believed: a header that does not add up says
       nothing trustable about how many bytes follow, so a bogus big data_size
       must not be able to stall the read. */
    if (tiu_link_header_checksum(s->raw) != s->raw[15]) {
        tiu_error_set(TIU_E_DEVICE, "link: bad header checksum");
        return TIU_E_FORMAT;
    }
    body = s->raw[12];
    if (body == 0xFF) {
        rc = sk_read_exact(s, s->raw + TIU_LINK_HDR, 4, &idle);
        if (rc) return rc;
        if (idle) return sk_truncated();
        body = tiu_rd32be(s->raw + TIU_LINK_HDR);
        if (body > TIU_LINK_MAX_BIG) {
            tiu_error_set(TIU_E_DEVICE, "link: big frame claims %zu bytes", body);
            return TIU_E_FORMAT;
        }
        prefix = 4;
    }
    if (body) {
        rc = sk_read_exact(s, s->raw + TIU_LINK_HDR + prefix, body, &idle);
        if (rc) return rc;
        if (idle) return sk_truncated();
    }
    if (tiu_link_data_checksum(s->raw + TIU_LINK_HDR, prefix + body) != tiu_rd16be(s->raw + 10)) {
        tiu_error_set(TIU_E_DEVICE, "link: bad data checksum");
        return TIU_E_FORMAT;
    }
    f->hd.magic = TIU_LINK_MAGIC;
    f->hd.src_addr = tiu_rd16be(s->raw + 2);
    f->hd.src_sid = tiu_rd16be(s->raw + 4);
    f->hd.dst_addr = tiu_rd16be(s->raw + 6);
    f->hd.dst_sid = tiu_rd16be(s->raw + 8);
    f->hd.data_checksum = tiu_rd16be(s->raw + 10);
    f->hd.data_size = s->raw[12];
    f->hd.ack = s->raw[13];
    f->hd.seq = s->raw[14];
    f->hd.header_checksum = s->raw[15];
    f->data = s->raw + TIU_LINK_HDR + prefix;
    f->len = body;
    if (got) *got = true;
    return TIU_OK;
}

static int sk_frame_write(tiu_session *s, uint16_t src_sid, uint16_t dst_sid,
                          uint8_t ack, uint8_t seq, const void *data, size_t n) {
    uint8_t frame[TIU_FRAME_MAX];
    tiu_link_hdr h;
    size_t len, off = 0;

    if (n > TIU_LINK_MAX_BIG) {
        tiu_error_set(TIU_E_USAGE, "link: %zu bytes do not fit in one frame", n);
        return TIU_E_USAGE;
    }
    if (!data) data = "";   /* an empty payload still needs a real pointer */
    memset(&h, 0, sizeof h);
    h.magic = TIU_LINK_MAGIC;
    h.src_addr = s->host_addr;
    h.src_sid = src_sid;
    h.dst_addr = s->dev_addr;
    h.dst_sid = dst_sid;
    h.data_size = (n >= 0xFF) ? 0xFF : (uint8_t)n;
    h.ack = ack;
    h.seq = seq;
    if (n < 0xFF) h.data_checksum = tiu_link_data_checksum(data, n);
    len = tiu_link_encode(&h, data, n, frame, sizeof frame);
    if (len == 0 || len > sizeof frame) {
        tiu_error_set(TIU_E_FORMAT, "link: cannot encode a %zu byte payload", n);
        return TIU_E_FORMAT;
    }
    while (off < len) {
        size_t done = 0;
        int rc = wire_write(s, frame + off, len - off, &done);
        if (rc != 0) return rc;   /* the transport already said what broke */
        if (done == 0) {
            tiu_error_set(TIU_E_DEVICE, "link: the device took none of %zu bytes",
                          len - off);
            return TIU_E_DEVICE;
        }
        if (done > len - off) {
            tiu_error_set(TIU_E_IO, "link: transport reported more bytes than written");
            return TIU_E_IO;
        }
        off += done;
    }
    return TIU_OK;
}

/* ACK or NACK a received packet: echo its sequence, point at its source and
   carry its destination SID in the two-byte payload. */
static int sk_reply(tiu_session *s, uint16_t src_sid, const sk_packet *in) {
    uint8_t payload[2];

    /* A CX II tunnel has already acknowledged these bytes at the transport
       layer, and its Link layer sends no control frames of its own: answering
       one provokes the calculator into refusing the answer, and the two sides
       then exchange NACKs until the traffic guard trips. */
    if (s->cx2 && src_sid == TIU_SID_NACK) return TIU_OK;
    tiu_wr16be(payload, in->hd.dst_sid);
    return sk_frame_write(s, src_sid, in->hd.src_sid, TIU_ACK_FLAG, in->hd.seq,
                          payload, sizeof payload);
}

static int sk_ack(tiu_session *s, const sk_packet *in) {
    return sk_reply(s, in->hd.seq ? TIU_SID_ACK : TIU_SID_ACK_ZERO, in);
}

static int sk_nack(tiu_session *s, const sk_packet *in) {
    return sk_reply(s, TIU_SID_NACK, in);
}

static bool sk_is_ack(const tiu_link_hdr *h) {
    return h->src_sid == TIU_SID_ACK || h->src_sid == TIU_SID_ACK_ZERO ||
           h->src_sid == TIU_SID_NACK;
}

/* Anything not addressed to the host: acknowledge a service disconnect, refuse
   the rest.  This is how the calculator's own LOGIN chatter is answered. */
static int sk_pass_over(tiu_session *s, const sk_packet *in) {
    if (in->hd.dst_sid == TIU_SID_DISCONNECT) return sk_ack(s, in);
    return sk_nack(s, in);
}

/* Sends one payload packet and waits for its link acknowledgement. */
static int sk_send(tiu_session *s, const void *data, size_t n) {
    int guard, rc;

    rc = sk_frame_write(s, s->host_sid, s->dev_sid, 0, s->seq, data, n);
    if (rc) return rc;
    /* The same reason applies to waiting: a CX II does not acknowledge payload
       packets at the Link layer because the Stream message carrying one was
       already acknowledged, so the next frame off the wire is the answer. */
    if (s->cx2) {
        if (++s->seq == 0) s->seq = 1;
        return TIU_OK;
    }
    for (guard = 0; guard < TIU_TRAFFIC_MAX; guard++) {
        sk_packet f;
        rc = sk_frame(s, &f, NULL);
        if (rc) return rc;
        if (sk_is_ack(&f.hd)) {
            /* Both fields have to point at the packet just sent.  A control
               frame for another service, or for an older sequence, is left
               over from an earlier exchange and is not an answer to this one. */
            if (f.hd.dst_sid != s->host_sid || f.hd.seq != s->seq) continue;
            if (f.hd.src_sid == TIU_SID_NACK) {
                tiu_error_set(TIU_E_DEVICE, "link: the device refused packet %u", (unsigned)s->seq);
                return TIU_E_DEVICE;
            }
            if (++s->seq == 0) s->seq = 1;
            return TIU_OK;
        }
        if (f.hd.dst_sid == s->host_sid && f.hd.dst_addr == s->host_addr) {
            /* The answer overtook the acknowledgement of the packet that asked
               for it.  The link is out of step: refusing this packet would
               throw away the only copy of the reply, so stop and say so. */
            tiu_error_set(TIU_E_DEVICE, "link: received unexpected reply before ack");
            return TIU_E_DEVICE;
        }
        rc = sk_pass_over(s, &f);
        if (rc) return rc;
    }
    tiu_error_set(TIU_E_DEVICE, "link: too much unrelated traffic while sending");
    return TIU_E_DEVICE;
}

/* Waits for a payload packet addressed to the host, acknowledging everything
   else on the way.  With idle_ok a quiet wire is not a failure: the caller's
   buffer comes back empty, because the OS service answers on the calculator's
   own timetable and a flash erase looks exactly like silence. */
static int sk_recv_some(tiu_session *s, tiu_buf *out, bool idle_ok) {
    int guard, rc;

    for (guard = 0; guard < TIU_TRAFFIC_MAX; guard++) {
        sk_packet f;
        bool seen = false;
        rc = sk_frame(s, &f, idle_ok ? &seen : NULL);
        if (rc) return rc;
        if (idle_ok && !seen) return TIU_OK;
        if (sk_is_ack(&f.hd)) continue;
        if (f.hd.dst_sid == s->host_sid && f.hd.dst_addr == s->host_addr) {
            rc = sk_ack(s, &f);
            if (rc) return rc;
            return tiu_buf_append(out, f.data, f.len) ? TIU_E_IO : TIU_OK;
        }
        rc = sk_pass_over(s, &f);
        if (rc) return rc;
    }
    tiu_error_set(TIU_E_DEVICE, "link: too much unrelated traffic while receiving");
    return TIU_E_DEVICE;
}

static int sk_recv(tiu_session *s, tiu_buf *out) {
    return sk_recv_some(s, out, false);
}

/* Tells the calculator we are done with the selected service.  There is no
   reply to wait for: the acknowledgement is addressed to 0x40DE, so the next
   exchange discards it as stale. */
static int sk_disconnect(tiu_session *s) {
    uint8_t payload[2];
    uint16_t dev = s->dev_sid;
    int rc;

    if (!s->host_sid) return TIU_OK;
    tiu_wr16be(payload, s->host_sid);
    s->host_sid = 0;
    s->dev_sid = 0;
    rc = sk_frame_write(s, TIU_SID_DISCONNECT, dev, 0, s->seq, payload, sizeof payload);
    if (rc) return rc;
    if (++s->seq == 0) s->seq = 1;
    return TIU_OK;
}

/* Selecting a service: retire the previous one and take a fresh host SID. */
static int sk_select(tiu_session *s, uint16_t sid) {
    int rc;

    if (s->host_sid && s->dev_sid == sid) return TIU_OK;
    rc = sk_disconnect(s);
    if (rc) return rc;
    if (s->next_sid < TIU_SID_FIRST || s->next_sid > TIU_SID_LAST) s->next_sid = TIU_SID_FIRST;
    s->host_sid = s->next_sid++;
    s->dev_sid = sid;
    return TIU_OK;
}

/* Step 1: the calculator asks to be given an address. */
static int sk_wait_address(tiu_session *s) {
    int poll, rc;

    for (poll = 0; poll < TIU_IDLE_POLLS; poll++) {
        sk_packet f;
        bool got = false;
        rc = sk_frame(s, &f, &got);
        if (rc) return rc;
        if (!got) continue;
        if (f.hd.src_sid == TIU_SID_ADDRESS && f.hd.dst_sid == TIU_SID_ADDRESS) return TIU_OK;
        rc = sk_pass_over(s, &f);
        if (rc) return rc;
    }
    /* No request seen.  The transport may have reset the device before we
       started listening, so assign anyway rather than refusing to work. */
    return TIU_OK;
}

/* Step 2: assign 0x6401.  A 4-byte payload, and the device does not answer. */
static int sk_assign(tiu_session *s) {
    uint8_t payload[4];
    tiu_wr16be(payload, s->dev_addr);
    payload[2] = 0xFF;
    payload[3] = 0x00;
    return sk_frame_write(s, TIU_SID_ADDRESS, TIU_SID_ADDRESS, 0, s->seq,
                          payload, sizeof payload);
}

/* Step 3: the calculator wants to log in to the host.  Refuse it; there is no
   login service, and leaving it unanswered is what wedges the link.  OS 1.1
   never asks, which is the only way to tell it apart. */
static int sk_wait_login(tiu_session *s, bool *seen) {
    int poll, rc;

    *seen = false;
    for (poll = 0; poll < TIU_IDLE_POLLS; poll++) {
        sk_packet f;
        bool got = false;
        rc = sk_frame(s, &f, &got);
        if (rc) return rc;
        if (!got) continue;
        if (f.hd.dst_sid == TIU_SID_LOGIN) {
            *seen = true;
            return sk_nack(s, &f);
        }
        rc = sk_pass_over(s, &f);
        if (rc) return rc;
    }
    return TIU_OK;
}

/* Step 4: from OS 1.4 the calculator also drops the login service.  Optional,
   so silence is not an error. */
static int sk_wait_disconnect(tiu_session *s) {
    int poll, rc;

    for (poll = 0; poll < TIU_IDLE_POLLS; poll++) {
        sk_packet f;
        bool got = false;
        rc = sk_frame(s, &f, &got);
        if (rc) return rc;
        if (!got) return TIU_OK;
        if (f.hd.src_sid == TIU_SID_DISCONNECT) return sk_ack(s, &f);
        rc = sk_pass_over(s, &f);
        if (rc) return rc;
    }
    return TIU_OK;
}

static int sk_echo_probe(tiu_session *s, const uint8_t *probe, size_t n) {
    tiu_buf rep;
    int rc;

    tiu_buf_init(&rep);
    rc = sk_select(s, TIU_SID_ECHO);
    if (!rc) rc = sk_send(s, probe, n);
    if (!rc) rc = sk_recv(s, &rep);
    if (!rc && (rep.len != n || memcmp(rep.data, probe, n) != 0)) {
        tiu_error_set(TIU_E_DEVICE, "echo service returned %zu bytes that do not match the probe",
                      rep.len);
        rc = TIU_E_DEVICE;
    }
    tiu_buf_free(&rep);
    return rc;
}

/* Step 5: an echo round trip.  Cheap, and it proves the link carries payloads
   in both directions before any real work starts. */
static int sk_handshake(tiu_session *s) {
    static const uint8_t probe[] = { 0x00, 'r', 'e', 'a', 'd', 'y', 0x00 };
    bool login = false;
    int rc;

    /* A CX II has already been through discovery inside the tunnel, so it never
       sends a Link-level address request, and its OS no longer logs in.  Making
       it wait for either one costs seconds of silence per poll and then fails:
       assign the address it already has and prove the link with the echo. */
    if (s->cx2) {
        rc = sk_assign(s);
        if (rc) return rc;
        return sk_echo_probe(s, probe, sizeof probe);
    }

    rc = sk_wait_address(s);
    if (rc) return rc;
    rc = sk_assign(s);
    if (rc) return rc;
    rc = sk_wait_login(s, &login);
    if (rc) return rc;
    if (login) {
        rc = sk_wait_disconnect(s);
        if (rc) return rc;
    } else {
        /* OS 1.1 does not log in.  By now the calculator has been waiting for
           its address for a while, so repeat the assignment. */
        rc = sk_assign(s);
        if (rc) return rc;
    }
    return sk_echo_probe(s, probe, sizeof probe);
}

/* A CX II speaks NavNet SE under its Link frames, so the tunnel has to answer
   before the classic handshake can run over it.  Any other product, or a
   transport that cannot name one, keeps the classic wire. */
static int sk_cx2_up(tiu_session *s) {
    uint16_t vid = 0, pid = 0;
    int rc;

    if (!s->ops->ids) return TIU_OK;
    if (s->ops->ids(s->ctx, &vid, &pid) != 0) {
        /* No identity means no evidence of a CX II. */
        tiu_error_clear();
        return TIU_OK;
    }
    if (pid != TIU_NN_PID_CX2) return TIU_OK;
    rc = tiu_cx2_open(&s->nn, s->ops, s->ctx);
    if (rc != TIU_OK) {
        s->nn = NULL;
        return rc;   /* the tunnel names what went wrong; say that, not "device" */
    }
    rc = tiu_cx2_ready(s->nn);
    if (rc != TIU_OK) {
        tiu_cx2_close(s->nn);
        s->nn = NULL;
        return rc;
    }
    s->cx2 = 1;
    return TIU_OK;
}

static void sk_free(tiu_session *s) {
    if (!s) return;
    if (s->nn) {
        tiu_cx2_close(s->nn);
        s->nn = NULL;
    }
    if (s->ops && s->ops->close && s->ctx) s->ops->close(s->ctx);
    tiu_free(s);
}

int tiu_session_open(tiu_session **out) {
    const tiu_transport_ops *ops;
    tiu_session *s;
    int rc;

    if (!out) return TIU_E_USAGE;
    *out = NULL;
    ops = tiu_transport_active();
    if (!ops) {
        /* Nothing selected yet: this is the CLI's normal entry, not an error.
           Honour TIU_TRANSPORT, otherwise try usb. */
        const char *want = getenv("TIU_TRANSPORT");
        if (tiu_transport_select(want && *want ? want : "usb") != TIU_OK)
            return TIU_E_DEVICE;
        ops = tiu_transport_active();
    }
    if (!ops || !ops->open || !ops->write || !ops->read) {
        tiu_error_set(TIU_E_DEVICE, "no link transport is available in this build");
        return TIU_E_DEVICE;
    }
    s = tiu_zalloc(sizeof *s);
    if (!s) return TIU_E_IO;
    s->ops = ops;
    s->host_addr = TIU_HOST_ADDR;
    s->dev_addr = TIU_DEV_ADDR;
    s->next_sid = TIU_SID_FIRST;
    s->seq = 1;
    s->cx2 = 0;
    s->nn = NULL;
    rc = ops->open(&s->ctx);
    if (rc != 0) {
        tiu_error_set(TIU_E_DEVICE, "cannot open the %s transport", ops->name ? ops->name : "link");
        tiu_free(s);
        return TIU_E_DEVICE;
    }
    rc = sk_cx2_up(s);
    if (rc) {
        sk_free(s);
        return rc;
    }
    rc = sk_handshake(s);
    if (rc) {
        sk_free(s);
        return rc;
    }
    *out = s;
    return TIU_OK;
}

void tiu_session_close(tiu_session *s) {
    if (!s) return;
    if (s->host_sid) {
        int rc = sk_disconnect(s);
        if (rc) tiu_error_clear();
    }
    sk_free(s);
}

int tiu_session_ping(tiu_session *s) {
    static const uint8_t probe[] = { 0x00, 'p', 'i', 'n', 'g', 0x00 };

    if (!s) return TIU_E_USAGE;
    return sk_echo_probe(s, probe, sizeof probe);
}

int tiu_session_call(tiu_session *s, uint16_t sid, const void *data, size_t n, tiu_buf *out) {
    size_t cap;
    int rc;

    if (!s) return TIU_E_USAGE;
    if (n && !data) {
        tiu_error_set(TIU_E_USAGE, "session: no payload given");
        return TIU_E_USAGE;
    }
    /* One packet per call, and 254 bytes is the packet the link reserves for a
       service.  The OS service is the exception: its packets are the image's
       own chunks, so the ceiling is what the wire carries - 254 on a classic
       link, and the 1440 bytes of a big-data Link frame inside a CX II Stream. */
    cap = (sid == TIU_SID_OS && s->cx2) ? TIU_LINK_MAX_BIG : TIU_LINK_MAX_SMALL;
    if (n > cap) {
        tiu_error_set(TIU_E_USAGE, "session: %zu bytes exceed one packet", n);
        return TIU_E_USAGE;
    }
    rc = sk_select(s, sid);
    if (rc) return rc;
    if (n) {
        rc = sk_send(s, data, n);
        if (rc) return rc;
    }
    if (!out) return TIU_OK;
    /* A CX II queues what the calculator pushes while the host waits for a
       Stream ack, and an OS verdict can arrive before the ack of the packet that
       earned it.  When something is already queued it is taken here; when
       nothing is, an OS call that just wrote a packet returns an empty reply
       instead of spending a whole transport timeout on a chunk that drew no
       answer.  Every other service gets the reply it asked for, and a bare
       receive is the caller asking for the next thing, so that one waits. */
    if (n > 0 && sid == TIU_SID_OS && s->cx2 && tiu_cx2_queued(s->nn) == 0) return TIU_OK;
    return sk_recv_some(s, out, sid == TIU_SID_OS);
}

int tiu_session_info(tiu_session *s, tiu_dev_info *out) {
    static const uint8_t cmd_info = 0x01, cmd_name = 0x02;
    tiu_buf rep;
    const uint8_t *p;
    int rc;

    if (!s || !out) return TIU_E_USAGE;
    memset(out, 0, sizeof *out);
    tiu_buf_init(&rep);
    rc = tiu_session_call(s, TIU_SID_INFO, &cmd_info, 1, &rep);
    if (rc) goto done;
    if (rep.len < 1 + TIU_INFO_RECORD) {
        tiu_error_set(TIU_E_FORMAT, "device info: %zu bytes, expected %d",
                      rep.len, 1 + TIU_INFO_RECORD);
        rc = TIU_E_FORMAT;
        goto done;
    }
    if (rep.data[0] != cmd_info) {
        tiu_error_set(TIU_E_FORMAT, "device info: reply starts with 0x%02X", rep.data[0]);
        rc = TIU_E_FORMAT;
        goto done;
    }
    p = rep.data + 1;
    out->storage_free = rd64be(p + 0);
    out->storage_total = rd64be(p + 8);
    out->ram_free = rd64be(p + 16);
    out->ram_total = rd64be(p + 24);
    out->battery = p[32];
    /* The charging flag is a 16-bit field at 33 holding 1 when charging, so its
       low byte is what carries the meaning. */
    out->charging = p[34] != 0;
    out->clock_speed = p[35];
    out->os.major = p[36];
    out->os.minor = p[37];
    out->os.build = tiu_rd16be(p + 38);
    out->boot1.major = p[40];
    out->boot1.minor = p[41];
    out->boot1.build = tiu_rd16be(p + 42);
    out->boot2.major = p[44];
    out->boot2.minor = p[45];
    out->boot2.build = tiu_rd16be(p + 46);
    /* run_level is a big-endian 16-bit field with only the low byte in use:
       1 is boot code, 2 is the OS. */
    out->run_level = p[53];
    out->lcd_width = tiu_rd16be(p + 58);
    out->lcd_height = tiu_rd16be(p + 60);
    out->lcd_bpp = p[62];
    /* The model byte: 0x0E CAS, 0x1E non-CAS, 0x0F CAS CX, 0x1F non-CAS CX. */
    out->hw_type = p[64];

    /* The name is a separate command.  A calculator that will not answer it is
       not a reason to fail the whole request, so the name stays empty. */
    tiu_buf_reset(&rep);
    rc = tiu_session_call(s, TIU_SID_INFO, &cmd_name, 1, &rep);
    if (rc == TIU_OK && rep.len >= 2 && rep.data[0] == cmd_name)
        copy_field(out->name, sizeof out->name, rep.data + 1, rep.len - 1);
    else
        rc = TIU_OK;
done:
    if (rc == TIU_OK) tiu_error_clear();
    tiu_buf_free(&rep);
    return rc;
}
