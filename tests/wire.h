#ifndef TIU_TESTS_WIRE_H
#define TIU_TESTS_WIRE_H

/* Shared mock-transport harness for the dev command tests: frame walking over
 * the sent log, and helpers to queue the bytes a calculator would send back.
 * The mock is a FIFO of chunks, so a whole conversation - handshake, replies,
 * acknowledgements - is laid out in order before the command under test runs.
 * Nothing here touches a calculator.
 */
#include "common/buf.h"
#include "common/endian.h"
#include "common/err.h"
#include "dev/link.h"
#include "dev/session.h"
#include "dev/transport.h"
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#define HOST_ADDR 0x6400
#define DEV_ADDR  0x6401
#define SID_ECHO  0x4002
#define SID_ADDR  0x4003
#define SID_LOGIN 0x4050
#define SID_DROP  0x40DE
#define SID_DEV   0x8013   /* the calculator's own service id for its LOGIN call */
/* Host service ids the session hands out: 0x8001 for the echo bring-up, the
   next one for the first service a command selects. */
#define HOST_SID_1 0x8001
#define HOST_SID_2 0x8002
#define HOST_SID_3 0x8003
#define HOST_SID_DEVINFO HOST_SID_2

static int wire_checks;
static int wire_fails;

static inline void check_impl(int ok, const char *expr, int line) {
    wire_checks++;
    if (!ok) {
        wire_fails++;
        printf("FAIL line %d: %s\n", line, expr);
    }
}

#define CHECK(cond) check_impl((cond) != 0, #cond, __LINE__)

static inline void dump(const void *p, size_t n) {
    const uint8_t *b = p;
    size_t i;
    for (i = 0; i < n; i++) printf(" %02x", b[i]);
    printf("\n");
}

static inline void check_bytes(const void *got, size_t n, const void *want, size_t wantn,
                        const char *what, int line) {
    wire_checks++;
    if (n == wantn && (n == 0 || memcmp(got, want, n) == 0)) return;
    wire_fails++;
    printf("FAIL line %d: %s\n  got  %zu:", line, what, n);
    dump(got, n);
    printf("  want %zu:", wantn);
    dump(want, wantn);
}

#define CHECK_BYTES(got, n, want) check_bytes((got), (n), (want), sizeof (want), #got, __LINE__)

/* ------------------------------------------------------------------ */
/* Reading back what the host sent.                                     */

typedef struct {
    tiu_link_hdr   hd;
    const uint8_t *data;
    size_t         len;
} wire_frame;

/* Walks the sent log frame by frame, small and big framing both: a payload of
   255 bytes or more (an OS data packet) travels as data_size 0xFF with a
   4-byte big-endian length behind the header. */
static inline int wire_next(const tiu_buf *b, size_t *off, wire_frame *f) {
    const uint8_t *p;
    size_t body, prefix = 0, total;

    if (*off + TIU_LINK_HDR > b->len) return 0;
    p = b->data + *off;
    if (p[12] == 0xFF) {
        if (*off + TIU_LINK_HDR + 4 > b->len) return 0;
        body = tiu_rd32be(p + TIU_LINK_HDR);
        prefix = 4;
    } else {
        body = p[12];
    }
    total = TIU_LINK_HDR + prefix + body;
    if (*off + total > b->len) return 0;
    memset(f, 0, sizeof *f);
    f->hd.magic = tiu_rd16be(p);
    f->hd.src_addr = tiu_rd16be(p + 2);
    f->hd.src_sid = tiu_rd16be(p + 4);
    f->hd.dst_addr = tiu_rd16be(p + 6);
    f->hd.dst_sid = tiu_rd16be(p + 8);
    f->hd.data_checksum = tiu_rd16be(p + 10);
    f->hd.data_size = p[12];
    f->hd.ack = p[13];
    f->hd.seq = p[14];
    f->hd.header_checksum = p[15];
    f->data = p + TIU_LINK_HDR + prefix;
    f->len = body;
    *off += total;
    return 1;
}

#define WIRE_MAX 160

static inline size_t frames_collect(const tiu_buf *b, wire_frame *out, size_t cap) {
    size_t off = 0, n = 0;
    wire_frame f;
    while (wire_next(b, &off, &f)) {
        if (n < cap) out[n] = f;
        n++;
    }
    return n;
}

/* How many payload packets the host pointed at a service: the ack-flagged
   control frames and the disconnect frame (source 0x40DE) do not count. */
static inline size_t frames_to(const tiu_buf *b, uint16_t dst_sid) {
    size_t off = 0, n = 0;
    wire_frame f;
    while (wire_next(b, &off, &f)) {
        if (f.hd.dst_sid == dst_sid && f.hd.ack == 0 && f.hd.src_sid != SID_DROP) n++;
    }
    return n;
}

/* ------------------------------------------------------------------ */
/* Queueing what the calculator would send.                             */

static inline int enc_frame(tiu_buf *out, uint16_t src_addr, uint16_t dst_addr, uint16_t src_sid,
                     uint16_t dst_sid, uint8_t ack, uint8_t seq, const void *data, size_t n) {
    uint8_t frame[TIU_LINK_HDR + 4 + TIU_LINK_MAX_BIG];
    tiu_link_hdr h;
    size_t len;

    memset(&h, 0, sizeof h);
    h.magic = TIU_LINK_MAGIC;
    h.src_addr = src_addr;
    h.src_sid = src_sid;
    h.dst_addr = dst_addr;
    h.dst_sid = dst_sid;
    h.data_size = (n >= 0xFF) ? 0xFF : (uint8_t)n;
    h.ack = ack;
    h.seq = seq;
    if (n < 0xFF) h.data_checksum = tiu_link_data_checksum(data, n);
    len = tiu_link_encode(&h, data, n, frame, sizeof frame);
    if (len == 0) {
        wire_fails++;
        printf("FAIL: cannot encode a %zu byte test frame\n", n);
        return TIU_E_FORMAT;
    }
    return tiu_buf_append(out, frame, len);
}

static inline void q_raw(uint16_t src_addr, uint16_t dst_addr, uint16_t src_sid, uint16_t dst_sid,
                  uint8_t ack, uint8_t seq, const void *data, size_t n) {
    tiu_buf stream;
    int rc;

    tiu_buf_init(&stream);
    rc = enc_frame(&stream, src_addr, dst_addr, src_sid, dst_sid, ack, seq, data, n);
    if (rc == TIU_OK) rc = tiu_mock_queue_response(stream.data, stream.len);
    if (rc != TIU_OK) {
        wire_fails++;
        printf("FAIL: cannot queue a test frame\n");
    }
    tiu_buf_free(&stream);
}

static inline void q_dev(uint16_t src_sid, uint16_t dst_sid, uint8_t seq, const void *data, size_t n) {
    q_raw(DEV_ADDR, HOST_ADDR, src_sid, dst_sid, 0, seq, data, n);
}

/* Link acknowledgement of one host data packet: it echoes the packet's
   sequence and names the device service in its two-byte payload. */
static inline void q_ack(uint16_t host_sid, uint8_t seq, uint16_t payload) {
    uint8_t p[2];
    tiu_wr16be(p, payload);
    q_raw(DEV_ADDR, HOST_ADDR, seq ? 0x00FF : 0x00FE, host_sid, 0x0A, seq, p, sizeof p);
}

/* An unsolicited payload from the calculator. */
static inline void q_push(uint16_t dev_sid, uint16_t host_sid, const void *reply, size_t n) {
    q_dev(dev_sid, host_sid, 1, reply, n);
}

static const uint8_t ECHO_PROBE[] = { 0x00, 'r', 'e', 'a', 'd', 'y', 0x00 };
static const uint8_t LOGIN_CALL[] = { 0x02, 0x00, 0x00, 0x00, 0x00, 0x00 };
static const uint8_t LOGIN_DROP[] = { 0x80, 0x00 };

/* The OS 1.4 and later bring-up: address request, the login call, the login
   drop, then the echo round trip.  In order, because the mock cannot hold
   bytes back. */
static inline void q_open_14(void) {
    q_raw(0, 0, SID_ADDR, SID_ADDR, 0, 1, NULL, 0);
    q_dev(SID_DEV, SID_LOGIN, 1, LOGIN_CALL, sizeof LOGIN_CALL);
    q_dev(SID_DROP, SID_LOGIN, 1, LOGIN_DROP, sizeof LOGIN_DROP);
    q_ack(HOST_SID_1, 1, SID_ECHO);
    q_dev(SID_ECHO, HOST_SID_1, 1, ECHO_PROBE, sizeof ECHO_PROBE);
}

/* ------------------------------------------------------------------ */
/* The device-info answers the preflights read.                         */

static inline void info_record(uint8_t *rec /* 1 + 109 bytes */, uint8_t run_level,
                        uint8_t battery, uint8_t charging, uint8_t hw_type) {
    memset(rec, 0, 1 + 109);
    rec[0] = 0x01;                 /* the echoed command byte */
    rec[1 + 32] = battery;         /* percentage, or 0x7F for "ok" here */
    rec[1 + 34] = charging;        /* low byte of the 16-bit charging field */
    rec[1 + 52] = 0;               /* run level, big-endian 16-bit */
    rec[1 + 53] = run_level;
    rec[1 + 64] = hw_type;
}

/* The two descriptor round trips tiu_session_info makes, in the order the
   session reads them: the acknowledgement of each request, then its answer.
   They ride the info service's host id 0x8002, sequences 3 and 4. */
static inline void q_info_answers(uint8_t run_level, uint8_t battery, uint8_t charging,
                           uint8_t hw_type) {
    static const uint8_t name[] = { 0x02, 'T', 'I', '-', 'N', 's', 'p', 'i', 'r', 'e', 0x00 };
    uint8_t rec[1 + 109];

    info_record(rec, run_level, battery, charging, hw_type);
    q_ack(HOST_SID_2, 3, 0x4020);
    q_dev(0x4020, HOST_SID_2, 1, rec, sizeof rec);
    q_ack(HOST_SID_2, 4, 0x4020);
    q_dev(0x4020, HOST_SID_2, 1, name, sizeof name);
}

/* The extension answer device-info command 03 gives: its request rides the
   already-selected info service, sequence 5. */
static inline void q_extension(const void *ext, size_t n) {
    q_ack(HOST_SID_2, 5, 0x4020);
    q_dev(0x4020, HOST_SID_2, 1, ext, n);
}

/* ------------------------------------------------------------------ */
/* Running a command with its stdout captured, so a receipt can be
   asserted.  Diagnostics stay on stderr and keep their messages. */

static inline int capture_stdout(tiu_buf *out, int (*fn)(int, char **), int argc, char **argv) {
    uint8_t chunk[4096];
    int fds[2], saved;
    ssize_t got;
    int rc;

    if (pipe(fds) != 0) {
        wire_fails++;
        printf("FAIL: cannot capture stdout\n");
        return -1;
    }
    fflush(stdout);
    saved = dup(STDOUT_FILENO);
    dup2(fds[1], STDOUT_FILENO);
    close(fds[1]);
    rc = fn(argc, argv);
    fflush(stdout);
    dup2(saved, STDOUT_FILENO);
    close(saved);
    while ((got = read(fds[0], chunk, sizeof chunk)) > 0) {
        if (tiu_buf_append(out, chunk, (size_t)got) != TIU_OK) break;
    }
    close(fds[0]);
    return rc;
}

/* Runs a command entry point, discarding its stdout (the receipt is asserted
   elsewhere); diagnostics stay on stderr. */
static inline int discard_stdout(int (*fn)(int, char **), int argc, char **argv) {
    tiu_buf tmp;
    int rc;
    tiu_buf_init(&tmp);
    rc = capture_stdout(&tmp, fn, argc, argv);
    tiu_buf_free(&tmp);
    return rc;
}

static inline tiu_session *open_ready(void) {
    tiu_session *s = NULL;

    tiu_mock_reset();
    if (tiu_transport_select("mock") != TIU_OK) {
        wire_fails++;
        printf("FAIL: cannot select the mock transport\n");
        return NULL;
    }
    q_open_14();
    if (tiu_session_open(&s) != TIU_OK) {
        wire_fails++;
        printf("FAIL: session open: %s\n", tiu_error_str());
        return NULL;
    }
    return s;
}

#endif
