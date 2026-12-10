/* Session bring-up and remote filesystem, driven through the mock transport.
 *
 * Every byte the "device" sends is queued by hand from the wire layout in the
 * reports, and every byte the host sends is checked afterwards.  Nothing here
 * touches a calculator.
 *
 * Built on its own (-DTIU_TEST_STUBS) the test supplies stand-ins for link.c
 * and the mock transport, which live in other modules.  Built against the real
 * modules - which is what the normal build does - the same assertions run on
 * those.  The stand-ins model the frame layout only, not the real checksums:
 * both ends here use the same placeholder, and the checksum algorithms are
 * link.c's own business.
 */
#include "common/buf.h"
#include "common/endian.h"
#include "common/err.h"
#include "dev/fs.h"
#include "dev/link.h"
#include "dev/session.h"
#include "dev/transport.h"
#include <stdio.h>
#include <string.h>

#define HOST_ADDR 0x6400
#define DEV_ADDR  0x6401
#define SID_ECHO  0x4002
#define SID_ADDR  0x4003
#define SID_LOGIN 0x4050
#define SID_DROP  0x40DE
#define SID_FS    0x4060
#define SID_DEV   0x8013         /* the calculator's own SID for its LOGIN call */

/* Host service ids the session is expected to hand out: 0x8001 for the echo
   bring-up, 0x8002 for the first service the caller asks for. */
#define HOST_SID_1 0x8001
#define HOST_SID_2 0x8002
/* One probe on the echo service plus one for the disconnect that retires it,
   so the first file-manager request carries sequence 3. */
#define SEQ_AFTER_OPEN 3

static int fails;
static int checks;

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

#define CHECK_BYTES(got, n, want) check_bytes((got), (n), (want), sizeof (want), #got, __LINE__)

/* ------------------------------------------------------------------ */
#ifdef TIU_TEST_STUBS
/* Stand-ins for link.c and mock.c. */

static tiu_buf g_queue;
static size_t  g_queue_off;
static tiu_buf g_sent;
static const tiu_transport_ops *g_active;

uint8_t tiu_link_header_checksum(const uint8_t *hdr) {
    uint8_t sum = 0;
    int i;
    for (i = 0; i < 15; i++) sum = (uint8_t)(sum + hdr[i]);
    return sum;
}

uint16_t tiu_link_data_checksum(const void *data, size_t n) {
    const uint8_t *p = data;
    uint16_t sum = 0;
    size_t i;
    for (i = 0; i < n; i++) sum = (uint16_t)(sum + p[i]);
    return sum;
}

size_t tiu_link_encode(const tiu_link_hdr *h, const void *data, size_t n, void *out,
                       size_t cap) {
    uint8_t *p = out;
    size_t total = TIU_LINK_HDR + n;
    if (n >= 0xFF || cap < total) return 0;
    tiu_wr16be(p + 0, TIU_LINK_MAGIC);
    tiu_wr16be(p + 2, h->src_addr);
    tiu_wr16be(p + 4, h->src_sid);
    tiu_wr16be(p + 6, h->dst_addr);
    tiu_wr16be(p + 8, h->dst_sid);
    tiu_wr16be(p + 10, tiu_link_data_checksum(data, n));
    p[12] = (uint8_t)n;
    p[13] = h->ack;
    p[14] = h->seq;
    p[15] = tiu_link_header_checksum(p);
    if (n) memcpy(p + TIU_LINK_HDR, data, n);
    return total;
}

static int stub_open(void **ctx) {
    *ctx = NULL;
    return 0;
}

static void stub_close(void *ctx) { (void)ctx; }

static int stub_write(void *ctx, const void *buf, size_t len, size_t *done) {
    (void)ctx;
    if (tiu_buf_append(&g_sent, buf, len) != TIU_OK) return 1;
    *done = len;
    return 0;
}

static int stub_read(void *ctx, void *buf, size_t len, size_t *got) {
    size_t avail = g_queue.len - g_queue_off;
    (void)ctx;
    if (len > avail) len = avail;
    if (len) memcpy(buf, g_queue.data + g_queue_off, len);
    g_queue_off += len;
    *got = len;
    return 0;
}

static int stub_ids(void *ctx, uint16_t *vid, uint16_t *pid) {
    (void)ctx;
    *vid = 0x0451;
    *pid = 0xE012;
    return 0;
}

static const tiu_transport_ops g_mock_ops = {
    "mock", stub_open, stub_close, stub_write, stub_read, stub_ids
};

const tiu_transport_ops *tiu_transport_mock(void) { return &g_mock_ops; }

int tiu_transport_select(const char *name) {
    g_active = (name && strcmp(name, "mock") == 0) ? &g_mock_ops : NULL;
    return g_active ? TIU_OK : TIU_E_USAGE;
}

const tiu_transport_ops *tiu_transport_active(void) { return g_active; }

void tiu_mock_reset(void) {
    tiu_buf_reset(&g_queue);
    tiu_buf_reset(&g_sent);
    g_queue_off = 0;
}

int tiu_mock_queue_response(const void *bytes, size_t n) {
    return tiu_buf_append(&g_queue, bytes, n);
}

const tiu_buf *tiu_mock_sent(void) { return &g_sent; }
#endif
/* ------------------------------------------------------------------ */

static uint16_t g_host_sid;   /* service id the session should be using */
static uint8_t  g_seq;        /* next sequence number the host should use */

typedef struct {
    tiu_link_hdr   hd;
    const uint8_t *data;
    size_t         len;
} wire_frame;

/* Walks the sent log frame by frame.  Only small frames are produced here. */
static int wire_next(const tiu_buf *b, size_t *off, wire_frame *f) {
    const uint8_t *p;
    size_t total;

    if (*off + TIU_LINK_HDR > b->len) return 0;
    p = b->data + *off;
    if (p[12] == 0xFF) return 0;
    total = TIU_LINK_HDR + p[12];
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
    f->data = p + TIU_LINK_HDR;
    f->len = p[12];
    *off += total;
    return 1;
}

static size_t wire_count(const tiu_buf *b, size_t from) {
    size_t off = from, n = 0;
    wire_frame f;
    while (wire_next(b, &off, &f)) n++;
    return n;
}

/* ------------------------------------------------------------------ */
/* Queueing what the calculator would send.                            */

/* Appends one frame to a byte stream. */
static int enc_frame(tiu_buf *out, uint16_t src_addr, uint16_t dst_addr, uint16_t src_sid,
                     uint16_t dst_sid, uint8_t ack, uint8_t seq, const void *data, size_t n) {
    uint8_t frame[TIU_LINK_HDR + 300];
    tiu_link_hdr h;
    size_t len;

    memset(&h, 0, sizeof h);
    h.magic = TIU_LINK_MAGIC;
    h.src_addr = src_addr;
    h.src_sid = src_sid;
    h.dst_addr = dst_addr;
    h.dst_sid = dst_sid;
    h.data_size = (uint8_t)n;
    h.ack = ack;
    h.seq = seq;
    h.data_checksum = tiu_link_data_checksum(data, n);
    len = tiu_link_encode(&h, data, n, frame, sizeof frame);
    if (len == 0) {
        fails++;
        printf("FAIL: cannot encode a %zu byte test frame\n", n);
        return TIU_E_FORMAT;
    }
    return tiu_buf_append(out, frame, len);
}

static void q_raw(uint16_t src_addr, uint16_t dst_addr, uint16_t src_sid, uint16_t dst_sid,
                  uint8_t ack, uint8_t seq, const void *data, size_t n) {
    tiu_buf stream;
    int rc;

    tiu_buf_init(&stream);
    rc = enc_frame(&stream, src_addr, dst_addr, src_sid, dst_sid, ack, seq, data, n);
    if (rc == TIU_OK) rc = tiu_mock_queue_response(stream.data, stream.len);
    if (rc != TIU_OK) {
        fails++;
        printf("FAIL: cannot queue a test frame\n");
    }
    tiu_buf_free(&stream);
}

static void q_dev(uint16_t src_sid, uint16_t dst_sid, uint8_t seq, const void *data, size_t n) {
    q_raw(DEV_ADDR, HOST_ADDR, src_sid, dst_sid, 0, seq, data, n);
}

static void q_ack(uint16_t host_sid, uint8_t seq, uint16_t payload) {
    uint8_t p[2];
    tiu_wr16be(p, payload);
    q_raw(DEV_ADDR, HOST_ADDR, seq ? 0x00FF : 0x00FE, host_sid, 0x0A, seq, p, sizeof p);
}

/* Link acknowledgement for the host's next data packet. */
static void q_grant(uint16_t dev_sid) { q_ack(g_host_sid, g_seq++, dev_sid); }

/* Acknowledgement plus a reply payload: one request, one answer. */
static void q_answer(uint16_t dev_sid, const void *reply, size_t n) {
    q_grant(dev_sid);
    q_dev(dev_sid, g_host_sid, 1, reply, n);
}

/* An unsolicited payload, the way a whole-file read pushes its chunks. */
static void q_push(uint16_t dev_sid, const void *reply, size_t n) {
    q_dev(dev_sid, g_host_sid, 1, reply, n);
}

static const uint8_t ECHO_PROBE[] = { 0x00, 'r', 'e', 'a', 'd', 'y', 0x00 };
static const uint8_t PING_PROBE[] = { 0x00, 'p', 'i', 'n', 'g', 0x00 };
static const uint8_t LOGIN_CALL[] = { 0x02, 0x00, 0x00, 0x00, 0x00, 0x00 };
static const uint8_t LOGIN_DROP[] = { 0x80, 0x00 };

/* One complete bring-up, in the order the calculator sends it: address
   request, its LOGIN call, the login disconnect, then the echo answer.  A
   queued mock hands bytes over as fast as they are asked for, so the whole
   sequence has to be laid out before the call. */
static void q_open_14(void) {
    q_raw(0, 0, SID_ADDR, SID_ADDR, 0, 1, NULL, 0);
    q_dev(SID_DEV, SID_LOGIN, 1, LOGIN_CALL, sizeof LOGIN_CALL);
    q_dev(SID_DROP, SID_LOGIN, 1, LOGIN_DROP, sizeof LOGIN_DROP);
    q_ack(HOST_SID_1, 1, SID_ECHO);
    q_dev(SID_ECHO, HOST_SID_1, 1, ECHO_PROBE, sizeof ECHO_PROBE);
}

static tiu_session *open_ready(void) {
    tiu_session *s = NULL;

    tiu_mock_reset();
    if (tiu_transport_select("mock") != TIU_OK) {
        fails++;
        printf("FAIL: cannot select the mock transport\n");
        return NULL;
    }
    g_host_sid = HOST_SID_1;
    g_seq = 1;
    q_open_14();
    if (tiu_session_open(&s) != TIU_OK) {
        fails++;
        printf("FAIL: session open: %s\n", tiu_error_str());
        return NULL;
    }
    g_host_sid = HOST_SID_2;
    g_seq = SEQ_AFTER_OPEN;
    return s;
}

/* ------------------------------------------------------------------ */
/* 1. The bring-up sequence, in order.                                 */

static void test_login_sequence(void) {
    static const uint8_t assign[] = { 0x64, 0x01, 0xFF, 0x00 };
    static const uint8_t refused[] = { 0x40, 0x50 };
    static const uint8_t echo_sid[] = { 0x80, 0x01 };
    tiu_session *s = NULL;
    const tiu_buf *sent;
    wire_frame f;
    size_t off = 0;

    tiu_mock_reset();
    CHECK(tiu_transport_select("mock") == TIU_OK);
    q_open_14();
    CHECK(tiu_session_open(&s) == TIU_OK);
    if (!s) return;
    sent = tiu_mock_sent();

    /* Step 2: assign the address, one four-byte packet addressed to the address
       service on both sides.  It is never acknowledged, so the sequence stays
       at 1. */
    CHECK(wire_next(sent, &off, &f));
    CHECK(f.hd.magic == TIU_LINK_MAGIC);
    CHECK(f.hd.src_addr == HOST_ADDR);
    CHECK(f.hd.dst_addr == DEV_ADDR);
    CHECK(f.hd.src_sid == SID_ADDR);
    CHECK(f.hd.dst_sid == SID_ADDR);
    CHECK(f.hd.ack == 0);
    CHECK(f.hd.seq == 1);
    CHECK_BYTES(f.data, f.len, assign);

    /* Step 3: the login call is refused, not ignored. */
    CHECK(wire_next(sent, &off, &f));
    CHECK(f.hd.src_addr == HOST_ADDR);
    CHECK(f.hd.src_sid == 0x00D3);
    CHECK(f.hd.dst_sid == SID_DEV);
    CHECK(f.hd.ack == 0x0A);
    CHECK(f.hd.seq == 1);
    CHECK_BYTES(f.data, f.len, refused);

    /* Step 4: the optional service disconnect is acknowledged. */
    CHECK(wire_next(sent, &off, &f));
    CHECK(f.hd.src_sid == 0x00FF);
    CHECK(f.hd.dst_sid == SID_DROP);
    CHECK(f.hd.ack == 0x0A);
    CHECK(f.hd.seq == 1);
    CHECK_BYTES(f.data, f.len, refused);

    /* Step 5: the echo probe on a fresh host SID, then our acknowledgement of
       the echo reply itself. */
    CHECK(wire_next(sent, &off, &f));
    CHECK(f.hd.src_sid == HOST_SID_1);
    CHECK(f.hd.dst_sid == SID_ECHO);
    CHECK(f.hd.ack == 0);
    CHECK(f.hd.seq == 1);
    CHECK_BYTES(f.data, f.len, ECHO_PROBE);
    CHECK(wire_next(sent, &off, &f));
    CHECK(f.hd.src_sid == 0x00FF);
    CHECK(f.hd.dst_sid == SID_ECHO);
    CHECK(f.hd.ack == 0x0A);
    CHECK(f.hd.seq == 1);
    CHECK_BYTES(f.data, f.len, echo_sid);
    CHECK(wire_count(sent, off) == 0);

    /* The echo service stays selected, so a ping is one more round trip on it
       with no new service id. */
    q_ack(HOST_SID_1, 2, SID_ECHO);
    q_dev(SID_ECHO, HOST_SID_1, 1, PING_PROBE, sizeof PING_PROBE);
    CHECK(tiu_session_ping(s) == TIU_OK);
    CHECK(wire_next(sent, &off, &f));
    CHECK(f.hd.src_sid == HOST_SID_1);
    CHECK(f.hd.dst_sid == SID_ECHO);
    CHECK(f.hd.seq == 2);
    CHECK_BYTES(f.data, f.len, PING_PROBE);
    CHECK(wire_next(sent, &off, &f));
    CHECK(f.hd.src_sid == 0x00FF);
    CHECK(wire_count(sent, off) == 0);

    /* Closing retires the echo service. */
    tiu_session_close(s);
    CHECK(wire_next(sent, &off, &f));
    CHECK(f.hd.src_sid == SID_DROP);
    CHECK(f.hd.dst_sid == SID_ECHO);
    CHECK(f.hd.seq == 3);
    CHECK_BYTES(f.data, f.len, echo_sid);
    CHECK(wire_count(sent, off) == 0);
}

/* 2. An OS that never asks to log in: the address is assigned a second time
      because the LINK LOGIN window closed on silence.  A queued mock cannot
      hold bytes back, so the echo that follows has no answer and the open
      fails cleanly - what matters here is the shape of what was sent. */
static void test_login_absent(void) {
    tiu_session *s = NULL;
    const tiu_buf *sent;
    wire_frame f;
    size_t off = 0;
    int assigns = 0, nacks = 0, probes = 0, frames = 0;

    tiu_mock_reset();
    CHECK(tiu_transport_select("mock") == TIU_OK);
    q_raw(0, 0, SID_ADDR, SID_ADDR, 0, 1, NULL, 0);   /* the request, and then silence */
    CHECK(tiu_session_open(&s) != TIU_OK);
    CHECK(s == NULL);

    sent = tiu_mock_sent();
    while (wire_next(sent, &off, &f)) {
        frames++;
        if (f.hd.src_sid == SID_ADDR) assigns++;
        if (f.hd.src_sid == 0x00D3) nacks++;
        if (f.hd.src_sid == HOST_SID_1) {
            probes++;
            CHECK_BYTES(f.data, f.len, ECHO_PROBE);
        }
    }
    CHECK(frames == 3);            /* assign, assign, echo probe */
    CHECK(assigns == 2);           /* OS 1.1 gets a second assignment */
    CHECK(nacks == 0);             /* there was nothing to refuse */
    CHECK(probes == 1);
    CHECK(off == sent->len);
}

/* ------------------------------------------------------------------ */
/* 3. A directory listing.                                             */

/* One record, byte for byte from the reported layout:
 *   10 00 <len> <name> 00 <size 4> <date 4> <dir 1> 00
 * "notes.tns" is nine characters, so the name field is ten bytes and the whole
 * record is 23 bytes with len = 20. */
static const uint8_t ENTRY_FILE[] = {
    0x10, 0x00, 0x14,
    'n', 'o', 't', 'e', 's', '.', 't', 'n', 's', 0x00,
    0x00, 0x00, 0x04, 0x00,            /* size 1024 */
    0x00, 0x00, 0x10, 0x00,            /* date 4096, seconds since reset */
    0x00,                              /* not a directory */
    0x00
};

/* A folder with a four-character name: the field is padded to nine bytes, which
   is exactly why the parse is driven by the length byte. */
static const uint8_t ENTRY_DIR[] = {
    0x10, 0x00, 0x13,
    'd', 'o', 'c', 's', 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0xAB, 0xCD,
    0x01,
    0x00
};

/* A name longer than nine characters: eleven bytes of field, len = 21. */
static const uint8_t ENTRY_LONG[] = {
    0x10, 0x00, 0x15,
    'a', 'b', 'c', 'd', 'e', 'f', '.', 'g', 'h', 'i', 0x00,
    0x00, 0x00, 0x00, 0x2A,
    0x00, 0x00, 0x00, 0x07,
    0x00,
    0x00
};

static void test_dir_listing(void) {
    static const uint8_t ok[] = { 0xFF, 0x00 };
    static const uint8_t end[] = { 0xFF, 0x11 };
    tiu_session *s = open_ready();
    tiu_dev_list list;

    if (!s) return;
    memset(&list, 0, sizeof list);
    q_answer(SID_FS, ok, sizeof ok);
    q_answer(SID_FS, ENTRY_FILE, sizeof ENTRY_FILE);
    q_answer(SID_FS, ENTRY_DIR, sizeof ENTRY_DIR);
    q_answer(SID_FS, ENTRY_LONG, sizeof ENTRY_LONG);
    q_answer(SID_FS, end, sizeof end);
    q_answer(SID_FS, ok, sizeof ok);

    CHECK(tiu_fs_list(s, "/", &list) == TIU_OK);
    CHECK(list.n == 3);
    if (list.n != 3) {
        printf("  listing failed: %s (%zu entries)\n", tiu_error_str(), list.n);
        tiu_dev_list_free(&list);
        tiu_session_close(s);
        return;
    }
    CHECK(strcmp(list.v[0].name, "notes.tns") == 0);
    CHECK(list.v[0].size == 1024);
    CHECK(list.v[0].date == 4096);
    CHECK(!list.v[0].is_dir);
    CHECK(strcmp(list.v[1].name, "docs") == 0);
    CHECK(list.v[1].size == 0);
    CHECK(list.v[1].date == 0xABCD);
    CHECK(list.v[1].is_dir);
    CHECK(strcmp(list.v[2].name, "abcdef.ghi") == 0);
    CHECK(list.v[2].size == 42);
    CHECK(list.v[2].date == 7);
    CHECK(!list.v[2].is_dir);

    tiu_dev_list_free(&list);
    CHECK(list.v == NULL);
    CHECK(list.n == 0);
    tiu_session_close(s);
}

/* The request bytes of each listing step, including the padding. */
static void test_dir_requests(void) {
    static const uint8_t ok[] = { 0xFF, 0x00 };
    static const uint8_t end[] = { 0xFF, 0x11 };
    static const uint8_t first[] = { 0x0D, '/', 0, 0, 0, 0, 0, 0, 0, 0, 0 };
    static const uint8_t next[] = { 0x0E };
    static const uint8_t last[] = { 0x0F };
    tiu_session *s = open_ready();
    tiu_dev_list list;
    const tiu_buf *sent;
    wire_frame f;
    size_t off, mark;
    int seen = 0;

    if (!s) return;
    memset(&list, 0, sizeof list);
    mark = tiu_mock_sent()->len;
    q_answer(SID_FS, ok, sizeof ok);
    q_answer(SID_FS, end, sizeof end);
    q_answer(SID_FS, ok, sizeof ok);
    CHECK(tiu_fs_list(s, "/", &list) == TIU_OK);
    CHECK(list.n == 0);

    sent = tiu_mock_sent();
    off = mark;
    while (wire_next(sent, &off, &f)) {
        if (f.hd.src_sid != HOST_SID_2) continue;    /* skips ACKs and the disconnect */
        CHECK(f.hd.dst_sid == SID_FS);
        if (seen == 0) CHECK_BYTES(f.data, f.len, first);
        else if (seen == 1) CHECK_BYTES(f.data, f.len, next);
        else if (seen == 2) CHECK_BYTES(f.data, f.len, last);
        seen++;
    }
    CHECK(seen == 3);
    tiu_dev_list_free(&list);
    tiu_session_close(s);
}

/* ------------------------------------------------------------------ */
/* 4. Whole-file read.                                                 */

static void fill(uint8_t *p, size_t n) {
    size_t i;
    for (i = 0; i < n; i++) p[i] = (uint8_t)(i * 7u + 3u);
}

static void test_file_get(void) {
    static const uint8_t open[] = {
        0x03, 0x01, 0, 0, 0, 0, 0, 0, 0, 0, 0,   /* nine zero bytes */
        0x00, 0x00, 0x01, 0x05                  /* 261 bytes */
    };
    static const uint8_t get_cmd[] = { 0x07, 0x01, '/', 'a', '.', 't', 'n', 's', 0, 0, 0, 0 };
    static const uint8_t go[] = { 0x04 };
    static const uint8_t shut[] = { 0xFF, 0x00 };
    uint8_t chunk1[1 + 253], chunk2[1 + 8], file[261];
    tiu_session *s = open_ready();
    tiu_buf out;
    const tiu_buf *sent;
    wire_frame f;
    size_t off, mark;
    int seen = 0;

    if (!s) return;
    tiu_buf_init(&out);
    fill(file, sizeof file);
    chunk1[0] = 0x05;
    memcpy(chunk1 + 1, file, 253);
    chunk2[0] = 0x05;
    memcpy(chunk2 + 1, file + 253, 8);

    mark = tiu_mock_sent()->len;
    q_answer(SID_FS, open, sizeof open);        /* open for read */
    q_grant(SID_FS);                            /* the 0x04 gets no payload back */
    q_push(SID_FS, chunk1, sizeof chunk1);
    q_push(SID_FS, chunk2, sizeof chunk2);
    q_grant(SID_FS);                            /* the closing result */

    CHECK(tiu_fs_get(s, "/a.tns", &out) == TIU_OK);
    CHECK(out.len == sizeof file);
    if (out.len == sizeof file) CHECK(memcmp(out.data, file, sizeof file) == 0);
    else printf("  get failed: %s (%zu bytes)\n", tiu_error_str(), out.len);

    sent = tiu_mock_sent();
    off = mark;
    while (wire_next(sent, &off, &f)) {
        if (f.hd.src_sid != HOST_SID_2) continue;
        /* The contents travel the other way, so the host sends only these
           three: the request, the go-ahead and the closing result. */
        if (seen == 0) CHECK_BYTES(f.data, f.len, get_cmd);
        else if (seen == 1) CHECK_BYTES(f.data, f.len, go);
        else if (seen == 2) CHECK_BYTES(f.data, f.len, shut);
        seen++;
    }
    CHECK(seen == 3);

    tiu_buf_free(&out);
    tiu_session_close(s);
}

/* 5. Whole-file write. */
static void test_file_put(void) {
    static const uint8_t ok[] = { 0xFF, 0x00 };
    static const uint8_t ready[] = { 0x04 };
    static const uint8_t put_cmd[] = {
        0x03, 0x01, '/', 'a', '.', 't', 'n', 's', 0, 0, 0,
        0x00, 0x00, 0x01, 0x05
    };
    uint8_t chunk1[1 + 253], chunk2[1 + 8], file[261];
    tiu_session *s = open_ready();
    const tiu_buf *sent;
    wire_frame f;
    size_t off, mark;
    int seen = 0;

    if (!s) return;
    fill(file, sizeof file);
    chunk1[0] = 0x05;
    memcpy(chunk1 + 1, file, 253);
    chunk2[0] = 0x05;
    memcpy(chunk2 + 1, file + 253, 8);

    mark = tiu_mock_sent()->len;
    q_answer(SID_FS, ready, sizeof ready);      /* open for write */
    q_grant(SID_FS);
    q_grant(SID_FS);
    q_push(SID_FS, ok, sizeof ok);              /* the result after the last chunk */

    CHECK(tiu_fs_put(s, "/a.tns", file, sizeof file) == TIU_OK);

    sent = tiu_mock_sent();
    off = mark;
    while (wire_next(sent, &off, &f)) {
        if (f.hd.src_sid != HOST_SID_2) continue;
        if (seen == 0) CHECK_BYTES(f.data, f.len, put_cmd);
        else if (seen == 1) CHECK_BYTES(f.data, f.len, chunk1);
        else if (seen == 2) CHECK_BYTES(f.data, f.len, chunk2);
        seen++;
    }
    CHECK(seen == 3);
    CHECK(off == sent->len);
    tiu_session_close(s);
}

/* A zero-length write opens the file and sends nothing else. */
static void test_file_put_empty(void) {
    /* READY, then the result the device sends after the (absent) contents. The
       result is read unconditionally: leaving it queued makes the next command
       consume it, which is how a refused delete once looked like success. */
    static const uint8_t ready[] = { 0x04 };
    static const uint8_t result[] = { 0xFF, 0x00 };
    tiu_session *s = open_ready();
    const tiu_buf *sent;
    wire_frame f;
    size_t off, mark;
    int data_frames = 0;

    if (!s) return;
    mark = tiu_mock_sent()->len;
    q_answer(SID_FS, ready, sizeof ready);
    q_answer(SID_FS, result, sizeof result);
    CHECK(tiu_fs_put(s, "/e.tns", "", 0) == TIU_OK);
    sent = tiu_mock_sent();
    off = mark;
    while (wire_next(sent, &off, &f)) {
        if (f.hd.src_sid != HOST_SID_2) continue;
        data_frames++;
        CHECK(f.data[0] == 0x03);
    }
    CHECK(data_frames == 1);
    tiu_session_close(s);
}

/* ------------------------------------------------------------------ */
/* 6. Simple commands: layout and error codes.                         */

static void test_simple_commands(void) {
    static const uint8_t ok[] = { 0xFF, 0x00 };
    static const uint8_t missing[] = { 0xFF, 0x0A };
    static const uint8_t no_ext[] = { 0xFF, 0x15 };
    static const uint8_t attr[] = {
        0x20,
        0x00, 0x00, 0x08, 0x00,      /* size 2048 */
        0x00, 0x00, 0x00, 0x2A,      /* date 42 */
        0x00,                        /* not a directory */
        0x00
    };
    static const uint8_t del_cmd[] = { 0x09, 0x01, '/', 'x', '.', 't', 'n', 's', 0, 0, 0, 0 };
    tiu_session *s = open_ready();
    tiu_dev_entry e;
    const tiu_buf *sent;
    wire_frame f;
    size_t off, mark;
    int seen = 0;

    if (!s) return;
    memset(&e, 0, sizeof e);
    mark = tiu_mock_sent()->len;
    q_answer(SID_FS, ok, sizeof ok);             /* delete */
    q_answer(SID_FS, missing, sizeof missing);   /* delete again: no file */
    q_answer(SID_FS, attr, sizeof attr);         /* attribute lookup */
    q_answer(SID_FS, no_ext, sizeof no_ext);     /* mkdir onto a bare name */

    CHECK(tiu_fs_delete(s, "/x.tns") == TIU_OK);
    CHECK(tiu_fs_delete(s, "/x.tns") == TIU_E_DEVICE);
    CHECK(strstr(tiu_error_str(), "0x0A") != NULL);
    CHECK(strstr(tiu_error_str(), "/x.tns") != NULL);   /* the message names the path */
    CHECK(tiu_fs_attr(s, "/x.tns", &e) == TIU_OK);
    CHECK(e.size == 2048);
    CHECK(e.date == 42);
    CHECK(!e.is_dir);
    CHECK(strcmp(e.name, "x.tns") == 0);
    CHECK(tiu_fs_mkdir(s, "/x.tns") == TIU_E_DEVICE);
    CHECK(strstr(tiu_error_str(), "0x15") != NULL);

    sent = tiu_mock_sent();
    off = mark;
    while (wire_next(sent, &off, &f)) {
        if (f.hd.src_sid != HOST_SID_2) continue;
        if (seen == 0) CHECK_BYTES(f.data, f.len, del_cmd);
        seen++;
    }
    CHECK(seen == 4);
    tiu_session_close(s);
}

/* Copy and move carry two padded paths. */
static void test_two_paths(void) {
    static const uint8_t ok[] = { 0xFF, 0x00 };
    static const uint8_t copy_cmd[] = {
        0x0C, 0x01,
        '/', 'a', '.', 't', 'n', 's', 0, 0, 0,
        '/', 'b', '.', 't', 'n', 's', 0, 0, 0,
        0x00
    };
    static const uint8_t move_cmd[] = {
        0x21, 0x01,
        '/', 'a', '.', 't', 'n', 's', 0, 0, 0,
        '/', 'b', '.', 't', 'n', 's', 0, 0, 0,
        0x00
    };
    tiu_session *s = open_ready();
    const tiu_buf *sent;
    wire_frame f;
    size_t off, mark;
    int seen = 0;

    if (!s) return;
    mark = tiu_mock_sent()->len;
    q_answer(SID_FS, ok, sizeof ok);
    q_answer(SID_FS, ok, sizeof ok);
    CHECK(tiu_fs_copy(s, "/a.tns", "/b.tns") == TIU_OK);
    CHECK(tiu_fs_move(s, "/a.tns", "/b.tns") == TIU_OK);

    sent = tiu_mock_sent();
    off = mark;
    while (wire_next(sent, &off, &f)) {
        if (f.hd.src_sid != HOST_SID_2) continue;
        if (seen == 0) CHECK_BYTES(f.data, f.len, copy_cmd);
        if (seen == 1) CHECK_BYTES(f.data, f.len, move_cmd);
        seen++;
    }
    CHECK(seen == 2);
    tiu_session_close(s);
}

/* ------------------------------------------------------------------ */
/* 7. Rubbish replies produce errors, never crashes.                    */

/* The listing never starts, because the first reply is junk. */
static void expect_start_failure(const uint8_t *reply, size_t n, const char *what) {
    tiu_session *s = open_ready();
    tiu_dev_list list;

    if (!s) return;
    memset(&list, 0, sizeof list);
    q_answer(SID_FS, reply, n);
    checks++;
    if (tiu_fs_list(s, "/", &list) == TIU_OK || list.n != 0 || list.v != NULL) {
        fails++;
        printf("FAIL: %s was accepted\n", what);
    }
    tiu_dev_list_free(&list);
    tiu_session_close(s);
}

/* The listing starts, then one bad record arrives. */
static void expect_entry_failure(const uint8_t *record, size_t n, const char *what) {
    static const uint8_t ok[] = { 0xFF, 0x00 };
    tiu_session *s = open_ready();
    tiu_dev_list list;

    if (!s) return;
    memset(&list, 0, sizeof list);
    q_answer(SID_FS, ok, sizeof ok);
    q_answer(SID_FS, record, n);
    checks++;
    if (tiu_fs_list(s, "/", &list) == TIU_OK) {
        fails++;
        printf("FAIL: %s was accepted\n", what);
    }
    tiu_dev_list_free(&list);
    tiu_session_close(s);
}

static void test_bad_replies(void) {
    static const uint8_t one_byte[] = { 0xFF };
    static const uint8_t garbage[] = { 0x12, 0x34 };
    static const uint8_t missing[] = { 0xFF, 0x0A };
    static const uint8_t bad_len[] = {
        0x10, 0x00, 0xFF,
        'a', 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00
    };
    static const uint8_t unterminated[] = {
        0x10, 0x00, 0x13,
        'a', 'a', 'a', 'a', 'a', 'a', 'a', 'a', 'a',
        0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00
    };
    static const uint8_t bad_tail[] = {
        0x10, 0x00, 0x13,
        'a', 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x02, 0x00, 0x07
    };
    static const uint8_t dir_flag[] = {
        0x10, 0x00, 0x13,
        'a', 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x02, 0x09, 0x00
    };
    size_t cut;

    expect_start_failure(one_byte, sizeof one_byte, "a one-byte result");
    expect_start_failure(garbage, sizeof garbage, "an unknown result");
    expect_start_failure(missing, sizeof missing, "a refusal");
    /* Truncate a valid record at every length. */
    for (cut = 0; cut < sizeof ENTRY_FILE; cut++)
        expect_entry_failure(ENTRY_FILE, cut, "a truncated directory entry");
    expect_entry_failure(bad_len, sizeof bad_len, "an impossible record length");
    expect_entry_failure(unterminated, sizeof unterminated, "an unterminated name");
    expect_entry_failure(bad_tail, sizeof bad_tail, "a non-zero trailer");
    expect_entry_failure(dir_flag, sizeof dir_flag, "a nonsense directory flag");
    expect_entry_failure(garbage, sizeof garbage, "an unknown record type");
    expect_entry_failure(one_byte, sizeof one_byte, "a truncated result");

    /* A listing whose wire simply goes silent. */
    {
        static const uint8_t ok[] = { 0xFF, 0x00 };
        tiu_session *s = open_ready();
        tiu_dev_list list;
        if (s) {
            memset(&list, 0, sizeof list);
            q_answer(SID_FS, ok, sizeof ok);
            CHECK(tiu_fs_list(s, "/", &list) != TIU_OK);
            tiu_dev_list_free(&list);
            tiu_session_close(s);
        }
    }
}

/* Frames that are cut in half or carry bad checksums are rejected. */
static void test_bad_frames(void) {
    static const uint8_t ok[] = { 0xFF, 0x00 };

    /* Half a header: the read stalls after eight bytes. */
    {
        uint8_t half[8];
        tiu_session *s = open_ready();
        tiu_buf out;
        if (!s) return;
        tiu_buf_init(&out);
        memset(half, 0, sizeof half);
        q_grant(SID_FS);
        CHECK(tiu_mock_queue_response(half, sizeof half) == TIU_OK);
        CHECK(tiu_fs_get(s, "/a.tns", &out) != TIU_OK);
        CHECK(out.len == 0);
        tiu_buf_free(&out);
        tiu_session_close(s);
    }

    /* A payload byte flipped after the checksum was computed. */
    {
        uint8_t frame[TIU_LINK_HDR + 8];
        tiu_link_hdr h;
        size_t len, mark;
        tiu_session *s = open_ready();
        tiu_dev_list list;
        if (!s) return;
        memset(&list, 0, sizeof list);
        memset(&h, 0, sizeof h);
        h.magic = TIU_LINK_MAGIC;
        h.src_addr = DEV_ADDR;
        h.dst_addr = HOST_ADDR;
        h.src_sid = SID_FS;
        h.dst_sid = HOST_SID_2;
        h.data_size = (uint8_t)sizeof ok;
        h.seq = 1;
        h.data_checksum = tiu_link_data_checksum(ok, sizeof ok);
        len = tiu_link_encode(&h, ok, sizeof ok, frame, sizeof frame);
        CHECK(len > 0);
        frame[TIU_LINK_HDR] ^= 0xFF;
        mark = tiu_mock_sent()->len;
        q_grant(SID_FS);
        CHECK(tiu_mock_queue_response(frame, len) == TIU_OK);
        CHECK(tiu_fs_list(s, "/", &list) != TIU_OK);
        /* The refused frame must not count as a listed entry. */
        CHECK(list.n == 0);
        /* The disconnect, the listing request, then the courtesy stop. */
        CHECK(wire_count(tiu_mock_sent(), mark) == 3);
        tiu_dev_list_free(&list);
        tiu_session_close(s);
    }

    /* A frame with the wrong magic. */
    {
        uint8_t frame[TIU_LINK_HDR + 8];
        tiu_link_hdr h;
        size_t len;
        tiu_session *s = open_ready();
        tiu_dev_list list;
        if (!s) return;
        memset(&list, 0, sizeof list);
        memset(&h, 0, sizeof h);
        h.magic = 0x1234;
        h.src_addr = DEV_ADDR;
        h.dst_addr = HOST_ADDR;
        h.src_sid = SID_FS;
        h.dst_sid = HOST_SID_2;
        h.data_size = (uint8_t)sizeof ok;
        h.seq = 1;
        h.data_checksum = tiu_link_data_checksum(ok, sizeof ok);
        /* encode() refuses to forge a wrong magic, so build a valid frame and
           then corrupt it on the wire, fixing the header checksum so the magic
           is the only thing wrong. That is the case under test. */
        h.magic = 0;
        len = tiu_link_encode(&h, ok, sizeof ok, frame, sizeof frame);
        CHECK(len > 0);
        frame[0] = 0x12;
        frame[1] = 0x34;
        frame[15] = tiu_link_header_checksum(frame);
        q_grant(SID_FS);
        CHECK(tiu_mock_queue_response(frame, len) == TIU_OK);
        CHECK(tiu_fs_list(s, "/", &list) != TIU_OK);
        tiu_dev_list_free(&list);
        tiu_session_close(s);
    }

    /* A write the device refuses at the open. */
    {
        static const uint8_t refused[] = { 0xFF, 0x14 };
        tiu_session *s = open_ready();
        if (!s) return;
        q_answer(SID_FS, refused, sizeof refused);
        CHECK(tiu_fs_put(s, "/a.tns", "x", 1) == TIU_E_DEVICE);
        CHECK(strstr(tiu_error_str(), "0x14") != NULL);
        tiu_session_close(s);
    }

    /* A failed read leaves the caller's buffer exactly as it was. */
    {
        static const uint8_t huge[] = {
            0x03, 0x01, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xFF, 0xFF, 0xFF, 0xFF
        };
        tiu_session *s = open_ready();
        tiu_buf out;
        if (!s) return;
        tiu_buf_init(&out);
        CHECK(tiu_buf_append(&out, "keep", 4) == TIU_OK);
        q_answer(SID_FS, huge, sizeof huge);
        CHECK(tiu_fs_get(s, "/a.tns", &out) != TIU_OK);
        CHECK(out.len == 4);
        CHECK(memcmp(out.data, "keep", 4) == 0);
        tiu_buf_free(&out);
        tiu_session_close(s);
    }

    /* A read that claims a four gigabyte file. */
    {
        static const uint8_t huge[] = {
            0x03, 0x01, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xFF, 0xFF, 0xFF, 0xFF
        };
        tiu_session *s = open_ready();
        tiu_buf out;
        if (!s) return;
        tiu_buf_init(&out);
        q_answer(SID_FS, huge, sizeof huge);
        CHECK(tiu_fs_get(s, "/a.tns", &out) == TIU_E_FORMAT);
        CHECK(out.len == 0);
        tiu_buf_free(&out);
        tiu_session_close(s);
    }

    /* A read that sends more bytes than it announced. */
    {
        static const uint8_t small[] = {
            0x03, 0x01, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x00, 0x00, 0x00, 0x02
        };
        static const uint8_t big_chunk[] = { 0x05, 1, 2, 3, 4, 5 };
        tiu_session *s = open_ready();
        tiu_buf out;
        if (!s) return;
        tiu_buf_init(&out);
        q_answer(SID_FS, small, sizeof small);
        q_grant(SID_FS);
        q_push(SID_FS, big_chunk, sizeof big_chunk);
        CHECK(tiu_fs_get(s, "/a.tns", &out) != TIU_OK);
        CHECK(out.len == 0);
        tiu_buf_free(&out);
        tiu_session_close(s);
    }

    /* The open reply is the wrong record type. */
    {
        static const uint8_t wrong[] = { 0x03, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 };
        tiu_session *s = open_ready();
        tiu_buf out;
        if (!s) return;
        tiu_buf_init(&out);
        q_answer(SID_FS, wrong, sizeof wrong);
        CHECK(tiu_fs_get(s, "/a.tns", &out) == TIU_E_FORMAT);
        tiu_buf_free(&out);
        tiu_session_close(s);
    }

    /* An empty payload where a result was due: a clean failure, not a hang. */
    {
        static const uint8_t ready_only[] = { 0x04 };
        tiu_session *s = open_ready();
        tiu_buf out;
        if (!s) return;
        tiu_buf_init(&out);
        q_answer(SID_FS, ready_only, sizeof ready_only);
        CHECK(tiu_fs_get(s, "/a.tns", &out) != TIU_OK);
        tiu_buf_free(&out);
        tiu_session_close(s);
    }
}

/* ------------------------------------------------------------------ */
/* 8. Arguments and device info.                                       */

static void test_arguments(void) {
    tiu_buf out;
    tiu_dev_list list;
    tiu_session *s = open_ready();

    tiu_buf_init(&out);
    list.v = NULL;
    list.n = 5;
    tiu_dev_list_free(&list);
    CHECK(list.v == NULL && list.n == 0);
    tiu_dev_list_free(NULL);

    if (!s) return;
    CHECK(tiu_fs_list(NULL, "/", &list) == TIU_E_USAGE);
    CHECK(tiu_fs_list(s, NULL, &list) == TIU_E_USAGE);
    CHECK(tiu_fs_list(s, "", &list) == TIU_E_USAGE);
    CHECK(tiu_fs_list(s, "/", NULL) == TIU_E_USAGE);
    CHECK(tiu_fs_get(s, NULL, &out) == TIU_E_USAGE);
    CHECK(tiu_fs_get(s, "/a.tns", NULL) == TIU_E_USAGE);
    CHECK(tiu_fs_put(s, "/a.tns", NULL, 1) == TIU_E_USAGE);
    CHECK(tiu_fs_attr(s, "/a.tns", NULL) == TIU_E_USAGE);
    CHECK(tiu_fs_copy(s, "/a.tns", NULL) == TIU_E_USAGE);
    CHECK(tiu_fs_move(s, NULL, "/b.tns") == TIU_E_USAGE);
    CHECK(tiu_fs_mkdir(s, "") == TIU_E_USAGE);
    CHECK(tiu_fs_rmdir(s, "") == TIU_E_USAGE);
    CHECK(tiu_session_call(NULL, SID_FS, "x", 1, NULL) == TIU_E_USAGE);
    CHECK(tiu_session_call(s, SID_FS, NULL, 1, NULL) == TIU_E_USAGE);
    CHECK(tiu_session_info(NULL, NULL) == TIU_E_USAGE);
    CHECK(tiu_session_ping(NULL) == TIU_E_USAGE);
    tiu_session_close(NULL);

    /* One message per packet: more than 254 bytes is refused, not split. */
    {
        uint8_t big[255];
        memset(big, 0, sizeof big);
        CHECK(tiu_session_call(s, SID_FS, big, sizeof big, NULL) == TIU_E_USAGE);
    }

    /* A path too long for one packet is refused before anything is sent. */
    {
        char path[400];
        memset(path, 'a', sizeof path - 1);
        path[0] = '/';
        path[sizeof path - 1] = '\0';
        CHECK(tiu_fs_delete(s, path) == TIU_E_USAGE);
    }
    tiu_buf_free(&out);
    tiu_session_close(s);
}

/* Command byte, then the 109-byte record: storage, memory, battery, versions,
   run level, screen, and the model byte at offset 64. */
static const uint8_t INFO_RECORD[] = {
    0x01,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x10, 0x00, 0x00,   /* flash free 1 MiB */
    0x00, 0x00, 0x00, 0x00, 0x00, 0x20, 0x00, 0x00,   /* flash total 2 MiB */
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x40, 0x00,   /* ram free 16 KiB */
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x80, 0x00,   /* ram total 32 KiB */
    0x7F,                                             /* battery */
    0x00,                                             /* padding */
    0x01,                                             /* charging */
    0x0C,                                             /* clock 12 MHz */
    0x01, 0x07, 0x00, 0x32,                           /* OS 1.7.50 */
    0x00, 0x00, 0x00, 0x01,                           /* boot1 */
    0x00, 0x00, 0x00, 0x02,                           /* boot2 */
    0x00, 0x00, 0x00, 0x01,                           /* hardware version */
    0x00, 0x02,                                       /* run level 2 */
    0x00, 0x00, 0x00, 0x00,                           /* lcd x, y */
    0x01, 0x40, 0x00, 0xD0,                           /* 320 x 208 */
    0x04,                                             /* bits per pixel */
    0x00,                                             /* sample mode */
    0x0E,                                             /* model: CAS */
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, /* partial electronic id */
    '1', '2', '3', '4', '5', '6', '7', '8', '9', '0', /* full electronic id */
    '1', '2', '3', '4', '5', '6', '7', '8', '9', '0',
    '1', '2', '3', '4', '5', '6', '7'
};

static void test_device_info(void) {
    static const uint8_t name[] = { 0x02, 'T', 'I', '-', 'N', 's', 'p', 'i', 'r', 'e', 0x00 };
    tiu_session *s = open_ready();
    tiu_dev_info d;

    if (!s) return;
    CHECK(sizeof INFO_RECORD == 1 + 109);
    memset(&d, 0, sizeof d);
    q_answer(0x4020, INFO_RECORD, sizeof INFO_RECORD);
    q_answer(0x4020, name, sizeof name);
    CHECK(tiu_session_info(s, &d) == TIU_OK);
    CHECK(d.storage_free == 0x100000u);
    CHECK(d.storage_total == 0x200000u);
    CHECK(d.ram_free == 0x4000u);
    CHECK(d.ram_total == 0x8000u);
    CHECK(d.battery == 0x7F);
    CHECK(d.charging);
    CHECK(d.clock_speed == 12);
    CHECK(d.os.major == 1 && d.os.minor == 7 && d.os.build == 50);
    CHECK(d.boot1.build == 1);
    CHECK(d.boot2.build == 2);
    CHECK(d.run_level == 2);
    CHECK(d.lcd_width == 320);
    CHECK(d.lcd_height == 208);
    CHECK(d.lcd_bpp == 4);
    CHECK(d.hw_type == 0x0E);
    CHECK(strcmp(d.name, "TI-Nspire") == 0);
    tiu_session_close(s);
}

/* A calculator that answers the record but not the name still reports. */
static void test_device_info_no_name(void) {
    static const uint8_t no_name[] = { 0xFF, 0x0A };
    uint8_t record[1 + 109];
    tiu_session *s = open_ready();
    tiu_dev_info d;

    if (!s) return;
    memset(record, 0, sizeof record);
    record[0] = 0x01;
    record[1 + 32] = 0xFF;          /* battery unknown */
    record[1 + 34] = 0x01;          /* charging */
    record[1 + 52] = 0x00;          /* run level 2, big endian */
    record[1 + 53] = 0x02;
    record[1 + 58] = 0x00;          /* 192 x 64 */
    record[1 + 59] = 0xC0;
    record[1 + 60] = 0x00;
    record[1 + 61] = 0x40;
    record[1 + 62] = 0x10;          /* 16 bits per pixel */
    record[1 + 64] = 0x1F;          /* non-CAS CX */

    memset(&d, 0, sizeof d);
    q_answer(0x4020, record, sizeof record);
    q_answer(0x4020, no_name, sizeof no_name);
    CHECK(tiu_session_info(s, &d) == TIU_OK);
    CHECK(d.name[0] == '\0');
    CHECK(d.lcd_width == 192);
    CHECK(d.lcd_height == 64);
    CHECK(d.lcd_bpp == 16);
    CHECK(d.hw_type == 0x1F);
    CHECK(d.battery == 0xFF);
    CHECK(d.charging);
    CHECK(d.run_level == 2);
    tiu_session_close(s);
}

/* ------------------------------------------------------------------ */
/* 9. Every prefix of a whole exchange, one byte at a time.            */

/* Link acknowledgement of the host's next packet, on the wire. */
static void enc_ack(tiu_buf *stream, uint8_t seq) {
    static const uint8_t fs_sid[] = { 0x40, 0x60 };
    enc_frame(stream, DEV_ADDR, HOST_ADDR, 0x00FF, HOST_SID_2, 0x0A, seq, fs_sid, sizeof fs_sid);
}

/* Builds the reply stream of a whole-file read: link acknowledgement, open
   reply, acknowledgement, one contents packet, closing acknowledgement. */
static void build_get_stream(tiu_buf *stream) {
    static const uint8_t open[] = {
        0x03, 0x01, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x00, 0x00, 0x00, 0x02
    };
    static const uint8_t chunk[] = { 0x05, 0xAA, 0xBB };

    enc_ack(stream, SEQ_AFTER_OPEN);
    enc_frame(stream, DEV_ADDR, HOST_ADDR, SID_FS, HOST_SID_2, 0, 1, open, sizeof open);
    enc_ack(stream, SEQ_AFTER_OPEN + 1);
    enc_frame(stream, DEV_ADDR, HOST_ADDR, SID_FS, HOST_SID_2, 0, 1, chunk, sizeof chunk);
    enc_ack(stream, SEQ_AFTER_OPEN + 2);
}

/* One listing: start result, one entry, end of listing. */
static void build_list_stream(tiu_buf *stream) {
    static const uint8_t ok[] = { 0xFF, 0x00 };
    static const uint8_t end[] = { 0xFF, 0x11 };

    enc_ack(stream, SEQ_AFTER_OPEN);
    enc_frame(stream, DEV_ADDR, HOST_ADDR, SID_FS, HOST_SID_2, 0, 1, ok, sizeof ok);
    enc_ack(stream, SEQ_AFTER_OPEN + 1);
    enc_frame(stream, DEV_ADDR, HOST_ADDR, SID_FS, HOST_SID_2, 0, 1, ENTRY_FILE,
              sizeof ENTRY_FILE);
    enc_ack(stream, SEQ_AFTER_OPEN + 2);
    enc_frame(stream, DEV_ADDR, HOST_ADDR, SID_FS, HOST_SID_2, 0, 1, end, sizeof end);
}

/* Replays the first `cut` bytes of the stream as the answer to a read. */
static void sweep_get(const tiu_buf *stream, size_t cut) {
    tiu_session *s = open_ready();
    tiu_buf out;
    int rc;

    if (!s) return;
    tiu_buf_init(&out);
    g_seq = SEQ_AFTER_OPEN;
    CHECK(tiu_mock_queue_response(stream->data, cut) == TIU_OK);
    rc = tiu_fs_get(s, "/a.tns", &out);
    checks++;
    if (cut == stream->len) {
        if (rc != TIU_OK || out.len != 2) {
            fails++;
            printf("FAIL: complete read stream was rejected: %s\n", tiu_error_str());
        }
    } else if (rc == TIU_OK) {
        fails++;
        printf("FAIL: a read stream cut at %zu bytes was accepted\n", cut);
    }
    tiu_buf_free(&out);
    tiu_session_close(s);
}

static void sweep_list(const tiu_buf *stream, size_t cut) {
    tiu_session *s = open_ready();
    tiu_dev_list list;
    int rc;

    if (!s) return;
    memset(&list, 0, sizeof list);
    g_seq = SEQ_AFTER_OPEN;
    CHECK(tiu_mock_queue_response(stream->data, cut) == TIU_OK);
    rc = tiu_fs_list(s, "/", &list);
    checks++;
    if (cut == stream->len) {
        if (rc != TIU_OK || list.n != 1) {
            fails++;
            printf("FAIL: complete listing stream was rejected: %s\n", tiu_error_str());
        }
    } else if (rc == TIU_OK) {
        fails++;
        printf("FAIL: a listing stream cut at %zu bytes was accepted\n", cut);
    }
    tiu_dev_list_free(&list);
    tiu_session_close(s);
}

static void test_truncation_sweep(void) {
    tiu_buf get_stream, list_stream;
    size_t cut;

    tiu_buf_init(&get_stream);
    tiu_buf_init(&list_stream);
    build_get_stream(&get_stream);
    build_list_stream(&list_stream);
    CHECK(get_stream.len > 5 * TIU_LINK_HDR);
    CHECK(list_stream.len > 6 * TIU_LINK_HDR);
    /* cut == 0 would ask the mock for an empty response, which it rejects by
       design; the no-bytes case is covered by the timeout path instead. */
    for (cut = 1; cut <= get_stream.len; cut++) sweep_get(&get_stream, cut);
    for (cut = 1; cut <= list_stream.len; cut++) sweep_list(&list_stream, cut);
    tiu_buf_free(&get_stream);
    tiu_buf_free(&list_stream);
}

/* ------------------------------------------------------------------ */
int main(void) {
    test_login_sequence();
    test_login_absent();
    test_dir_listing();
    test_dir_requests();
    test_file_get();
    test_file_put();
    test_file_put_empty();
    test_simple_commands();
    test_two_paths();
    test_bad_replies();
    test_bad_frames();
    test_arguments();
    test_device_info();
    test_device_info_no_name();
    test_truncation_sweep();

    printf("%s: %d checks, %d failures\n", fails ? "FAILED" : "ok", checks, fails);
    return fails ? 1 : 0;
}
