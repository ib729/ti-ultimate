/* "ti dev sendos" end to end over the mock transport: the local preflight,
 * the device gates, the 03/04 begin, the header verdict loop, the chunked
 * 05 data phase, the 06 progress terminal, and every refusal in between.
 * The bundle is generated at run time; every byte the host puts on the wire
 * is asserted against independent literals.  Nothing here touches hardware.
 *
 * The mock queue is a FIFO the session reads strictly in order: every link
 * acknowledgement is queued before the reply it precedes, and the whole
 * conversation is laid out before the command under test runs.
 */
#include "wire.h"
#include <stdlib.h>
#include <sys/stat.h>
#include <unistd.h>

int tiu_cmd_dev_sendos(int argc, char **argv);

#define SID_OS 0x4080
/* The packet shape this command sends: the opcode plus 253 image bytes, the
   254-byte packet the classic link carries as its largest small frame. */
#define CHUNK 253

static const uint8_t EXT_REPLY[]  = { 0x03, '.', 't', 'n', 's', 0x00, '.', 't', 'c', 'o', 0x00 };
static const uint8_t BEGIN_OK     = 0x04;
static const uint8_t VERDICT_OK[] = { 0xFF, 0x00 };
static const uint8_t PCT_100[]    = { 0x06, 0x64 };
static const uint8_t PCT_101[]    = { 0x06, 0x65 };
static const uint8_t ABORTED[]    = { 0xFF, 0x04 };
static const uint8_t NOT_DONE[]   = { 0xFF, 0x00 };
static const uint8_t JUNK[]       = { 0x07, 0x10 };

static char g_dir[] = "/tmp/ti-sendos-test-XXXXXX";
static tiu_buf g_img;

/* A deterministic image: byte i is i*7+3, so every chunk asserts content, not
   padding. */
static int make_image(size_t size_bytes) {
    size_t i;
    tiu_buf_free(&g_img);
    if (tiu_buf_reserve(&g_img, size_bytes) != TIU_OK) return 0;
    for (i = 0; i < size_bytes; i++) g_img.data[i] = (uint8_t)(i * 7 + 3);
    g_img.len = size_bytes;
    return 1;
}

static int write_bundle(const char *name) {
    char path[128];
    FILE *f;
    snprintf(path, sizeof path, "%s/%s", g_dir, name);
    f = fopen(path, "wb");
    if (!f) return 0;
    if (fwrite(g_img.data, 1, g_img.len, f) != g_img.len) { fclose(f); return 0; }
    fclose(f);
    return 1;
}

static void bundle_path(const char *name, char *dst, size_t cap) {
    snprintf(dst, cap, "%s/%s", g_dir, name);
}

/* Substring search over a captured stdout, which is not NUL-terminated. */
static bool contains(const tiu_buf *b, const char *s) {
    size_t n = strlen(s), i;
    if (b->len < n) return false;
    for (i = 0; i + n <= b->len; i++) {
        if (memcmp(b->data + i, s, n) == 0) return true;
    }
    return false;
}

/* The whole conversation up to the last chunk, in the order the session
   reads it: bring-up, the descriptor pair, the extension answer, the begin
   round trip (its send takes sequence 7; 6 went to the info service's
   disconnect), then one acknowledgement per data chunk with `verdict` - or
   nothing, when verdict is NULL - read behind the first chunk's
   acknowledgement.  begin_reply is what the begin packet draws (NULL means
   silence); terminal replies stay for the caller to queue. */
static void q_sendos(size_t image_len, const void *begin_reply, size_t bn,
                     const void *verdict, size_t vn) {
    size_t chunks = (image_len + CHUNK - 1) / CHUNK;
    size_t i, seq = 8;

    q_open_14();
    q_info_answers(2, 0x7F, 1, 0x0E);
    q_extension(EXT_REPLY, sizeof EXT_REPLY);
    q_ack(HOST_SID_3, 7, SID_OS);
    if (begin_reply) q_dev(SID_OS, HOST_SID_3, 1, begin_reply, bn);
    for (i = 0; i < chunks; i++) {
        q_ack(HOST_SID_3, (uint8_t)seq++, SID_OS);
        if (i == 0 && verdict) q_dev(SID_OS, HOST_SID_3, 1, verdict, vn);
    }
}

/* The full successful conversation: the verdict, then the two progress
   reports the documented 101% terminal needs. */
static void q_sendos_happy(size_t image_len) {
    q_sendos(image_len, &BEGIN_OK, sizeof BEGIN_OK, VERDICT_OK, sizeof VERDICT_OK);
    q_dev(SID_OS, HOST_SID_3, 1, PCT_100, sizeof PCT_100);
    q_dev(SID_OS, HOST_SID_3, 1, PCT_101, sizeof PCT_101);
}

/* Runs one forced send of the current bundle with the queue as set up, its
   stdout receipt discarded (the receipt contract is asserted in the full
   happy-path and JSON tests). */
static int run_forced(const char *path) {
    char *argv[3];
    argv[0] = (char *)path;
    argv[1] = (char *)"-f";
    argv[2] = NULL;
    return discard_stdout(tiu_cmd_dev_sendos, 2, argv);
}

static void check_chunk(const wire_frame *f, uint8_t seq, size_t off, size_t n) {
    uint8_t want[TIU_LINK_MAX_SMALL];

    CHECK(f->hd.src_sid == HOST_SID_3);
    CHECK(f->hd.dst_sid == SID_OS);
    CHECK(f->hd.dst_addr == DEV_ADDR);
    CHECK(f->hd.ack == 0);
    CHECK(f->hd.seq == seq);
    CHECK(f->len == n + 1);
    want[0] = 0x05;
    memcpy(want + 1, g_img.data + off, n);
    check_bytes(f->data, f->len, want, n + 1, "the chunk carries the image bytes", __LINE__);
}

static void test_happy_600(void) {
    wire_frame f[WIRE_MAX];
    tiu_buf receipt;
    char path[128], want[192];
    size_t n;
    int rc;

    tiu_mock_reset();
    CHECK(tiu_transport_select("mock") == TIU_OK);
    CHECK(make_image(600));
    CHECK(write_bundle("bundle.tco"));
    bundle_path("bundle.tco", path, sizeof path);
    q_sendos_happy(600);

    tiu_buf_init(&receipt);
    rc = capture_stdout(&receipt, tiu_cmd_dev_sendos, 2, (char *[]){ path, (char *)"-f", NULL });
    CHECK(rc == TIU_OK);
    if (rc != TIU_OK) { printf("  last error: %s\n", tiu_error_str()); return; }

    n = frames_collect(tiu_mock_sent(), f, WIRE_MAX);
    /* Bring-up (5), the info disconnect, two descriptor packets and the
       acknowledgement each draws, the extension round trip and its ack, the
       OS disconnect, begin, the ack the begin's reply draws, three data
       chunks with the verdict's acknowledgement and the two progress
       acknowledgements, and the closing disconnect: 22. */
    CHECK(n == 22);
    CHECK(frames_to(tiu_mock_sent(), SID_OS) == 4);

    /* The begin packet: 03 and the bundle length, big-endian. */
    CHECK(f[13].hd.dst_sid == SID_OS);
    CHECK(f[13].hd.src_sid == HOST_SID_3);
    CHECK(f[13].hd.seq == 7);
    CHECK_BYTES(f[13].data, f[13].len, ((const uint8_t[]){ 0x03, 0x00, 0x00, 0x02, 0x58 }));

    /* The data phase: 253, 253, then the 94 that are left, and only the first
       chunk draws a verdict.  The begin's own reply draws an acknowledgement
       too, which sits between them.  A full 254-byte payload is still small
       framing (0xFE): the big-data escape starts at 255. */
    CHECK(f[14].hd.ack == 0x0A);
    CHECK(f[14].hd.dst_sid == SID_OS);
    check_chunk(&f[15], 8, 0, 253);
    CHECK(f[15].hd.data_size == 254);
    CHECK(f[16].hd.ack == 0x0A);            /* the host acking the verdict */
    CHECK(f[16].hd.dst_sid == SID_OS);
    check_chunk(&f[17], 9, 253, 253);
    CHECK(f[17].hd.data_size == 254);
    check_chunk(&f[18], 10, 506, 94);
    CHECK(f[18].hd.data_size == 95);

    /* The close retires the OS service with the batch's host id. */
    CHECK(f[n - 1].hd.src_sid == SID_DROP);
    CHECK(f[n - 1].hd.dst_sid == SID_OS);
    CHECK(f[n - 1].hd.seq == 11);
    CHECK(f[n - 1].len == 2);
    CHECK(f[n - 1].data[0] == (uint8_t)(HOST_SID_3 >> 8));
    CHECK(f[n - 1].data[1] == (uint8_t)(HOST_SID_3 & 0xFF));

    snprintf(want, sizeof want, "sent %s (600 B)\n", path);
    CHECK(receipt.len == strlen(want));
    CHECK(receipt.len && memcmp(receipt.data, want, receipt.len) == 0);
    tiu_buf_free(&receipt);
    CHECK(tiu_mock_closes() == 1);
}

/* An exact multiple of the packet size: 506 = 2 * 253, no short last chunk. */
static void test_boundary_506(void) {
    wire_frame f[WIRE_MAX];
    char path[128];
    size_t n, at;

    tiu_mock_reset();
    CHECK(tiu_transport_select("mock") == TIU_OK);
    CHECK(make_image(506));
    CHECK(write_bundle("bundle.tco"));
    bundle_path("bundle.tco", path, sizeof path);
    q_sendos_happy(506);

    CHECK(run_forced(path) == TIU_OK);
    n = frames_collect(tiu_mock_sent(), f, WIRE_MAX);
    for (at = 0; at < n; at++) {
        if (f[at].hd.dst_sid == SID_OS && f[at].hd.ack == 0 &&
            f[at].hd.src_sid != SID_DROP) break;
    }
    CHECK(at + 4 < n);
    if (at + 4 < n) {
        /* at is the begin packet; its reply's acknowledgement, then the two
           chunks, with the verdict's acknowledgement between them. */
        CHECK_BYTES(f[at].data, f[at].len, ((const uint8_t[]){ 0x03, 0x00, 0x00, 0x01, 0xFA }));
        check_chunk(&f[at + 2], 8, 0, 253);
        check_chunk(&f[at + 4], 9, 253, 253);
    }
    CHECK(frames_to(tiu_mock_sent(), SID_OS) == 3);
    CHECK(tiu_mock_closes() == 1);
}

/* A bundle that fits one packet: the header verdict arrives with nothing left
   to send, and the terminal follows. */
static void test_one_packet_253(void) {
    wire_frame f[WIRE_MAX];
    char path[128];

    tiu_mock_reset();
    CHECK(tiu_transport_select("mock") == TIU_OK);
    CHECK(make_image(253));
    CHECK(write_bundle("bundle.tco"));
    bundle_path("bundle.tco", path, sizeof path);
    q_sendos_happy(253);

    CHECK(run_forced(path) == TIU_OK);
    CHECK(frames_to(tiu_mock_sent(), SID_OS) == 2);
    CHECK(frames_collect(tiu_mock_sent(), f, WIRE_MAX) > 0);
    CHECK(tiu_mock_closes() == 1);
}

/* Refusals at the begin stage: any FF, and the "not an OS I can install"
   answer.  One packet went out, nothing followed it, the session closed. */
static void test_begin_refusals(void) {
    static const uint8_t ff[] = { 0xFF, 0x05 };
    static const uint8_t not_os[] = { 0x02, 0x00, 0x00, 0x00, 0x00, 0x00 };
    char path[128];

    CHECK(make_image(600));
    CHECK(write_bundle("bundle.tco"));
    bundle_path("bundle.tco", path, sizeof path);

    tiu_mock_reset();
    CHECK(tiu_transport_select("mock") == TIU_OK);
    q_sendos(600, NULL, 0, NULL, 0);
    q_dev(SID_OS, HOST_SID_3, 1, ff, sizeof ff);
    CHECK(run_forced(path) == TIU_E_DEVICE);
    CHECK(frames_to(tiu_mock_sent(), SID_OS) == 1);
    CHECK(tiu_mock_closes() == 1);

    tiu_mock_reset();
    CHECK(tiu_transport_select("mock") == TIU_OK);
    q_sendos(600, NULL, 0, NULL, 0);
    q_dev(SID_OS, HOST_SID_3, 1, not_os, sizeof not_os);
    CHECK(run_forced(path) == TIU_E_DEVICE);
    CHECK(frames_to(tiu_mock_sent(), SID_OS) == 1);
    CHECK(tiu_mock_closes() == 1);

    /* No answer at all to the begin packet: an idle wire is a device error,
       not silence to wait out. */
    tiu_mock_reset();
    CHECK(tiu_transport_select("mock") == TIU_OK);
    q_sendos(600, NULL, 0, NULL, 0);
    CHECK(run_forced(path) == TIU_E_DEVICE);
    CHECK(frames_to(tiu_mock_sent(), SID_OS) == 1);
    CHECK(tiu_mock_closes() == 1);
}

/* What comes after a data chunk in the header phase: a refusal, a bare 04
   that the bundle cannot answer, or bytes that are neither verdict. */
static void test_header_stages(void) {
    static const uint8_t more[] = { 0x04 };
    char path[128];

    bundle_path("bundle.tco", path, sizeof path);

    /* The header is refused after the first chunk: no second chunk goes out. */
    tiu_mock_reset();
    CHECK(tiu_transport_select("mock") == TIU_OK);
    CHECK(make_image(600));
    CHECK(write_bundle("bundle.tco"));
    q_sendos(600, &BEGIN_OK, sizeof BEGIN_OK, ABORTED, sizeof ABORTED);
    CHECK(run_forced(path) == TIU_E_DEVICE);
    CHECK(frames_to(tiu_mock_sent(), SID_OS) == 2);
    CHECK(tiu_mock_closes() == 1);

    /* A 04 verdict with no bundle left: the image is too short to be an OS. */
    tiu_mock_reset();
    CHECK(tiu_transport_select("mock") == TIU_OK);
    CHECK(make_image(100));
    CHECK(write_bundle("bundle.tco"));
    q_sendos(100, &BEGIN_OK, sizeof BEGIN_OK, more, sizeof more);
    CHECK(run_forced(path) == TIU_E_DEVICE);
    CHECK(frames_to(tiu_mock_sent(), SID_OS) == 2);
    CHECK(tiu_mock_closes() == 1);

    /* A verdict that is neither 04 nor FF 00. */
    tiu_mock_reset();
    CHECK(tiu_transport_select("mock") == TIU_OK);
    CHECK(make_image(600));
    CHECK(write_bundle("bundle.tco"));
    q_sendos(600, &BEGIN_OK, sizeof BEGIN_OK, JUNK, sizeof JUNK);
    CHECK(run_forced(path) == TIU_E_DEVICE);
    CHECK(frames_to(tiu_mock_sent(), SID_OS) == 2);
    CHECK(tiu_mock_closes() == 1);
}

/* After the upload the calculator owns the wire: 06 progress to 0x65, an FF
   abort at any point, FF 00 that is not a completion, silence, junk, and an
   endless bar.  No data packet follows the last chunk in any of them. */
static void test_terminals(void) {
    char path[128];

    bundle_path("bundle.tco", path, sizeof path);
    CHECK(make_image(600));
    CHECK(write_bundle("bundle.tco"));

    /* 06 64 is 100% and not the end; the documented 0x65 is. */
    tiu_mock_reset();
    CHECK(tiu_transport_select("mock") == TIU_OK);
    q_sendos_happy(600);
    CHECK(run_forced(path) == TIU_OK);
    CHECK(tiu_mock_closes() == 1);

    /* A late abort: 06 64 then FF 04. */
    tiu_mock_reset();
    CHECK(tiu_transport_select("mock") == TIU_OK);
    q_sendos(600, &BEGIN_OK, sizeof BEGIN_OK, VERDICT_OK, sizeof VERDICT_OK);
    q_dev(SID_OS, HOST_SID_3, 1, PCT_100, sizeof PCT_100);
    q_dev(SID_OS, HOST_SID_3, 1, ABORTED, sizeof ABORTED);
    CHECK(run_forced(path) == TIU_E_DEVICE);
    CHECK(frames_to(tiu_mock_sent(), SID_OS) == 4);
    CHECK(tiu_mock_closes() == 1);

    /* FF 00 after the upload is not a completion. */
    tiu_mock_reset();
    CHECK(tiu_transport_select("mock") == TIU_OK);
    q_sendos(600, &BEGIN_OK, sizeof BEGIN_OK, VERDICT_OK, sizeof VERDICT_OK);
    q_dev(SID_OS, HOST_SID_3, 1, NOT_DONE, sizeof NOT_DONE);
    CHECK(run_forced(path) == TIU_E_DEVICE);
    CHECK(frames_to(tiu_mock_sent(), SID_OS) == 4);
    CHECK(tiu_mock_closes() == 1);

    /* The wire goes quiet mid-write. */
    tiu_mock_reset();
    CHECK(tiu_transport_select("mock") == TIU_OK);
    q_sendos(600, &BEGIN_OK, sizeof BEGIN_OK, VERDICT_OK, sizeof VERDICT_OK);
    q_dev(SID_OS, HOST_SID_3, 1, PCT_100, sizeof PCT_100);
    CHECK(run_forced(path) == TIU_E_DEVICE);
    CHECK(frames_to(tiu_mock_sent(), SID_OS) == 4);
    CHECK(tiu_mock_closes() == 1);

    /* A progress reply that is not 06 <percent>. */
    tiu_mock_reset();
    CHECK(tiu_transport_select("mock") == TIU_OK);
    q_sendos(600, &BEGIN_OK, sizeof BEGIN_OK, VERDICT_OK, sizeof VERDICT_OK);
    q_dev(SID_OS, HOST_SID_3, 1, JUNK, sizeof JUNK);
    CHECK(run_forced(path) == TIU_E_DEVICE);
    CHECK(frames_to(tiu_mock_sent(), SID_OS) == 4);
    CHECK(tiu_mock_closes() == 1);

    /* An endless progress bar is stuck, not successful: the read bound ends
       the wait with an error. */
    tiu_mock_reset();
    CHECK(tiu_transport_select("mock") == TIU_OK);
    q_sendos(600, &BEGIN_OK, sizeof BEGIN_OK, VERDICT_OK, sizeof VERDICT_OK);
    {
        static const uint8_t zero[] = { 0x06, 0x00 };
        int i;
        for (i = 0; i < 1024; i++) q_dev(SID_OS, HOST_SID_3, 1, zero, sizeof zero);
    }
    CHECK(run_forced(path) == TIU_E_DEVICE);
    CHECK(frames_to(tiu_mock_sent(), SID_OS) == 4);
    CHECK(tiu_mock_closes() == 1);
}

/* The device gates: run level, battery, and the calculator's own idea of
   which bundle suffix it takes.  None of them lets a packet reach 0x4080. */
static void test_preflight_gates(void) {
    static const uint8_t ext_tcc[] = { 0x03, '.', 't', 'n', 's', 0x00, '.', 't', 'c', 'c', 0x00 };
    static const uint8_t ext_bad[] = { 0x03, 'a', 'b' };
    static const uint8_t ext_wrong[] = { 0x02, '.', 't', 'n', 's', 0x00, '.', 't', 'c', 'o', 0x00 };
    char path[128];

    bundle_path("bundle.tco", path, sizeof path);
    CHECK(make_image(600));
    CHECK(write_bundle("bundle.tco"));

    /* Recovery mode. */
    tiu_mock_reset();
    CHECK(tiu_transport_select("mock") == TIU_OK);
    q_open_14();
    q_info_answers(1, 0x7F, 1, 0x0E);
    CHECK(run_forced(path) == TIU_E_DEVICE);
    CHECK(frames_to(tiu_mock_sent(), SID_OS) == 0);
    CHECK(tiu_mock_closes() == 1);

    /* A battery at 10%: TI's 25% minimum. */
    tiu_mock_reset();
    CHECK(tiu_transport_select("mock") == TIU_OK);
    q_open_14();
    q_info_answers(2, 10, 1, 0x0E);
    CHECK(run_forced(path) == TIU_E_DEVICE);
    CHECK(frames_to(tiu_mock_sent(), SID_OS) == 0);
    CHECK(tiu_mock_closes() == 1);

    /* The explicit low-battery code. */
    tiu_mock_reset();
    CHECK(tiu_transport_select("mock") == TIU_OK);
    q_open_14();
    q_info_answers(2, 0xF1, 1, 0x0E);
    CHECK(run_forced(path) == TIU_E_DEVICE);
    CHECK(frames_to(tiu_mock_sent(), SID_OS) == 0);
    CHECK(tiu_mock_closes() == 1);

    /* A CX CAS asking for .tcc while the bundle is .tco. */
    tiu_mock_reset();
    CHECK(tiu_transport_select("mock") == TIU_OK);
    q_open_14();
    q_info_answers(2, 0x7F, 1, 0x0E);
    q_extension(ext_tcc, sizeof ext_tcc);
    CHECK(run_forced(path) == TIU_E_DEVICE);
    CHECK(frames_to(tiu_mock_sent(), SID_OS) == 0);
    CHECK(tiu_mock_closes() == 1);

    /* An extension reply with no NUL in it is malformed, not a suffix. */
    tiu_mock_reset();
    CHECK(tiu_transport_select("mock") == TIU_OK);
    q_open_14();
    q_info_answers(2, 0x7F, 1, 0x0E);
    q_extension(ext_bad, sizeof ext_bad);
    CHECK(run_forced(path) == TIU_E_DEVICE);
    CHECK(frames_to(tiu_mock_sent(), SID_OS) == 0);
    CHECK(tiu_mock_closes() == 1);

    /* A reply that is not command 03 at all. */
    tiu_mock_reset();
    CHECK(tiu_transport_select("mock") == TIU_OK);
    q_open_14();
    q_info_answers(2, 0x7F, 1, 0x0E);
    q_extension(ext_wrong, sizeof ext_wrong);
    CHECK(run_forced(path) == TIU_E_DEVICE);
    CHECK(frames_to(tiu_mock_sent(), SID_OS) == 0);
    CHECK(tiu_mock_closes() == 1);
}

/* Everything that fails before the transport is ever selected. */
static void test_local_errors(void) {
    char path[128], sparse[128];
    char *argv[3];
    FILE *f;

    tiu_mock_reset();
    CHECK(tiu_transport_select("mock") == TIU_OK);

    {
        char *none[] = { NULL };
        char *two[] = { (char *)"x", (char *)"y" };
        char *dash[] = { (char *)"-", (char *)"-f" };
        char *noext[] = { (char *)"bundle", (char *)"-f" };
        char *wrong[] = { (char *)"bundle.abc", (char *)"-f" };

        CHECK(tiu_cmd_dev_sendos(0, none) == TIU_E_USAGE);
        CHECK(tiu_cmd_dev_sendos(2, two) == TIU_E_USAGE);
        CHECK(tiu_cmd_dev_sendos(2, dash) == TIU_E_USAGE);
        CHECK(tiu_cmd_dev_sendos(2, noext) == TIU_E_USAGE);
        CHECK(tiu_cmd_dev_sendos(2, wrong) == TIU_E_USAGE);
    }

    /* A file that is not there. */
    bundle_path("absent.tco", path, sizeof path);
    argv[0] = path;
    argv[1] = (char *)"-f";
    argv[2] = NULL;
    CHECK(tiu_cmd_dev_sendos(2, argv) == TIU_E_IO);

    /* A directory named like a bundle. */
    bundle_path("dir.tco", path, sizeof path);
    mkdir(path, 0755);
    CHECK(tiu_cmd_dev_sendos(2, argv) == TIU_E_IO);
    rmdir(path);

    /* An empty bundle. */
    CHECK(make_image(0));
    CHECK(write_bundle("empty.tco"));
    bundle_path("empty.tco", path, sizeof path);
    argv[0] = path;
    CHECK(tiu_cmd_dev_sendos(2, argv) == TIU_E_IO);

    /* Past the size cap by one byte, without reading 64 MiB in: a sparse file
       is big on paper and empty on disk. */
    bundle_path("huge.tco", sparse, sizeof sparse);
    f = fopen(sparse, "wb");
    CHECK(f != NULL);
    if (f) {
        CHECK(fseek(f, (long)64 * 1024 * 1024, SEEK_SET) == 0);
        CHECK(fputc(0, f) != EOF);
        fclose(f);
        argv[0] = sparse;
        CHECK(tiu_cmd_dev_sendos(2, argv) == TIU_E_IO);
    }

    CHECK(tiu_mock_sent()->len == 0);
    CHECK(tiu_mock_closes() == 0);
}

/* Without -f on a non-tty stdin the command refuses before the transport is
   even selected; the calculator is never touched. */
static void test_no_consent(void) {
    char path[128];
    char *argv[2];

    CHECK(freopen("/dev/null", "r", stdin) == stdin);
    tiu_mock_reset();
    CHECK(tiu_transport_select("mock") == TIU_OK);
    CHECK(make_image(600));
    CHECK(write_bundle("bundle.tco"));
    bundle_path("bundle.tco", path, sizeof path);
    argv[0] = path;
    argv[1] = NULL;

    CHECK(tiu_cmd_dev_sendos(1, argv) == TIU_E_USAGE);
    CHECK(tiu_mock_sent()->len == 0);
    CHECK(tiu_mock_closes() == 0);
}

/* A dry run is local preflight only: nothing is sent, nothing is opened, and
   the JSON receipt says dry_run. */
static void test_dry_run(void) {
    tiu_buf receipt;
    char path[128];
    char *argv[2];
    bool saved_json = tiu_g.json;
    int rc;

    tiu_mock_reset();
    CHECK(tiu_transport_select("mock") == TIU_OK);
    CHECK(make_image(600));
    CHECK(write_bundle("bundle.tco"));
    bundle_path("bundle.tco", path, sizeof path);
    argv[0] = path;
    argv[1] = NULL;

    tiu_g.dry_run = true;
    tiu_buf_init(&receipt);
    rc = capture_stdout(&receipt, tiu_cmd_dev_sendos, 1, argv);
    tiu_g.dry_run = false;
    CHECK(rc == TIU_OK);
    CHECK(tiu_mock_sent()->len == 0);
    CHECK(tiu_mock_closes() == 0);
    CHECK(receipt.len == 0);
    tiu_buf_free(&receipt);

    tiu_g.json = true;
    tiu_g.dry_run = true;
    tiu_buf_init(&receipt);
    rc = capture_stdout(&receipt, tiu_cmd_dev_sendos, 1, argv);
    tiu_g.json = saved_json;
    tiu_g.dry_run = false;
    CHECK(rc == TIU_OK);
    CHECK(receipt.len > 0 && receipt.data[0] == '{');
    CHECK(contains(&receipt, "\"dry_run\": true"));
    tiu_buf_free(&receipt);
}

/* The success receipt with --json says sent, never installed. */
static void test_json_sent(void) {
    tiu_buf receipt;
    char path[128];
    bool saved_json = tiu_g.json;
    int rc;

    tiu_mock_reset();
    CHECK(tiu_transport_select("mock") == TIU_OK);
    bundle_path("bundle.tco", path, sizeof path);
    q_sendos_happy(600);

    tiu_g.json = true;
    tiu_buf_init(&receipt);
    rc = capture_stdout(&receipt, tiu_cmd_dev_sendos, 2, (char *[]){ path, (char *)"-f", NULL });
    tiu_g.json = saved_json;
    CHECK(rc == TIU_OK);
    CHECK(contains(&receipt, "\"status\": \"sent\""));
    CHECK(!contains(&receipt, "installed"));
    tiu_buf_free(&receipt);
    CHECK(tiu_mock_closes() == 1);
}

int main(void) {
    if (!mkdtemp(g_dir)) {
        printf("test_dev_sendos: no temp dir, skipping\n");
        return 1;
    }
    test_happy_600();
    test_boundary_506();
    test_one_packet_253();
    test_begin_refusals();
    test_header_stages();
    test_terminals();
    test_preflight_gates();
    test_local_errors();
    test_no_consent();
    test_dry_run();
    test_json_sent();
    {
        static const char *made[] = { "bundle.tco", "empty.tco", "huge.tco" };
        char path[128];
        size_t i;
        for (i = 0; i < sizeof made / sizeof made[0]; i++) {
            bundle_path(made[i], path, sizeof path);
            unlink(path);
        }
        rmdir(g_dir);
    }
    if (wire_fails) printf("test_dev_sendos: %d of %d checks failed\n", wire_fails, wire_checks);
    else printf("test_dev_sendos: %d checks, 0 failures\n", wire_checks);
    return wire_fails != 0;
}
