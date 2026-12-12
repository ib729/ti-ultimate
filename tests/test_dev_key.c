/* "ti dev key" end to end over the mock transport: the bring-up, the
 * descriptor gate, the two packets of each key event, and where it stops when
 * the calculator refuses.  Every byte the host sends is asserted from
 * independent literals; the queue holds everything the "calculator" answers.
 * Nothing here touches a calculator.
 */
#include "wire.h"

int tiu_cmd_dev_key(int argc, char **argv);

#define SID_KEYS 0x4042
/* The batch bound cmd_key.c enforces: the host service ids a fresh session
   still has after bring-up.  Pinned here so a silent change is a test fail. */
#define KEY_BATCH_MAX 253

/* The two key codes with a source, libticalcs/tests/test_ticalcs_2.c:493. */
static const uint8_t KEY_HOME[3] = { 0x00, 0xFD, 0x00 };
static const uint8_t KEY_A[3]    = { 0x61, 0x66, 0x00 };

/* The start packet: the reference's body 00 00 80 with the command byte in
   front (nsp_cmd.c:1247, nsp_vpkt.c:449). */
static const uint8_t START_PKT[] = { 0x01, 0x00, 0x00, 0x80 };

/* The event packet built from the three codes, at the wire offsets the
   reference's body offsets 3, 4, 5, 7 and 23 land on. */
static void event_pkt(uint8_t out[26], const uint8_t code[3]) {
    memset(out, 0, 26);
    out[4] = 0x08;
    out[5] = 0x02;
    out[6] = code[0];
    out[8] = code[1];
    out[24] = code[2];
}

/* Everything a successful batch of count keys needs the calculator to send,
   in order: the bring-up, the two descriptor round trips (their
   acknowledgements ride in q_info_answers), then, per key, the
   acknowledgement of the start packet (sequence 6) and of the event packet.
   The keypad selection itself takes sequence 5 for its disconnect. */
static void q_key_exchange(int count) {
    int i;

    q_open_14();
    q_info_answers(2, 0x7F, 1, 0x0E);
    for (i = 0; i < count; i++) {
        q_ack(HOST_SID_3, (uint8_t)(6 + 2 * i), SID_KEYS);
        q_ack(HOST_SID_3, (uint8_t)(7 + 2 * i), SID_KEYS);
    }
}

/* The first packet aimed at the keypad service, and its index in the log. */
static size_t first_key_at(const wire_frame *f, size_t n) {
    size_t at;
    for (at = 0; at < n; at++) {
        if (f[at].hd.dst_sid == SID_KEYS && f[at].hd.ack == 0 &&
            f[at].hd.src_sid != SID_DROP) return at;
    }
    return n;
}

static void test_happy_one_key(void) {
    /* All zeros but the documented offsets, with HOME's codes. */
    static const uint8_t event_home[26] = {
        0x00, 0x00, 0x00, 0x00, 0x08, 0x02, 0x00, 0x00, 0xFD, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00
    };
    wire_frame f[WIRE_MAX];
    tiu_buf receipt;
    char *argv[] = { (char *)"home" };
    size_t n, at;
    int rc;

    tiu_mock_reset();
    CHECK(tiu_transport_select("mock") == TIU_OK);
    q_key_exchange(1);
    tiu_buf_init(&receipt);
    rc = capture_stdout(&receipt, tiu_cmd_dev_key, 1, argv);
    CHECK(rc == TIU_OK);
    if (rc != TIU_OK) { printf("  last error: %s\n", tiu_error_str()); return; }
    CHECK(receipt.len == sizeof "sent 1 key event\n" - 1 &&
          memcmp(receipt.data, "sent 1 key event\n", receipt.len) == 0);
    tiu_buf_free(&receipt);

    n = frames_collect(tiu_mock_sent(), f, WIRE_MAX);
    /* Bring-up (5), the handover disconnect, two descriptor packets and the
       acknowledgement each draws, the keypad disconnect, start, event, and
       the closing disconnect: 14. */
    CHECK(n == 14);
    at = first_key_at(f, n);
    CHECK(at + 1 < n);
    if (at + 1 < n) {
        CHECK(f[at].hd.src_sid == HOST_SID_3);
        CHECK(f[at].hd.dst_addr == DEV_ADDR);
        CHECK(f[at].hd.ack == 0);
        CHECK(f[at].hd.seq == 6);
        CHECK_BYTES(f[at].data, f[at].len, START_PKT);
        CHECK(f[at + 1].hd.src_sid == HOST_SID_3);
        CHECK(f[at + 1].hd.dst_sid == SID_KEYS);
        CHECK(f[at + 1].hd.ack == 0);
        CHECK(f[at + 1].hd.seq == 7);
        CHECK_BYTES(f[at + 1].data, f[at + 1].len, event_home);
    }
    /* The closing disconnect retires the keypad service with the batch's
       service id in the payload, and nothing follows it. */
    CHECK(n >= 3);
    if (n >= 3) {
        CHECK(f[n - 1].hd.src_sid == SID_DROP);
        CHECK(f[n - 1].hd.dst_sid == SID_KEYS);
        CHECK(f[n - 1].hd.seq == 8);
        CHECK(f[n - 1].len == 2);
        CHECK(f[n - 1].data[0] == (uint8_t)(HOST_SID_3 >> 8));
        CHECK(f[n - 1].data[1] == (uint8_t)(HOST_SID_3 & 0xFF));
    }
    CHECK(frames_to(tiu_mock_sent(), SID_KEYS) == 2);
    CHECK(tiu_mock_closes() == 1);
}

static void test_happy_batch(void) {
    wire_frame f[WIRE_MAX];
    uint8_t ev[26];
    char *argv[] = { (char *)"A", (char *)"HOME" };   /* names match without case */
    size_t n, at, i, seen = 0;
    int rc;

    tiu_mock_reset();
    CHECK(tiu_transport_select("mock") == TIU_OK);
    q_key_exchange(2);
    rc = discard_stdout(tiu_cmd_dev_key, 2, argv);
    CHECK(rc == TIU_OK);
    if (rc != TIU_OK) { printf("  last error: %s\n", tiu_error_str()); return; }

    n = frames_collect(tiu_mock_sent(), f, WIRE_MAX);
    for (at = 0; at < n; at++) {
        if (f[at].hd.dst_sid == SID_KEYS && f[at].hd.ack == 0 &&
            f[at].hd.src_sid != SID_DROP) break;
    }
    CHECK(at + 3 < n);
    if (at + 3 < n) {
        /* Both keys ride the one selection the batch made: same host service
           id, sequences 6..9, start then event per key. */
        for (i = at; i <= at + 3; i++) {
            if (f[i].hd.dst_sid == SID_KEYS && f[i].hd.ack == 0 &&
                f[i].hd.src_sid != SID_DROP) {
                CHECK(f[i].hd.src_sid == HOST_SID_3);
                seen++;
            }
        }
        CHECK(seen == 4);
        CHECK(f[at].hd.seq == 6);
        CHECK_BYTES(f[at].data, f[at].len, START_PKT);
        event_pkt(ev, KEY_A);
        CHECK(f[at + 1].hd.seq == 7);
        CHECK_BYTES(f[at + 1].data, f[at + 1].len, ev);
        CHECK(f[at + 2].hd.seq == 8);
        CHECK_BYTES(f[at + 2].data, f[at + 2].len, START_PKT);
        event_pkt(ev, KEY_HOME);
        CHECK(f[at + 3].hd.seq == 9);
        CHECK_BYTES(f[at + 3].data, f[at + 3].len, ev);
    }
    CHECK(tiu_mock_closes() == 1);
}

/* A calculator in recovery has no home screen to drive; nothing may reach the
   keypad service. */
static void test_refuses_recovery(void) {
    char *argv[] = { (char *)"home" };
    int rc;

    tiu_mock_reset();
    CHECK(tiu_transport_select("mock") == TIU_OK);
    q_open_14();
    q_info_answers(1, 0x7F, 1, 0x0E);   /* run level 1: boot code */
    rc = tiu_cmd_dev_key(1, argv);
    CHECK(rc == TIU_E_DEVICE);
    CHECK(frames_to(tiu_mock_sent(), SID_KEYS) == 0);
    CHECK(tiu_mock_closes() == 1);
}

/* A refused start packet stops the batch: the event for that key never goes
   out and neither does anything for the next key. */
static void test_start_nack(void) {
    uint8_t nack[2];
    char *argv[] = { (char *)"home", (char *)"a" };
    int rc;

    tiu_mock_reset();
    CHECK(tiu_transport_select("mock") == TIU_OK);
    q_open_14();
    q_info_answers(2, 0x7F, 1, 0x0E);
    tiu_wr16be(nack, SID_KEYS);
    q_raw(DEV_ADDR, HOST_ADDR, 0x00D3, HOST_SID_3, 0x0A, 6, nack, sizeof nack);
    rc = tiu_cmd_dev_key(2, argv);
    CHECK(rc == TIU_E_DEVICE);
    CHECK(frames_to(tiu_mock_sent(), SID_KEYS) == 1);
    CHECK(tiu_mock_closes() == 1);
}

/* There is no CX II (0xE022) gate to pin down: cmd_key.c states that it makes
   no model or wire decision, and the session opens whatever product the
   transport names, so a CX II reaches the same code a CX does.  What the
   command does refuse is a calculator that is not at the normal OS, and it
   refuses before a keypad service is selected, for every level but 2. */
static void test_other_run_levels(void) {
    static const uint8_t levels[] = { 0, 3, 0xFF };
    char *argv[] = { (char *)"home" };
    size_t i;

    for (i = 0; i < sizeof levels; i++) {
        int rc;

        tiu_mock_reset();
        CHECK(tiu_transport_select("mock") == TIU_OK);
        q_open_14();
        q_info_answers(levels[i], 0x7F, 1, 0x0E);
        rc = tiu_cmd_dev_key(1, argv);
        CHECK(rc == TIU_E_DEVICE);
        /* The refusal names the level, so a user can tell why nothing moved. */
        CHECK(strstr(tiu_error_str(), "run level") != NULL);
        CHECK(frames_to(tiu_mock_sent(), SID_KEYS) == 0);
        CHECK(tiu_mock_closes() == 1);
    }
}

/* Arguments the command has to refuse before a wire exists.  A lone "-" is a
   key name, not an option, and a bad name anywhere in the batch fails the whole
   batch: half a sequence sent is worse than none. */
static void test_bad_key_args(void) {
    char *empty[] = { (char *)"" };
    char *lone_dash[] = { (char *)"-" };
    char *only_dashdash[] = { (char *)"--" };
    char *mixed[] = { (char *)"home", (char *)"" };
    char *unknown[] = { (char *)"home", (char *)"a", (char *)"menu" };
    bool saved = tiu_g.dry_run;

    tiu_mock_reset();
    CHECK(tiu_transport_select("mock") == TIU_OK);

    CHECK(tiu_cmd_dev_key(1, empty) == TIU_E_USAGE);
    CHECK(tiu_cmd_dev_key(1, lone_dash) == TIU_E_USAGE);
    CHECK(tiu_cmd_dev_key(1, only_dashdash) == TIU_E_USAGE);
    CHECK(tiu_cmd_dev_key(2, mixed) == TIU_E_USAGE);
    CHECK(tiu_cmd_dev_key(3, unknown) == TIU_E_USAGE);

    /* A dry run does not excuse a bad key: the arguments are parsed first. */
    tiu_g.dry_run = true;
    CHECK(tiu_cmd_dev_key(1, lone_dash) == TIU_E_USAGE);
    tiu_g.dry_run = saved;

    CHECK(tiu_mock_sent()->len == 0);
    CHECK(tiu_mock_closes() == 0);
}

/* After a literal -- every argument is a key name, so a real one gets through
   the option loop instead of being read as a flag. */
static void test_dashdash_key(void) {
    char *argv[] = { (char *)"--", (char *)"home" };
    int rc;

    tiu_mock_reset();
    CHECK(tiu_transport_select("mock") == TIU_OK);
    q_key_exchange(1);
    rc = discard_stdout(tiu_cmd_dev_key, 2, argv);
    CHECK(rc == TIU_OK);
    if (rc != TIU_OK) printf("  last error: %s\n", tiu_error_str());
    CHECK(frames_to(tiu_mock_sent(), SID_KEYS) == 2);
    CHECK(tiu_mock_closes() == 1);
}

/* Usage errors fail before a transport exists: nothing is sent, nothing is
   opened. */
static void test_usage(void) {
    static char *many[KEY_BATCH_MAX + 1];
    static char key[] = "a";
    char *no_args[] = { NULL };
    char *unknown[] = { (char *)"home", (char *)"menu" };
    char *option[] = { (char *)"-x" };
    char *after_dashdash[] = { (char *)"--", (char *)"menu" };
    size_t i;

    tiu_mock_reset();
    CHECK(tiu_transport_select("mock") == TIU_OK);

    CHECK(tiu_cmd_dev_key(0, no_args) == TIU_E_USAGE);
    CHECK(tiu_cmd_dev_key(2, unknown) == TIU_E_USAGE);
    CHECK(tiu_cmd_dev_key(1, option) == TIU_E_USAGE);
    /* After -- an argument is a key name, not an option; unknown still fails. */
    CHECK(tiu_cmd_dev_key(2, after_dashdash) == TIU_E_USAGE);
    CHECK(tiu_mock_sent()->len == 0);
    CHECK(tiu_mock_closes() == 0);

    /* One more key than the host service ids can carry is refused unopened. */
    for (i = 0; i < KEY_BATCH_MAX + 1; i++) many[i] = key;
    CHECK(tiu_cmd_dev_key((int)(KEY_BATCH_MAX + 1), many) == TIU_E_USAGE);
    CHECK(tiu_mock_sent()->len == 0);
}

/* A dry run reports and sends nothing at all. */
static void test_dry_run(void) {
    char *argv[] = { (char *)"home", (char *)"a" };
    bool saved = tiu_g.dry_run;

    tiu_mock_reset();
    CHECK(tiu_transport_select("mock") == TIU_OK);
    tiu_g.dry_run = true;
    CHECK(tiu_cmd_dev_key(2, argv) == TIU_OK);
    tiu_g.dry_run = saved;
    CHECK(tiu_mock_sent()->len == 0);
    CHECK(tiu_mock_closes() == 0);
}

int main(void) {
    test_happy_one_key();
    test_happy_batch();
    test_refuses_recovery();
    test_other_run_levels();
    test_start_nack();
    test_usage();
    test_bad_key_args();
    test_dashdash_key();
    test_dry_run();
    if (wire_fails) printf("test_dev_key: %d of %d checks failed\n", wire_fails, wire_checks);
    else printf("test_dev_key: %d checks, 0 failures\n", wire_checks);
    return wire_fails != 0;
}
