/* Keypad injection: service 0x4042 of the classic TI-Nspire link.
 *
 * One key event is two packets on the selected keypad service, with no
 * application-level reply: the device answers each packet with a plain link
 * acknowledgement and nothing else.
 *
 *   start  01 00 00 80                                (4 bytes)
 *   event  26 bytes, all zero except
 *          [4] = 0x08   [5] = 0x02
 *          [6] = code  [8] = code   [24] = code
 *
 * The offsets are wire facts: the reference holds them in a 25-byte body whose
 * serializer prepends the zero command byte, shifting every offset by one, so
 * the documented body offsets 3, 4, 5, 7 and 23 land on the wire at 4, 5, 6, 8
 * and 24 (libticalcs/src/nsp_cmd.c:1244-1260, nsp_vpkt.c:449).  Only two key
 * codes have a source anywhere in the studied material, the interactive
 * demo's HOME 00 FD 00 and A 61 66 00 (libticalcs/tests/test_ticalcs_2.c:493);
 * any other name would be a guess, so the table holds just those two until a
 * capture says more (.scan/plan-dev-key.md).
 *
 * Two deliberate deviations from the reference, both forced by what this file
 * may own:
 *   - the reference opens and closes a fresh keypad session per key event.
 *     Nothing in the session's public surface retires one service without
 *     selecting another, so a batch rides a single selection: one host
 *     service id carries every key, and the disconnect happens once, at
 *     tiu_session_close().  Whether a calculator needs the per-key close is
 *     exactly what a capture still has to confirm.
 *   - no model or wire gate: whether the calculator accepts 0x4042 through a
 *     NavNet SE tunnel at all is unverified, but the tunnel carries these
 *     frames unchanged and nothing here can see which wire the session chose.
 * The run level is checked because a keypress means nothing off the home
 * screen: recovery and boot code have no menus to drive.
 *
 * A link acknowledgement is not a press.  Nothing here can confirm that the
 * calculator acted on a key, only that it took the packets.
 */
#include "cli.h"
#include "common/err.h"
#include "common/json.h"
#include "common/str.h"
#include "dev/session.h"
#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#define TIU_KEY_SID 0x4042
/* The session hands out host service ids 0x8001..0x80FF and bring-up spends
   the first one on echo; 253 more exist.  A batch this long is absurd on a
   human interface, but the bound is the honest capacity, not a mood. */
#define TIU_KEY_MAX 253
#define TIU_KEY_START_LEN 4
#define TIU_KEY_EVENT_LEN 26

typedef struct {
    const char *name;
    uint8_t     code[3];
} tiu_key_name;

/* Codes with a source, see the header comment.  Matched without case. */
static const tiu_key_name key_names[] = {
    { "home", { 0x00, 0xFD, 0x00 } },
    { "a",    { 0x61, 0x66, 0x00 } }
};

static const char *key_list(char *dst, size_t cap) {
    size_t i, n = 0;
    dst[0] = '\0';
    for (i = 0; i < sizeof key_names / sizeof key_names[0]; i++) {
        if (n + strlen(key_names[i].name) + 3 >= cap) break;
        if (i) n += (size_t)snprintf(dst + n, cap - n, ", ");
        n += (size_t)snprintf(dst + n, cap - n, "%s", key_names[i].name);
    }
    return dst;
}

static int bad(const char *fmt, ...) {
    char names[64];
    va_list ap;
    fputs("ti: ", stderr);
    va_start(ap, fmt);
    vfprintf(stderr, fmt, ap);
    va_end(ap);
    fputs("\nusage: ti dev key KEY...\nknown keys: ", stderr);
    fputs(key_list(names, sizeof names), stderr);
    fputc('\n', stderr);
    return TIU_E_USAGE;
}

static int dev_open(tiu_session **out) {
    char detail[TIU_ERRMSG];
    int rc = tiu_session_open(out);
    if (rc == TIU_OK) return TIU_OK;
    snprintf(detail, sizeof detail, "%s", tiu_err.msg[0] ? tiu_err.msg : "no device");
    tiu_error_set(TIU_E_DEVICE, "no calculator on the usb transport: %s", detail);
    return TIU_E_DEVICE;
}

/* Keeps the link layer's own words when it has any. */
static void copy_detail(char *dst, size_t cap, const char *fallback) {
    snprintf(dst, cap, "%s", tiu_err.msg[0] ? tiu_err.msg : fallback);
}

/* Parses every argument before anything is sent: an unknown key must fail
   without opening a transport.  Returns TIU_OK with *count set, or the usage
   error with *count untouched - never the count itself, which would collide
   with the TIU_E_USAGE code of 1. */
static int key_parse(int argc, char **argv, uint8_t codes[][3], int *count) {
    int i, n = 0, only_pos = 0;

    *count = 0;
    for (i = 0; i < argc; i++) {
        const char *t = argv[i];
        size_t k;
        if (!only_pos && !strcmp(t, "--")) { only_pos = 1; continue; }
        if (!only_pos && t[0] == '-' && t[1]) return bad("unknown option: %s", t);
        for (k = 0; k < sizeof key_names / sizeof key_names[0]; k++) {
            if (tiu_stricmp(t, key_names[k].name) == 0) break;
        }
        if (k == sizeof key_names / sizeof key_names[0])
            return bad("unknown key: %s", t);
        if (n == TIU_KEY_MAX) return bad("more than %d keys in one batch", TIU_KEY_MAX);
        memcpy(codes[n], key_names[k].code, 3);
        n++;
    }
    if (n == 0) return bad("no key to press");
    *count = n;
    return TIU_OK;
}

/* The two packets of one key event.  Both frames carry the same host service
   id; the event goes out only when the start packet was acknowledged. */
static int key_send(tiu_session *s, const uint8_t code[3]) {
    static const uint8_t start[TIU_KEY_START_LEN] = { 0x01, 0x00, 0x00, 0x80 };
    uint8_t event[TIU_KEY_EVENT_LEN];
    int rc;

    rc = tiu_session_call(s, TIU_KEY_SID, start, sizeof start, NULL);
    if (rc != TIU_OK) return rc;

    memset(event, 0, sizeof event);
    event[4] = 0x08;
    event[5] = 0x02;
    event[6] = code[0];
    event[8] = code[1];
    event[24] = code[2];
    return tiu_session_call(s, TIU_KEY_SID, event, sizeof event, NULL);
}

int tiu_cmd_dev_key(int argc, char **argv) {
    uint8_t codes[TIU_KEY_MAX][3];
    tiu_session *s = NULL;
    tiu_dev_info info;
    tiu_json j;
    char detail[TIU_ERRMSG];
    int rc, n, i;

    rc = key_parse(argc, argv, codes, &n);
    if (rc != TIU_OK) return rc;

    if (tiu_g.dry_run) {
        fprintf(stderr, "ti: would send %d key event%s to the calculator\n",
                n, n == 1 ? "" : "s");
        if (tiu_g.json) {
            tiu_json_init(&j);
            tiu_json_obj_open(&j);
            tiu_json_key(&j, "keys");
            tiu_json_uint(&j, (uint64_t)n);
            tiu_json_key(&j, "dry_run");
            tiu_json_bool(&j, true);
            tiu_json_obj_close(&j);
            printf("%s\n", tiu_json_text(&j));
            tiu_json_free(&j);
        }
        return TIU_OK;
    }

    rc = dev_open(&s);
    if (rc != TIU_OK) return rc;

    /* Only the normal OS has keys to press; the descriptor read also proves
       the link carries service traffic before the keypad service is touched. */
    memset(&info, 0, sizeof info);
    rc = tiu_session_info(s, &info);
    if (rc != TIU_OK) {
        char why[TIU_ERRMSG];
        copy_detail(why, sizeof why, "no descriptor");
        tiu_session_close(s);
        tiu_error_set(TIU_E_DEVICE, "cannot read the device descriptor: %s", why);
        return TIU_E_DEVICE;
    }
    if (info.run_level != 2) {
        tiu_session_close(s);
        tiu_error_set(TIU_E_DEVICE,
                      "the calculator is at run level %u, not the normal OS; "
                      "keypad injection needs the home screen", (unsigned)info.run_level);
        return TIU_E_DEVICE;
    }

    for (i = 0; i < n; i++) {
        rc = key_send(s, codes[i]);
        if (rc != TIU_OK) {
            tiu_progress("sent %d of %d key event%s before the calculator stopped answering",
                         i, n, n == 1 ? "" : "s");
            break;
        }
    }

    /* The first failure is the answer, and it is kept out before the close:
       a failing disconnect wipes the error message. */
    if (rc != TIU_OK) copy_detail(detail, sizeof detail, "the calculator refused the key");
    tiu_session_close(s);
    s = NULL;
    if (rc != TIU_OK) {
        tiu_error_set(rc, "keypad injection stopped: %s", detail);
        return rc;
    }

    if (tiu_g.json) {
        tiu_json_init(&j);
        tiu_json_obj_open(&j);
        tiu_json_key(&j, "keys");
        tiu_json_uint(&j, (uint64_t)n);
        tiu_json_key(&j, "dry_run");
        tiu_json_bool(&j, false);
        tiu_json_obj_close(&j);
        printf("%s\n", tiu_json_text(&j));
        tiu_json_free(&j);
    } else {
        printf("sent %d key event%s\n", n, n == 1 ? "" : "s");
    }
    return TIU_OK;
}
