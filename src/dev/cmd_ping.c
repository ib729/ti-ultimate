#include "cli.h"
#include "common/err.h"
#include "common/json.h"
#include "dev/session.h"
#include <stdarg.h>
#include <stdio.h>
#include <string.h>

static int bad(const char *fmt, ...) {
    va_list ap;
    fputs("tiu: ", stderr);
    va_start(ap, fmt);
    vfprintf(stderr, fmt, ap);
    va_end(ap);
    fputs("\nusage: tiu dev ping\n", stderr);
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

int tiu_cmd_dev_ping(int argc, char **argv) {
    tiu_session *s = NULL;
    tiu_json j;
    int rc, i;

    for (i = 0; i < argc; i++) {
        if (!strcmp(argv[i], "--")) continue;
        return bad("unexpected argument: %s", argv[i]);
    }

    rc = dev_open(&s);
    if (rc != TIU_OK) return rc;

    rc = tiu_session_ping(s);
    if (rc != TIU_OK) {
        char detail[TIU_ERRMSG];
        snprintf(detail, sizeof detail, "%s", tiu_err.msg[0] ? tiu_err.msg : "no reply");
        tiu_session_close(s);
        tiu_error_set(TIU_E_DEVICE, "the calculator did not answer on the usb link: %s", detail);
        return TIU_E_DEVICE;
    }
    tiu_session_close(s);

    if (tiu_g.json) {
        tiu_json_init(&j);
        tiu_json_obj_open(&j);
        tiu_json_key(&j, "alive");
        tiu_json_bool(&j, true);
        tiu_json_key(&j, "transport");
        tiu_json_str(&j, "usb");
        tiu_json_obj_close(&j);
        printf("%s\n", tiu_json_text(&j));
        tiu_json_free(&j);
    } else {
        printf("pong\n");
    }
    return TIU_OK;
}
