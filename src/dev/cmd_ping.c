#include "cli.h"
#include "common/err.h"
#include "common/json.h"
#include "dev/session.h"
#include <stdarg.h>
#include <stdio.h>
#include <string.h>

static int bad(const char *fmt, ...) {
    va_list ap;
    fputs("ti: ", stderr);
    va_start(ap, fmt);
    vfprintf(stderr, fmt, ap);
    va_end(ap);
    fputs("\nusage: ti dev ping\n", stderr);
    return TI_E_USAGE;
}

static int dev_open(ti_session **out) {
    char detail[TI_ERRMSG];
    int rc = ti_session_open(out);
    if (rc == TI_OK) return TI_OK;
    snprintf(detail, sizeof detail, "%s", ti_err.msg[0] ? ti_err.msg : "no device");
    ti_error_set(TI_E_DEVICE, "no calculator on the usb transport: %s", detail);
    return TI_E_DEVICE;
}

int ti_cmd_dev_ping(int argc, char **argv) {
    ti_session *s = NULL;
    ti_json j;
    int rc, i;

    for (i = 0; i < argc; i++) {
        if (!strcmp(argv[i], "--")) continue;
        return bad("unexpected argument: %s", argv[i]);
    }

    rc = dev_open(&s);
    if (rc != TI_OK) return rc;

    rc = ti_session_ping(s);
    if (rc != TI_OK) {
        char detail[TI_ERRMSG];
        snprintf(detail, sizeof detail, "%s", ti_err.msg[0] ? ti_err.msg : "no reply");
        ti_session_close(s);
        ti_error_set(TI_E_DEVICE, "the calculator did not answer on the usb link: %s", detail);
        return TI_E_DEVICE;
    }
    ti_session_close(s);

    if (ti_g.json) {
        ti_json_init(&j);
        ti_json_obj_open(&j);
        ti_json_key(&j, "alive");
        ti_json_bool(&j, true);
        ti_json_key(&j, "transport");
        ti_json_str(&j, "usb");
        ti_json_obj_close(&j);
        printf("%s\n", ti_json_text(&j));
        ti_json_free(&j);
    } else {
        printf("pong\n");
    }
    return TI_OK;
}
