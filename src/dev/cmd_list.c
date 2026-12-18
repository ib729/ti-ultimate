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
    fputs("\nusage: ti dev list\n", stderr);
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

/* ti_dev_info.name is a fixed 64-byte field; copy it without trusting a NUL. */
static void copy_name(const ti_dev_info *info, char *dst, size_t cap) {
    snprintf(dst, cap, "%.*s", (int)sizeof info->name, info->name);
    if (!dst[0]) snprintf(dst, cap, "(unnamed)");
}

int ti_cmd_dev_list(int argc, char **argv) {
    ti_session *s = NULL;
    ti_dev_info info;
    ti_json j;
    char name[96];
    int rc, i;

    for (i = 0; i < argc; i++) {
        if (!strcmp(argv[i], "--")) continue;
        return bad("unexpected argument: %s", argv[i]);
    }

    rc = dev_open(&s);
    if (rc != TI_OK) return rc;

    memset(&info, 0, sizeof info);
    rc = ti_session_info(s, &info);
    if (rc != TI_OK) {
        char detail[TI_ERRMSG];
        snprintf(detail, sizeof detail, "%s", ti_err.msg[0] ? ti_err.msg : "no descriptor");
        ti_session_close(s);
        ti_error_set(TI_E_DEVICE, "cannot read the device descriptor: %s", detail);
        return TI_E_DEVICE;
    }
    ti_session_close(s);
    copy_name(&info, name, sizeof name);

    if (ti_g.json) {
        ti_json_init(&j);
        ti_json_obj_open(&j);
        ti_json_key(&j, "devices");
        ti_json_arr_open(&j);
        ti_json_obj_open(&j);
        ti_json_key(&j, "name");
        ti_json_str(&j, name);
        ti_json_key(&j, "transport");
        ti_json_str(&j, "usb");
        ti_json_obj_close(&j);
        ti_json_arr_close(&j);
        ti_json_obj_close(&j);
        printf("%s\n", ti_json_text(&j));
        ti_json_free(&j);
    } else {
        printf("%-32s %s\n", "NAME", "TRANSPORT");
        printf("%-32s %s\n", name, "usb");
    }
    return TI_OK;
}
