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
    fputs("\nusage: tiu dev list\n", stderr);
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

/* tiu_dev_info.name is a fixed 64-byte field; copy it without trusting a NUL. */
static void copy_name(const tiu_dev_info *info, char *dst, size_t cap) {
    snprintf(dst, cap, "%.*s", (int)sizeof info->name, info->name);
    if (!dst[0]) snprintf(dst, cap, "(unnamed)");
}

int tiu_cmd_dev_list(int argc, char **argv) {
    tiu_session *s = NULL;
    tiu_dev_info info;
    tiu_json j;
    char name[96];
    int rc, i;

    for (i = 0; i < argc; i++) {
        if (!strcmp(argv[i], "--")) continue;
        return bad("unexpected argument: %s", argv[i]);
    }

    rc = dev_open(&s);
    if (rc != TIU_OK) return rc;

    memset(&info, 0, sizeof info);
    rc = tiu_session_info(s, &info);
    if (rc != TIU_OK) {
        char detail[TIU_ERRMSG];
        snprintf(detail, sizeof detail, "%s", tiu_err.msg[0] ? tiu_err.msg : "no descriptor");
        tiu_session_close(s);
        tiu_error_set(TIU_E_DEVICE, "cannot read the device descriptor: %s", detail);
        return TIU_E_DEVICE;
    }
    tiu_session_close(s);
    copy_name(&info, name, sizeof name);

    if (tiu_g.json) {
        tiu_json_init(&j);
        tiu_json_obj_open(&j);
        tiu_json_key(&j, "devices");
        tiu_json_arr_open(&j);
        tiu_json_obj_open(&j);
        tiu_json_key(&j, "name");
        tiu_json_str(&j, name);
        tiu_json_key(&j, "transport");
        tiu_json_str(&j, "usb");
        tiu_json_obj_close(&j);
        tiu_json_arr_close(&j);
        tiu_json_obj_close(&j);
        printf("%s\n", tiu_json_text(&j));
        tiu_json_free(&j);
    } else {
        printf("%-32s %s\n", "NAME", "TRANSPORT");
        printf("%-32s %s\n", name, "usb");
    }
    return TIU_OK;
}
