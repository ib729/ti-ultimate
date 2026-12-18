#include "cli.h"
#include "common/err.h"
#include "common/json.h"
#include "common/str.h"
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
    fputs("\nusage: ti dev df\n", stderr);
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

int ti_cmd_dev_df(int argc, char **argv) {
    ti_session *s = NULL;
    ti_dev_info info;
    ti_json j;
    char total[32], used_s[32], free_s[32];
    uint64_t used;
    double percent;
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

    used = info.storage_total > info.storage_free ? info.storage_total - info.storage_free : 0;
    percent = info.storage_total ? (double)used * 100.0 / (double)info.storage_total : 0.0;
    ti_fmt_size(total, sizeof total, info.storage_total);
    ti_fmt_size(used_s, sizeof used_s, used);
    ti_fmt_size(free_s, sizeof free_s, info.storage_free);

    if (ti_g.json) {
        ti_json_init(&j);
        ti_json_obj_open(&j);
        ti_json_key(&j, "total");
        ti_json_uint(&j, info.storage_total);
        ti_json_key(&j, "used");
        ti_json_uint(&j, used);
        ti_json_key(&j, "free");
        ti_json_uint(&j, info.storage_free);
        ti_json_key(&j, "used_percent");
        ti_json_uint(&j, (uint64_t)(percent + 0.5));
        ti_json_obj_close(&j);
        printf("%s\n", ti_json_text(&j));
        ti_json_free(&j);
    } else {
        printf("%-10s %10s %10s %10s %5s\n", "Filesystem", "Size", "Used", "Avail", "Use%");
        printf("%-10s %10s %10s %10s %4.0f%%\n", "device", total, used_s, free_s, percent);
    }
    return TI_OK;
}
