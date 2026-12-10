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
    fputs("tiu: ", stderr);
    va_start(ap, fmt);
    vfprintf(stderr, fmt, ap);
    va_end(ap);
    fputs("\nusage: tiu dev df\n", stderr);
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

int tiu_cmd_dev_df(int argc, char **argv) {
    tiu_session *s = NULL;
    tiu_dev_info info;
    tiu_json j;
    char total[32], used_s[32], free_s[32];
    uint64_t used;
    double percent;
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

    used = info.storage_total > info.storage_free ? info.storage_total - info.storage_free : 0;
    percent = info.storage_total ? (double)used * 100.0 / (double)info.storage_total : 0.0;
    tiu_fmt_size(total, sizeof total, info.storage_total);
    tiu_fmt_size(used_s, sizeof used_s, used);
    tiu_fmt_size(free_s, sizeof free_s, info.storage_free);

    if (tiu_g.json) {
        tiu_json_init(&j);
        tiu_json_obj_open(&j);
        tiu_json_key(&j, "total");
        tiu_json_uint(&j, info.storage_total);
        tiu_json_key(&j, "used");
        tiu_json_uint(&j, used);
        tiu_json_key(&j, "free");
        tiu_json_uint(&j, info.storage_free);
        tiu_json_key(&j, "used_percent");
        tiu_json_uint(&j, (uint64_t)(percent + 0.5));
        tiu_json_obj_close(&j);
        printf("%s\n", tiu_json_text(&j));
        tiu_json_free(&j);
    } else {
        printf("%-10s %10s %10s %10s %5s\n", "Filesystem", "Size", "Used", "Avail", "Use%");
        printf("%-10s %10s %10s %10s %4.0f%%\n", "device", total, used_s, free_s, percent);
    }
    return TIU_OK;
}
