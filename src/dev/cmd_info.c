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
    fputs("\nusage: tiu dev info\n", stderr);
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

/* Hardware type codes are a wire fact (see .scan/libnspire.md.md 5.5). */
static const char *hw_name(uint8_t t) {
    switch (t) {
    case 0x0E: return "TI-Nspire CAS";
    case 0x0F: return "TI-Nspire CX CAS";
    case 0x1E: return "TI-Nspire";
    case 0x1F: return "TI-Nspire CX";
    default:   return "unknown";
    }
}

static const char *run_name(uint8_t r) {
    switch (r) {
    case 1:  return "recovery";
    case 2:  return "os";
    default: return "unknown";
    }
}

/* 0x00 powered, 0xF1 low, 0x7F ok, 0xFF unknown; 1..100 is a percentage. */
static void fmt_battery(const tiu_dev_info *info, char *dst, size_t cap) {
    const char *tail = info->charging ? ", charging" : "";
    const char *word = "unknown";
    if (info->battery > 0 && info->battery <= 100) {
        snprintf(dst, cap, "%u%%%s", (unsigned)info->battery, tail);
        return;
    }
    switch (info->battery) {
    case 0x00: word = "external power"; break;
    case 0xF1: word = "low"; break;
    case 0x7F: word = "ok"; break;
    default: break;
    }
    snprintf(dst, cap, "%s%s", word, tail);
}

static void fmt_version(const tiu_version *v, char *dst, size_t cap) {
    snprintf(dst, cap, "%u.%u.%u", (unsigned)v->major, (unsigned)v->minor,
             (unsigned)v->build);
}

static void fmt_usage_pair(uint64_t free_bytes, uint64_t total_bytes, char *dst, size_t cap) {
    char f[32], t[32];
    tiu_fmt_size(f, sizeof f, free_bytes);
    tiu_fmt_size(t, sizeof t, total_bytes);
    snprintf(dst, cap, "%s of %s free", f, t);
}

static void json_version(tiu_json *j, const char *key, const tiu_version *v) {
    tiu_json_key(j, key);
    tiu_json_obj_open(j);
    tiu_json_key(j, "major");
    tiu_json_uint(j, v->major);
    tiu_json_key(j, "minor");
    tiu_json_uint(j, v->minor);
    tiu_json_key(j, "build");
    tiu_json_uint(j, v->build);
    tiu_json_obj_close(j);
}

int tiu_cmd_dev_info(int argc, char **argv) {
    tiu_session *s = NULL;
    tiu_dev_info info;
    tiu_json j;
    char name[96], model[64], os[32], boot1[32], boot2[32];
    char storage[96], ram[96], battery[64];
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

    snprintf(name, sizeof name, "%.*s", (int)sizeof info.name, info.name);
    if (!name[0]) snprintf(name, sizeof name, "(unnamed)");
    snprintf(model, sizeof model, "%s (type 0x%02x)", hw_name(info.hw_type),
             (unsigned)info.hw_type);
    fmt_version(&info.os, os, sizeof os);
    fmt_version(&info.boot1, boot1, sizeof boot1);
    fmt_version(&info.boot2, boot2, sizeof boot2);
    fmt_usage_pair(info.storage_free, info.storage_total, storage, sizeof storage);
    fmt_usage_pair(info.ram_free, info.ram_total, ram, sizeof ram);
    fmt_battery(&info, battery, sizeof battery);

    if (tiu_g.json) {
        tiu_json_init(&j);
        tiu_json_obj_open(&j);
        tiu_json_key(&j, "name");
        tiu_json_str(&j, name);
        tiu_json_key(&j, "transport");
        tiu_json_str(&j, "usb");
        tiu_json_key(&j, "model");
        tiu_json_str(&j, hw_name(info.hw_type));
        tiu_json_key(&j, "hardware_type");
        tiu_json_uint(&j, info.hw_type);
        tiu_json_key(&j, "run_level");
        tiu_json_str(&j, run_name(info.run_level));
        json_version(&j, "os", &info.os);
        json_version(&j, "boot1", &info.boot1);
        json_version(&j, "boot2", &info.boot2);
        tiu_json_key(&j, "storage");
        tiu_json_obj_open(&j);
        tiu_json_key(&j, "total");
        tiu_json_uint(&j, info.storage_total);
        tiu_json_key(&j, "free");
        tiu_json_uint(&j, info.storage_free);
        tiu_json_obj_close(&j);
        tiu_json_key(&j, "ram");
        tiu_json_obj_open(&j);
        tiu_json_key(&j, "total");
        tiu_json_uint(&j, info.ram_total);
        tiu_json_key(&j, "free");
        tiu_json_uint(&j, info.ram_free);
        tiu_json_obj_close(&j);
        tiu_json_key(&j, "battery");
        tiu_json_obj_open(&j);
        tiu_json_key(&j, "level");
        tiu_json_uint(&j, info.battery);
        tiu_json_key(&j, "charging");
        tiu_json_bool(&j, info.charging);
        tiu_json_obj_close(&j);
        tiu_json_key(&j, "clock_speed");
        tiu_json_uint(&j, info.clock_speed);
        tiu_json_key(&j, "lcd");
        tiu_json_obj_open(&j);
        tiu_json_key(&j, "width");
        tiu_json_uint(&j, info.lcd_width);
        tiu_json_key(&j, "height");
        tiu_json_uint(&j, info.lcd_height);
        tiu_json_key(&j, "bpp");
        tiu_json_uint(&j, info.lcd_bpp);
        tiu_json_obj_close(&j);
        tiu_json_obj_close(&j);
        printf("%s\n", tiu_json_text(&j));
        tiu_json_free(&j);
    } else {
        printf("%-15s %s\n", "name:", name);
        printf("%-15s %s\n", "transport:", "usb");
        printf("%-15s %s\n", "model:", model);
        printf("%-15s %s\n", "run level:", run_name(info.run_level));
        printf("%-15s %s\n", "os version:", os);
        printf("%-15s %s\n", "boot1 version:", boot1);
        printf("%-15s %s\n", "boot2 version:", boot2);
        printf("%-15s %s\n", "storage:", storage);
        printf("%-15s %s\n", "ram:", ram);
        printf("%-15s %s\n", "battery:", battery);
        printf("%-15s %u\n", "clock speed:", (unsigned)info.clock_speed);
        printf("%-15s %ux%u, %u bpp\n", "lcd:", (unsigned)info.lcd_width,
               (unsigned)info.lcd_height, (unsigned)info.lcd_bpp);
    }
    return TIU_OK;
}
