#ifndef TI_DEV_SESSION_H
#define TI_DEV_SESSION_H
#include "common/buf.h"
#include <stdbool.h>
#include <stdint.h>

typedef struct { uint8_t major, minor; uint16_t build; } ti_version;

typedef struct {
    uint8_t    hw_type;
    uint8_t    run_level;
    ti_version os, boot1, boot2;
    uint64_t   storage_free, storage_total;
    uint64_t   ram_free, ram_total;
    uint8_t    battery;
    bool       charging;
    uint8_t    clock_speed;
    uint16_t   lcd_width, lcd_height;
    uint8_t    lcd_bpp;
    char       name[64];
} ti_dev_info;

typedef struct ti_session ti_session;

int  ti_session_open(ti_session **out);
void ti_session_close(ti_session *s);
int  ti_session_ping(ti_session *s);
int  ti_session_info(ti_session *s, ti_dev_info *out);
/* Raw service call: connect sid, send data, receive reply into out. */
int  ti_session_call(ti_session *s, uint16_t sid, const void *data, size_t n, ti_buf *out);
#endif
