#ifndef TIU_DEV_SESSION_H
#define TIU_DEV_SESSION_H
#include "common/buf.h"
#include <stdbool.h>
#include <stdint.h>

typedef struct { uint8_t major, minor; uint16_t build; } tiu_version;

typedef struct {
    uint8_t    hw_type;
    uint8_t    run_level;
    tiu_version os, boot1, boot2;
    uint64_t   storage_free, storage_total;
    uint64_t   ram_free, ram_total;
    uint8_t    battery;
    bool       charging;
    uint8_t    clock_speed;
    uint16_t   lcd_width, lcd_height;
    uint8_t    lcd_bpp;
    char       name[64];
} tiu_dev_info;

typedef struct tiu_session tiu_session;

int  tiu_session_open(tiu_session **out);
void tiu_session_close(tiu_session *s);
int  tiu_session_ping(tiu_session *s);
int  tiu_session_info(tiu_session *s, tiu_dev_info *out);
/* Raw service call: connect sid, send data, receive reply into out. */
int  tiu_session_call(tiu_session *s, uint16_t sid, const void *data, size_t n, tiu_buf *out);
#endif
