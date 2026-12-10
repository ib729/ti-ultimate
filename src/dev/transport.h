#ifndef TIU_DEV_TRANSPORT_H
#define TIU_DEV_TRANSPORT_H
#include "common/buf.h"
#include <stddef.h>
#include <stdint.h>

typedef struct {
    const char *name;
    int  (*open)(void **ctx);
    void (*close)(void *ctx);
    int  (*write)(void *ctx, const void *buf, size_t len, size_t *done);
    int  (*read)(void *ctx, void *buf, size_t len, size_t *got);
    int  (*ids)(void *ctx, uint16_t *vid, uint16_t *pid);
} tiu_transport_ops;

const tiu_transport_ops *tiu_transport_usb(void);   /* NULL when built without libusb */
const tiu_transport_ops *tiu_transport_mock(void);
int  tiu_transport_select(const char *name);        /* "usb" | "mock" */
const tiu_transport_ops *tiu_transport_active(void);

/* Mock backend, driven by tests. Responses are raw byte chunks handed back by
   successive reads; every write is recorded. */
void tiu_mock_reset(void);
int  tiu_mock_queue_response(const void *bytes, size_t n);
const tiu_buf *tiu_mock_sent(void);
/* Product id the mock reports: 0xE012 (classic Link) until this is called,
   0xE022 for the CX II, and back to 0xE012 after tiu_mock_reset(). */
void tiu_mock_set_pid(uint16_t pid);
#endif
