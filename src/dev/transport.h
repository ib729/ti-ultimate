#ifndef TI_DEV_TRANSPORT_H
#define TI_DEV_TRANSPORT_H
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
} ti_transport_ops;

const ti_transport_ops *ti_transport_usb(void);   /* NULL when built without libusb */
const ti_transport_ops *ti_transport_mock(void);
int  ti_transport_select(const char *name);        /* "usb" | "mock" */
const ti_transport_ops *ti_transport_active(void);

/* Mock backend, driven by tests. Responses are raw byte chunks handed back by
   successive reads; every write is recorded. */
void ti_mock_reset(void);
int  ti_mock_queue_response(const void *bytes, size_t n);
const ti_buf *ti_mock_sent(void);
/* Product id the mock reports: 0xE012 (classic Link) until this is called,
   0xE022 for the CX II, and back to 0xE012 after ti_mock_reset(). */
void ti_mock_set_pid(uint16_t pid);
/* Makes the next read that finds nothing queued fail with that code instead of
   reporting an idle wire, the way a transport whose cable has gone does. One
   shot, and ti_mock_reset() forgets it. The text it sets is
   "mock: the wire failed on request", which a caller must pass on untouched. */
void ti_mock_fail_next_read(int code);
/* How many times the backend has been closed since ti_mock_reset(), so a test
   can see the transport released exactly once and never twice. */
int  ti_mock_closes(void);
#endif
