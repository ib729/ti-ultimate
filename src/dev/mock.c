/* Mock transport: lets the whole device stack be driven from a test with no
 * hardware attached. Writes are appended to one log that the test owns through
 * tiu_mock_sent(); reads hand back the chunks queued by
 * tiu_mock_queue_response() one at a time, mirroring how a bulk endpoint
 * returns whatever arrived in one transfer.
 */
#include <stdbool.h>
#include <string.h>

#include "common/alloc.h"
#include "common/buf.h"
#include "common/err.h"
#include "dev/transport.h"

#define MOCK_VID 0x0451u /* Texas Instruments */
#define MOCK_PID 0xE012u /* TI-Nspire / CX, classic Link */

/* Text an injected read failure carries, so a test can tell the transport's own
 * words from one a layer above wrote over them. */
#define MOCK_READ_FAILED "mock: the wire failed on request"

typedef struct mock_chunk {
    struct mock_chunk *next;
    size_t off; /* bytes already handed out */
    size_t len;
    uint8_t data[]; /* C11 flexible member, no VLA */
} mock_chunk;

static uint16_t g_pid = MOCK_PID; /* identity the mock reports */
static tiu_buf g_sent;            /* everything written, in order */
static mock_chunk *g_head;        /* next chunk to read from */
static mock_chunk *g_tail;
static bool g_open;
static int g_token;               /* non-NULL handle so callers see a live ctx */
static int g_read_fail;           /* error the next idle read reports instead */
static int g_closes;              /* how often the backend has been closed */

static void chunk_free_all(void) {
    mock_chunk *c = g_head;
    while (c) {
        mock_chunk *next = c->next;
        tiu_free(c);
        c = next;
    }
    g_head = NULL;
    g_tail = NULL;
}

static int mock_open(void **ctx) {
    if (!ctx) {
        tiu_error_set(TIU_E_USAGE, "mock: open needs a context pointer");
        return TIU_E_USAGE;
    }
    g_open = true;
    *ctx = &g_token;
    return TIU_OK;
}

static void mock_close(void *ctx) {
    (void)ctx;
    g_open = false;
    g_closes++;
}

static int mock_write(void *ctx, const void *buf, size_t len, size_t *done) {
    int rc;

    if (done) *done = 0;
    if (!g_open || ctx != &g_token) {
        tiu_error_set(TIU_E_DEVICE, "mock: write on a transport that is not open");
        return TIU_E_DEVICE;
    }
    if (len > 0 && !buf) {
        tiu_error_set(TIU_E_USAGE, "mock: write of %zu bytes with no buffer", len);
        return TIU_E_USAGE;
    }
    rc = tiu_buf_append(&g_sent, buf, len);
    if (rc) return rc;
    if (done) *done = len;
    return TIU_OK;
}

static int mock_read(void *ctx, void *buf, size_t len, size_t *got) {
    size_t n;

    if (got) *got = 0;
    if (!g_open || ctx != &g_token) {
        tiu_error_set(TIU_E_DEVICE, "mock: read on a transport that is not open");
        return TIU_E_DEVICE;
    }
    if (len > 0 && !buf) {
        tiu_error_set(TIU_E_USAGE, "mock: read of %zu bytes with no buffer", len);
        return TIU_E_USAGE;
    }
    if (!g_head) {
        /* The queue is empty: no peer byte ever arrives.  That is an idle wire,
         * not a failure, so a caller can tell silence from a broken transport.
         * A test that asks for the failure gets it here, on the read that would
         * have reported that silence. */
        if (g_read_fail != TIU_OK) {
            int rc = g_read_fail;
            g_read_fail = TIU_OK;
            tiu_error_set(rc, MOCK_READ_FAILED);
            return rc;
        }
        return TIU_OK;
    }

    n = g_head->len - g_head->off;
    if (n > len) n = len;
    if (n > 0) memcpy(buf, g_head->data + g_head->off, n);
    g_head->off += n;
    if (g_head->off == g_head->len) {
        mock_chunk *done = g_head;
        g_head = done->next;
        if (!g_head) g_tail = NULL;
        tiu_free(done);
    }
    if (got) *got = n;
    return TIU_OK;
}

static int mock_ids(void *ctx, uint16_t *vid, uint16_t *pid) {
    if (!g_open || ctx != &g_token) {
        tiu_error_set(TIU_E_DEVICE, "mock: ids on a transport that is not open");
        return TIU_E_DEVICE;
    }
    if (vid) *vid = MOCK_VID;
    if (pid) *pid = g_pid;
    return TIU_OK;
}

static const tiu_transport_ops MOCK_OPS = {
    "mock", mock_open, mock_close, mock_write, mock_read, mock_ids
};

const tiu_transport_ops *tiu_transport_mock(void) {
    return &MOCK_OPS;
}

void tiu_mock_reset(void) {
    chunk_free_all();
    tiu_buf_reset(&g_sent);
    g_pid = MOCK_PID;
    g_read_fail = TIU_OK;
    g_closes = 0;
}

/* Makes the mock claim another model: a CX II (0xE022) is the one that waits to
 * be tunnelled to, so a test that leaves the default alone drives the classic
 * wire. */
void tiu_mock_set_pid(uint16_t pid) {
    g_pid = pid;
}

void tiu_mock_fail_next_read(int code) {
    g_read_fail = code;
}

int tiu_mock_closes(void) {
    return g_closes;
}

int tiu_mock_queue_response(const void *bytes, size_t n) {
    mock_chunk *c;

    if (n == 0 || !bytes) {
        tiu_error_set(TIU_E_USAGE, "mock: queueing an empty response is meaningless");
        return TIU_E_USAGE;
    }
    if (n > (size_t)-1 - sizeof *c) {
        tiu_error_set(TIU_E_IO, "mock: response of %zu bytes does not fit", n);
        return TIU_E_IO;
    }
    c = tiu_alloc(sizeof *c + n);
    if (!c) return TIU_E_IO;
    c->next = NULL;
    c->off = 0;
    c->len = n;
    memcpy(c->data, bytes, n);
    if (g_tail) g_tail->next = c;
    else g_head = c;
    g_tail = c;
    return TIU_OK;
}

const tiu_buf *tiu_mock_sent(void) {
    return &g_sent;
}
