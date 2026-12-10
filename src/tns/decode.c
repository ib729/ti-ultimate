#include "tns/decode.h"
#include "common/err.h"
#include "crypto/m13.h"
#include "tixc/tixc.h"
#include <string.h>
#include <time.h>
#include <unistd.h>

int tiu_tns_decode_entry(const tiu_zip_entry *e, const tiu_buf *stored,
                         size_t limit, tiu_buf *out) {
    int rc;

    if (!e || !stored || !out) {
        tiu_error_set(TIU_E_USAGE, "decode: needs an entry, its bytes and a buffer");
        return TIU_E_USAGE;
    }
    if (limit == 0) limit = TIU_TNS_MAX_PLAIN;

    switch (e->method) {
    case 0:
        return tiu_buf_append(out, stored->data, stored->len);
    case 8:
        return tiu_inflate(stored->data, stored->len, limit, out);
    case 13: {
        tiu_buf inner;
        tiu_buf_init(&inner);
        rc = tiu_m13_decode(stored->data, stored->len, &inner);
        if (rc == TIU_OK) {
            /* A method-13 body is a raw-deflated TIXC token stream. Only expand
               it when it really is one; other bodies are already the payload. */
            if (inner.len >= 8 && memcmp(inner.data, "TIXC0100", 8) == 0) {
                rc = tiu_tixc_decode(inner.data, inner.len, out);
            } else {
                rc = tiu_buf_append(out, inner.data, inner.len);
            }
        }
        tiu_buf_free(&inner);
        return rc;
    }
    default:
        tiu_error_set(TIU_E_FORMAT, "entry %s: compression method %u is not decodable",
                      e->name, (unsigned)e->method);
        return TIU_E_FORMAT;
    }
}

uint32_t tiu_tns_new_seed(void) {
    /* Time, pid and the address of a local: enough entropy to stop two files
       from sharing a keystream, which is the only property that matters here.
       Override with --m13-seed when a fixed value is wanted. */
    struct timespec ts;
    uint32_t s;
    int here = 0;

    if (clock_gettime(CLOCK_REALTIME, &ts) != 0) {
        ts.tv_sec = 0;
        ts.tv_nsec = 0;
    }
    s = (uint32_t)ts.tv_sec * 2654435761u;
    s ^= (uint32_t)ts.tv_nsec;
    s ^= (uint32_t)(unsigned)getpid() * 40503u;
    s ^= (uint32_t)(uintptr_t)&here;
    s ^= s >> 15;
    s *= 2246822519u;
    s ^= s >> 13;
    return s ? s : 0x6D657468u;
}
