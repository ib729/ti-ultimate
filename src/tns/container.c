#include "tns/container.h"
#include "common/err.h"
#include "tixc/tixc.h"
#include <string.h>

ti_kind ti_container_kind(const void *data, size_t size) {
    const unsigned char *p = data;
    size_t i;
    if (!data || size == 0) return TI_KIND_EMPTY;
    if (size >= 10 && memcmp(p, "*TIMLP", 6) == 0) {
        /* The four digits are the version printed with %04X, so they can be
           hex letters. Do not require decimal. */
        for (i = 6; i < 10; i++) {
            unsigned char c = p[i];
            if (!((c >= '0' && c <= '9') || (c >= 'A' && c <= 'F') || (c >= 'a' && c <= 'f'))) break;
        }
        if (i == 10) return TI_KIND_DOCUMENT;
    }
    if (size >= 4 && memcmp(p, "PRG\0", 4) == 0) return TI_KIND_PROGRAM;
    for (i = 0; i < size; i++) {
        unsigned char c = p[i];
        if (c == 0) return TI_KIND_UNKNOWN;
        if (c < 0x09 || (c > 0x0D && c < 0x20)) return TI_KIND_UNKNOWN;
    }
    return TI_KIND_TEXT;
}

const char *ti_kind_name(ti_kind k) {
    switch (k) {
    case TI_KIND_DOCUMENT: return "document";
    case TI_KIND_PROGRAM:  return "ndless program";
    case TI_KIND_TEXT:     return "plain text";
    case TI_KIND_EMPTY:    return "empty";
    default:                return "unknown";
    }
}

int ti_tns_build_doc_payload(const void *xml, size_t len, const ti_m13_header *h,
                              ti_buf *payload) {
    ti_buf tixc, probe;
    int rc;

    ti_buf_init(&tixc);
    ti_buf_init(&probe);

    rc = ti_tixc_encode(xml, len, &tixc);
    if (rc == TI_OK && tixc.len == 0) {
        ti_error_set(TI_E_FORMAT, "tixc: empty token stream");
        rc = TI_E_FORMAT;
    }
    if (rc != TI_OK) {
        /* Without a token stream there is no method-13 body, and the caller
         * wants to see why the tokeniser refused the document. */
        ti_buf_free(&tixc);
        ti_buf_free(&probe);
        return rc;
    }
    rc = ti_m13_encode(tixc.data, tixc.len, h, payload);
    if (rc == TI_OK && ti_m13_decode(payload->data, payload->len, &probe) == TI_OK) goto done;
    ti_buf_free(payload);
    ti_buf_init(payload);
    ti_buf_reset(&probe);
    rc = ti_m13_encode(xml, len, h, payload);
    if (rc == TI_OK && ti_m13_decode(payload->data, payload->len, &probe) != TI_OK) {
        ti_error_set(TI_E_FORMAT, "cannot build a method-13 body: the encoder output does not decode");
        rc = TI_E_FORMAT;
    }

done:
    ti_buf_free(&tixc);
    ti_buf_free(&probe);
    return rc;
}
