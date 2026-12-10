#include "tns/container.h"
#include "common/err.h"
#include "tixc/tixc.h"
#include <string.h>

tiu_kind tiu_container_kind(const void *data, size_t size) {
    const unsigned char *p = data;
    size_t i;
    if (!data || size == 0) return TIU_KIND_EMPTY;
    if (size >= 10 && memcmp(p, "*TIMLP", 6) == 0) {
        /* The four digits are the version printed with %04X, so they can be
           hex letters. Do not require decimal. */
        for (i = 6; i < 10; i++) {
            unsigned char c = p[i];
            if (!((c >= '0' && c <= '9') || (c >= 'A' && c <= 'F') || (c >= 'a' && c <= 'f'))) break;
        }
        if (i == 10) return TIU_KIND_DOCUMENT;
    }
    if (size >= 4 && memcmp(p, "PRG\0", 4) == 0) return TIU_KIND_PROGRAM;
    for (i = 0; i < size; i++) {
        unsigned char c = p[i];
        if (c == 0) return TIU_KIND_UNKNOWN;
        if (c < 0x09 || (c > 0x0D && c < 0x20)) return TIU_KIND_UNKNOWN;
    }
    return TIU_KIND_TEXT;
}

const char *tiu_kind_name(tiu_kind k) {
    switch (k) {
    case TIU_KIND_DOCUMENT: return "document";
    case TIU_KIND_PROGRAM:  return "ndless program";
    case TIU_KIND_TEXT:     return "plain text";
    case TIU_KIND_EMPTY:    return "empty";
    default:                return "unknown";
    }
}

int tiu_tns_build_doc_payload(const void *xml, size_t len, const tiu_m13_header *h,
                              tiu_buf *payload) {
    tiu_buf tixc, probe;
    int rc;

    tiu_buf_init(&tixc);
    tiu_buf_init(&probe);

    rc = tiu_tixc_encode(xml, len, &tixc);
    if (rc == TIU_OK && tixc.len == 0) {
        tiu_error_set(TIU_E_FORMAT, "tixc: empty token stream");
        rc = TIU_E_FORMAT;
    }
    if (rc != TIU_OK) {
        /* Without a token stream there is no method-13 body, and the caller
         * wants to see why the tokeniser refused the document. */
        tiu_buf_free(&tixc);
        tiu_buf_free(&probe);
        return rc;
    }
    rc = tiu_m13_encode(tixc.data, tixc.len, h, payload);
    if (rc == TIU_OK && tiu_m13_decode(payload->data, payload->len, &probe) == TIU_OK) goto done;
    tiu_buf_free(payload);
    tiu_buf_init(payload);
    tiu_buf_reset(&probe);
    rc = tiu_m13_encode(xml, len, h, payload);
    if (rc == TIU_OK && tiu_m13_decode(payload->data, payload->len, &probe) != TIU_OK) {
        tiu_error_set(TIU_E_FORMAT, "cannot build a method-13 body: the encoder output does not decode");
        rc = TIU_E_FORMAT;
    }

done:
    tiu_buf_free(&tixc);
    tiu_buf_free(&probe);
    return rc;
}
