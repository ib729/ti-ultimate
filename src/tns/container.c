#include "tns/container.h"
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
