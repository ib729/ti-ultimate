#ifndef TIU_TNS_CONTAINER_H
#define TIU_TNS_CONTAINER_H
#include "common/buf.h"
#include "crypto/m13.h"
#include <stddef.h>

/* A .tns file is one of four things. Never assume it is a ZIP. */
typedef enum {
    TIU_KIND_UNKNOWN = 0,
    TIU_KIND_DOCUMENT,   /* *TIMLP#### : ZIP-shaped document */
    TIU_KIND_PROGRAM,    /* PRG\0 + Zehn : Ndless native program */
    TIU_KIND_TEXT,       /* plain text wearing the extension */
    TIU_KIND_EMPTY
} tiu_kind;

tiu_kind tiu_container_kind(const void *data, size_t size);
const char *tiu_kind_name(tiu_kind k);

/* The version stamp ti writes into *TIMLP%04X for a document it builds itself. */
#define TIU_TNS_VERSION_DEFAULT 0x0900u

/* Plain document XML -> the body a method-13 entry stores: the TIXC token
   stream, encrypted under `h`. Falls back to encrypting the raw XML when the
   token stream does not decode again, which is the shape an older writer
   leaves behind. */
int tiu_tns_build_doc_payload(const void *xml, size_t len, const tiu_m13_header *h,
                              tiu_buf *payload);
#endif
