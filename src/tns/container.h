#ifndef TI_TNS_CONTAINER_H
#define TI_TNS_CONTAINER_H
#include "common/buf.h"
#include "crypto/m13.h"
#include <stddef.h>

/* A .tns file is one of four things. Never assume it is a ZIP. */
typedef enum {
    TI_KIND_UNKNOWN = 0,
    TI_KIND_DOCUMENT,   /* *TIMLP#### : ZIP-shaped document */
    TI_KIND_PROGRAM,    /* PRG\0 + Zehn : Ndless native program */
    TI_KIND_TEXT,       /* plain text wearing the extension */
    TI_KIND_EMPTY
} ti_kind;

ti_kind ti_container_kind(const void *data, size_t size);
const char *ti_kind_name(ti_kind k);

/* The version stamp ti writes into *TIMLP%04X for a document it builds itself. */
#define TI_TNS_VERSION_DEFAULT 0x0900u

/* Plain document XML -> the body a method-13 entry stores: the TIXC token
   stream, encrypted under `h`. Falls back to encrypting the raw XML when the
   token stream does not decode again, which is the shape an older writer
   leaves behind. */
int ti_tns_build_doc_payload(const void *xml, size_t len, const ti_m13_header *h,
                              ti_buf *payload);
#endif
