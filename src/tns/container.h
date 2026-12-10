#ifndef TIU_TNS_CONTAINER_H
#define TIU_TNS_CONTAINER_H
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
#endif
