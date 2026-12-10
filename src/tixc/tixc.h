#ifndef TIU_TIXC_H
#define TIU_TIXC_H
#include "common/buf.h"
#include <stddef.h>
/* TIXC0100-1.0?> token stream <-> plain XML. */
int tiu_tixc_decode(const void *in, size_t n, tiu_buf *out);
int tiu_tixc_encode(const void *xml, size_t n, tiu_buf *out);
#endif
