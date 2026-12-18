#ifndef TI_TIXC_H
#define TI_TIXC_H
#include "common/buf.h"
#include <stddef.h>
/* TIXC0100-1.0?> token stream <-> plain XML. */
int ti_tixc_decode(const void *in, size_t n, ti_buf *out);
int ti_tixc_encode(const void *xml, size_t n, ti_buf *out);
#endif
