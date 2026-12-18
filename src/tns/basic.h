#ifndef TIU_TNS_BASIC_H
#define TIU_TNS_BASIC_H
#include "common/buf.h"
#include <stddef.h>
#include <stdint.h>

/* Build Problem1.xml for a TI-Basic Program or Function from plain-text source.
   `source_path` is used only to derive a fallback program name when the source
   has no "Define name(...)=" header. */
int tiu_tns_build_basic_prob(const char *source_path, const uint8_t *src, size_t len,
                             tiu_buf *prob_out);
#endif
