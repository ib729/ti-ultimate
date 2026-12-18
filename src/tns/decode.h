#ifndef TI_TNS_DECODE_H
#define TI_TNS_DECODE_H
#include "common/buf.h"
#include "tns/zip.h"

/* Ceiling on an expanded entry, so a hostile container cannot ask for
   gigabytes. Real documents are kilobytes. */
#define TI_TNS_MAX_PLAIN (256u * 1024u * 1024u)

/* Stored payload -> what the entry means. Method 13 is decrypted, inflated and
   expanded from its TIXC token stream when it carries one; method 8 inflated;
   method 0 copied. Returns TI_E_FORMAT for a method it cannot decode. */
int ti_tns_decode_entry(const ti_zip_entry *e, const ti_buf *stored,
                         size_t limit, ti_buf *out);

/* A fresh method-13 seed for a document we are writing. Never a constant: the
   keystream would then be identical in every file ti produces. */
uint32_t ti_tns_new_seed(void);
#endif
