#ifndef TIU_TNS_DECODE_H
#define TIU_TNS_DECODE_H
#include "common/buf.h"
#include "tns/zip.h"

/* Ceiling on an expanded entry, so a hostile container cannot ask for
   gigabytes. Real documents are kilobytes. */
#define TIU_TNS_MAX_PLAIN (256u * 1024u * 1024u)

/* Stored payload -> what the entry means. Method 13 is decrypted, inflated and
   expanded from its TIXC token stream when it carries one; method 8 inflated;
   method 0 copied. Returns TIU_E_FORMAT for a method it cannot decode. */
int tiu_tns_decode_entry(const tiu_zip_entry *e, const tiu_buf *stored,
                         size_t limit, tiu_buf *out);

/* A fresh method-13 seed for a document we are writing. Never a constant: the
   keystream would then be identical in every file tiu produces. */
uint32_t tiu_tns_new_seed(void);
#endif
