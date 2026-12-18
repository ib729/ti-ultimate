#ifndef TIU_TNS_SHEET_H
#define TIU_TNS_SHEET_H
#include "common/buf.h"
#include <stddef.h>
#include <stdint.h>

/* Build Problem1.xml for a Lists & Spreadsheet (tabulator) document from CSV
   bytes. Supports up to 26 columns (A..Z) and 9999 rows. */
int tiu_tns_build_sheet_prob(const uint8_t *src, size_t len, tiu_buf *prob_out);
#endif
