#ifndef TI_TNS_ZIPW_H
#define TI_TNS_ZIPW_H
#include "common/buf.h"
#include <stdint.h>

/* data holds bytes as they must appear on disk: already compressed and/or
   encrypted. The writer never transforms payloads. */
typedef struct {
    char           name[256];
    const uint8_t *data;
    size_t         size;
    uint16_t       method;
    uint16_t       dos_time;
    uint16_t       dos_date;
    uint32_t       crc32;
    uint32_t       usize;
} ti_zip_item;

/* Entry 0 gets the 10-byte *TIMLP%04X header. Entry 0 must be Document.xml. */
int ti_zip_write(const ti_zip_item *items, size_t n, uint16_t version, ti_buf *out);
void ti_zip_now(uint16_t *dos_time, uint16_t *dos_date);
#endif
