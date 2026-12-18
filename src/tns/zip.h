#ifndef TI_TNS_ZIP_H
#define TI_TNS_ZIP_H
#include "common/buf.h"
#include "common/zio.h"
#include <stdbool.h>
#include <stdint.h>

#define TI_ZIP_NAME 256

typedef struct {
    char     name[TI_ZIP_NAME];
    uint16_t method;
    uint16_t flags;
    uint16_t version_needed;
    uint16_t dos_time;
    uint16_t dos_date;
    uint32_t crc32;
    uint32_t csize;
    uint32_t usize;
    uint64_t data_off;
} ti_zip_entry;

typedef struct {
    const uint8_t *data;
    size_t         size;
    ti_zip_entry *entries;
    size_t         count;
    uint16_t       version;   /* parsed from the *TIMLP%04X tag, e.g. 0x0900 */
    bool           mangled_first;
    const void    *self;      /* == this container while open; guards misuse */
} ti_zip;

int  ti_zip_open(const void *data, size_t size, ti_zip *z);
void ti_zip_close(ti_zip *z);
long ti_zip_index(const ti_zip *z, const char *name);
const ti_zip_entry *ti_zip_find(const ti_zip *z, const char *name);

/* Bytes exactly as stored in the file, no decompression. */
int  ti_zip_raw(const ti_zip *z, const ti_zip_entry *e, ti_buf *out);

#endif
