#ifndef TIU_TNS_ZIP_H
#define TIU_TNS_ZIP_H
#include "common/buf.h"
#include "common/zio.h"
#include <stdbool.h>
#include <stdint.h>

#define TIU_ZIP_NAME 256

typedef struct {
    char     name[TIU_ZIP_NAME];
    uint16_t method;
    uint16_t flags;
    uint16_t version_needed;
    uint16_t dos_time;
    uint16_t dos_date;
    uint32_t crc32;
    uint32_t csize;
    uint32_t usize;
    uint64_t data_off;
} tiu_zip_entry;

typedef struct {
    const uint8_t *data;
    size_t         size;
    tiu_zip_entry *entries;
    size_t         count;
    uint16_t       version;   /* parsed from the *TIMLP%04X tag, e.g. 0x0900 */
    bool           mangled_first;
    const void    *self;      /* == this container while open; guards misuse */
} tiu_zip;

int  tiu_zip_open(const void *data, size_t size, tiu_zip *z);
void tiu_zip_close(tiu_zip *z);
long tiu_zip_index(const tiu_zip *z, const char *name);
const tiu_zip_entry *tiu_zip_find(const tiu_zip *z, const char *name);

/* Bytes exactly as stored in the file, no decompression. */
int  tiu_zip_raw(const tiu_zip *z, const tiu_zip_entry *e, tiu_buf *out);

#endif
