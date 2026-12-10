#include "tns/zipw.h"
#include "cli.h"
#include "common/alloc.h"
#include "common/endian.h"
#include "common/err.h"
#include <stdio.h>
#include <string.h>
#include <time.h>

/* Wire facts (see .scan/luna.md.md 5.1 and tns-tool-wasm/convert/plantilla.tns).
   Every integer on the wire is little-endian. */
#define SIG_LOCAL       0x04034B50u  /* PK 03 04, entries 1..n */
#define SIG_CENTRAL     0x02014B50u  /* PK 01 02, unchanged by TI */
#define SIG_EOCD        0x44504954u  /* "TIPD" replaces PK 05 06 */
#define MANGLE_LEN      10           /* "*TIMLP" + 4 ASCII hex digits */
#define LOCAL_FIXED     26           /* local header bytes after the magic */
#define CENTRAL_FIXED   46
#define EOCD_LEN        22           /* signature included, then comment len */
#define VERSION_MADE_BY 0x0014u
#define VERSION_NEEDED  0x0014u
#define ATTR_INTERNAL   0x0001u
#define ATTR_EXTERNAL   0x0020u      /* DOS archive bit, as real documents carry */
#define ZIP_LIMIT       0xFFFFFFFFu  /* every offset and size is 32-bit */
#define ENTRY_MAX       0xFFFFu

/* version, flags, method, time, date, crc, csize, usize, namelen, extralen:
   the same 26 bytes follow either flavour of local signature. */
static void local_body(uint8_t *h, const tiu_zip_item *it, size_t namelen) {
    tiu_wr16le(h + 0, VERSION_NEEDED);
    tiu_wr16le(h + 2, 0);                  /* sizes and CRC are known up front */
    tiu_wr16le(h + 4, it->method);
    tiu_wr16le(h + 6, it->dos_time);
    tiu_wr16le(h + 8, it->dos_date);
    tiu_wr32le(h + 10, it->crc32);
    tiu_wr32le(h + 14, (uint32_t)it->size);
    tiu_wr32le(h + 18, it->usize);
    tiu_wr16le(h + 22, (uint16_t)namelen);
    tiu_wr16le(h + 24, 0);
}

static int put_sig(tiu_buf *out, uint32_t sig) {
    uint8_t t[4];
    tiu_wr32le(t, sig);
    return tiu_buf_append(out, t, sizeof t);
}

int tiu_zip_write(const tiu_zip_item *items, size_t n, uint16_t version, tiu_buf *out) {
    size_t *offsets;
    size_t i, cd_start, cd_size, namelen;
    int rc = TIU_OK;

    if (!out) {
        tiu_error_set(TIU_E_USAGE, "zip: no output buffer");
        return TIU_E_USAGE;
    }
    if (!items || n == 0) {
        tiu_error_set(TIU_E_USAGE, "zip: nothing to write, entry 0 must be Document.xml");
        return TIU_E_USAGE;
    }
    if (n > ENTRY_MAX) {
        tiu_error_set(TIU_E_FORMAT, "zip: %zu entries, at most %u fit a 16-bit count",
                      n, (unsigned)ENTRY_MAX);
        return TIU_E_FORMAT;
    }
    if (out->len != 0) {
        tiu_error_set(TIU_E_USAGE, "zip: output buffer must be empty");
        return TIU_E_USAGE;
    }
    offsets = tiu_alloc(n * sizeof *offsets);
    if (!offsets) {
        tiu_error_set(TIU_E_IO, "zip: out of memory");
        return TIU_E_IO;
    }
    for (i = 0; i < n; i++) {
        const tiu_zip_item *it = &items[i];
        uint8_t h[LOCAL_FIXED];

        if (it->name[0] == '\0' || !memchr(it->name, '\0', sizeof it->name)) {
            tiu_error_set(TIU_E_FORMAT, "zip: entry %zu has an empty or unterminated name", i);
            rc = TIU_E_FORMAT;
            goto done;
        }
        if (!it->data && it->size > 0) {
            tiu_error_set(TIU_E_FORMAT, "zip: entry %s has no data", it->name);
            rc = TIU_E_FORMAT;
            goto done;
        }
#if SIZE_MAX > ZIP_LIMIT
        if (it->size > ZIP_LIMIT) {
            tiu_error_set(TIU_E_FORMAT, "zip: entry %s is %zu bytes, 32-bit ZIP holds less",
                          it->name, it->size);
            rc = TIU_E_FORMAT;
            goto done;
        }
#endif
        namelen = strlen(it->name);
        if ((uint64_t)out->len + (i == 0 ? MANGLE_LEN : 4u) + LOCAL_FIXED
                + namelen + it->size > ZIP_LIMIT) {
            tiu_error_set(TIU_E_FORMAT, "zip: entry %s pushes the archive past 4 GiB", it->name);
            rc = TIU_E_FORMAT;
            goto done;
        }

        offsets[i] = out->len;
        if (i == 0) {
            /* The 10-byte pseudo-signature makes every field of entry 0 start 6
               bytes later than a standard local header, so its CRC lands at
               0x14 and the rest of the file shifts with it. */
            char magic[MANGLE_LEN + 1];
            int wrote = snprintf(magic, sizeof magic, "*TIMLP%04X", (unsigned)version);
            if (wrote != MANGLE_LEN) {
                tiu_error_set(TIU_E_FORMAT, "zip: version %04X does not fit the header",
                              (unsigned)version);
                rc = TIU_E_FORMAT;
                goto done;
            }
            rc = tiu_buf_append(out, magic, (size_t)MANGLE_LEN);
        } else {
            rc = put_sig(out, SIG_LOCAL);
        }
        if (rc) goto done;
        local_body(h, it, namelen);
        rc = tiu_buf_append(out, h, sizeof h);
        if (!rc) rc = tiu_buf_append(out, it->name, namelen);
        if (!rc) rc = tiu_buf_append(out, it->data, it->size);
        if (rc) goto done;
    }

    cd_start = out->len;
    for (i = 0; i < n; i++) {
        const tiu_zip_item *it = &items[i];
        uint8_t c[CENTRAL_FIXED];

        namelen = strlen(it->name);
        tiu_wr32le(c + 0, SIG_CENTRAL);
        tiu_wr16le(c + 4, VERSION_MADE_BY);
        tiu_wr16le(c + 6, VERSION_NEEDED);
        tiu_wr16le(c + 8, 0);               /* flags */
        tiu_wr16le(c + 10, it->method);
        tiu_wr16le(c + 12, it->dos_time);
        tiu_wr16le(c + 14, it->dos_date);
        tiu_wr32le(c + 16, it->crc32);
        tiu_wr32le(c + 20, (uint32_t)it->size);
        tiu_wr32le(c + 24, it->usize);
        tiu_wr16le(c + 28, (uint16_t)namelen);
        tiu_wr16le(c + 30, 0);              /* extra field */
        tiu_wr16le(c + 32, 0);              /* comment */
        tiu_wr16le(c + 34, 0);              /* disk number */
        tiu_wr16le(c + 36, ATTR_INTERNAL);
        tiu_wr32le(c + 38, ATTR_EXTERNAL);
        /* offsets[] was taken while writing, so entry 0 already carries its +6. */
        tiu_wr32le(c + 42, (uint32_t)offsets[i]);

        rc = tiu_buf_append(out, c, sizeof c);
        if (!rc) rc = tiu_buf_append(out, it->name, namelen);
        if (rc) goto done;
    }
    cd_size = out->len - cd_start;
    if (cd_size > ZIP_LIMIT || cd_start > ZIP_LIMIT) {
        tiu_error_set(TIU_E_FORMAT, "zip: central directory past 4 GiB");
        rc = TIU_E_FORMAT;
        goto done;
    }

    {
        uint8_t e[EOCD_LEN];
        tiu_wr32le(e + 0, SIG_EOCD);
        tiu_wr16le(e + 4, 0);                        /* this disk */
        tiu_wr16le(e + 6, 0);                        /* disk with central directory */
        tiu_wr16le(e + 8, (uint16_t)n);              /* entries on this disk */
        tiu_wr16le(e + 10, (uint16_t)n);             /* entries in total */
        tiu_wr32le(e + 12, (uint32_t)cd_size);
        tiu_wr32le(e + 16, (uint32_t)cd_start);
        tiu_wr16le(e + 20, 0);                       /* no archive comment */
        rc = tiu_buf_append(out, e, sizeof e);
    }

done:
    if (rc) out->len = 0;     /* nothing half-written is left behind */
    tiu_free(offsets);
    return rc;
}

void tiu_zip_now(uint16_t *dos_time, uint16_t *dos_date) {
    time_t now = time(NULL);
    struct tm tm;
    unsigned year, mon, day, hour, min, sec;

    if (now == (time_t)-1 || !localtime_r(&now, &tm)) {
        if (dos_time) *dos_time = 0;
        if (dos_date) *dos_date = 0x0021u;  /* 1980-01-01, the DOS epoch */
        return;
    }
    year = (unsigned)tm.tm_year + 1900u;
    if (year < 1980u) year = 1980u;
    if (year > 2107u) year = 2107u;
    mon  = (unsigned)tm.tm_mon + 1u;
    day  = (unsigned)tm.tm_mday;
    hour = (unsigned)tm.tm_hour;
    min  = (unsigned)tm.tm_min;
    sec  = (unsigned)tm.tm_sec;
    if (sec > 59u) sec = 59u;               /* DOS counts seconds in twos */

    if (dos_time) *dos_time = (uint16_t)((hour << 11) | (min << 5) | (sec / 2u));
    if (dos_date) *dos_date = (uint16_t)(((year - 1980u) << 9) | (mon << 5) | day);
}
