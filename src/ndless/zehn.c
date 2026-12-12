/* The Zehn v1 container reader behind `ti ndless info` and `extract`.
 *
 * Everything here works on the caller's bytes: no allocation, no copy, and no
 * pointer that escapes the input. Hostile 32-bit counts meet 64-bit
 * arithmetic, so a declared table size can only ever produce a diagnosis.
 *
 * Layout and validation order follow zehn.h and .scan/plans/09c1; the
 * reference trees contributed format facts only.
 */
#include "ndless/zehn.h"
#include "cli.h"
#include "common/endian.h"
#include "common/err.h"
#include <string.h>

#define ZEHN_MAGIC   0x6e68655au /* "Zehn" as a little-endian word */
#define ZEHN_VERSION 1u

/* Reloc entry types and the one compression value defined so far. Plain int
   keeps the switch and the byte comparisons free of signedness noise. */
#define RELOC_FILE_COMPRESSED 3
#define COMPRESS_ZLIB         0

/* Flag entry types whose value is an offset into the extra data. */
#define FLAG_NAME   8
#define FLAG_AUTHOR 9
#define FLAG_NOTICE 11

const char *tiu_ndless_kind_name(tiu_ndless_kind kind) {
    switch (kind) {
    case TIU_NDLESS_ZEHN:       return "bare-zehn";
    case TIU_NDLESS_PRG_ZEHN:   return "prg-zehn";
    case TIU_NDLESS_LEGACY_PRG: return "legacy-prg";
    }
    return "unknown";
}

/* One string flag: value is the offset inside the extra data. An offset that
   does not fit reports nothing rather than failing the whole image, because a
   loader must ignore flags it does not understand. The first flag of a type
   wins. */
static void take_extra_string(tiu_ndless_str *slot, const uint8_t *extra,
                              uint32_t extra_bytes, uint32_t value) {
    const uint8_t *start;
    const uint8_t *nul;
    size_t room;

    if (value >= extra_bytes) return;
    start = extra + value;
    room = (size_t)(extra_bytes - value);
    nul = (const uint8_t *)memchr(start, 0, room);
    slot->ptr = (const char *)start;
    slot->len = nul ? (size_t)(nul - start) : room;
}

/* The header and body at `zehn_offset`, already located by the caller. */
static int parse_zehn(const uint8_t *bytes, size_t size_bytes, size_t zehn_offset,
                      tiu_ndless_kind kind, tiu_ndless_image *out) {
    const uint8_t *hdr = bytes + zehn_offset;
    uint64_t avail = (uint64_t)(size_bytes - zehn_offset);
    uint32_t version, stored, relocs, flags, extra_bytes, alloc, entry;
    uint64_t reloc_bytes, flag_bytes, body, exec_offset;
    const uint8_t *flag_table;
    const uint8_t *extra;
    uint32_t i;
    bool compressed;

    if (avail < TIU_NDLESS_ZEHN_HEADER_BYTES) {
        tiu_error_set(TIU_E_FORMAT, "zehn: %llu bytes at offset %zu cannot hold the %u-byte "
                      "header", (unsigned long long)avail, zehn_offset,
                      (unsigned)TIU_NDLESS_ZEHN_HEADER_BYTES);
        return TIU_E_FORMAT;
    }
    version = tiu_rd32le(hdr + 4);
    if (version != ZEHN_VERSION) {
        tiu_error_set(TIU_E_FORMAT, "zehn: version %u at offset %zu, the only known version is 1",
                      (unsigned)version, zehn_offset);
        return TIU_E_FORMAT;
    }
    stored = tiu_rd32le(hdr + 8);
    relocs = tiu_rd32le(hdr + 12);
    flags = tiu_rd32le(hdr + 16);
    extra_bytes = tiu_rd32le(hdr + 20);
    alloc = tiu_rd32le(hdr + 24);
    entry = tiu_rd32le(hdr + 28);

    if ((uint64_t)stored > avail) {
        tiu_error_set(TIU_E_FORMAT, "zehn: file_size %u runs past the %llu bytes from offset %zu "
                      "to the end of the input", (unsigned)stored, (unsigned long long)avail,
                      zehn_offset);
        return TIU_E_FORMAT;
    }
    if (stored < TIU_NDLESS_ZEHN_HEADER_BYTES) {
        tiu_error_set(TIU_E_FORMAT, "zehn: file_size %u does not cover the %u-byte header",
                      (unsigned)stored, (unsigned)TIU_NDLESS_ZEHN_HEADER_BYTES);
        return TIU_E_FORMAT;
    }

    /* The tables and the extra data must fit inside file_size, not merely
       inside the input: a container that declares more body than it stores is
       refusing to be read. All products are 64-bit. */
    reloc_bytes = (uint64_t)relocs * 4u;
    flag_bytes = (uint64_t)flags * 4u;
    body = (uint64_t)stored - TIU_NDLESS_ZEHN_HEADER_BYTES;
    if (reloc_bytes > body) {
        tiu_error_set(TIU_E_FORMAT, "zehn: %u relocation entries need %llu bytes, only %llu "
                      "follow the header", (unsigned)relocs,
                      (unsigned long long)reloc_bytes, (unsigned long long)body);
        return TIU_E_FORMAT;
    }
    body -= reloc_bytes;
    if (flag_bytes > body) {
        tiu_error_set(TIU_E_FORMAT, "zehn: %u flag entries need %llu bytes, only %llu follow the "
                      "relocations", (unsigned)flags, (unsigned long long)flag_bytes,
                      (unsigned long long)body);
        return TIU_E_FORMAT;
    }
    body -= flag_bytes;
    if (extra_bytes > body) {
        tiu_error_set(TIU_E_FORMAT, "zehn: extra_size %u exceeds the %llu bytes after the tables",
                      (unsigned)extra_bytes, (unsigned long long)body);
        return TIU_E_FORMAT;
    }
    body -= extra_bytes;
    exec_offset = (uint64_t)TIU_NDLESS_ZEHN_HEADER_BYTES + reloc_bytes + flag_bytes + extra_bytes;

    if ((uint64_t)stored > (uint64_t)alloc) {
        tiu_error_set(TIU_E_FORMAT, "zehn: alloc_size %u is smaller than file_size %u",
                      (unsigned)alloc, (unsigned)stored);
        return TIU_E_FORMAT;
    }
    compressed = relocs > 0 && hdr[TIU_NDLESS_ZEHN_HEADER_BYTES] == RELOC_FILE_COMPRESSED &&
                 tiu_rd24le(hdr + TIU_NDLESS_ZEHN_HEADER_BYTES + 1) == COMPRESS_ZLIB;
    if (compressed && (uint64_t)stored >= (uint64_t)alloc) {
        tiu_error_set(TIU_E_FORMAT, "zehn: a compressed image needs alloc_size above file_size, "
                      "both are %u", (unsigned)stored);
        return TIU_E_FORMAT;
    }
    if (exec_offset >= (uint64_t)alloc) {
        tiu_error_set(TIU_E_FORMAT, "zehn: the executable starts at %llu of the %u allocated "
                      "bytes, leaving it empty", (unsigned long long)exec_offset, (unsigned)alloc);
        return TIU_E_FORMAT;
    }
    if ((uint64_t)entry >= (uint64_t)alloc - exec_offset) {
        tiu_error_set(TIU_E_FORMAT, "zehn: entry_offset %u is outside the %llu executable bytes "
                      "within alloc_size %u", (unsigned)entry,
                      (unsigned long long)((uint64_t)alloc - exec_offset), (unsigned)alloc);
        return TIU_E_FORMAT;
    }
    if (kind == TIU_NDLESS_ZEHN && (uint64_t)stored != (uint64_t)size_bytes) {
        tiu_error_set(TIU_E_FORMAT, "zehn: a bare Zehn must account for every byte, file_size is "
                      "%u of %zu", (unsigned)stored, size_bytes);
        return TIU_E_FORMAT;
    }

    out->kind = kind;
    out->size_bytes = size_bytes;
    out->zehn_offset = zehn_offset;
    out->stored_bytes = stored;
    out->alloc_bytes = alloc;
    out->entry_offset = entry;
    out->reloc_count = relocs;
    out->flag_count = flags;
    out->extra_bytes = extra_bytes;
    out->exec_offset = (size_t)exec_offset;
    out->exec_bytes = (size_t)body; /* what remains after the tables and extra data */
    out->compressed = compressed;

    flag_table = hdr + TIU_NDLESS_ZEHN_HEADER_BYTES + (size_t)reloc_bytes;
    extra = flag_table + (size_t)flag_bytes;
    for (i = 0; i < flags; i++) {
        const uint8_t *f = flag_table + (size_t)i * 4u;
        tiu_ndless_str *slot;

        switch (f[0]) {
        case FLAG_NAME:   slot = &out->name;   break;
        case FLAG_AUTHOR: slot = &out->author; break;
        case FLAG_NOTICE: slot = &out->notice; break;
        default:          slot = NULL;         break;
        }
        if (slot != NULL && slot->ptr == NULL) {
            take_extra_string(slot, extra, extra_bytes, tiu_rd24le(f + 1));
        }
    }
    return TIU_OK;
}

int tiu_ndless_parse(const uint8_t *bytes, size_t size_bytes, tiu_ndless_image *out) {
    size_t window, off;

    if (out == NULL) {
        tiu_error_set(TIU_E_FORMAT, "zehn: no image structure to fill");
        return TIU_E_FORMAT;
    }
    memset(out, 0, sizeof *out);
    if (bytes == NULL) {
        tiu_error_set(TIU_E_FORMAT, "zehn: no input bytes");
        return TIU_E_FORMAT;
    }
    if (size_bytes < 4) {
        tiu_error_set(TIU_E_FORMAT, "zehn: %zu bytes cannot hold a container signature",
                      size_bytes);
        return TIU_E_FORMAT;
    }

    if (bytes[0] == 'P' && bytes[1] == 'R' && bytes[2] == 'G' && bytes[3] == '\0') {
        /* Same window as the device: a Zehn pair anywhere in the first 20 KiB,
           4-byte aligned, and the first one wins. */
        window = size_bytes < TIU_NDLESS_PRG_SCAN_BYTES ? size_bytes : TIU_NDLESS_PRG_SCAN_BYTES;
        for (off = 4; off + 8 <= window; off += 4) {
            if (tiu_rd32le(bytes + off) == ZEHN_MAGIC &&
                tiu_rd32le(bytes + off + 4) == ZEHN_VERSION) {
                return parse_zehn(bytes, size_bytes, off, TIU_NDLESS_PRG_ZEHN, out);
            }
        }
        if (size_bytes > 4) {
            out->kind = TIU_NDLESS_LEGACY_PRG;
            out->size_bytes = size_bytes;
            return TIU_OK;
        }
        tiu_error_set(TIU_E_FORMAT, "zehn: a %zu-byte PRG holds neither a Zehn nor a program",
                      size_bytes);
        return TIU_E_FORMAT;
    }
    if (tiu_rd32le(bytes) != ZEHN_MAGIC) {
        tiu_error_set(TIU_E_FORMAT, "zehn: leading bytes %02X %02X %02X %02X are not a Zehn or "
                      "PRG container", (unsigned)bytes[0], (unsigned)bytes[1], (unsigned)bytes[2],
                      (unsigned)bytes[3]);
        return TIU_E_FORMAT;
    }
    return parse_zehn(bytes, size_bytes, 0, TIU_NDLESS_ZEHN, out);
}
