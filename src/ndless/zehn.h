#ifndef TIU_NDLESS_ZEHN_H
#define TIU_NDLESS_ZEHN_H

/* TI-Nspire native programs: the Zehn v1 container, bare or behind a PRG
   stub. Read-only inspection, allocation-free.

   Wire facts (Ndless/ndless-sdk/include/zehn.h; the 20 KiB window is
   Ndless/ndless/src/resources/ploaderhook.c:50):

     Zehn header, 32 bytes, eight little-endian uint32:
       +0x00 magic 0x6E68655A ("Zehn")     +0x14 extra_size
       +0x04 version 1                     +0x18 alloc_size
       +0x08 file_size, Zehn-relative      +0x1C entry_offset
       +0x0C reloc_count
       +0x10 flag_count

     Body, in this order: reloc_count * 4 bytes of relocations, flag_count * 4
     bytes of flags, extra_size bytes of NUL-terminated metadata, then the
     executable. Each table entry is one LE32: low byte = type, high 24 bits =
     value. Reloc type 3 with value 0 in the first entry says the executable is
     a zlib stream. Flag types 8, 9 and 11 hold extra-data offsets for the
     name, author and notice strings; every other flag type is ignored, and an
     offset outside the extra data simply reports no string.

     A wrapped program begins with "PRG\0" and carries the Zehn somewhere in
     the first 20480 bytes at a 4-byte offset, found by the adjacent pair
     (magic, 1). A PRG with no such pair is a legacy pre-Zehn program: valid,
     but with no header to describe.

   The parser borrows the caller's bytes. It allocates nothing, so `alloc_size`
   is checked but never trusted, and every pointer it reports points inside the
   input buffer. */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define TIU_NDLESS_ZEHN_HEADER_BYTES 32u
#define TIU_NDLESS_PRG_SCAN_BYTES    20480u
/* Largest Zehn offset the 20 KiB window can find: the pair needs 8 bytes. */
#define TIU_NDLESS_ZEHN_OFFSET_MAX   20472u

typedef enum {
    TIU_NDLESS_ZEHN = 0,   /* bare Zehn: the magic sits at offset 0 */
    TIU_NDLESS_PRG_ZEHN,   /* "PRG\0" stub with a Zehn inside the scan window */
    TIU_NDLESS_LEGACY_PRG  /* "PRG\0" and no Zehn: opaque pre-Zehn program */
} tiu_ndless_kind;

/* Report name: "bare-zehn", "prg-zehn", "legacy-prg". */
const char *tiu_ndless_kind_name(tiu_ndless_kind kind);

/* A borrowed metadata string inside the caller's buffer. `ptr` is NULL when
   the flag was absent or its offset landed outside the extra data. `len`
   counts the bytes before the terminating NUL, or every byte to the end of the
   extra data when the string is not terminated; it never runs past
   extra_size. */
typedef struct {
    const char *ptr;
    size_t      len;
} tiu_ndless_str;

typedef struct {
    tiu_ndless_kind kind;
    size_t   size_bytes;   /* the whole input, as passed in */
    size_t   zehn_offset;  /* header position; 0 for bare Zehn and legacy PRG */
    uint32_t stored_bytes; /* header file_size: Zehn-relative container bytes */
    uint32_t alloc_bytes;  /* header alloc_size: image footprint, stored + tail */
    uint32_t entry_offset; /* header entry_offset: from the executable start */
    uint32_t reloc_count;
    uint32_t flag_count;
    uint32_t extra_bytes;  /* header extra_size: metadata blob length */
    size_t   exec_offset;  /* Zehn-relative offset of the stored executable */
    size_t   exec_bytes;   /* stored executable bytes; a zlib stream if compressed */
    bool     compressed;   /* reloc 0 is the zlib marker: type 3, value 0 */
    tiu_ndless_str name;
    tiu_ndless_str author;
    tiu_ndless_str notice;
} tiu_ndless_image;

/* Describe `bytes` into `out`. Returns TIU_OK, or TIU_E_FORMAT with a message
   in tiu_err when the input is not a native program or a declared size does
   not match the bytes present. A legacy PRG is TIU_OK with
   kind == TIU_NDLESS_LEGACY_PRG and no body facts. `out` is zeroed on every
   path, so a refused parse leaves nothing to misread. */
int tiu_ndless_parse(const uint8_t *bytes, size_t size_bytes, tiu_ndless_image *out);

#endif
