#ifndef TIU_FLASH_FLASH_H
#define TIU_FLASH_FLASH_H

/* Offline inspection of TI-Nspire raw NAND flash images. Read-only: nothing
   here opens a file for writing and nothing here touches a device.

   Contract: `ti flash info` recognises full raw NAND images only. The on-disk
   extent is geometry, not identity -- both chip shapes store 0x10000 pages and
   differ in page size, spare (OOB) size and pages per block. Every byte of the
   image is data+OOB interleaved; the manufacturer window is read raw, i.e.
   exactly as the reference emulator maps it (firebird/core/flash.cpp:419-429,
   613-637, 802-824). */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* Exact on-disk extents. Anything else is not a full image. */
#define TIU_FLASH_SIZE_SMALL 0x2100000ULL /* 33 MiB: 512+16 byte pages, 32/block */
#define TIU_FLASH_SIZE_LARGE 0x8400000ULL /* 132 MiB: 2048+64 byte pages, 64/block */
#define TIU_FLASH_PAGES      0x10000      /* both chips */

/* Manufacturer data window kept in memory for parsing (covers every field
   read below with room to spare). */
#define TIU_FLASH_WINDOW 4096

/* Legacy partition order; offsets are raw (data+OOB interleaved) bytes. */
#define TIU_FLASH_PARTITIONS 5
enum {
    TIU_FLASH_PART_MANUF = 0,
    TIU_FLASH_PART_BOOT2,
    TIU_FLASH_PART_BOOTDATA,
    TIU_FLASH_PART_DIAGS,
    TIU_FLASH_PART_FILESYSTEM
};
const char *tiu_flash_partition_name(int part);

typedef enum {
    TIU_FLASH_GEN_UNKNOWN = 0, /* leading word erased or unrecognised */
    TIU_FLASH_GEN_LEGACY,      /* legacy magic: CX/CX CAS class and older */
    TIU_FLASH_GEN_CX2          /* CX II tagged manufacturer container */
} tiu_flash_gen;
const char *tiu_flash_gen_name(tiu_flash_gen g);

/* Metadata decoded from the leading manufacturer window. Fields are reported
   only when their bytes were read completely; absent fields keep their false
   / zero defaults. `product` is the value as stored (legacy: little-endian
   word at raw 0x844; CX II: big-endian field 0x5100), known models are
   0x0C..0x12 and 0x1C..0x1E. */
typedef struct {
    tiu_flash_gen generation;
    bool     erased;           /* leading word all FF: blank, CAS+ candidate */
    bool     product_known;
    uint16_t product;
    uint16_t revision;         /* legacy only */
    bool     features_present; /* legacy: ext 0x85C; CX II: field 0x5400 */
    uint32_t features;
    bool     partitions_present;
    uint32_t partition_bytes[TIU_FLASH_PARTITIONS];
} tiu_flash_manuf;

/* Full-image result: geometry plus the decoded manufacturer data. */
typedef struct {
    uint64_t size_bytes;
    uint32_t page_data_bytes;
    uint32_t page_oob_bytes;
    uint32_t pages_per_block;
    uint32_t pages;
    uint32_t blocks;
    tiu_flash_manuf manuf;
} tiu_flash_image;

/* Parse the manufacturer window (the first bytes of the image, at most
   TIU_FLASH_WINDOW). `large_pages` selects which partition evidence applies:
   small-page images carry fixed offsets, large-page ones store words in the
   CX extension which are validated before use. Returns TIU_OK, or
   TIU_E_FORMAT with a message in tiu_err when the input is too short to
   classify or the legacy product data is truncated. */
int tiu_flash_parse_manuf(const uint8_t *win, size_t len, bool large_pages,
                          tiu_flash_manuf *m);

/* Inspect a file (or stdin for path "-" or NULL) against the full-image
   contract: exact size plus layout checks. Returns TIU_OK with *img filled,
   TIU_E_IO, or TIU_E_FORMAT with a diagnostic naming what the bytes look
   like (OS package, ZIP, excerpt, data-only, unknown). */
int tiu_flash_inspect_file(const char *path, tiu_flash_image *img);

/* Display name, e.g. "CX (HW-A)", into dst; false when the product id has no
   known model. Names are display output; numeric ids stay authoritative. */
bool tiu_flash_model_name(const tiu_flash_manuf *m, char *dst, size_t cap);

/* `ti flash info` entry point, dispatched by src/cli/main.c. */
int tiu_cmd_flash_info(int argc, char **argv);

#endif
