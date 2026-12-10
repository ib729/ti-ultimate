#include "flash/flash.h"

#include "common/endian.h"
#include "common/err.h"
#include <stdio.h>
#include <string.h>

/* Format facts (offsets, endianness, constants) are derived from the reference
   emulator's flash handling, firebird/core/flash.cpp and core/fieldparser.*.
   The parser below is original code written against those byte layouts.

   Legacy (pre-CX II) manufacturer window, raw offsets:
     0x000      magic 3C B0 6E 79
     0x844/846  product / revision, little-endian
     0x858      extension signature 4C9E5F91 (present on CX-class models)
     0x85C      features, little-endian
     0x86C..    CX partition words: diags 0x86C, boot2 0x870, bootdata 0x874,
                filesystem 0x878 -- little-endian, byte offsets in the page's
                data-only space, converted to raw by word / 0x800 * 0x840.
   Small-page images have fixed raw partition starts instead.

   CX II manufacturer window: a big-endian tagged container in the first 2048
   raw bytes, lead discriminator (LE16 & 0xF0FF) == 0x0050. Tag 0x50nn; the low
   nibble nn is an inline length 0..12, or D/E/F for a 1/2/4-byte big-endian
   length. Children searched here: 0x5100 with exactly 2 bytes (product) and
   0x5400 with exactly 4 bytes (features), both big-endian. */

#define TIU_FLASH_LEGACY_MAGIC       0x796EB03Cu /* LE32 of 3C B0 6E 79 */
#define TIU_FLASH_EXT_SIGNATURE      0x4C9E5F91u
#define TIU_FLASH_CX2_WINDOW         2048u  /* bytes of raw window the CX II TLV may use */
#define TIU_FLASH_OFF_PRODUCT        0x844
#define TIU_FLASH_OFF_REVISION       0x846
#define TIU_FLASH_OFF_EXT_SIG        0x858
#define TIU_FLASH_EXT_SIG_END        0x85C  /* signature fully readable */
#define TIU_FLASH_OFF_FEATURES       0x85C
#define TIU_FLASH_FEATURES_END       0x860  /* features fully readable */
#define TIU_FLASH_OFF_CX_DIAGS       0x86C
#define TIU_FLASH_OFF_CX_BOOT2       0x870
#define TIU_FLASH_OFF_CX_BOOTDATA    0x874
#define TIU_FLASH_OFF_CX_FILESYSTEM  0x878
#define TIU_FLASH_EXT_END            0x87C  /* all four partition words readable */

/* Large-page partition words are data-only byte offsets: raw = w / 0x800 * 0x840. */
#define TIU_FLASH_CX_DATA_PAGE  0x800u
#define TIU_FLASH_CX_RAW_PAGE   0x840u
#define TIU_FLASH_CX_DATA_MAX   0x8000000u /* 0x10000 data pages of 0x800 */

#define TIU_FLASH_CX2_TAG_MANUF   0x5000
#define TIU_FLASH_CX2_TAG_PRODUCT 0x5100
#define TIU_FLASH_CX2_TAG_FLAGS   0x5400

/* ---- names --------------------------------------------------------------- */

const char *tiu_flash_partition_name(int part) {
    static const char *k_names[TIU_FLASH_PARTITIONS] = {
        "manuf", "boot2", "bootdata", "diags", "filesystem"
    };
    if (part < 0 || part >= TIU_FLASH_PARTITIONS) return "?";
    return k_names[part];
}

const char *tiu_flash_gen_name(tiu_flash_gen g) {
    switch (g) {
    case TIU_FLASH_GEN_LEGACY: return "legacy";
    case TIU_FLASH_GEN_CX2:    return "cx2";
    default:                   return "unknown";
    }
}

/* ---- legacy manufacturer window ------------------------------------------ */

/* Fixed raw starts of the small-page layout. These are constants of the
   geometry, so they are always valid for a legacy small-page image and do not
   depend on the extension (firebird/core/flash.cpp:400). */
static const uint32_t k_classic_partitions[TIU_FLASH_PARTITIONS] = {
    0x0, 0x4200, 0x15A800, 0x16B000, 0x210000
};

/* A large-page partition word is trusted only when it is a whole data page
   within the data-only capacity. The raw conversion word / 0x800 * 0x840 is
   only applied to words that pass this, so the raw value can never leave the
   image. Ordering (manuf < boot2 < bootdata < diags < filesystem) is checked
   on the converted raw offsets by the caller. */
static bool cx_word_ok(uint32_t word) {
    return word % TIU_FLASH_CX_DATA_PAGE == 0 && word < TIU_FLASH_CX_DATA_MAX;
}

static uint32_t cx_word_raw(uint32_t word) {
    return word / TIU_FLASH_CX_DATA_PAGE * TIU_FLASH_CX_RAW_PAGE;
}

static int parse_legacy(const uint8_t *w, size_t len, bool large_pages,
                        tiu_flash_manuf *m) {
    m->generation = TIU_FLASH_GEN_LEGACY;
    if (len < TIU_FLASH_OFF_REVISION + 2) {
        tiu_error_set(TIU_E_FORMAT,
                      "legacy manufacturer data truncated: need %u bytes, got %zu",
                      (unsigned)(TIU_FLASH_OFF_REVISION + 2), len);
        return TIU_E_FORMAT;
    }
    m->product = tiu_rd16le(w + TIU_FLASH_OFF_PRODUCT);
    m->revision = tiu_rd16le(w + TIU_FLASH_OFF_REVISION);
    m->product_known = true;

    if (len >= TIU_FLASH_EXT_SIG_END
        && tiu_rd32le(w + TIU_FLASH_OFF_EXT_SIG) == TIU_FLASH_EXT_SIGNATURE) {
        if (len >= TIU_FLASH_FEATURES_END) {
            m->features = tiu_rd32le(w + TIU_FLASH_OFF_FEATURES);
            m->features_present = true;
        }
        /* The CX partition words are extension fields: read them only when the
           extension is present and every word is complete, then validate before
           converting. Unvalidated offsets are never used. */
        if (large_pages && len >= TIU_FLASH_EXT_END) {
            uint32_t boot2 = tiu_rd32le(w + TIU_FLASH_OFF_CX_BOOT2);
            uint32_t bootdata = tiu_rd32le(w + TIU_FLASH_OFF_CX_BOOTDATA);
            uint32_t diags = tiu_rd32le(w + TIU_FLASH_OFF_CX_DIAGS);
            uint32_t filesystem = tiu_rd32le(w + TIU_FLASH_OFF_CX_FILESYSTEM);
            if (cx_word_ok(boot2) && cx_word_ok(bootdata) && cx_word_ok(diags)
                && cx_word_ok(filesystem)) {
                uint32_t raw_boot2 = cx_word_raw(boot2);
                uint32_t raw_bootdata = cx_word_raw(bootdata);
                uint32_t raw_diags = cx_word_raw(diags);
                uint32_t raw_filesystem = cx_word_raw(filesystem);
                if (raw_boot2 > 0 && raw_boot2 < raw_bootdata
                    && raw_bootdata < raw_diags && raw_diags < raw_filesystem
                    && raw_filesystem < TIU_FLASH_SIZE_LARGE) {
                    m->partition_bytes[TIU_FLASH_PART_MANUF] = 0;
                    m->partition_bytes[TIU_FLASH_PART_BOOT2] = raw_boot2;
                    m->partition_bytes[TIU_FLASH_PART_BOOTDATA] = raw_bootdata;
                    m->partition_bytes[TIU_FLASH_PART_DIAGS] = raw_diags;
                    m->partition_bytes[TIU_FLASH_PART_FILESYSTEM] = raw_filesystem;
                    m->partitions_present = true;
                }
            }
        }
    }
    if (!large_pages) {
        int i;
        for (i = 0; i < TIU_FLASH_PARTITIONS; i++)
            m->partition_bytes[i] = k_classic_partitions[i];
        m->partitions_present = true;
    }
    return TIU_OK;
}

/* ---- CX II tagged manufacturer window ------------------------------------ */

/* Header length of one tag: low nibble 0..C is an inline byte count, D/E/F
   switch to 1/2/4 big-endian length bytes (core/fieldparser.h:6-22). */
static size_t cx2_header_len(uint8_t nibble) {
    switch (nibble) {
    case 0xD: return 3;
    case 0xE: return 4;
    case 0xF: return 6;
    default:  return 2;
    }
}

/* Declared payload size, read only when the caller has checked the header
   bytes are present. */
static uint32_t cx2_declared(const uint8_t *p, uint8_t nibble) {
    switch (nibble) {
    case 0xD: return p[2];
    case 0xE: return tiu_rd16be(p + 2);
    case 0xF: return tiu_rd32be(p + 2);
    default:  return nibble;
    }
}

/* Walk the children of the outer 0x5000 field. The outer payload may declare
   more bytes than the window holds -- the walk is then cut at the window
   boundary, like the reference parser's incomplete-data mode. A child that
   would itself run past the boundary is rejected before any of its payload is
   read, and the walk stops there. Fields are only returned complete. */
static int parse_cx2(const uint8_t *w, size_t len, tiu_flash_manuf *m) {
    size_t window = len < TIU_FLASH_CX2_WINDOW ? len : TIU_FLASH_CX2_WINDOW;
    uint16_t tag = tiu_rd16be(w);
    uint8_t nibble = (uint8_t)(tag & 0xF);
    size_t header = cx2_header_len(nibble);
    uint32_t declared;
    size_t payload, bound, pos;
    bool product_done = false, flags_done = false;

    m->generation = TIU_FLASH_GEN_CX2;
    if (window < header) {
        tiu_error_set(TIU_E_FORMAT,
                      "CX II manuf field truncated: tag 0x%04X needs %u bytes, got %zu",
                      (unsigned)tag, (unsigned)header, window);
        return TIU_E_FORMAT;
    }
    declared = cx2_declared(w, nibble);
    payload = header;
    bound = declared < window - payload ? declared : window - payload;

    pos = 0;
    while (pos + 2 <= bound) {
        uint16_t ctag = tiu_rd16be(w + payload + pos);
        uint8_t cnib = (uint8_t)(ctag & 0xF);
        uint16_t cid = (uint16_t)(ctag & 0xFFF0);
        size_t cheader = cx2_header_len(cnib);
        uint32_t csize;
        if (pos + cheader > bound) break;            /* child header cut off */
        csize = cx2_declared(w + payload + pos, cnib);
        if (csize > bound - pos - cheader) break;    /* child payload cut off */
        if (cid == TIU_FLASH_CX2_TAG_PRODUCT && !product_done) {
            product_done = true;
            if (csize == 2) {
                m->product = tiu_rd16be(w + payload + pos + cheader);
                m->product_known = true;
            }
        } else if (cid == TIU_FLASH_CX2_TAG_FLAGS && !flags_done) {
            flags_done = true;
            if (csize == 4) {
                m->features = tiu_rd32be(w + payload + pos + cheader);
                m->features_present = true;
            }
        }
        pos += cheader + csize;
    }
    return TIU_OK;
}

/* ---- window entry --------------------------------------------------------- */

int tiu_flash_parse_manuf(const uint8_t *win, size_t len, bool large_pages,
                          tiu_flash_manuf *m) {
    memset(m, 0, sizeof *m);
    if (len < 4) {
        tiu_error_set(TIU_E_FORMAT,
                      "manufacturer data too short to classify: need 4 bytes, got %zu", len);
        return TIU_E_FORMAT;
    }
    if (tiu_rd32le(win) == TIU_FLASH_LEGACY_MAGIC)
        return parse_legacy(win, len, large_pages, m);
    if ((tiu_rd16le(win) & 0xF0FF) == 0x0050)
        return parse_cx2(win, len, m);
    if (tiu_rd32le(win) == 0xFFFFFFFFu) {
        /* An erased leading word is the reference emulator's blank-image
           heuristic, not positive model identification. */
        m->erased = true;
    }
    return TIU_OK;
}

/* ---- full-image contract -------------------------------------------------- */

static bool lead_is_zip(const uint8_t *w, size_t len) {
    return len >= 4 && w[0] == 'P' && w[1] == 'K' && w[2] == 0x03 && w[3] == 0x04;
}

/* Pre-CX II OS update packages start with an ASCII version line naming a
   .tno/.tnc/.tco/.tcc component. Only a leading signature counts: searching
   the file for "TI-Nspire." would misclassify arbitrary images that merely
   contain such text (firebird/core/flash.cpp:999-1054 searches, but that
   heuristic is display-only and no identity). */
static bool lead_is_os_package(const uint8_t *w, size_t len) {
    static const char *k_pkg[4] = {
        "TI-Nspire.tno", "TI-Nspire.tnc", "TI-Nspire.tco", "TI-Nspire.tcc"
    };
    size_t i;
    for (i = 0; i < 4; i++)
        if (len >= 13 && memcmp(w, k_pkg[i], 13) == 0) return true;
    return false;
}

/* Bytes that could be the start of a flash image's manufacturer data: legacy
   magic, CX II tag, or an erased leading word. */
static bool lead_is_manuf(const uint8_t *w, size_t len) {
    if (len >= 4 && tiu_rd32le(w) == TIU_FLASH_LEGACY_MAGIC) return true;
    if (len >= 2 && (tiu_rd16le(w) & 0xF0FF) == 0x0050) return true;
    if (len >= 4 && tiu_rd32le(w) == 0xFFFFFFFFu) return true;
    return false;
}

static void set_geometry(tiu_flash_image *img, bool large) {
    img->size_bytes = large ? TIU_FLASH_SIZE_LARGE : TIU_FLASH_SIZE_SMALL;
    img->page_data_bytes = large ? 0x800 : 0x200;
    img->page_oob_bytes = large ? 0x40 : 0x10;
    img->pages_per_block = large ? 64 : 32;
    img->pages = TIU_FLASH_PAGES;
    img->blocks = TIU_FLASH_PAGES / img->pages_per_block;
}

static int inspect_stream(FILE *f, tiu_flash_image *img) {
    uint8_t win[TIU_FLASH_WINDOW];
    uint8_t chunk[65536];
    uint64_t total;
    size_t got;

    got = fread(win, 1, sizeof win, f);
    total = got;
    for (;;) {
        size_t n = fread(chunk, 1, sizeof chunk, f);
        total += n;
        if (total > TIU_FLASH_SIZE_LARGE) break; /* answer cannot change */
        if (n < sizeof chunk) break;
    }
    if (ferror(f)) {
        tiu_error_set(TIU_E_IO, "read error while counting image bytes");
        return TIU_E_IO;
    }

    if (total == TIU_FLASH_SIZE_SMALL || total == TIU_FLASH_SIZE_LARGE) {
        bool large = total == TIU_FLASH_SIZE_LARGE;
        set_geometry(img, large);
        return tiu_flash_parse_manuf(win, got, large, &img->manuf);
    }

    /* Not a full image: say what the leading bytes look like instead of a
       bare size mismatch. */
    if (lead_is_zip(win, got)) {
        tiu_error_set(TIU_E_FORMAT, "ZIP archive; expected a raw NAND flash image");
    } else if (lead_is_os_package(win, got)) {
        tiu_error_set(TIU_E_FORMAT, "TI-Nspire OS update package; expected a raw NAND flash image");
    } else if (lead_is_manuf(win, got)) {
        tiu_error_set(TIU_E_FORMAT,
                      "not a full image (data-only files and excerpts are not supported):"
                      " %llu bytes read, expected exactly %llu or %llu",
                      (unsigned long long)total, (unsigned long long)TIU_FLASH_SIZE_SMALL,
                      (unsigned long long)TIU_FLASH_SIZE_LARGE);
    } else {
        tiu_error_set(TIU_E_FORMAT,
                      "not a TI-Nspire flash image: %llu bytes read (a full image is %llu or %llu)",
                      (unsigned long long)total, (unsigned long long)TIU_FLASH_SIZE_SMALL,
                      (unsigned long long)TIU_FLASH_SIZE_LARGE);
    }
    return TIU_E_FORMAT;
}

int tiu_flash_inspect_file(const char *path, tiu_flash_image *img) {
    bool from_stdin = !path || strcmp(path, "-") == 0;
    FILE *f;
    int rc;

    memset(img, 0, sizeof *img);
    if (from_stdin) {
        f = stdin;
    } else {
        f = fopen(path, "rb");
        if (!f) {
            tiu_error_set(TIU_E_IO, "cannot open %s", path);
            return TIU_E_IO;
        }
    }
    rc = inspect_stream(f, img);
    if (!from_stdin && fclose(f) != 0 && rc == TIU_OK) {
        tiu_error_set(TIU_E_IO, "close failed on %s", path);
        rc = TIU_E_IO;
    }
    return rc;
}

/* ---- display names --------------------------------------------------------- */

bool tiu_flash_model_name(const tiu_flash_manuf *m, char *dst, size_t cap) {
    const char *base;

    switch (m->product) {
    case 0x0C: base = m->revision < 2 ? "Clickpad CAS" : "Touchpad CAS"; break;
    case 0x0D: base = "Lab Cradle"; break;
    case 0x0E: base = "Touchpad"; break;
    case 0x0F: base = "CX CAS"; break;
    case 0x10: base = "CX"; break;
    case 0x11: base = "CM CAS"; break;
    case 0x12: base = "CM"; break;
    case 0x1C: base = "CX II CAS"; break;
    case 0x1D: base = "CX II"; break;
    case 0x1E: base = "CX II-T"; break;
    default: return false;
    }
    /* The extension's features word doubles as the hardware revision on the
       CX generation: 0x005 = HW-A, 0x085 = HW-J, 0x185 = HW-W. */
    if (m->product >= 0x0F && m->product <= 0x12 && m->features_present) {
        switch (m->features) {
        case 0x005: snprintf(dst, cap, "%s (HW-A)", base); return true;
        case 0x085: snprintf(dst, cap, "%s (HW-J)", base); return true;
        case 0x185: snprintf(dst, cap, "%s (HW-W)", base); return true;
        default: break;
        }
    }
    snprintf(dst, cap, "%s", base);
    return true;
}
