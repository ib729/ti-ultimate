/* `ti flash create --model MODEL -o IMAGE` -- write a blank legacy NAND
   skeleton for one model.

   The result is the image the reference emulator builds on "create new flash":
   every byte erased, a manufacturer page carrying the model's product and
   revision (plus, on the CX generation, the extension signature, the hardware
   features word and the four partition words), and a bootdata page holding the
   0x928CC6AA signature. The pages that were touched get the NAND ECC written
   into their spare area, in the rotated 24-bit packing the controller uses.

   Offsets are the ones src/flash/flash.c reads back, which is what keeps
   `flash info` agreeing with `flash create`: raw 0x840 is page 4 of a small
   chip and page 1 of a large one, so both geometries share it, and the CX
   words are data-only byte offsets that flash.c converts back to raw bytes
   (0x21000 boot2, 0x2D6000 bootdata, 0x339000 diags, 0x420000 filesystem). */
#include "cli.h"

#include "common/alloc.h"
#include "common/endian.h"
#include "common/err.h"
#include "common/json.h"
#include "common/path.h"
#include "common/str.h"
#include "flash/flash.h"
#include <stdarg.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define CREATE_MANUF_MAGIC    0x796EB03Cu
#define CREATE_BOOTDATA_MAGIC 0x928CC6AAu
#define CREATE_EXT_SIGNATURE  0x4C9E5F91u
#define CREATE_FEATURES       0x00000005u /* HW-A, the id flash.c names */

/* Raw image offsets, identical for both chip shapes. */
#define OFF_MANUF_PAGE   0x840u
#define OFF_PRODUCT      0x844u
#define OFF_REVISION     0x846u
#define OFF_EXT_SIG      0x858u
#define OFF_EXT_FEATURES 0x85Cu
#define OFF_EXT_DIAGS    0x86Cu
#define OFF_EXT_BOOT2    0x870u
#define OFF_EXT_BOOTDATA 0x874u
#define OFF_EXT_FS       0x878u

/* Data-only partition words of a large chip. */
#define CREATE_WORD_DIAGS    0x320000u
#define CREATE_WORD_BOOT2    0x020000u
#define CREATE_WORD_BOOTDATA 0x2C0000u
#define CREATE_WORD_FS       0x400000u

/* Bootdata page starts, and the chip geometry flash.c reports. */
#define OFF_BOOTDATA_SMALL 0x15A800u
#define OFF_BOOTDATA_LARGE 0x2D6000u
#define CREATE_SMALL_DATA  0x200u
#define CREATE_SMALL_OOB   0x10u
#define CREATE_LARGE_DATA  0x800u
#define CREATE_LARGE_OOB   0x40u

/* Where the three ECC bytes of each 512-byte data chunk go in the raw page:
   one slot at spare +6 on a small chip, four 16-byte slots on a large one. */
#define CREATE_SMALL_ECC 0x206u
#define CREATE_LARGE_ECC 0x808u
#define CREATE_ECC_STRIDE 0x10u

typedef struct {
    const char *name;    /* spelling on the command line */
    const char *display; /* what flash.c calls the same product/revision */
    uint16_t product;
    uint16_t revision;
    bool large;
} create_model;

/* Names come from tiu_flash_model_name(): a model is only here if `flash info`
   already knows how to print it. 0x0C with revision 0 is the Clickpad CAS, a
   different model, so the touchpad CAS carries revision 2. */
static const create_model k_models[] = {
    { "touchpad",     "Touchpad",      0x0E, 0, false },
    { "touchpad-cas", "Touchpad CAS",  0x0C, 2, false },
    { "cx",           "CX (HW-A)",     0x10, 0, true },
    { "cx-cas",       "CX CAS (HW-A)", 0x0F, 0, true }
};

static int bad(const char *fmt, ...) {
    va_list ap;
    fputs("ti: ", stderr);
    va_start(ap, fmt);
    vfprintf(stderr, fmt, ap);
    va_end(ap);
    fputs("\nusage: ti flash create --model MODEL -o IMAGE [-f] [-n] [--json]\n", stderr);
    fputs("models: touchpad, touchpad-cas, cx, cx-cas\n", stderr);
    return TIU_E_USAGE;
}

static bool read_yes(void) {
    char line[16];
    if (!fgets(line, sizeof line, stdin)) return false;
    return line[0] == 'y' || line[0] == 'Y';
}

static const create_model *find_model(const char *name) {
    size_t i;
    for (i = 0; i < sizeof k_models / sizeof k_models[0]; i++)
        if (!strcmp(k_models[i].name, name)) return &k_models[i];
    return NULL;
}

/* Ask flash.c what a product/revision pair is called instead of trusting the
   table above: a changed mapping must fail loudly, not produce an image whose
   own inspection disagrees with the name it was created under. */
static bool model_agrees_with_flash(const create_model *m) {
    tiu_flash_manuf manuf;
    char name[64];

    memset(&manuf, 0, sizeof manuf);
    manuf.generation = TIU_FLASH_GEN_LEGACY;
    manuf.product_known = true;
    manuf.product = m->product;
    manuf.revision = m->revision;
    manuf.features_present = m->large;
    manuf.features = CREATE_FEATURES;
    return tiu_flash_model_name(&manuf, name, sizeof name) && strcmp(name, m->display) == 0;
}

static size_t extent_bytes(const create_model *m) {
    return (size_t)(m->large ? TIU_FLASH_SIZE_LARGE : TIU_FLASH_SIZE_SMALL);
}

/* ---- ECC ----------------------------------------------------------------- */

/* XOR of all 32 bits of a word, folded down to bit 0. */
static uint32_t parity32(uint32_t v) {
    v ^= v >> 16;
    v ^= v >> 8;
    v ^= v >> 4;
    v ^= v >> 2;
    v ^= v >> 1;
    return v & 1u;
}

/* ECC of one 512-byte data chunk, as the three spare-area bytes. Non-static so
   tests/test_flash.c can check the hand vectors; the prototype lives there to
   keep flash.h unchanged.

   The chunk is 4096 bits, numbered from the LSB of byte 0, seen as 128
   little-endian words. Twelve parity groups: seven over the word index (every
   word whose index has that address bit clear, bit 6 first), then five over
   the 32 bits of the all-words fold (low half, alternating bytes, nibbles, bit
   pairs, single bits). Each group is stored as a pair of equal bits, and the
   chunk's own parity selects between the pairs and their complements. */
void tiu_flash_ecc(const uint8_t *data, uint8_t ecc[3]) {
    static const uint32_t k_bit_groups[5] = {
        0x0000FFFFu, 0x00FF00FFu, 0x0F0F0F0Fu, 0x33333333u, 0x55555555u
    };
    uint32_t word[128], all = 0, acc = 0;
    unsigned i;
    int g;

    for (i = 0; i < 128; i++) {
        word[i] = tiu_rd32le(data + 4 * i);
        all ^= word[i];
    }
    for (g = 6; g >= 0; g--) {
        uint32_t group = 0;
        for (i = 0; i < 128; i++)
            if (!(i & (1u << (unsigned)g))) group ^= word[i];
        acc = (acc << 2) | parity32(group);
    }
    for (i = 0; i < 5; i++) acc = (acc << 2) | parity32(all & k_bit_groups[i]);
    acc = ((acc | acc << 1) ^ (parity32(all) ? 0x555555u : 0xFFFFFFu));
    /* The 24 bits are rotated by six on the way out: bits 6..13, 14..21,
       22..23 and then 0..5. */
    ecc[0] = (uint8_t)(acc >> 6);
    ecc[1] = (uint8_t)(acc >> 14);
    ecc[2] = (uint8_t)((acc >> 22) | (acc << 2));
}

/* ECC for every chunk of one page. Chunks left erased hash to FF FF FF, so
   fixing a whole page writes the same bytes as fixing only the chunks that
   were modified. */
static void fix_page_ecc(uint8_t *page, const create_model *m) {
    uint32_t chunks = (m->large ? CREATE_LARGE_DATA : CREATE_SMALL_DATA) / 0x200u;
    uint32_t i;

    for (i = 0; i < chunks; i++) {
        uint8_t *slot = m->large ? page + CREATE_LARGE_ECC + CREATE_ECC_STRIDE * i
                                 : page + CREATE_SMALL_ECC;
        tiu_flash_ecc(page + 0x200u * i, slot);
    }
}

/* ---- image --------------------------------------------------------------- */

static int create_image(const create_model *m, uint8_t **out, size_t *out_len) {
    size_t size = extent_bytes(m);
    uint8_t *img = tiu_alloc(size);
    uint8_t *bootdata;

    if (!img) return TIU_E_IO;
    memset(img, 0xFF, size);

    tiu_wr32le(img, CREATE_MANUF_MAGIC);
    fix_page_ecc(img, m);
    tiu_wr16le(img + OFF_PRODUCT, m->product);
    tiu_wr16le(img + OFF_REVISION, m->revision);
    if (m->large) {
        tiu_wr32le(img + OFF_EXT_SIG, CREATE_EXT_SIGNATURE);
        tiu_wr32le(img + OFF_EXT_FEATURES, CREATE_FEATURES);
        tiu_wr32le(img + OFF_EXT_DIAGS, CREATE_WORD_DIAGS);
        tiu_wr32le(img + OFF_EXT_BOOT2, CREATE_WORD_BOOT2);
        tiu_wr32le(img + OFF_EXT_BOOTDATA, CREATE_WORD_BOOTDATA);
        tiu_wr32le(img + OFF_EXT_FS, CREATE_WORD_FS);
    }
    fix_page_ecc(img + OFF_MANUF_PAGE, m);

    /* Bootdata page: signature, zeros for the first 512 data bytes, the rest
       of the page left erased. */
    bootdata = img + (m->large ? OFF_BOOTDATA_LARGE : OFF_BOOTDATA_SMALL);
    memset(bootdata, 0x00, 0x200);
    tiu_wr32le(bootdata, CREATE_BOOTDATA_MAGIC);
    fix_page_ecc(bootdata, m);

    *out = img;
    *out_len = size;
    return TIU_OK;
}

static int json_document(const create_model *m, const char *out_path, size_t size) {
    tiu_json j;

    tiu_json_init(&j);
    tiu_json_obj_open(&j);
    tiu_json_key(&j, "file");
    tiu_json_str(&j, out_path);
    tiu_json_key(&j, "model");
    tiu_json_str(&j, m->display);
    tiu_json_key(&j, "product");
    tiu_json_uint(&j, m->product);
    tiu_json_key(&j, "revision");
    tiu_json_uint(&j, m->revision);
    if (m->large) {
        tiu_json_key(&j, "features");
        tiu_json_uint(&j, CREATE_FEATURES);
    }
    tiu_json_key(&j, "size_bytes");
    tiu_json_uint(&j, size);
    tiu_json_key(&j, "page_data_bytes");
    tiu_json_uint(&j, m->large ? CREATE_LARGE_DATA : CREATE_SMALL_DATA);
    tiu_json_key(&j, "page_oob_bytes");
    tiu_json_uint(&j, m->large ? CREATE_LARGE_OOB : CREATE_SMALL_OOB);
    tiu_json_key(&j, "dry_run");
    tiu_json_bool(&j, tiu_g.dry_run);
    tiu_json_obj_close(&j);
    if (tiu_json_failed(&j)) {
        tiu_json_free(&j);
        tiu_error_set(TIU_E_FORMAT, "cannot build the JSON document");
        return TIU_E_FORMAT;
    }
    if (printf("%s\n", tiu_json_text(&j)) < 0) {
        tiu_json_free(&j);
        tiu_error_set(TIU_E_IO, "write error on stdout");
        return TIU_E_IO;
    }
    tiu_json_free(&j);
    return TIU_OK;
}

int tiu_cmd_flash_create(int argc, char **argv) {
    const create_model *model = NULL;
    const char *model_arg = NULL, *out_path = NULL;
    bool force = false, json = tiu_g.json, opts = true, to_stdout;
    uint8_t *img = NULL;
    size_t size, img_len = 0;
    struct stat st;
    int rc = TIU_OK, i;

    for (i = 0; i < argc; i++) {
        const char *a = argv[i];
        if (opts && !strcmp(a, "--")) {
            opts = false;
            continue;
        }
        if (opts && a[0] == '-' && a[1] != '\0') {
            if (!strcmp(a, "--json")) {
                json = true;
                tiu_g.json = true;
                continue;
            }
            if (!strcmp(a, "-f") || !strcmp(a, "--force")) {
                force = true;
                continue;
            }
            if (!strcmp(a, "-n") || !strcmp(a, "--dry-run")) {
                tiu_g.dry_run = true;
                continue;
            }
            if (!strcmp(a, "-o") || !strcmp(a, "--output")) {
                if (i + 1 >= argc) return bad("%s needs a file name", a);
                if (out_path) return bad("output given twice");
                out_path = argv[++i];
                continue;
            }
            if (!strncmp(a, "--output=", 9)) {
                if (out_path) return bad("output given twice");
                out_path = a + 9;
                continue;
            }
            if (!strcmp(a, "--model")) {
                if (i + 1 >= argc) return bad("%s needs a model name", a);
                if (model_arg) return bad("model given twice");
                model_arg = argv[++i];
                continue;
            }
            if (!strncmp(a, "--model=", 8)) {
                if (model_arg) return bad("model given twice");
                model_arg = a + 8;
                continue;
            }
            return bad("unknown option: %s", a);
        }
        return bad("unexpected argument: %s", a);
    }
    if (!model_arg) return bad("missing --model");
    model = find_model(model_arg);
    if (!model) return bad("unknown model: %s", model_arg);
    if (!model_agrees_with_flash(model)) {
        tiu_error_set(TIU_E_FORMAT, "internal: %s does not match flash.c's model table",
                      model->name);
        return TIU_E_FORMAT;
    }
    if (!out_path) return bad("missing -o IMAGE");
    if (!out_path[0]) return bad("empty output path");
    to_stdout = strcmp(out_path, "-") == 0;
    if (json && to_stdout) return bad("--json needs -o FILE");
    size = extent_bytes(model);

    /* Replacing an existing image destroys it: -f or an answer first. */
    if (!force && !tiu_g.dry_run && !to_stdout && stat(out_path, &st) == 0) {
        if (!isatty(STDIN_FILENO)) return bad("%s exists: pass -f to replace it", out_path);
        fprintf(stderr, "ti: replace %s [y/N] ", out_path);
        fflush(stderr);
        if (!read_yes()) {
            tiu_error_set(TIU_E_USAGE, "aborted");
            return TIU_E_USAGE;
        }
    }

    if (!tiu_g.dry_run) {
        rc = create_image(model, &img, &img_len);
        if (rc != TIU_OK) return rc;
    }
    rc = tiu_check_write(to_stdout ? NULL : out_path);
    if (rc == TIU_OK && !tiu_g.dry_run) rc = tiu_write_atomic(out_path, img, img_len);
    if (rc != TIU_OK) {
        tiu_free(img);
        return rc;
    }

    if (json) {
        rc = json_document(model, out_path, size);
    } else if (tiu_g.dry_run) {
        char human[24];
        tiu_fmt_size(human, sizeof human, size);
        tiu_progress("would create a %s image (%s) at %s", model->display, human,
                     to_stdout ? "stdout" : out_path);
    } else {
        char human[24];
        tiu_fmt_size(human, sizeof human, size);
        tiu_progress("wrote %s: %s, %s", to_stdout ? "stdout" : out_path, model->display, human);
    }
    tiu_free(img);
    return rc;
}
