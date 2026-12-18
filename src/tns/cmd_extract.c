/* ti tns extract -- write every entry of a document container to a directory.
 *
 * By default the payload is decoded: a method-13 entry becomes the plain
 * document XML (decrypt, inflate, and expand the TIXC token stream when the
 * body carries one), a method-8 entry is inflated, a stored entry is copied.
 * --raw keeps the bytes exactly as they are stored, which is what makes a
 * later "create" reproduce the original container byte for byte.
 *
 * Alongside the files, DIR/.tns/manifest.json records everything needed to
 * rebuild the container: entry order, names, methods, DOS timestamps, CRC-32,
 * declared sizes and the *TIMLP#### version field.
 */
#include "cli.h"
#include "common/buf.h"
#include "common/err.h"
#include "common/json.h"
#include "common/path.h"
#include "common/str.h"
#include "common/zio.h"
#include "crypto/m13.h"
#include "tns/container.h"
#include "tns/decode.h"
#include "tixc/tixc.h"
#include "tns/zip.h"
#include <stdio.h>
#include <string.h>

/* Ceiling for an entry whose directory record does not declare its size, so a
 * crafted stream cannot make us allocate without bound. */
#define TI_EXTRACT_MAX_PLAIN ((size_t)256 * 1024 * 1024)
#define TI_PATHMAX 4096
#define TI_RELMAX 512

static void usage(void) {
    fprintf(stderr, "usage: ti tns extract FILE [-C DIR] [--raw]\n");
}

static int check_document(const ti_zip *z) {
    if (!z->mangled_first) {
        ti_error_set(TI_E_FORMAT, "not a .tns document: no *TIMLP first header");
        return TI_E_FORMAT;
    }
    if (z->count == 0) {
        ti_error_set(TI_E_FORMAT, "container holds no entries");
        return TI_E_FORMAT;
    }
    if (z->count > 0xFFFFu) {
        ti_error_set(TI_E_FORMAT, "container declares %zu entries", z->count);
        return TI_E_FORMAT;
    }
    if (strcmp(z->entries[0].name, "Document.xml") != 0) {
        ti_error_set(TI_E_FORMAT, "first entry is \"%s\", not Document.xml", z->entries[0].name);
        return TI_E_FORMAT;
    }
    return TI_OK;
}

/* Turn an entry name into a relative path inside the output directory, refusing
 * anything that could escape it: absolute names, "..", backslashes, control
 * bytes and directory entries. */
static int safe_relpath(const char *name, char *out, size_t cap) {
    const char *p = name;
    size_t o = 0, n;

    if (name == NULL || name[0] == '\0' || cap < 2) {
        ti_error_set(TI_E_FORMAT, "empty entry name");
        return TI_E_FORMAT;
    }
    if (name[0] == '/' || name[0] == '\\') {
        ti_error_set(TI_E_FORMAT, "refusing absolute entry name \"%s\"", name);
        return TI_E_FORMAT;
    }
    n = strlen(name);
    if (name[n - 1] == '/') {
        ti_error_set(TI_E_FORMAT, "refusing directory entry \"%s\"", name);
        return TI_E_FORMAT;
    }
    out[0] = '\0';
    while (*p != '\0') {
        const char *slash = strchr(p, '/');
        size_t len = slash ? (size_t)(slash - p) : strlen(p);
        size_t k;
        if (len != 0) {
            if (len == 1 && p[0] == '.') {
                /* "." component: dropped */
            } else if (len == 2 && p[0] == '.' && p[1] == '.') {
                ti_error_set(TI_E_FORMAT, "refusing entry name with \"..\": \"%s\"", name);
                return TI_E_FORMAT;
            } else {
                for (k = 0; k < len; k++) {
                    unsigned char c = (unsigned char)p[k];
                    if (c == '\\' || c < 0x20 || c == 0x7F) {
                        ti_error_set(TI_E_FORMAT, "refusing entry name \"%s\"", name);
                        return TI_E_FORMAT;
                    }
                }
                if (o + len + 2 > cap) {
                    ti_error_set(TI_E_FORMAT, "entry name \"%s\" is too long", name);
                    return TI_E_FORMAT;
                }
                if (o != 0) out[o++] = '/';
                memcpy(out + o, p, len);
                o += len;
                out[o] = '\0';
            }
        }
        if (slash == NULL) break;
        p = slash + 1;
    }
    if (o == 0) {
        ti_error_set(TI_E_FORMAT, "refusing entry name \"%s\"", name);
        return TI_E_FORMAT;
    }
    return TI_OK;
}

static int join_checked(char *dst, size_t cap, const char *a, const char *b) {
    int rc = ti_path_join(dst, cap, a, b);
    if (rc != TI_OK) return rc;
    if (strlen(dst) >= cap - 1) {
        ti_error_set(TI_E_IO, "path too long: %s/%s", a, b);
        return TI_E_IO;
    }
    return TI_OK;
}

/* Stored payload -> what the entry means. A method-13 body is a raw-deflated
 * TIXC token stream once decrypted; expand it when the body really carries
 * one. */
static int decode_entry(const ti_zip_entry *e, const ti_buf *stored, ti_buf *plain) {
    return ti_tns_decode_entry(e, stored, TI_EXTRACT_MAX_PLAIN, plain);
}

/* One manifest record. The method-13 header parameters are carried along so a
 * rebuild can reuse the key material the original file was written with. */
/* Containers in the wild carry stale CRCs; say so instead of letting the user
 * trust metadata that does not describe the bytes we just wrote out. */
static void warn_bad_crc(const ti_zip_entry *e, const ti_buf *plain) {
    if (e->crc32 == 0) return;
    if (ti_crc32(plain->data, plain->len) != e->crc32) {
        ti_progress("entry %s: crc32 does not match the directory record", e->name);
    }
}

static void manifest_entry(ti_json *j, const ti_zip_entry *e, const char *rel, bool raw,
                           const ti_buf *stored) {
    bool stored_bytes = raw || (e->method != 0 && e->method != 8 && e->method != 13);

    ti_json_obj_open(j);
    ti_json_key(j, "name");
    ti_json_str(j, e->name);
    ti_json_key(j, "file");
    ti_json_str(j, rel);
    ti_json_key(j, "method");
    ti_json_uint(j, e->method);
    ti_json_key(j, "dos_time");
    ti_json_uint(j, e->dos_time);
    ti_json_key(j, "dos_date");
    ti_json_uint(j, e->dos_date);
    ti_json_key(j, "crc32");
    ti_json_uint(j, e->crc32);
    ti_json_key(j, "usize");
    ti_json_uint(j, e->usize);
    ti_json_key(j, "stored");
    ti_json_bool(j, stored_bytes);
    if (e->method == 13 && stored->len >= TI_M13_HDR) {
        ti_m13_header h;
        if (ti_m13_parse(stored->data, stored->len, &h) == TI_OK) {
            char hex[64];
            snprintf(hex, sizeof hex, "%08lx", (unsigned long)h.seed);
            ti_json_key(j, "m13_seed");
            ti_json_str(j, hex);
            ti_fmt_hex(hex, sizeof hex, h.keymat, sizeof h.keymat);
            ti_json_key(j, "m13_key");
            ti_json_str(j, hex);
            ti_json_key(j, "m13_block");
            ti_json_uint(j, h.block_size);
        }
    }
    ti_json_obj_close(j);
}

/* Write one entry. Returns TI_OK when the file was written, TI_E_IO when the
 * failure is fatal for the whole run (disk, permissions) and TI_E_FORMAT when
 * this one entry has to be skipped. */
static int extract_one(const ti_zip *z, const ti_zip_entry *e, const char *out_dir, bool raw,
                       ti_json *j) {
    ti_buf stored, plain;
    char rel[TI_RELMAX];
    char path[TI_PATHMAX];
    char dir[TI_PATHMAX];
    const uint8_t *bytes = NULL;
    size_t len = 0;
    int rc;

    ti_buf_init(&stored);
    ti_buf_init(&plain);
    rc = ti_zip_raw(z, e, &stored);
    if (rc != TI_OK) goto done;
    rc = safe_relpath(e->name, rel, sizeof rel);
    if (rc != TI_OK) goto done;
    if (raw) {
        bytes = stored.data;
        len = stored.len;
    } else {
        rc = decode_entry(e, &stored, &plain);
        if (rc != TI_OK) goto done;
        if (e->method == 0 || e->method == 8 || e->method == 13) warn_bad_crc(e, &plain);
        bytes = plain.data;
        len = plain.len;
    }
    rc = join_checked(path, sizeof path, out_dir, rel);
    if (rc != TI_OK) goto done;
    ti_path_dirname(dir, sizeof dir, path);
    rc = ti_path_mkdirs(dir);
    if (rc != TI_OK) goto done;
    rc = ti_write_atomic(path, bytes, len);
    if (rc != TI_OK) goto done;
    manifest_entry(j, e, rel, raw, &stored);
    ti_progress("wrote %s (%zu bytes)", path, len);

done:
    ti_buf_free(&stored);
    ti_buf_free(&plain);
    return rc;
}

int ti_cmd_tns_extract(int argc, char **argv) {
    const char *in_path = NULL;
    const char *out_dir = ".";
    bool raw = false;
    ti_buf file;
    ti_zip z;
    ti_json j;
    char tns_dir[TI_PATHMAX];
    char man_path[TI_PATHMAX];
    char ver[16];
    char *text;
    bool opened = false;
    bool json_open = false;
    size_t written = 0, skipped = 0;
    uint16_t version;
    ti_kind kind;
    int rc = TI_OK;
    int i;

    for (i = 0; i < argc; i++) {
        const char *a = argv[i];
        if (!strcmp(a, "-C") || !strcmp(a, "--directory")) {
            if (++i >= argc) {
                ti_error_set(TI_E_USAGE, "-C needs a directory");
                usage();
                return TI_E_USAGE;
            }
            out_dir = argv[i];
        } else if (!strcmp(a, "--raw")) {
            raw = true;
        } else if (a[0] == '-' && a[1] != '\0') {
            ti_error_set(TI_E_USAGE, "unknown option %s", a);
            usage();
            return TI_E_USAGE;
        } else if (in_path == NULL) {
            in_path = a;
        } else {
            ti_error_set(TI_E_USAGE, "unexpected argument %s", a);
            usage();
            return TI_E_USAGE;
        }
    }
    if (in_path == NULL) {
        usage();
        return TI_E_USAGE;
    }

    ti_buf_init(&file);
    memset(&z, 0, sizeof z);
    memset(&j, 0, sizeof j);
    rc = ti_buf_read_file(in_path, &file);
    if (rc != TI_OK) goto done;
    /* A PRG\0 program .tns is not a ZIP: never hand it to the reader
       (AGENTS.md section 10). */
    kind = ti_container_kind(file.data, file.len);
    if (kind != TI_KIND_DOCUMENT) {
        ti_error_set(TI_E_FORMAT, "%s: %s, not a document container", in_path,
                      ti_kind_name(kind));
        rc = TI_E_FORMAT;
        goto done;
    }
    rc = ti_zip_open(file.data, file.len, &z);
    if (rc != TI_OK) goto done;
    opened = true;
    rc = check_document(&z);
    if (rc != TI_OK) goto done;

    rc = ti_path_mkdirs(out_dir);
    if (rc != TI_OK) goto done;
    rc = join_checked(tns_dir, sizeof tns_dir, out_dir, ".tns");
    if (rc != TI_OK) goto done;
    rc = ti_path_mkdirs(tns_dir);
    if (rc != TI_OK) goto done;
    rc = join_checked(man_path, sizeof man_path, tns_dir, "manifest.json");
    if (rc != TI_OK) goto done;

    /* Report the bytes the container carries, 0000 included: the manifest is
       what a later rebuild reads back. */
    version = z.version;
    snprintf(ver, sizeof ver, "%04X", (unsigned)version);

    ti_json_init(&j);
    json_open = true;
    ti_json_obj_open(&j);
    ti_json_key(&j, "format");
    ti_json_str(&j, "ti-tns-extract");
    ti_json_key(&j, "version");
    ti_json_uint(&j, 1);
    ti_json_key(&j, "container_version");
    ti_json_str(&j, ver);
    ti_json_key(&j, "entries");
    ti_json_arr_open(&j);

    {
        size_t e;
        for (e = 0; e < z.count; e++) {
            int erc = extract_one(&z, &z.entries[e], out_dir, raw, &j);
            if (erc == TI_E_IO) {
                rc = erc;
                goto done;
            }
            if (erc != TI_OK) {
                ti_progress("skipping %s: %s", z.entries[e].name, ti_error_str());
                skipped++;
            } else {
                written++;
            }
        }
    }
    ti_json_arr_close(&j);
    ti_json_obj_close(&j);
    if (j.b.data == NULL) {
        ti_error_set(TI_E_IO, "out of memory while building the manifest");
        rc = TI_E_IO;
        goto done;
    }
    text = (char *)ti_json_text(&j);
    rc = ti_write_atomic(man_path, text, strlen(text));
    if (rc != TI_OK) goto done;

    ti_progress("extracted %zu of %zu entries to %s", written, z.count, out_dir);
    if (skipped != 0) {
        ti_error_set(TI_E_FORMAT, "%zu entries could not be extracted", skipped);
        rc = TI_E_FORMAT;
    }

done:
    if (json_open) ti_json_free(&j);
    if (opened) ti_zip_close(&z);
    ti_buf_free(&file);
    return rc;
}
