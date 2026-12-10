/* tiu tns extract -- write every entry of a document container to a directory.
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
#include "tixc/tixc.h"
#include "tns/zip.h"
#include <stdio.h>
#include <string.h>

/* Ceiling for an entry whose directory record does not declare its size, so a
 * crafted stream cannot make us allocate without bound. */
#define TIU_EXTRACT_MAX_PLAIN ((size_t)256 * 1024 * 1024)
#define TIU_TNS_VERSION_DEFAULT 0x0900u
#define TIU_PATHMAX 4096
#define TIU_RELMAX 512

static void usage(void) {
    fprintf(stderr, "usage: tiu tns extract FILE [-C DIR] [--raw]\n");
}

static int check_document(const tiu_zip *z) {
    if (!z->mangled_first) {
        tiu_error_set(TIU_E_FORMAT, "not a .tns document: no *TIMLP first header");
        return TIU_E_FORMAT;
    }
    if (z->count == 0) {
        tiu_error_set(TIU_E_FORMAT, "container holds no entries");
        return TIU_E_FORMAT;
    }
    if (z->count > 0xFFFFu) {
        tiu_error_set(TIU_E_FORMAT, "container declares %zu entries", z->count);
        return TIU_E_FORMAT;
    }
    if (strcmp(z->entries[0].name, "Document.xml") != 0) {
        tiu_error_set(TIU_E_FORMAT, "first entry is \"%s\", not Document.xml", z->entries[0].name);
        return TIU_E_FORMAT;
    }
    return TIU_OK;
}

/* Turn an entry name into a relative path inside the output directory, refusing
 * anything that could escape it: absolute names, "..", backslashes, control
 * bytes and directory entries. */
static int safe_relpath(const char *name, char *out, size_t cap) {
    const char *p = name;
    size_t o = 0, n;

    if (name == NULL || name[0] == '\0' || cap < 2) {
        tiu_error_set(TIU_E_FORMAT, "empty entry name");
        return TIU_E_FORMAT;
    }
    if (name[0] == '/' || name[0] == '\\') {
        tiu_error_set(TIU_E_FORMAT, "refusing absolute entry name \"%s\"", name);
        return TIU_E_FORMAT;
    }
    n = strlen(name);
    if (name[n - 1] == '/') {
        tiu_error_set(TIU_E_FORMAT, "refusing directory entry \"%s\"", name);
        return TIU_E_FORMAT;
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
                tiu_error_set(TIU_E_FORMAT, "refusing entry name with \"..\": \"%s\"", name);
                return TIU_E_FORMAT;
            } else {
                for (k = 0; k < len; k++) {
                    unsigned char c = (unsigned char)p[k];
                    if (c == '\\' || c < 0x20 || c == 0x7F) {
                        tiu_error_set(TIU_E_FORMAT, "refusing entry name \"%s\"", name);
                        return TIU_E_FORMAT;
                    }
                }
                if (o + len + 2 > cap) {
                    tiu_error_set(TIU_E_FORMAT, "entry name \"%s\" is too long", name);
                    return TIU_E_FORMAT;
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
        tiu_error_set(TIU_E_FORMAT, "refusing entry name \"%s\"", name);
        return TIU_E_FORMAT;
    }
    return TIU_OK;
}

static int join_checked(char *dst, size_t cap, const char *a, const char *b) {
    int rc = tiu_path_join(dst, cap, a, b);
    if (rc != TIU_OK) return rc;
    if (strlen(dst) >= cap - 1) {
        tiu_error_set(TIU_E_IO, "path too long: %s/%s", a, b);
        return TIU_E_IO;
    }
    return TIU_OK;
}

/* Stored payload -> what the entry means. A method-13 body is a raw-deflated
 * TIXC token stream once decrypted; expand it when the body really carries
 * one. */
static int decode_entry(const tiu_zip_entry *e, const tiu_buf *stored, tiu_buf *plain) {
    int rc;

    switch (e->method) {
    case 13: {
        tiu_buf inner;
        tiu_buf_init(&inner);
        rc = tiu_m13_decode(stored->data, stored->len, &inner);
        if (rc == TIU_OK) {
            if (inner.len >= 8 && memcmp(inner.data, "TIXC0100", 8) == 0) {
                rc = tiu_tixc_decode(inner.data, inner.len, plain);
            } else {
                rc = tiu_buf_append(plain, inner.data, inner.len);
            }
        }
        tiu_buf_free(&inner);
        return rc;
    }
    case 8:
        /* The declared size is only a hint: containers in the wild carry stale
         * ones. Cap by a fixed ceiling instead and report a mismatch. */
        rc = tiu_inflate(stored->data, stored->len, TIU_EXTRACT_MAX_PLAIN, plain);
        if (rc == TIU_OK && e->usize != 0 && plain->len != (size_t)e->usize) {
            tiu_progress("entry %s: inflated %zu bytes, directory says %lu", e->name, plain->len,
                         (unsigned long)e->usize);
        }
        return rc;
    case 0:
        return tiu_buf_append(plain, stored->data, stored->len);
    default:
        tiu_progress("entry %s: method %u is not decodable, keeping stored bytes", e->name,
                     (unsigned)e->method);
        return tiu_buf_append(plain, stored->data, stored->len);
    }
}

/* One manifest record. The method-13 header parameters are carried along so a
 * rebuild can reuse the key material the original file was written with. */
/* Containers in the wild carry stale CRCs; say so instead of letting the user
 * trust metadata that does not describe the bytes we just wrote out. */
static void warn_bad_crc(const tiu_zip_entry *e, const tiu_buf *plain) {
    if (e->crc32 == 0) return;
    if (tiu_crc32(plain->data, plain->len) != e->crc32) {
        tiu_progress("entry %s: crc32 does not match the directory record", e->name);
    }
}

static void manifest_entry(tiu_json *j, const tiu_zip_entry *e, const char *rel, bool raw,
                           const tiu_buf *stored) {
    bool stored_bytes = raw || (e->method != 0 && e->method != 8 && e->method != 13);

    tiu_json_obj_open(j);
    tiu_json_key(j, "name");
    tiu_json_str(j, e->name);
    tiu_json_key(j, "file");
    tiu_json_str(j, rel);
    tiu_json_key(j, "method");
    tiu_json_uint(j, e->method);
    tiu_json_key(j, "dos_time");
    tiu_json_uint(j, e->dos_time);
    tiu_json_key(j, "dos_date");
    tiu_json_uint(j, e->dos_date);
    tiu_json_key(j, "crc32");
    tiu_json_uint(j, e->crc32);
    tiu_json_key(j, "usize");
    tiu_json_uint(j, e->usize);
    tiu_json_key(j, "stored");
    tiu_json_bool(j, stored_bytes);
    if (e->method == 13 && stored->len >= TIU_M13_HDR) {
        tiu_m13_header h;
        if (tiu_m13_parse(stored->data, stored->len, &h) == TIU_OK) {
            char hex[64];
            snprintf(hex, sizeof hex, "%08lx", (unsigned long)h.seed);
            tiu_json_key(j, "m13_seed");
            tiu_json_str(j, hex);
            tiu_fmt_hex(hex, sizeof hex, h.keymat, sizeof h.keymat);
            tiu_json_key(j, "m13_key");
            tiu_json_str(j, hex);
            tiu_json_key(j, "m13_block");
            tiu_json_uint(j, h.block_size);
        }
    }
    tiu_json_obj_close(j);
}

/* Write one entry. Returns TIU_OK when the file was written, TIU_E_IO when the
 * failure is fatal for the whole run (disk, permissions) and TIU_E_FORMAT when
 * this one entry has to be skipped. */
static int extract_one(const tiu_zip *z, const tiu_zip_entry *e, const char *out_dir, bool raw,
                       tiu_json *j) {
    tiu_buf stored, plain;
    char rel[TIU_RELMAX];
    char path[TIU_PATHMAX];
    char dir[TIU_PATHMAX];
    const uint8_t *bytes = NULL;
    size_t len = 0;
    int rc;

    tiu_buf_init(&stored);
    tiu_buf_init(&plain);
    rc = tiu_zip_raw(z, e, &stored);
    if (rc != TIU_OK) goto done;
    rc = safe_relpath(e->name, rel, sizeof rel);
    if (rc != TIU_OK) goto done;
    if (raw) {
        bytes = stored.data;
        len = stored.len;
    } else {
        rc = decode_entry(e, &stored, &plain);
        if (rc != TIU_OK) goto done;
        if (e->method == 0 || e->method == 8 || e->method == 13) warn_bad_crc(e, &plain);
        bytes = plain.data;
        len = plain.len;
    }
    rc = join_checked(path, sizeof path, out_dir, rel);
    if (rc != TIU_OK) goto done;
    tiu_path_dirname(dir, sizeof dir, path);
    rc = tiu_path_mkdirs(dir);
    if (rc != TIU_OK) goto done;
    rc = tiu_write_atomic(path, bytes, len);
    if (rc != TIU_OK) goto done;
    manifest_entry(j, e, rel, raw, &stored);
    tiu_progress("wrote %s (%zu bytes)", path, len);

done:
    tiu_buf_free(&stored);
    tiu_buf_free(&plain);
    return rc;
}

int tiu_cmd_tns_extract(int argc, char **argv) {
    const char *in_path = NULL;
    const char *out_dir = ".";
    bool raw = false;
    tiu_buf file;
    tiu_zip z;
    tiu_json j;
    char tns_dir[TIU_PATHMAX];
    char man_path[TIU_PATHMAX];
    char ver[16];
    char *text;
    bool opened = false;
    bool json_open = false;
    size_t written = 0, skipped = 0;
    uint16_t version;
    int rc = TIU_OK;
    int i;

    for (i = 0; i < argc; i++) {
        const char *a = argv[i];
        if (!strcmp(a, "-C") || !strcmp(a, "--directory")) {
            if (++i >= argc) {
                tiu_error_set(TIU_E_USAGE, "-C needs a directory");
                usage();
                return TIU_E_USAGE;
            }
            out_dir = argv[i];
        } else if (!strcmp(a, "--raw")) {
            raw = true;
        } else if (a[0] == '-' && a[1] != '\0') {
            tiu_error_set(TIU_E_USAGE, "unknown option %s", a);
            usage();
            return TIU_E_USAGE;
        } else if (in_path == NULL) {
            in_path = a;
        } else {
            tiu_error_set(TIU_E_USAGE, "unexpected argument %s", a);
            usage();
            return TIU_E_USAGE;
        }
    }
    if (in_path == NULL) {
        usage();
        return TIU_E_USAGE;
    }

    tiu_buf_init(&file);
    memset(&z, 0, sizeof z);
    memset(&j, 0, sizeof j);
    rc = tiu_buf_read_file(in_path, &file);
    if (rc != TIU_OK) goto done;
    rc = tiu_zip_open(file.data, file.len, &z);
    if (rc != TIU_OK) goto done;
    opened = true;
    rc = check_document(&z);
    if (rc != TIU_OK) goto done;

    rc = tiu_path_mkdirs(out_dir);
    if (rc != TIU_OK) goto done;
    rc = join_checked(tns_dir, sizeof tns_dir, out_dir, ".tns");
    if (rc != TIU_OK) goto done;
    rc = tiu_path_mkdirs(tns_dir);
    if (rc != TIU_OK) goto done;
    rc = join_checked(man_path, sizeof man_path, tns_dir, "manifest.json");
    if (rc != TIU_OK) goto done;

    version = z.version ? z.version : (uint16_t)TIU_TNS_VERSION_DEFAULT;
    snprintf(ver, sizeof ver, "%04X", (unsigned)version);

    tiu_json_init(&j);
    json_open = true;
    tiu_json_obj_open(&j);
    tiu_json_key(&j, "format");
    tiu_json_str(&j, "tiu-tns-extract");
    tiu_json_key(&j, "version");
    tiu_json_uint(&j, 1);
    tiu_json_key(&j, "container_version");
    tiu_json_str(&j, ver);
    tiu_json_key(&j, "entries");
    tiu_json_arr_open(&j);

    {
        size_t e;
        for (e = 0; e < z.count; e++) {
            int erc = extract_one(&z, &z.entries[e], out_dir, raw, &j);
            if (erc == TIU_E_IO) {
                rc = erc;
                goto done;
            }
            if (erc != TIU_OK) {
                tiu_progress("skipping %s: %s", z.entries[e].name, tiu_error_str());
                skipped++;
            } else {
                written++;
            }
        }
    }
    tiu_json_arr_close(&j);
    tiu_json_obj_close(&j);
    if (j.b.data == NULL) {
        tiu_error_set(TIU_E_IO, "out of memory while building the manifest");
        rc = TIU_E_IO;
        goto done;
    }
    text = (char *)tiu_json_text(&j);
    rc = tiu_write_atomic(man_path, text, strlen(text));
    if (rc != TIU_OK) goto done;

    tiu_progress("extracted %zu of %zu entries to %s", written, z.count, out_dir);
    if (skipped != 0) {
        tiu_error_set(TIU_E_FORMAT, "%zu entries could not be extracted", skipped);
        rc = TIU_E_FORMAT;
    }

done:
    if (json_open) tiu_json_free(&j);
    if (opened) tiu_zip_close(&z);
    tiu_buf_free(&file);
    return rc;
}
