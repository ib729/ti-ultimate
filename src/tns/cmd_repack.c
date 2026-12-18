/* ti tns repack -- read a document container and write it back unchanged.
 *
 * Every field a container carries is copied through: entry order, names,
 * compression methods, DOS timestamps, CRC-32, declared sizes and the
 * *TIMLP#### container version. Payloads are copied as stored, never
 * re-compressed, so a repack of an untouched file is byte-identical.
 */
#include "cli.h"
#include "common/alloc.h"
#include "common/buf.h"
#include "common/err.h"
#include "common/path.h"
#include "common/str.h"
#include "tns/container.h"
#include "tns/zip.h"
#include "tns/zipw.h"
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

/* A hostile container may declare any 32-bit compressed size. Refuse the
 * absurd ones instead of trying to allocate them. */
#define TI_REPACK_MAX_PAYLOAD ((size_t)512 * 1024 * 1024)

static void usage(void) {
    fprintf(stderr, "usage: ti tns repack FILE -o OUT [-f]\n");
}

static bool read_yes(void) {
    char answer[8];
    if (!fgets(answer, sizeof answer, stdin)) return false;
    return answer[0] == 'y' || answer[0] == 'Y';
}

static void copy_name(char *dst, size_t cap, const char *src) {
    size_t n = strlen(src);
    if (n >= cap) n = cap - 1;
    memcpy(dst, src, n);
    dst[n] = '\0';
}

/* The mangled first header and a leading Document.xml are what make the file a
 * TI document rather than a ZIP wearing the extension. */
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

static int load_items(const ti_zip *z, ti_zip_item *items, ti_buf *bufs) {
    size_t i;
    for (i = 0; i < z->count; i++) {
        const ti_zip_entry *e = &z->entries[i];
        int rc;
        if ((size_t)e->csize > TI_REPACK_MAX_PAYLOAD) {
            ti_error_set(TI_E_FORMAT, "entry \"%s\" declares %lu bytes, refusing", e->name,
                          (unsigned long)e->csize);
            return TI_E_FORMAT;
        }
        rc = ti_zip_raw(z, e, &bufs[i]);
        if (rc != TI_OK) return rc;
        copy_name(items[i].name, sizeof items[i].name, e->name);
        items[i].data = bufs[i].data;
        items[i].size = bufs[i].len;
        items[i].method = e->method;
        items[i].dos_time = e->dos_time;
        items[i].dos_date = e->dos_date;
        items[i].crc32 = e->crc32;
        items[i].usize = e->usize;
    }
    return TI_OK;
}

static void free_items(ti_zip_item *items, ti_buf *bufs, size_t n) {
    size_t i;
    if (bufs != NULL) {
        for (i = 0; i < n; i++) ti_buf_free(&bufs[i]);
    }
    ti_free(bufs);
    ti_free(items);
}

static int write_container(const char *path, const ti_zip_item *items, size_t n, uint16_t version,
                           const ti_buf *original) {
    ti_buf out;
    int rc;
    ti_buf_init(&out);
    rc = ti_zip_write(items, n, version, &out);
    if (rc == TI_OK) {
        /* repack promises a no-op rewrite; say so when the writer had to change
         * something (different trailer conventions, a re-ordered directory). */
        if (original != NULL && (out.len != original->len ||
                                 (out.len != 0 && memcmp(out.data, original->data, out.len) != 0))) {
            /* The promise is a byte-identical rewrite. If the writer cannot
               keep that promise - archive comments, per-entry extras, a foreign
               flag word - say so on stderr and fail, so a script notices
               instead of shipping a container that quietly changed. */
            fprintf(stderr, "ti: repack: output differs from input (%zu -> %zu bytes); "
                            "this container carries fields the writer cannot reproduce\n",
                    original->len, out.len);
            ti_error_set(TI_E_FORMAT, "repack cannot reproduce %s exactly", path);
            ti_buf_free(&out);
            return TI_E_FORMAT;
        }
        if (rc == TI_OK) rc = ti_check_write(path);
        if (rc == TI_OK && !ti_g.dry_run) {
            rc = ti_write_atomic(path, out.data, out.len);
        }
    }
    ti_buf_free(&out);
    return rc;
}

int ti_cmd_tns_repack(int argc, char **argv) {
    const char *in_path = NULL;
    const char *out_path = NULL;
    ti_buf file;
    ti_zip z;
    ti_zip_item *items = NULL;
    ti_buf *bufs = NULL;
    uint16_t version;
    ti_kind kind;
    bool opened = false;
    bool force = false;
    struct stat st;
    int rc = TI_OK;
    int i;

    for (i = 0; i < argc; i++) {
        const char *a = argv[i];
        if (!strcmp(a, "-o") || !strcmp(a, "--output")) {
            if (++i >= argc) {
                ti_error_set(TI_E_USAGE, "-o needs a file name");
                usage();
                return TI_E_USAGE;
            }
            out_path = argv[i];
        } else if (!strcmp(a, "-f") || !strcmp(a, "--force")) {
            force = true;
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
    if (in_path == NULL || out_path == NULL) {
        usage();
        return TI_E_USAGE;
    }
    /* A repack that lands on an existing file replaces it, in place included:
       ask before that happens. */
    if (!force && !ti_g.dry_run && strcmp(out_path, "-") != 0 && stat(out_path, &st) == 0) {
        if (!isatty(STDIN_FILENO)) {
            ti_error_set(TI_E_USAGE, "%s exists: pass -f to replace it", out_path);
            return TI_E_USAGE;
        }
        fprintf(stderr, "ti: replace %s [y/N] ", out_path);
        if (!read_yes()) {
            ti_error_set(TI_E_USAGE, "aborted");
            return TI_E_USAGE;
        }
    }

    ti_buf_init(&file);
    memset(&z, 0, sizeof z);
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

    items = ti_zalloc(sizeof *items * z.count);
    bufs = ti_zalloc(sizeof *bufs * z.count);
    if (items == NULL || bufs == NULL) {
        rc = TI_E_IO;
        goto done;
    }
    rc = load_items(&z, items, bufs);
    if (rc != TI_OK) goto done;

    /* Only --version may change the version field, and repack has no such
     * option: the input value survives as read, 0000 included. */
    version = z.version;
    rc = write_container(out_path, items, z.count, version, &file);
    if (rc != TI_OK) goto done;

    if (!ti_g.dry_run) ti_progress("repacked %zu entries into %s", z.count, out_path);

done:
    free_items(items, bufs, opened ? z.count : 0);
    if (opened) ti_zip_close(&z);
    ti_buf_free(&file);
    return rc;
}
