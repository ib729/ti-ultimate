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
#define TIU_REPACK_MAX_PAYLOAD ((size_t)512 * 1024 * 1024)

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

static int load_items(const tiu_zip *z, tiu_zip_item *items, tiu_buf *bufs) {
    size_t i;
    for (i = 0; i < z->count; i++) {
        const tiu_zip_entry *e = &z->entries[i];
        int rc;
        if ((size_t)e->csize > TIU_REPACK_MAX_PAYLOAD) {
            tiu_error_set(TIU_E_FORMAT, "entry \"%s\" declares %lu bytes, refusing", e->name,
                          (unsigned long)e->csize);
            return TIU_E_FORMAT;
        }
        rc = tiu_zip_raw(z, e, &bufs[i]);
        if (rc != TIU_OK) return rc;
        copy_name(items[i].name, sizeof items[i].name, e->name);
        items[i].data = bufs[i].data;
        items[i].size = bufs[i].len;
        items[i].method = e->method;
        items[i].dos_time = e->dos_time;
        items[i].dos_date = e->dos_date;
        items[i].crc32 = e->crc32;
        items[i].usize = e->usize;
    }
    return TIU_OK;
}

static void free_items(tiu_zip_item *items, tiu_buf *bufs, size_t n) {
    size_t i;
    if (bufs != NULL) {
        for (i = 0; i < n; i++) tiu_buf_free(&bufs[i]);
    }
    tiu_free(bufs);
    tiu_free(items);
}

static int write_container(const char *path, const tiu_zip_item *items, size_t n, uint16_t version,
                           const tiu_buf *original) {
    tiu_buf out;
    int rc;
    tiu_buf_init(&out);
    rc = tiu_zip_write(items, n, version, &out);
    if (rc == TIU_OK) {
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
            tiu_error_set(TIU_E_FORMAT, "repack cannot reproduce %s exactly", path);
            tiu_buf_free(&out);
            return TIU_E_FORMAT;
        }
        if (rc == TIU_OK) rc = tiu_check_write(path);
        if (rc == TIU_OK && !tiu_g.dry_run) {
            rc = tiu_write_atomic(path, out.data, out.len);
        }
    }
    tiu_buf_free(&out);
    return rc;
}

int tiu_cmd_tns_repack(int argc, char **argv) {
    const char *in_path = NULL;
    const char *out_path = NULL;
    tiu_buf file;
    tiu_zip z;
    tiu_zip_item *items = NULL;
    tiu_buf *bufs = NULL;
    uint16_t version;
    tiu_kind kind;
    bool opened = false;
    bool force = false;
    struct stat st;
    int rc = TIU_OK;
    int i;

    for (i = 0; i < argc; i++) {
        const char *a = argv[i];
        if (!strcmp(a, "-o") || !strcmp(a, "--output")) {
            if (++i >= argc) {
                tiu_error_set(TIU_E_USAGE, "-o needs a file name");
                usage();
                return TIU_E_USAGE;
            }
            out_path = argv[i];
        } else if (!strcmp(a, "-f") || !strcmp(a, "--force")) {
            force = true;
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
    if (in_path == NULL || out_path == NULL) {
        usage();
        return TIU_E_USAGE;
    }
    /* A repack that lands on an existing file replaces it, in place included:
       ask before that happens. */
    if (!force && !tiu_g.dry_run && strcmp(out_path, "-") != 0 && stat(out_path, &st) == 0) {
        if (!isatty(STDIN_FILENO)) {
            tiu_error_set(TIU_E_USAGE, "%s exists: pass -f to replace it", out_path);
            return TIU_E_USAGE;
        }
        fprintf(stderr, "ti: replace %s [y/N] ", out_path);
        if (!read_yes()) {
            tiu_error_set(TIU_E_USAGE, "aborted");
            return TIU_E_USAGE;
        }
    }

    tiu_buf_init(&file);
    memset(&z, 0, sizeof z);
    rc = tiu_buf_read_file(in_path, &file);
    if (rc != TIU_OK) goto done;
    /* A PRG\0 program .tns is not a ZIP: never hand it to the reader
       (AGENTS.md section 10). */
    kind = tiu_container_kind(file.data, file.len);
    if (kind != TIU_KIND_DOCUMENT) {
        tiu_error_set(TIU_E_FORMAT, "%s: %s, not a document container", in_path,
                      tiu_kind_name(kind));
        rc = TIU_E_FORMAT;
        goto done;
    }
    rc = tiu_zip_open(file.data, file.len, &z);
    if (rc != TIU_OK) goto done;
    opened = true;
    rc = check_document(&z);
    if (rc != TIU_OK) goto done;

    items = tiu_zalloc(sizeof *items * z.count);
    bufs = tiu_zalloc(sizeof *bufs * z.count);
    if (items == NULL || bufs == NULL) {
        rc = TIU_E_IO;
        goto done;
    }
    rc = load_items(&z, items, bufs);
    if (rc != TIU_OK) goto done;

    /* Only --version may change the version field, and repack has no such
     * option: the input value survives as read, 0000 included. */
    version = z.version;
    rc = write_container(out_path, items, z.count, version, &file);
    if (rc != TIU_OK) goto done;

    if (!tiu_g.dry_run) tiu_progress("repacked %zu entries into %s", z.count, out_path);

done:
    free_items(items, bufs, opened ? z.count : 0);
    if (opened) tiu_zip_close(&z);
    tiu_buf_free(&file);
    return rc;
}
