/* ti tns delete -- drop named entries from a document container.
 *
 * Everything that is not named is copied through untouched: order, methods,
 * DOS timestamps, CRC-32, declared sizes, payload bytes and the container
 * version. Document.xml is entry 0 by definition and cannot be removed.
 */
#include "cli.h"
#include "common/alloc.h"
#include "common/buf.h"
#include "common/err.h"
#include "common/path.h"
#include "tns/container.h"
#include "tns/zip.h"
#include <string.h>
#include <unistd.h>
#include "tns/zipw.h"
#include <stdio.h>
#include <string.h>

#define TI_DELETE_MAX_PAYLOAD ((size_t)512 * 1024 * 1024)

static void usage(void) {
    fprintf(stderr, "usage: ti tns delete FILE ENTRY...\n");
}

static void copy_name(char *dst, size_t cap, const char *src) {
    size_t n = strlen(src);
    if (n >= cap) n = cap - 1;
    memcpy(dst, src, n);
    dst[n] = '\0';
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

static int load_one(const ti_zip *z, const ti_zip_entry *e, ti_zip_item *it, ti_buf *b) {
    int rc;
    if ((size_t)e->csize > TI_DELETE_MAX_PAYLOAD) {
        ti_error_set(TI_E_FORMAT, "entry \"%s\" declares %lu bytes, refusing", e->name,
                      (unsigned long)e->csize);
        return TI_E_FORMAT;
    }
    rc = ti_zip_raw(z, e, b);
    if (rc != TI_OK) return rc;
    copy_name(it->name, sizeof it->name, e->name);
    it->data = b->data;
    it->size = b->len;
    it->method = e->method;
    it->dos_time = e->dos_time;
    it->dos_date = e->dos_date;
    it->crc32 = e->crc32;
    it->usize = e->usize;
    return TI_OK;
}

int ti_cmd_tns_delete(int argc, char **argv) {
    const char *in_path;
    ti_buf file;
    ti_zip z;
    ti_zip_item *items = NULL;
    ti_buf *bufs = NULL;
    uint8_t *drop = NULL;
    size_t ndrop = 0;
    size_t kept = 0;
    uint16_t version;
    ti_kind kind;
    bool opened = false;
    int force = 0;
    int rc = TI_OK;
    int i;

    if (argc < 2) {
        usage();
        return TI_E_USAGE;
    }
    /* -f may sit anywhere before a literal --, like every other verb. */
    {
        int n = 0;
        for (i = 0; i < argc; i++) {
            if (!strcmp(argv[i], "--")) {
                for (i++; i < argc; i++) argv[n++] = argv[i];
                break;
            }
            if (!strcmp(argv[i], "-f") || !strcmp(argv[i], "--force")) {
                force = 1;
                continue;
            }
            if (n == 0 && argv[i][0] == '-' && argv[i][1] != '\0') {
                ti_error_set(TI_E_USAGE, "unknown option %s", argv[i]);
                usage();
                return TI_E_USAGE;
            }
            argv[n++] = argv[i];
        }
        argc = n;
    }
    if (argc < 2) {
        usage();
        return TI_E_USAGE;
    }
    in_path = argv[0];

    /* The file is rewritten in place, so there is nothing sane to do with stdin
       as the source: refuse before reading or prompting. */
    if (!strcmp(in_path, "-")) {
        ti_error_set(TI_E_USAGE, "cannot delete from stdin: name the .tns file to rewrite");
        usage();
        return TI_E_USAGE;
    }

    /* Deleting is destructive and rewrites the file in place, so it needs -f or
       a real confirmation. stdin redirected is not a confirmation, and a dry
       run destroys nothing, so it must not prompt either. */
    if (!force && !ti_g.dry_run) {
        if (!isatty(STDIN_FILENO)) {
            ti_error_set(TI_E_USAGE, "refusing to delete from %s without -f "
                                       "(stdin is not a tty)", in_path);
            return TI_E_USAGE;
        }
        fprintf(stderr, "remove from %s:", in_path);
        for (i = 1; i < argc; i++) fprintf(stderr, " %s", argv[i]);
        fprintf(stderr, " [y/N] ");
        {
            char answer[8];
            if (!fgets(answer, sizeof answer, stdin) || (answer[0] != 'y' && answer[0] != 'Y')) {
                ti_error_set(TI_E_USAGE, "aborted");
                return TI_E_USAGE;
            }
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

    drop = ti_zalloc(z.count);
    if (drop == NULL) {
        rc = TI_E_IO;
        goto done;
    }
    /* Validate every name before touching anything: a typo must not produce a
     * half-emptied container. */
    for (i = 1; i < argc; i++) {
        long idx = ti_zip_index(&z, argv[i]);
        if (idx < 0) {
            ti_error_set(TI_E_USAGE, "no entry named \"%s\"", argv[i]);
            rc = TI_E_USAGE;
            goto done;
        }
        if (idx == 0) {
            ti_error_set(TI_E_USAGE, "refusing to delete Document.xml (entry 0)");
            rc = TI_E_USAGE;
            goto done;
        }
        if (!drop[idx]) {
            drop[idx] = 1;
            ndrop++;
        }
    }
    kept = z.count - ndrop;
    if (kept == 0) {
        ti_error_set(TI_E_USAGE, "nothing would be left");
        rc = TI_E_USAGE;
        goto done;
    }

    items = ti_zalloc(sizeof *items * kept);
    bufs = ti_zalloc(sizeof *bufs * kept);
    if (items == NULL || bufs == NULL) {
        rc = TI_E_IO;
        goto done;
    }
    {
        size_t k = 0, e;
        for (e = 0; e < z.count; e++) {
            if (drop[e]) continue;
            rc = load_one(&z, &z.entries[e], &items[k], &bufs[k]);
            if (rc != TI_OK) goto done;
            k++;
        }
    }
    version = z.version;
    {
        ti_buf out;
        ti_buf_init(&out);
        rc = ti_zip_write(items, kept, version, &out);
        if (rc == TI_OK) rc = ti_check_write(in_path);
        if (rc == TI_OK && !ti_g.dry_run) {
            rc = ti_write_atomic(in_path, out.data, out.len);
        }
        ti_buf_free(&out);
    }
    if (rc == TI_OK && !ti_g.dry_run) {
        ti_progress("deleted %zu entries, %zu left in %s", ndrop, kept, in_path);
    }

done:
    if (items != NULL && bufs != NULL) {
        size_t k;
        for (k = 0; k < kept; k++) ti_buf_free(&bufs[k]);
    }
    ti_free(bufs);
    ti_free(items);
    ti_free(drop);
    if (opened) ti_zip_close(&z);
    ti_buf_free(&file);
    return rc;
}
