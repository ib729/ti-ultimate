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

#define TIU_DELETE_MAX_PAYLOAD ((size_t)512 * 1024 * 1024)

static void usage(void) {
    fprintf(stderr, "usage: ti tns delete FILE ENTRY...\n");
}

static void copy_name(char *dst, size_t cap, const char *src) {
    size_t n = strlen(src);
    if (n >= cap) n = cap - 1;
    memcpy(dst, src, n);
    dst[n] = '\0';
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

static int load_one(const tiu_zip *z, const tiu_zip_entry *e, tiu_zip_item *it, tiu_buf *b) {
    int rc;
    if ((size_t)e->csize > TIU_DELETE_MAX_PAYLOAD) {
        tiu_error_set(TIU_E_FORMAT, "entry \"%s\" declares %lu bytes, refusing", e->name,
                      (unsigned long)e->csize);
        return TIU_E_FORMAT;
    }
    rc = tiu_zip_raw(z, e, b);
    if (rc != TIU_OK) return rc;
    copy_name(it->name, sizeof it->name, e->name);
    it->data = b->data;
    it->size = b->len;
    it->method = e->method;
    it->dos_time = e->dos_time;
    it->dos_date = e->dos_date;
    it->crc32 = e->crc32;
    it->usize = e->usize;
    return TIU_OK;
}

int tiu_cmd_tns_delete(int argc, char **argv) {
    const char *in_path;
    tiu_buf file;
    tiu_zip z;
    tiu_zip_item *items = NULL;
    tiu_buf *bufs = NULL;
    uint8_t *drop = NULL;
    size_t ndrop = 0;
    size_t kept = 0;
    uint16_t version;
    tiu_kind kind;
    bool opened = false;
    int force = 0;
    int rc = TIU_OK;
    int i;

    if (argc < 2) {
        usage();
        return TIU_E_USAGE;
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
                tiu_error_set(TIU_E_USAGE, "unknown option %s", argv[i]);
                usage();
                return TIU_E_USAGE;
            }
            argv[n++] = argv[i];
        }
        argc = n;
    }
    if (argc < 2) {
        usage();
        return TIU_E_USAGE;
    }
    in_path = argv[0];

    /* The file is rewritten in place, so there is nothing sane to do with stdin
       as the source: refuse before reading or prompting. */
    if (!strcmp(in_path, "-")) {
        tiu_error_set(TIU_E_USAGE, "cannot delete from stdin: name the .tns file to rewrite");
        usage();
        return TIU_E_USAGE;
    }

    /* Deleting is destructive and rewrites the file in place, so it needs -f or
       a real confirmation. stdin redirected is not a confirmation, and a dry
       run destroys nothing, so it must not prompt either. */
    if (!force && !tiu_g.dry_run) {
        if (!isatty(STDIN_FILENO)) {
            tiu_error_set(TIU_E_USAGE, "refusing to delete from %s without -f "
                                       "(stdin is not a tty)", in_path);
            return TIU_E_USAGE;
        }
        fprintf(stderr, "remove from %s:", in_path);
        for (i = 1; i < argc; i++) fprintf(stderr, " %s", argv[i]);
        fprintf(stderr, " [y/N] ");
        {
            char answer[8];
            if (!fgets(answer, sizeof answer, stdin) || (answer[0] != 'y' && answer[0] != 'Y')) {
                tiu_error_set(TIU_E_USAGE, "aborted");
                return TIU_E_USAGE;
            }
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

    drop = tiu_zalloc(z.count);
    if (drop == NULL) {
        rc = TIU_E_IO;
        goto done;
    }
    /* Validate every name before touching anything: a typo must not produce a
     * half-emptied container. */
    for (i = 1; i < argc; i++) {
        long idx = tiu_zip_index(&z, argv[i]);
        if (idx < 0) {
            tiu_error_set(TIU_E_USAGE, "no entry named \"%s\"", argv[i]);
            rc = TIU_E_USAGE;
            goto done;
        }
        if (idx == 0) {
            tiu_error_set(TIU_E_USAGE, "refusing to delete Document.xml (entry 0)");
            rc = TIU_E_USAGE;
            goto done;
        }
        if (!drop[idx]) {
            drop[idx] = 1;
            ndrop++;
        }
    }
    kept = z.count - ndrop;
    if (kept == 0) {
        tiu_error_set(TIU_E_USAGE, "nothing would be left");
        rc = TIU_E_USAGE;
        goto done;
    }

    items = tiu_zalloc(sizeof *items * kept);
    bufs = tiu_zalloc(sizeof *bufs * kept);
    if (items == NULL || bufs == NULL) {
        rc = TIU_E_IO;
        goto done;
    }
    {
        size_t k = 0, e;
        for (e = 0; e < z.count; e++) {
            if (drop[e]) continue;
            rc = load_one(&z, &z.entries[e], &items[k], &bufs[k]);
            if (rc != TIU_OK) goto done;
            k++;
        }
    }
    version = z.version;
    {
        tiu_buf out;
        tiu_buf_init(&out);
        rc = tiu_zip_write(items, kept, version, &out);
        if (rc == TIU_OK) rc = tiu_check_write(in_path);
        if (rc == TIU_OK && !tiu_g.dry_run) {
            rc = tiu_write_atomic(in_path, out.data, out.len);
        }
        tiu_buf_free(&out);
    }
    if (rc == TIU_OK && !tiu_g.dry_run) {
        tiu_progress("deleted %zu entries, %zu left in %s", ndrop, kept, in_path);
    }

done:
    if (items != NULL && bufs != NULL) {
        size_t k;
        for (k = 0; k < kept; k++) tiu_buf_free(&bufs[k]);
    }
    tiu_free(bufs);
    tiu_free(items);
    tiu_free(drop);
    if (opened) tiu_zip_close(&z);
    tiu_buf_free(&file);
    return rc;
}
