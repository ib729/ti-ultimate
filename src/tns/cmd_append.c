/* ti tns append -- add files to a document container as new entries.
 *
 * Existing entries keep their order, payload bytes, DOS timestamps, CRC-32,
 * declared sizes and the container version. New entries get a current DOS
 * timestamp and are compressed the way the format expects: .xml documents
 * through method 13 (tokenise, deflate, encrypt, 40-byte TIEN header),
 * everything else raw-deflated with method 8.
 */
#include "cli.h"
#include "common/alloc.h"
#include "common/buf.h"
#include "common/err.h"
#include "common/path.h"
#include "common/str.h"
#include "common/zio.h"
#include "crypto/m13.h"
#include "tixc/tixc.h"
#include "tns/container.h"
#include "tns/zip.h"
#include "tns/zipw.h"
#include "tns/decode.h"
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#define TIU_APPEND_MAX_PAYLOAD ((size_t)512 * 1024 * 1024)
/* Counter seed stamped into a freshly encrypted document. Read back from a
 * real container (tns-tool-wasm/convert/plantilla.tns, method-13 header). */

static void usage(void) {
    fprintf(stderr, "usage: ti tns append FILE ENTRY... [-f]\n");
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

static bool ends_with_ci(const char *s, const char *suffix) {
    size_t n = strlen(s), m = strlen(suffix);
    return n >= m && tiu_stricmp(s + n - m, suffix) == 0;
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
    if ((size_t)e->csize > TIU_APPEND_MAX_PAYLOAD) {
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

/* A method-13 body is the TIXC token stream of the document XML, raw-deflated,
 * then encrypted behind a 40-byte TIEN header. Tokenise here -- the encoder is
 * a transform, not a tokeniser -- and let the decoder arbitrate: if our payload
 * decodes, the body really is a token stream and we are done. Only when it does
 * not do we assume the encoder applies the token layer itself and hand it the
 * plain XML. A body that cannot be decoded at all is not written. */
static int build_doc_payload(const tiu_buf *xml, const tiu_m13_header *h, tiu_buf *payload) {
    tiu_buf tixc, probe;
    int rc;

    tiu_buf_init(&tixc);
    tiu_buf_init(&probe);

    rc = tiu_tixc_encode(xml->data, xml->len, &tixc);
    if (rc == TIU_OK && tixc.len == 0) {
        tiu_error_set(TIU_E_FORMAT, "tixc: empty token stream");
        rc = TIU_E_FORMAT;
    }
    if (rc != TIU_OK) {
        /* Without a token stream there is no method-13 body, and the caller
         * wants to see why the tokeniser refused the document. */
        tiu_buf_free(&tixc);
        tiu_buf_free(&probe);
        return rc;
    }
    rc = tiu_m13_encode(tixc.data, tixc.len, h, payload);
    if (rc == TIU_OK && tiu_m13_decode(payload->data, payload->len, &probe) == TIU_OK) goto done;
    tiu_buf_free(payload);
    tiu_buf_init(payload);
    tiu_buf_reset(&probe);
    rc = tiu_m13_encode(xml->data, xml->len, h, payload);
    if (rc == TIU_OK && tiu_m13_decode(payload->data, payload->len, &probe) != TIU_OK) {
        tiu_error_set(TIU_E_FORMAT, "cannot build a method-13 body: the encoder output does not decode");
        rc = TIU_E_FORMAT;
    }

done:
    tiu_buf_free(&tixc);
    tiu_buf_free(&probe);
    return rc;
}

static void dos_stamp(const char *path, uint16_t *dos_time, uint16_t *dos_date) {
    struct stat st;
    struct tm tm;
    if (stat(path, &st) == 0 && localtime_r(&st.st_mtime, &tm) != NULL) {
        int year = tm.tm_year + 1900;
        if (year < 1980) year = 1980;
        if (year > 2107) year = 2107;
        *dos_date = (uint16_t)(((year - 1980) << 9) | ((tm.tm_mon + 1) << 5) | tm.tm_mday);
        *dos_time = (uint16_t)((tm.tm_hour << 11) | (tm.tm_min << 5) | (tm.tm_sec / 2));
        return;
    }
    tiu_zip_now(dos_time, dos_date);
}

static int build_entry(const char *path, const char *name, tiu_zip_item *it, tiu_buf *stored) {
    tiu_buf plain;
    int rc;

    tiu_buf_init(&plain);
    rc = tiu_buf_read_file(path, &plain);
    if (rc != TIU_OK) goto done;
    if (plain.len > 0xFFFFFFFFu) {
        tiu_error_set(TIU_E_FORMAT, "%s is too large for a ZIP entry", path);
        rc = TIU_E_FORMAT;
        goto done;
    }
    copy_name(it->name, sizeof it->name, name);
    it->crc32 = tiu_crc32(plain.data, plain.len);
    it->usize = (uint32_t)plain.len;
    dos_stamp(path, &it->dos_time, &it->dos_date);
    if (ends_with_ci(name, ".xml")) {
        tiu_m13_header h;
        it->method = 13;
        rc = tiu_m13_default_header(&h, tiu_tns_new_seed());
        if (rc == TIU_OK) rc = build_doc_payload(&plain, &h, stored);
    } else {
        it->method = 8;
        rc = tiu_deflate(plain.data, plain.len, 9, stored);
    }
    if (rc == TIU_OK) {
        it->data = stored->data;
        it->size = stored->len;
    }
done:
    tiu_buf_free(&plain);
    return rc;
}

int tiu_cmd_tns_append(int argc, char **argv) {
    const char *in_path;
    tiu_buf file;
    tiu_zip z;
    tiu_zip_item *items = NULL;
    tiu_buf *bufs = NULL;
    size_t total = 0;
    uint16_t version;
    tiu_kind kind;
    bool opened = false;
    bool force = false;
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
                force = true;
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

    /* The container is rewritten in place, so stdin cannot be the source. */
    if (!strcmp(in_path, "-")) {
        tiu_error_set(TIU_E_USAGE, "cannot append to stdin: name the .tns file to rewrite");
        usage();
        return TIU_E_USAGE;
    }
    /* Appending destroys the current bytes of the container: -f or an answer. */
    if (!force && !tiu_g.dry_run) {
        if (!isatty(STDIN_FILENO)) {
            tiu_error_set(TIU_E_USAGE, "refusing to rewrite %s without -f "
                                       "(stdin is not a tty)", in_path);
            return TIU_E_USAGE;
        }
        fprintf(stderr, "ti: rewrite %s in place, adding %d entries [y/N] ", in_path,
                argc - 1);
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

    total = z.count + (size_t)(argc - 1);
    if (total > 0xFFFFu) {
        tiu_error_set(TIU_E_USAGE, "%zu entries will not fit in one container", total);
        rc = TIU_E_USAGE;
        goto done;
    }
    items = tiu_zalloc(sizeof *items * total);
    bufs = tiu_zalloc(sizeof *bufs * total);
    if (items == NULL || bufs == NULL) {
        rc = TIU_E_IO;
        goto done;
    }
    {
        size_t e;
        for (e = 0; e < z.count; e++) {
            rc = load_one(&z, &z.entries[e], &items[e], &bufs[e]);
            if (rc != TIU_OK) goto done;
        }
    }
    for (i = 1; i < argc; i++) {
        const char *name = tiu_basename(argv[i]);
        size_t k, slot = z.count + (size_t)(i - 1);
        if (name[0] == '\0') {
            tiu_error_set(TIU_E_USAGE, "%s has no file name", argv[i]);
            rc = TIU_E_USAGE;
            goto done;
        }
        if (strlen(name) >= sizeof items[0].name) {
            tiu_error_set(TIU_E_USAGE, "entry name \"%s\" is too long", name);
            rc = TIU_E_USAGE;
            goto done;
        }
        for (k = 0; k < slot; k++) {
            if (strcmp(items[k].name, name) == 0) {
                tiu_error_set(TIU_E_USAGE, "entry \"%s\" already exists", name);
                rc = TIU_E_USAGE;
                goto done;
            }
        }
        rc = build_entry(argv[i], name, &items[slot], &bufs[slot]);
        if (rc != TIU_OK) goto done;
    }
    version = z.version;
    {
        tiu_buf out;
        tiu_buf_init(&out);
        rc = tiu_zip_write(items, total, version, &out);
        if (rc == TIU_OK) rc = tiu_check_write(in_path);
        if (rc == TIU_OK && !tiu_g.dry_run) {
            rc = tiu_write_atomic(in_path, out.data, out.len);
        }
        tiu_buf_free(&out);
    }
    if (rc == TIU_OK && !tiu_g.dry_run) {
        tiu_progress("appended %d entries to %s", argc - 1, in_path);
    }

done:
    if (bufs != NULL) {
        size_t e;
        for (e = 0; e < total; e++) tiu_buf_free(&bufs[e]);
    }
    tiu_free(bufs);
    tiu_free(items);
    if (opened) tiu_zip_close(&z);
    tiu_buf_free(&file);
    return rc;
}
