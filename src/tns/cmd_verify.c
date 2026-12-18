#include "cli.h"
#include "common/alloc.h"
#include "common/buf.h"
#include "common/endian.h"
#include "common/err.h"
#include "common/json.h"
#include "common/zio.h"
#include "crypto/m13.h"
#include "tns/decode.h"
#include "tns/container.h"
#include "tns/zip.h"
#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

/* Defined in cmd_info.c; the tns group owns no header in this task. */
int  ti_tns_cmd_json_head(ti_json *j, const char *file, ti_kind kind, const ti_zip *z);
void ti_tns_cmd_json_entries(ti_json *j, const ti_zip *z, long only);
int  ti_tns_cmd_json_flush(ti_json *j);

#define EOCD_LEN 22

typedef struct {
    char **msg;
    size_t n, cap;
} problems;

static int problems_add(problems *p, const char *fmt, ...) {
    char text[512];
    va_list ap;
    char *copy;

    if (p->n == p->cap) {
        size_t cap = p->cap ? p->cap * 2 : 8;
        char **grown = ti_realloc(p->msg, cap * sizeof *grown);
        if (!grown) {
            ti_error_set(TI_E_IO, "out of memory");
            return TI_E_IO;
        }
        p->msg = grown;
        p->cap = cap;
    }
    va_start(ap, fmt);
    vsnprintf(text, sizeof text, fmt, ap);
    va_end(ap);
    copy = ti_strdup(text);
    if (!copy) {
        ti_error_set(TI_E_IO, "out of memory");
        return TI_E_IO;
    }
    p->msg[p->n++] = copy;
    return TI_OK;
}

static void problems_free(problems *p) {
    size_t i;

    for (i = 0; i < p->n; i++) ti_free(p->msg[i]);
    ti_free(p->msg);
    p->msg = NULL;
    p->n = 0;
    p->cap = 0;
}

/* Last "TIPD" or "PK\5\6" record that fits in the file. Real directories are
   22 bytes; a trailing comment is tolerated the way a ZIP reader tolerates it.
   Returns the offset, or -1. */
static long find_eocd(const uint8_t *data, size_t size, uint16_t *total, uint32_t *cd_size,
                      uint32_t *cd_off) {
    size_t off;

    if (!data || size < EOCD_LEN) return -1;
    for (off = size - EOCD_LEN;; off--) {
        const uint8_t *p = data + off;
        if (!memcmp(p, "TIPD", 4) || (p[0] == 'P' && p[1] == 'K' && p[2] == 5 && p[3] == 6)) {
            *total = ti_rd16le(p + 10);
            *cd_size = ti_rd32le(p + 12);
            *cd_off = ti_rd32le(p + 16);
            return (long)off;
        }
        if (off == 0) break;
    }
    return -1;
}

/* Inflate cap when the header leaves uncompressed_size at zero. A deflate
   stream cannot expand more than 1032 times. */
static size_t plain_limit(const ti_zip_entry *e, size_t stored) {
    if (e->usize) return (size_t)e->usize;
    if (stored > ((size_t)-1 - 65536) / 1032) return (size_t)-1;
    return stored * 1032 + 65536;
}

static void check_entry(const ti_zip *z, const ti_zip_entry *e, size_t idx, size_t size,
                        problems *p) {
    ti_buf raw, plain;
    const uint8_t *bytes = NULL;
    const char *how = "stored bytes";
    size_t nbytes = 0;
    uint32_t got;
    int rc;

    ti_buf_init(&raw);
    ti_buf_init(&plain);
    if (e->data_off > (uint64_t)size) {
        problems_add(p, "entry %zu (%s): payload starts at %llu, past the %zu-byte file", idx,
                     e->name, (unsigned long long)e->data_off, size);
        return;
    }
    if ((uint64_t)e->csize > (uint64_t)size - e->data_off) {
        problems_add(p, "entry %zu (%s): %u stored bytes at %llu overrun the %zu-byte file", idx,
                     e->name, (unsigned)e->csize, (unsigned long long)e->data_off, size);
        return;
    }
    if (e->method == 0 && e->csize != e->usize) {
        problems_add(p, "entry %zu (%s): stored entry holds %u bytes but claims %u", idx, e->name,
                     (unsigned)e->csize, (unsigned)e->usize);
    }
    rc = ti_zip_raw(z, e, &raw);
    if (rc != TI_OK) {
        problems_add(p, "entry %zu (%s): %s", idx, e->name, ti_error_str());
        goto out;
    }
    rc = ti_tns_decode_entry(e, &raw, plain_limit(e, raw.len), &plain);
    if (rc != TI_OK) {
        problems_add(p, "entry %zu (%s): %s", idx, e->name, ti_error_str());
        goto out;
    }
    bytes = plain.data;
    nbytes = plain.len;
    how = "decoded bytes";
    /* crc32 and uncompressed_size describe the readable document, so they only
       match once the entry has been expanded all the way. Say so rather than
       silently passing an entry nobody decoded. */
    if (e->usize != 0 && nbytes != (size_t)e->usize) {
        problems_add(p, "entry %zu (%s): decodes to %zu bytes, the header says %lu", idx, e->name,
                     nbytes, (unsigned long)e->usize);
        goto out;
    }
    got = ti_crc32(bytes, nbytes);
    if (got != e->crc32) {
        problems_add(p, "entry %zu (%s): crc32 of the %s is %08x, the header says %08x", idx,
                     e->name, how, (unsigned)got, (unsigned)e->crc32);
    }
out:
    ti_buf_free(&plain);
    ti_buf_free(&raw);
}

static void usage(void) {
    fprintf(stderr, "usage: ti tns verify FILE [--json]\n");
}

int ti_cmd_tns_verify(int argc, char **argv) {
    const char *file = NULL;
    bool json = ti_g.json, opts = true;
    ti_buf raw;
    ti_zip z;
    ti_kind kind;
    bool zopen = false;
    problems pl = { NULL, 0, 0 };
    uint16_t total = 0;
    uint32_t cd_size = 0, cd_off = 0;
    long eocd;
    size_t k;
    int i, rc, npos = 0;

    for (i = 0; i < argc; i++) {
        const char *a = argv[i];
        if (opts && !strcmp(a, "--")) {
            opts = false;
            continue;
        }
        if (opts && a[0] == '-' && a[1] != '\0') {
            if (!strcmp(a, "--json")) {
                json = true;
                ti_g.json = true;
                continue;
            }
            usage();
            return TI_E_USAGE;
        }
        if (npos++) {
            usage();
            return TI_E_USAGE;
        }
        file = a;
    }
    if (!file) {
        usage();
        return TI_E_USAGE;
    }

    ti_buf_init(&raw);
    rc = ti_buf_read_file(file, &raw);
    if (rc != TI_OK) {
        ti_buf_free(&raw);
        return rc;
    }
    kind = ti_container_kind(raw.data, raw.len);
    if (kind == TI_KIND_DOCUMENT) {
        eocd = find_eocd(raw.data, raw.len, &total, &cd_size, &cd_off);
        if (eocd < 0) {
            problems_add(&pl, "no end of central directory record (TIPD)");
        } else {
            if ((uint64_t)cd_off + (uint64_t)cd_size > (uint64_t)raw.len) {
                problems_add(&pl, "central directory (%u bytes at %u) overruns the %zu-byte file",
                             (unsigned)cd_size, (unsigned)cd_off, raw.len);
            } else if ((uint64_t)cd_off + (uint64_t)cd_size > (uint64_t)eocd) {
                problems_add(&pl, "central directory runs into the end record at %ld", eocd);
            }
        }
        rc = ti_zip_open(raw.data, raw.len, &z);
        if (rc != TI_OK) {
            /* A missing end record is already reported above; anything else is
               the reader's own reason and belongs in the list too. */
            if (eocd >= 0) {
                problems_add(&pl, "%s", ti_error_str()[0] ? ti_error_str()
                                                           : "the ZIP directory is unreadable");
            }
        } else {
            zopen = true;
        }
        if (zopen) {
            if (eocd >= 0 && total != z.count) {
                problems_add(&pl, "end of central directory counts %u entries, found %zu",
                             (unsigned)total, z.count);
            }
            if (z.count == 0) {
                problems_add(&pl, "the container has no entries");
            } else if (strcmp(z.entries[0].name, "Document.xml") != 0) {
                problems_add(&pl, "entry 0 is %s, not Document.xml", z.entries[0].name);
            }
            for (k = 0; k < z.count; k++) check_entry(&z, &z.entries[k], k, raw.len, &pl);
        }
    }

    if (json) {
        ti_json j;
        ti_json_init(&j);
        ti_json_obj_open(&j);
        ti_tns_cmd_json_head(&j, file, kind, zopen ? &z : NULL);
        ti_tns_cmd_json_entries(&j, zopen ? &z : NULL, -1);
        ti_json_key(&j, "ok");
        ti_json_bool(&j, pl.n == 0);
        ti_json_key(&j, "problems");
        ti_json_arr_open(&j);
        for (k = 0; k < pl.n; k++) ti_json_str(&j, pl.msg[k]);
        ti_json_arr_close(&j);
        ti_json_obj_close(&j);
        rc = ti_tns_cmd_json_flush(&j);
        if (rc == TI_OK && pl.n) rc = TI_E_FORMAT;
    } else {
        for (k = 0; k < pl.n; k++) fprintf(stderr, "ti: %s\n", pl.msg[k]);
        if (kind != TI_KIND_DOCUMENT) {
            printf("%s: %s, not a document container; nothing to verify\n", file,
                   ti_kind_name(kind));
            rc = TI_OK;
        } else if (pl.n == 0) {
            printf("%s: ok, %zu entries checked\n", file, zopen ? z.count : (size_t)0);
            rc = TI_OK;
        } else {
            printf("%s: %zu problem%s found\n", file, pl.n, pl.n == 1 ? "" : "s");
            rc = TI_E_FORMAT;
        }
    }
    if (rc == TI_E_FORMAT) ti_error_clear();
    if (zopen) ti_zip_close(&z);
    problems_free(&pl);
    ti_buf_free(&raw);
    return rc;
}
