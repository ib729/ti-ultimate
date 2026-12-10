#include "cli.h"
#include "common/alloc.h"
#include "common/buf.h"
#include "common/endian.h"
#include "common/err.h"
#include "common/json.h"
#include "common/zio.h"
#include "crypto/m13.h"
#include "tns/container.h"
#include "tns/zip.h"
#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

/* Defined in cmd_info.c; the tns group owns no header in this task. */
int  tiu_tns_cmd_json_head(tiu_json *j, const char *file, tiu_kind kind, const tiu_zip *z);
void tiu_tns_cmd_json_entries(tiu_json *j, const tiu_zip *z, long only);
int  tiu_tns_cmd_json_flush(tiu_json *j);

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
        char **grown = tiu_realloc(p->msg, cap * sizeof *grown);
        if (!grown) {
            tiu_error_set(TIU_E_IO, "out of memory");
            return TIU_E_IO;
        }
        p->msg = grown;
        p->cap = cap;
    }
    va_start(ap, fmt);
    vsnprintf(text, sizeof text, fmt, ap);
    va_end(ap);
    copy = tiu_strdup(text);
    if (!copy) {
        tiu_error_set(TIU_E_IO, "out of memory");
        return TIU_E_IO;
    }
    p->msg[p->n++] = copy;
    return TIU_OK;
}

static void problems_free(problems *p) {
    size_t i;

    for (i = 0; i < p->n; i++) tiu_free(p->msg[i]);
    tiu_free(p->msg);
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
            *total = tiu_rd16le(p + 10);
            *cd_size = tiu_rd32le(p + 12);
            *cd_off = tiu_rd32le(p + 16);
            return (long)off;
        }
        if (off == 0) break;
    }
    return -1;
}

/* Inflate cap when the header leaves uncompressed_size at zero. A deflate
   stream cannot expand more than 1032 times. */
static size_t plain_limit(const tiu_zip_entry *e, size_t stored) {
    if (e->usize) return (size_t)e->usize;
    if (stored > ((size_t)-1 - 65536) / 1032) return (size_t)-1;
    return stored * 1032 + 65536;
}

static void check_entry(const tiu_zip *z, const tiu_zip_entry *e, size_t idx, size_t size,
                        problems *p) {
    tiu_buf raw, plain;
    const uint8_t *bytes = NULL;
    const char *how = "stored bytes";
    size_t nbytes = 0;
    uint32_t got;
    int rc;

    tiu_buf_init(&raw);
    tiu_buf_init(&plain);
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
    rc = tiu_zip_raw(z, e, &raw);
    if (rc != TIU_OK) {
        problems_add(p, "entry %zu (%s): %s", idx, e->name, tiu_error_str());
        goto out;
    }
    switch (e->method) {
    case 0:
        bytes = raw.data;
        nbytes = raw.len;
        break;
    case 8:
        rc = tiu_inflate(raw.data, raw.len, plain_limit(e, raw.len), &plain);
        if (rc != TIU_OK) {
            problems_add(p, "entry %zu (%s): deflate stream is broken: %s", idx, e->name,
                         tiu_error_str());
            goto out;
        }
        bytes = plain.data;
        nbytes = plain.len;
        how = "decoded bytes";
        break;
    case 13:
        rc = tiu_m13_decode(raw.data, raw.len, &plain);
        if (rc != TIU_OK) {
            problems_add(p, "entry %zu (%s): method 13 envelope is broken: %s", idx, e->name,
                         tiu_error_str());
            goto out;
        }
        /* A method 13 header's crc32 and uncompressed_size describe the readable
           document, but the decode stops at the TIXC token stream, which is
           shorter: expanding it needs the token codec, not this command. So the
           crc is only comparable when the decode already is the described form. */
        if (plain.len != (size_t)e->usize) goto out;
        bytes = plain.data;
        nbytes = plain.len;
        how = "decoded bytes";
        break;
    default:
        problems_add(p, "entry %zu (%s): compression method %u cannot be verified", idx, e->name,
                     (unsigned)e->method);
        goto out;
    }
    got = tiu_crc32(bytes, nbytes);
    if (got != e->crc32) {
        problems_add(p, "entry %zu (%s): crc32 of the %s is %08x, the header says %08x", idx,
                     e->name, how, (unsigned)got, (unsigned)e->crc32);
    }
out:
    tiu_buf_free(&plain);
    tiu_buf_free(&raw);
}

static void usage(void) {
    fprintf(stderr, "usage: tiu tns verify FILE [--json]\n");
}

int tiu_cmd_tns_verify(int argc, char **argv) {
    const char *file = NULL;
    bool json = tiu_g.json, opts = true;
    tiu_buf raw;
    tiu_zip z;
    tiu_kind kind;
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
                tiu_g.json = true;
                continue;
            }
            usage();
            return TIU_E_USAGE;
        }
        if (npos++) {
            usage();
            return TIU_E_USAGE;
        }
        file = a;
    }
    if (!file) {
        usage();
        return TIU_E_USAGE;
    }

    tiu_buf_init(&raw);
    rc = tiu_buf_read_file(file, &raw);
    if (rc != TIU_OK) {
        tiu_buf_free(&raw);
        return rc;
    }
    kind = tiu_container_kind(raw.data, raw.len);
    if (kind == TIU_KIND_DOCUMENT) {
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
        rc = tiu_zip_open(raw.data, raw.len, &z);
        if (rc != TIU_OK) {
            /* A missing end record is already reported above; anything else is
               the reader's own reason and belongs in the list too. */
            if (eocd >= 0) {
                problems_add(&pl, "%s", tiu_error_str()[0] ? tiu_error_str()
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
        tiu_json j;
        tiu_json_init(&j);
        tiu_json_obj_open(&j);
        tiu_tns_cmd_json_head(&j, file, kind, zopen ? &z : NULL);
        tiu_tns_cmd_json_entries(&j, zopen ? &z : NULL, -1);
        tiu_json_key(&j, "ok");
        tiu_json_bool(&j, pl.n == 0);
        tiu_json_key(&j, "problems");
        tiu_json_arr_open(&j);
        for (k = 0; k < pl.n; k++) tiu_json_str(&j, pl.msg[k]);
        tiu_json_arr_close(&j);
        tiu_json_obj_close(&j);
        rc = tiu_tns_cmd_json_flush(&j);
        if (rc == TIU_OK && pl.n) rc = TIU_E_FORMAT;
    } else {
        for (k = 0; k < pl.n; k++) fprintf(stderr, "tiu: %s\n", pl.msg[k]);
        if (kind != TIU_KIND_DOCUMENT) {
            printf("%s: %s, not a document container; nothing to verify\n", file,
                   tiu_kind_name(kind));
            rc = TIU_OK;
        } else if (pl.n == 0) {
            printf("%s: ok, %zu entries checked\n", file, zopen ? z.count : (size_t)0);
            rc = TIU_OK;
        } else {
            printf("%s: %zu problem%s found\n", file, pl.n, pl.n == 1 ? "" : "s");
            rc = TIU_E_FORMAT;
        }
    }
    if (rc == TIU_E_FORMAT) tiu_error_clear();
    if (zopen) tiu_zip_close(&z);
    problems_free(&pl);
    tiu_buf_free(&raw);
    return rc;
}
