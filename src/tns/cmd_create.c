/* tiu tns create -- rebuild a document container from a directory.
 *
 * With a DIR/.tns/manifest.json (written by "tiu tns extract") the manifest
 * decides entry order, names, methods, DOS timestamps, CRC-32, declared sizes
 * and the container version. Without one, every regular file in DIR becomes an
 * entry: Document.xml first, then the rest in sorted order, .xml through method
 * 13 (tokenise, deflate, encrypt) and everything else raw-deflated with method
 * 8.
 *
 * Entry 0 is always Document.xml: a container without it is not something a
 * TI-Nspire opens, so this command refuses to write one.
 */
#include "cli.h"
#include "common/alloc.h"
#include "common/buf.h"
#include "common/err.h"
#include "common/json.h"
#include "common/path.h"
#include "common/str.h"
#include "common/zio.h"
#include "crypto/m13.h"
#include "tixc/tixc.h"
#include "tns/zipw.h"
#include "tns/decode.h"
#include <dirent.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>

#define TIU_CREATE_MAX_NAME 256
#define TIU_PATHMAX 4096
#define TIU_TNS_VERSION_DEFAULT 0x0900u
/* Counter seed stamped into a freshly encrypted document. Read back from a
 * real container (tns-tool-wasm/convert/plantilla.tns, method-13 header). */

typedef struct {
    char name[TIU_CREATE_MAX_NAME];
    char file[TIU_CREATE_MAX_NAME];
    uint16_t method;
    uint16_t dos_time;
    uint16_t dos_date;
    uint32_t crc32;
    uint32_t usize;
    bool stored;
    bool have_crc;
    bool have_usize;
    bool have_m13;
    tiu_m13_header m13;
} src_entry;

static void usage(void) {
    fprintf(stderr, "usage: tiu tns create DIR -o OUT [--version HEX]\n");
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

static int join_checked(char *dst, size_t cap, const char *a, const char *b) {
    int rc = tiu_path_join(dst, cap, a, b);
    if (rc != TIU_OK) return rc;
    if (strlen(dst) >= cap - 1) {
        tiu_error_set(TIU_E_IO, "path too long: %s/%s", a, b);
        return TIU_E_IO;
    }
    return TIU_OK;
}

static int hex_value(unsigned char ch, int *out) {
    if (ch >= '0' && ch <= '9') {
        *out = ch - '0';
        return 1;
    }
    if (ch >= 'a' && ch <= 'f') {
        *out = ch - 'a' + 10;
        return 1;
    }
    if (ch >= 'A' && ch <= 'F') {
        *out = ch - 'A' + 10;
        return 1;
    }
    return 0;
}

/* Up to four hex digits, with or without a 0x prefix. */
static int parse_version(const char *s, uint16_t *out) {
    unsigned long v = 0;
    size_t i = 0;
    int digits = 0;
    int d;

    if (s == NULL) return TIU_E_USAGE;
    if (s[0] == '0' && (s[1] == 'x' || s[1] == 'X')) i = 2;
    for (; s[i] != '\0'; i++) {
        if (!hex_value((unsigned char)s[i], &d)) break;
        if (++digits > 4) break;
        v = v * 16u + (unsigned long)d;
    }
    if (digits == 0 || s[i] != '\0' || v > 0xFFFFu) {
        tiu_error_set(TIU_E_USAGE, "bad version \"%s\": want 1-4 hex digits", s);
        return TIU_E_USAGE;
    }
    *out = (uint16_t)v;
    return TIU_OK;
}

static int parse_hex32(const char *s, uint32_t *out) {
    uint64_t v = 0;
    size_t i = 0;
    int digits = 0;
    int d;

    if (s[0] == '0' && (s[1] == 'x' || s[1] == 'X')) i = 2;
    for (; s[i] != '\0'; i++) {
        if (!hex_value((unsigned char)s[i], &d)) return TIU_E_FORMAT;
        if (++digits > 8) return TIU_E_FORMAT;
        v = v * 16u + (uint64_t)d;
    }
    if (digits == 0) return TIU_E_FORMAT;
    *out = (uint32_t)v;
    return TIU_OK;
}

static int parse_hex_bytes(const char *s, uint8_t *out, size_t n) {
    size_t i;
    if (strlen(s) != n * 2) return TIU_E_FORMAT;
    for (i = 0; i < n; i++) {
        int hi, lo;
        if (!hex_value((unsigned char)s[i * 2], &hi) || !hex_value((unsigned char)s[i * 2 + 1], &lo)) {
            return TIU_E_FORMAT;
        }
        out[i] = (uint8_t)((hi << 4) | lo);
    }
    return TIU_OK;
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

/* ---------------------------------------------------------------- manifest */

typedef struct {
    const char *s;
    size_t len;
    size_t i;
    int depth;
} jcur;

static int j_fail(const char *what) {
    tiu_error_set(TIU_E_FORMAT, "manifest: %s", what);
    return TIU_E_FORMAT;
}

static void j_ws(jcur *c) {
    while (c->i < c->len) {
        char ch = c->s[c->i];
        if (ch == ' ' || ch == '\t' || ch == '\r' || ch == '\n') c->i++;
        else break;
    }
}

static int j_peek(jcur *c, char *out) {
    j_ws(c);
    if (c->i >= c->len) return j_fail("unexpected end of file");
    *out = c->s[c->i];
    return TIU_OK;
}

static int j_eat(jcur *c, char want) {
    char got;
    int rc = j_peek(c, &got);
    if (rc != TIU_OK) return rc;
    if (got != want) return j_fail("unexpected character");
    c->i++;
    return TIU_OK;
}

/* out == NULL discards the string, which is how unknown keys are skipped. */
static int j_string(jcur *c, char *out, size_t cap) {
    size_t o = 0;
    int rc = j_eat(c, '"');
    if (rc != TIU_OK) return rc;
    while (c->i < c->len) {
        unsigned char ch = (unsigned char)c->s[c->i++];
        if (ch == '"') {
            if (out != NULL) {
                if (o >= cap) return j_fail("string too long");
                out[o] = '\0';
            }
            return TIU_OK;
        }
        if (ch < 0x20) return j_fail("control byte in string");
        if (ch == '\\') {
            int hv;
            unsigned cp;
            int k;
            if (c->i >= c->len) return j_fail("truncated escape");
            ch = (unsigned char)c->s[c->i++];
            switch (ch) {
            case '"':
            case '\\':
            case '/':
                break;
            case 'b': ch = '\b'; break;
            case 'f': ch = '\f'; break;
            case 'n': ch = '\n'; break;
            case 'r': ch = '\r'; break;
            case 't': ch = '\t'; break;
            case 'u':
                cp = 0;
                for (k = 0; k < 4; k++) {
                    if (c->i >= c->len) return j_fail("truncated \\u escape");
                    if (!hex_value((unsigned char)c->s[c->i++], &hv)) return j_fail("bad \\u escape");
                    cp = (cp << 4) | (unsigned)hv;
                }
                if (cp == 0) return j_fail("NUL in string");
                if (cp < 0x80) {
                    ch = (unsigned char)cp;
                } else if (cp < 0x800) {
                    if (out != NULL) {
                        if (o + 2 >= cap) return j_fail("string too long");
                        out[o++] = (char)(0xC0 | (cp >> 6));
                        out[o++] = (char)(0x80 | (cp & 0x3F));
                    }
                    continue;
                } else {
                    if (out != NULL) {
                        if (o + 3 >= cap) return j_fail("string too long");
                        out[o++] = (char)(0xE0 | (cp >> 12));
                        out[o++] = (char)(0x80 | ((cp >> 6) & 0x3F));
                        out[o++] = (char)(0x80 | (cp & 0x3F));
                    }
                    continue;
                }
                break;
            default:
                return j_fail("bad escape");
            }
        }
        if (out != NULL) {
            if (o + 1 >= cap) return j_fail("string too long");
            out[o++] = (char)ch;
        }
    }
    return j_fail("unterminated string");
}

static int j_number(jcur *c, uint64_t *out) {
    uint64_t v = 0;
    int digits = 0;
    bool neg = false;

    j_ws(c);
    if (c->i < c->len && c->s[c->i] == '-') {
        neg = true;
        c->i++;
    }
    while (c->i < c->len) {
        char ch = c->s[c->i];
        if (ch < '0' || ch > '9') break;
        if (v > (UINT64_MAX - 9) / 10) return j_fail("number too large");
        v = v * 10 + (uint64_t)(ch - '0');
        c->i++;
        digits++;
    }
    while (c->i < c->len) {
        char ch = c->s[c->i];
        if (ch == '.' || ch == 'e' || ch == 'E' || ch == '+' || ch == '-' ||
            (ch >= '0' && ch <= '9')) {
            c->i++;
        } else {
            break;
        }
    }
    if (digits == 0) return j_fail("expected a number");
    if (out != NULL) {
        if (neg) return j_fail("negative number");
        *out = v;
    }
    return TIU_OK;
}

static int j_literal(jcur *c, const char *lit) {
    size_t n = strlen(lit);
    j_ws(c);
    if (c->len - c->i < n || memcmp(c->s + c->i, lit, n) != 0) return j_fail("unexpected literal");
    c->i += n;
    return TIU_OK;
}

static int j_bool(jcur *c, bool *out) {
    char ch;
    int rc = j_peek(c, &ch);
    if (rc != TIU_OK) return rc;
    if (ch == 't') {
        if (out != NULL) *out = true;
        return j_literal(c, "true");
    }
    if (ch == 'f') {
        if (out != NULL) *out = false;
        return j_literal(c, "false");
    }
    return j_fail("expected true or false");
}

static int j_skip(jcur *c) {
    char ch;
    int rc = j_peek(c, &ch);
    if (rc != TIU_OK) return rc;
    if (ch == '"') return j_string(c, NULL, 0);
    if (ch == '{' || ch == '[') {
        char close = (ch == '{') ? '}' : ']';
        if (++c->depth > TIU_JSON_DEPTH) return j_fail("nested too deeply");
        c->i++;
        rc = j_peek(c, &ch);
        if (rc != TIU_OK) return rc;
        if (ch == close) {
            c->i++;
            c->depth--;
            return TIU_OK;
        }
        for (;;) {
            if (close == '}') {
                rc = j_string(c, NULL, 0);
                if (rc != TIU_OK) return rc;
                rc = j_eat(c, ':');
                if (rc != TIU_OK) return rc;
            }
            rc = j_skip(c);
            if (rc != TIU_OK) return rc;
            rc = j_peek(c, &ch);
            if (rc != TIU_OK) return rc;
            if (ch == ',') {
                c->i++;
                continue;
            }
            if (ch != close) return j_fail("expected , or a closing bracket");
            c->i++;
            c->depth--;
            return TIU_OK;
        }
    }
    if (ch == 't' || ch == 'f') return j_bool(c, NULL);
    if (ch == 'n') return j_literal(c, "null");
    return j_number(c, NULL);
}

static int j_u16(jcur *c, uint16_t *out) {
    uint64_t v;
    int rc = j_number(c, &v);
    if (rc != TIU_OK) return rc;
    if (v > 0xFFFFu) return j_fail("value out of range");
    *out = (uint16_t)v;
    return TIU_OK;
}

static int j_u32(jcur *c, uint32_t *out) {
    uint64_t v;
    int rc = j_number(c, &v);
    if (rc != TIU_OK) return rc;
    if (v > 0xFFFFFFFFu) return j_fail("value out of range");
    *out = (uint32_t)v;
    return TIU_OK;
}

/* ------------------------------------------------------------------- files */

/* A manifest "file" must name something inside DIR. */
static bool safe_rel(const char *p) {
    const char *s = p;
    if (p == NULL || p[0] == '\0' || p[0] == '/' || p[0] == '\\') return false;
    while (*s != '\0') {
        const char *slash = strchr(s, '/');
        size_t len = slash ? (size_t)(slash - s) : strlen(s);
        if (len == 2 && s[0] == '.' && s[1] == '.') return false;
        if (memchr(s, '\\', len) != NULL) return false;
        if (slash == NULL) break;
        s = slash + 1;
    }
    return true;
}


static void ensure_m13(src_entry *e) {
    if (e->have_m13) return;
    memset(&e->m13, 0, sizeof e->m13);
    (void)tiu_m13_default_header(&e->m13, tiu_tns_new_seed());
    e->have_m13 = true;
}

static bool grow_entries(src_entry **list, size_t *cap, size_t need) {
    src_entry *p;
    size_t ncap = *cap ? *cap : 8;
    if (need <= *cap) return true;
    while (ncap < need) ncap *= 2;
    p = tiu_realloc(*list, ncap * sizeof *p);
    if (p == NULL) return false;
    *list = p;
    *cap = ncap;
    return true;
}

static int manifest_entry(jcur *c, src_entry **list, size_t *n, size_t *cap) {
    src_entry e;
    char key[64];
    char ch;
    int rc;

    memset(&e, 0, sizeof e);
    rc = j_eat(c, '{');
    if (rc != TIU_OK) return rc;
    for (;;) {
        rc = j_peek(c, &ch);
        if (rc != TIU_OK) return rc;
        if (ch == '}') {
            c->i++;
            break;
        }
        rc = j_string(c, key, sizeof key);
        if (rc != TIU_OK) return rc;
        rc = j_eat(c, ':');
        if (rc != TIU_OK) return rc;
        if (!strcmp(key, "name")) {
            rc = j_string(c, e.name, sizeof e.name);
        } else if (!strcmp(key, "file")) {
            rc = j_string(c, e.file, sizeof e.file);
        } else if (!strcmp(key, "method")) {
            rc = j_u16(c, &e.method);
        } else if (!strcmp(key, "dos_time")) {
            rc = j_u16(c, &e.dos_time);
        } else if (!strcmp(key, "dos_date")) {
            rc = j_u16(c, &e.dos_date);
        } else if (!strcmp(key, "crc32")) {
            rc = j_u32(c, &e.crc32);
            if (rc == TIU_OK) e.have_crc = true;
        } else if (!strcmp(key, "usize")) {
            rc = j_u32(c, &e.usize);
            if (rc == TIU_OK) e.have_usize = true;
        } else if (!strcmp(key, "stored")) {
            rc = j_bool(c, &e.stored);
        } else if (!strcmp(key, "m13_block")) {
            ensure_m13(&e);
            rc = j_u32(c, &e.m13.block_size);
        } else if (!strcmp(key, "m13_seed") || !strcmp(key, "m13_key")) {
            char v[64];
            bool seed = !strcmp(key, "m13_seed");
            ensure_m13(&e);
            rc = j_string(c, v, sizeof v);
            if (rc == TIU_OK) {
                if (seed) {
                    if (parse_hex32(v, &e.m13.seed) != TIU_OK) rc = j_fail("bad m13_seed");
                } else if (parse_hex_bytes(v, e.m13.keymat, sizeof e.m13.keymat) != TIU_OK) {
                    rc = j_fail("bad m13_key");
                }
            }
        } else {
            rc = j_skip(c);
        }
        if (rc != TIU_OK) return rc;
        rc = j_peek(c, &ch);
        if (rc != TIU_OK) return rc;
        if (ch == ',') {
            c->i++;
            continue;
        }
        if (ch == '}') {
            c->i++;
            break;
        }
        return j_fail("expected , or }");
    }
    if (e.name[0] == '\0') return j_fail("entry without a name");
    if (e.file[0] == '\0') copy_name(e.file, sizeof e.file, e.name);
    if (!safe_rel(e.file)) {
        tiu_error_set(TIU_E_FORMAT, "manifest: entry \"%s\" points outside the directory", e.name);
        return TIU_E_FORMAT;
    }
    if (e.name[0] == '.' && (e.name[1] == '\0' || (e.name[1] == '.' && e.name[2] == '\0'))) {
        return j_fail("entry named \".\" or \"..\"");
    }
    if (!grow_entries(list, cap, *n + 1)) {
        tiu_error_set(TIU_E_IO, "out of memory reading the manifest");
        return TIU_E_IO;
    }
    (*list)[*n] = e;
    (*n)++;
    return TIU_OK;
}

static int manifest_read(const char *path, src_entry **out_list, size_t *out_n, uint16_t *version,
                         bool *have_version) {
    tiu_buf text;
    src_entry *list = NULL;
    size_t n = 0, cap = 0;
    jcur c;
    char key[64];
    char ch;
    bool have_entries = false;
    int rc;

    tiu_buf_init(&text);
    rc = tiu_buf_read_file(path, &text);
    if (rc != TIU_OK) goto done;
    c.s = (const char *)text.data;
    c.len = text.len;
    c.i = 0;
    c.depth = 0;
    if (c.len >= 3 && (unsigned char)c.s[0] == 0xEF && (unsigned char)c.s[1] == 0xBB &&
        (unsigned char)c.s[2] == 0xBF) {
        c.i = 3;
    }
    rc = j_eat(&c, '{');
    if (rc != TIU_OK) goto done;
    for (;;) {
        rc = j_peek(&c, &ch);
        if (rc != TIU_OK) goto done;
        if (ch == '}') {
            c.i++;
            break;
        }
        rc = j_string(&c, key, sizeof key);
        if (rc != TIU_OK) goto done;
        rc = j_eat(&c, ':');
        if (rc != TIU_OK) goto done;
        if (!strcmp(key, "entries")) {
            rc = j_eat(&c, '[');
            if (rc != TIU_OK) goto done;
            have_entries = true;
            for (;;) {
                rc = j_peek(&c, &ch);
                if (rc != TIU_OK) goto done;
                if (ch == ']') {
                    c.i++;
                    break;
                }
                rc = manifest_entry(&c, &list, &n, &cap);
                if (rc != TIU_OK) goto done;
                rc = j_peek(&c, &ch);
                if (rc != TIU_OK) goto done;
                if (ch == ',') {
                    c.i++;
                    continue;
                }
                if (ch != ']') {
                    rc = j_fail("expected , or ]");
                    goto done;
                }
                c.i++;
                break;
            }
        } else if (!strcmp(key, "container_version")) {
            char v[16];
            uint16_t parsed = 0;
            rc = j_string(&c, v, sizeof v);
            if (rc != TIU_OK) goto done;
            if (parse_version(v, &parsed) != TIU_OK) {
                rc = j_fail("bad container_version");
                goto done;
            }
            *version = parsed;
            *have_version = true;
        } else {
            rc = j_skip(&c);
            if (rc != TIU_OK) goto done;
        }
        rc = j_peek(&c, &ch);
        if (rc != TIU_OK) goto done;
        if (ch == ',') {
            c.i++;
            continue;
        }
        if (ch == '}') {
            c.i++;
            break;
        }
        rc = j_fail("expected , or }");
        goto done;
    }
    if (!have_entries) {
        rc = j_fail("no \"entries\" array");
        goto done;
    }
    if (n == 0) {
        rc = j_fail("\"entries\" is empty");
        goto done;
    }
    *out_list = list;
    *out_n = n;
    list = NULL;
    rc = TIU_OK;

done:
    tiu_free(list);
    tiu_buf_free(&text);
    return rc;
}

/* ------------------------------------------------------------------ create */

static int name_cmp(const void *a, const void *b) {
    return strcmp(*(const char *const *)a, *(const char *const *)b);
}

static int fill_entry(src_entry *e, const char *dir, const char *name) {
    char path[TIU_PATHMAX];
    copy_name(e->name, sizeof e->name, name);
    copy_name(e->file, sizeof e->file, name);
    e->method = ends_with_ci(name, ".xml") ? 13 : 8;
    if (join_checked(path, sizeof path, dir, name) != TIU_OK) return TIU_E_IO;
    dos_stamp(path, &e->dos_time, &e->dos_date);
    return TIU_OK;
}

/* No manifest: Document.xml first, then the remaining regular files sorted by
 * name. Hidden files (and DIR/.tns itself) are ignored. */
static int scan_dir(const char *dir, const char *out_path, src_entry **out_list, size_t *out_n) {
    DIR *d;
    struct dirent *de;
    char **names = NULL;
    size_t n = 0, cap = 0;
    src_entry *list = NULL;
    size_t i, pos = (size_t)-1;
    int rc = TIU_OK;

    d = opendir(dir);
    if (d == NULL) {
        tiu_error_set(TIU_E_IO, "cannot open directory %s", dir);
        return TIU_E_IO;
    }
    while ((de = readdir(d)) != NULL) {
        char path[TIU_PATHMAX];
        struct stat st;
        char **grown;
        if (de->d_name[0] == '.') continue;
        if (strlen(de->d_name) >= TIU_CREATE_MAX_NAME) {
            tiu_error_set(TIU_E_FORMAT, "file name \"%s\" is too long", de->d_name);
            rc = TIU_E_FORMAT;
            goto done;
        }
        if (join_checked(path, sizeof path, dir, de->d_name) != TIU_OK) {
            rc = TIU_E_IO;
            goto done;
        }
        if (stat(path, &st) != 0 || !S_ISREG(st.st_mode)) continue;
        /* Skip a previous run's output. Compare basenames as well as full
           paths, because "create . -o doc.tns" spells the same file two ways
           and packing it makes the container grow on every run. */
        if (out_path != NULL
            && (!strcmp(path, out_path)
                || !strcmp(tiu_basename(path), tiu_basename(out_path)))) continue;
        if (n == cap) {
            size_t ncap = cap ? cap * 2 : 16;
            grown = tiu_realloc(names, ncap * sizeof *grown);
            if (grown == NULL) {
                rc = TIU_E_IO;
                goto done;
            }
            names = grown;
            cap = ncap;
        }
        names[n] = tiu_strdup(de->d_name);
        if (names[n] == NULL) {
            rc = TIU_E_IO;
            goto done;
        }
        n++;
    }
    if (n == 0) {
        tiu_error_set(TIU_E_FORMAT, "%s holds no files", dir);
        rc = TIU_E_FORMAT;
        goto done;
    }
    qsort(names, n, sizeof *names, name_cmp);
    for (i = 0; i < n; i++) {
        if (strcmp(names[i], "Document.xml") == 0) {
            pos = i;
            break;
        }
    }
    if (pos == (size_t)-1) {
        tiu_error_set(TIU_E_FORMAT, "%s has no Document.xml", dir);
        rc = TIU_E_FORMAT;
        goto done;
    }
    list = tiu_zalloc(n * sizeof *list);
    if (list == NULL) {
        rc = TIU_E_IO;
        goto done;
    }
    rc = fill_entry(&list[0], dir, names[pos]);
    if (rc != TIU_OK) goto done;
    {
        size_t k = 1;
        for (i = 0; i < n; i++) {
            if (i == pos) continue;
            rc = fill_entry(&list[k], dir, names[i]);
            if (rc != TIU_OK) goto done;
            k++;
        }
    }

done:
    if (d != NULL) closedir(d);
    for (i = 0; i < n; i++) tiu_free(names[i]);
    tiu_free(names);
    if (rc != TIU_OK) {
        tiu_free(list);
        return rc;
    }
    *out_list = list;
    *out_n = n;
    return TIU_OK;
}

static int build_container(const char *dir, const src_entry *src, size_t n, uint16_t version,
                           const char *out_path) {
    tiu_zip_item *items;
    tiu_buf *bufs;
    size_t i;
    int rc = TIU_OK;

    items = tiu_zalloc(sizeof *items * n);
    bufs = tiu_zalloc(sizeof *bufs * n);
    if (items == NULL || bufs == NULL) {
        tiu_free(items);
        tiu_free(bufs);
        return TIU_E_IO;
    }
    for (i = 0; i < n; i++) {
        char path[TIU_PATHMAX];
        tiu_buf plain;

        tiu_buf_init(&plain);
        if (!src[i].stored && src[i].method != 0 && src[i].method != 8 && src[i].method != 13) {
            tiu_error_set(TIU_E_FORMAT,
                          "entry \"%s\": method %u cannot be rebuilt from plain bytes; extract with --raw",
                          src[i].name, (unsigned)src[i].method);
            rc = TIU_E_FORMAT;
            goto next;
        }
        rc = join_checked(path, sizeof path, dir, src[i].file);
        if (rc != TIU_OK) goto next;
        rc = tiu_buf_read_file(path, &plain);
        if (rc != TIU_OK) goto next;
        if (plain.len > 0xFFFFFFFFu) {
            tiu_error_set(TIU_E_FORMAT, "%s is too large for a ZIP entry", path);
            rc = TIU_E_FORMAT;
            goto next;
        }
        copy_name(items[i].name, sizeof items[i].name, src[i].name);
        items[i].method = src[i].method;
        items[i].dos_time = src[i].dos_time;
        items[i].dos_date = src[i].dos_date;
        if (src[i].stored) {
            /* --raw extraction: the file already is the payload, and the
             * recorded CRC and size describe the original plaintext. */
            rc = tiu_buf_append(&bufs[i], plain.data, plain.len);
            items[i].crc32 = src[i].have_crc ? src[i].crc32 : tiu_crc32(plain.data, plain.len);
            items[i].usize = src[i].have_usize ? src[i].usize : (uint32_t)plain.len;
        } else if (src[i].method == 13) {
            tiu_m13_header h;
            if (src[i].have_m13) {
                h = src[i].m13;
            } else {
                rc = tiu_m13_default_header(&h, tiu_tns_new_seed());
            }
            if (rc == TIU_OK) rc = build_doc_payload(&plain, &h, &bufs[i]);
            items[i].crc32 = tiu_crc32(plain.data, plain.len);
            items[i].usize = (uint32_t)plain.len;
        } else if (src[i].method == 8) {
            rc = tiu_deflate(plain.data, plain.len, 9, &bufs[i]);
            items[i].crc32 = tiu_crc32(plain.data, plain.len);
            items[i].usize = (uint32_t)plain.len;
        } else {
            rc = tiu_buf_append(&bufs[i], plain.data, plain.len);
            items[i].crc32 = tiu_crc32(plain.data, plain.len);
            items[i].usize = (uint32_t)plain.len;
        }
        items[i].data = bufs[i].data;
        items[i].size = bufs[i].len;
next:
        tiu_buf_free(&plain);
        if (rc != TIU_OK) break;
    }
    if (rc == TIU_OK) {
        tiu_buf out;
        tiu_buf_init(&out);
        rc = tiu_zip_write(items, n, version, &out);
        if (rc == TIU_OK) rc = tiu_check_write(out_path);
        if (rc == TIU_OK) rc = tiu_write_atomic(out_path, out.data, out.len);
        tiu_buf_free(&out);
    }
    for (i = 0; i < n; i++) tiu_buf_free(&bufs[i]);
    tiu_free(bufs);
    tiu_free(items);
    return rc;
}

int tiu_cmd_tns_create(int argc, char **argv) {
    const char *dir = NULL;
    const char *out_path = NULL;
    const char *version_arg = NULL;
    src_entry *list = NULL;
    size_t n = 0, i;
    int ai;
    uint16_t version = (uint16_t)TIU_TNS_VERSION_DEFAULT;
    uint16_t mver = 0;
    bool have_mver = false;
    char tns_dir[TIU_PATHMAX];
    char man_path[TIU_PATHMAX];
    struct stat st;
    int rc;

    for (ai = 0; ai < argc; ai++) {
        const char *a = argv[ai];
        if (!strcmp(a, "-o") || !strcmp(a, "--output")) {
            if (ai + 1 >= argc) {
                tiu_error_set(TIU_E_USAGE, "-o needs a file name");
                usage();
                return TIU_E_USAGE;
            }
            out_path = argv[++ai];
        } else if (!strcmp(a, "--version") || !strcmp(a, "--doc-version")) {
            if (ai + 1 >= argc) {
                tiu_error_set(TIU_E_USAGE, "%s needs a hex version", a);
                usage();
                return TIU_E_USAGE;
            }
            version_arg = argv[++ai];
        } else if (!strncmp(a, "--version=", 10)) {
            version_arg = a + 10;
        } else if (!strncmp(a, "--doc-version=", 14)) {
            version_arg = a + 14;
        } else if (a[0] == '-' && a[1] != '\0') {
            tiu_error_set(TIU_E_USAGE, "unknown option %s", a);
            usage();
            return TIU_E_USAGE;
        } else if (dir == NULL) {
            dir = a;
        } else {
            tiu_error_set(TIU_E_USAGE, "unexpected argument %s", a);
            usage();
            return TIU_E_USAGE;
        }
    }
    if (dir == NULL || out_path == NULL) {
        usage();
        return TIU_E_USAGE;
    }
    rc = join_checked(tns_dir, sizeof tns_dir, dir, ".tns");
    if (rc != TIU_OK) return rc;
    rc = join_checked(man_path, sizeof man_path, tns_dir, "manifest.json");
    if (rc != TIU_OK) return rc;

    if (stat(man_path, &st) == 0 && S_ISREG(st.st_mode)) {
        rc = manifest_read(man_path, &list, &n, &mver, &have_mver);
    } else {
        rc = scan_dir(dir, out_path, &list, &n);
    }
    if (rc != TIU_OK) goto done;
    if (have_mver) version = mver;
    if (version_arg != NULL) {
        rc = parse_version(version_arg, &version);
        if (rc != TIU_OK) goto done;
    }
    if (n == 0) {
        tiu_error_set(TIU_E_FORMAT, "no entries to write");
        rc = TIU_E_FORMAT;
        goto done;
    }
    if (strcmp(list[0].name, "Document.xml") != 0) {
        tiu_error_set(TIU_E_FORMAT, "entry 0 is \"%s\", not Document.xml; refusing to write", list[0].name);
        rc = TIU_E_FORMAT;
        goto done;
    }
    for (i = 1; i < n; i++) {
        if (strcmp(list[i].name, "Document.xml") == 0) {
            tiu_error_set(TIU_E_FORMAT, "Document.xml is listed twice");
            rc = TIU_E_FORMAT;
            goto done;
        }
    }
    rc = build_container(dir, list, n, version, out_path);
    if (rc == TIU_OK) tiu_progress("wrote %zu entries to %s (version %04X)", n, out_path, (unsigned)version);

done:
    tiu_free(list);
    return rc;
}
