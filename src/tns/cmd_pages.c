/* ti doc pages -- the pages of every problem in a document.
 *
 * A page is a <card> element directly under <prob>, and the widget on it is the
 * first <wdgt> element directly under that <card>. That is the whole model: a
 * container does not record a page count anywhere, so it has to be read out of
 * each ProblemN.xml entry, and only out of the entries whose name is canonical
 * -- "Problem" then a number from 1 with no leading zero, then ".xml".
 *
 * The scan is a tag walk, not an XML parser: one forward pass over the decoded
 * bytes, a name remembered per depth, no allocation per element. Depth is what
 * decides whether an element is a page. A <card> inside <sym> is one level too
 * deep to be a page, a <card> nested in another <card> likewise, and a <wdgt>
 * only counts directly under a direct <card>. Comments, CDATA sections and
 * processing instructions are skipped whole, so markup quoted inside one of
 * them is text and never a page.
 *
 * Output, one row per page in problem order and then in document order:
 *
 *     problem  clay  page  widget
 *     Notes    0     1     TI.Notepad
 *
 * clay is the attribute as written, "-" when the card carries none, and the
 * widget is "-" when the card holds no widget of its own. A document with no
 * page prints nothing and succeeds; --json prints one JSON document instead,
 * with the entry each page came from, and nothing else on stdout.
 */
#include "cli.h"
#include "common/alloc.h"
#include "common/buf.h"
#include "common/err.h"
#include "common/json.h"
#include "common/zio.h"
#include "tns/container.h"
#include "tns/decode.h"
#include "tns/zip.h"
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

/* Defined in cmd_info.c; the tns group owns no header in this task. */
int tiu_tns_cmd_load(const char *path, tiu_buf *raw, tiu_kind *kind, tiu_zip *z, bool *zopen);
int tiu_tns_cmd_json_flush(tiu_json *j);

/* Longest problem name or widget type kept. A longer one is cut, so a hostile
   entry cannot push the table across the screen. */
#define TIU_PAGES_TEXT 64
/* Element names remembered, which is one more than the deepest level that
   decides anything: <prob>, <card>, <wdgt>. */
#define TIU_PAGES_DEPTH 3

/* One page of one problem. */
typedef struct {
    const char *entry;                  /* the ProblemN.xml it came from */
    char        pbname[TIU_PAGES_TEXT];
    char        widget[TIU_PAGES_TEXT];
    long        clay;
    uint32_t    page;                   /* 1-based, within its problem */
    bool        have_clay;
} page_row;

/* A canonical problem entry, sorted by its number before anything is decoded. */
typedef struct {
    size_t   index;                     /* entry in the container's directory */
    uint32_t number;                    /* the N of ProblemN.xml */
} prob_slot;

/* The four bytes XML allows between and around markup. */
static bool is_space(unsigned char c) {
    return c == ' ' || c == '\t' || c == '\r' || c == '\n';
}

/* A tag name starts with a letter; '_', ':' and any non-ASCII byte are accepted
   so namespaced and UTF-8 names scan, exactly as doc show reads them. */
static bool starts_name(unsigned char c) {
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_' || c == ':' || c >= 0x80;
}

/* First '>' at or after `at`, or len when the tag never closes. Attribute
   values are not quotation-aware: a '>' inside one ends the tag on the bytes,
   the way doc settings reads a tag too. */
static size_t find_gt(const unsigned char *p, size_t len, size_t at) {
    while (at < len && p[at] != '>') at++;
    return at;
}

/* Index just past a comment, CDATA section or processing instruction opening
   at `at` (p[at] == '<'), or len when it never closes. Markup inside one of
   these is text: that is why it is skipped whole. */
static size_t skip_special(const unsigned char *p, size_t len, size_t at) {
    size_t i;

    if (at + 4 <= len && p[at + 1] == '!' && p[at + 2] == '-' && p[at + 3] == '-') {
        for (i = at + 4; i + 3 <= len; i++) {
            if (p[i] == '-' && p[i + 1] == '-' && p[i + 2] == '>') return i + 3;
        }
        return len;
    }
    if (at + 9 <= len && memcmp(p + at, "<![CDATA[", 9) == 0) {
        for (i = at + 9; i + 3 <= len; i++) {
            if (p[i] == ']' && p[i + 1] == ']' && p[i + 2] == '>') return i + 3;
        }
        return len;
    }
    i = find_gt(p, len, at);                        /* DOCTYPE, <?xml ... ?> */
    return i < len ? i + 1 : len;
}

/* Value of attribute `key` on the open tag p[at .. gt], where p[at] == '<' and
   p[gt] == '>'. The element name is skipped, then name = "value" pairs are
   read; single quotes are accepted because XML allows them. A value longer than
   `cap` is cut. False when the tag carries no such attribute. */
static bool attr_value(const unsigned char *p, size_t at, size_t gt, const char *key,
                       char *out, size_t cap) {
    size_t klen = strlen(key), i = at + 1;

    while (i < gt && !is_space(p[i]) && p[i] != '/') i++;   /* the element name */
    while (i < gt) {
        size_t na, nb, va, vb;
        unsigned char quote;

        while (i < gt && is_space(p[i])) i++;
        if (i >= gt || p[i] == '/') break;
        na = i;
        while (i < gt && p[i] != '=' && !is_space(p[i]) && p[i] != '/') i++;
        nb = i;
        while (i < gt && is_space(p[i])) i++;
        if (i >= gt || p[i] != '=') continue;               /* a name with no value */
        i++;
        while (i < gt && is_space(p[i])) i++;
        if (i >= gt || (p[i] != '"' && p[i] != '\'')) continue;   /* not XML */
        quote = p[i++];
        va = i;
        while (i < gt && p[i] != quote) i++;
        vb = i;
        if (i < gt) i++;
        if (nb - na == klen && memcmp(p + na, key, klen) == 0) {
            size_t n = vb - va;

            if (n >= cap) n = cap - 1;
            if (n != 0) memcpy(out, p + va, n);
            out[n] = '\0';
            return true;
        }
    }
    return false;
}

/* clay as a signed decimal. A value that is anything else is simply no clay:
   the column is a report, not a parser, and a hostile card must not stop it. */
static bool clay_value(const char *s, long *out) {
    size_t i = 0;
    long v = 0;
    bool neg = false;

    if (s[i] == '-') {
        neg = true;
        i++;
    }
    if (s[i] < '0' || s[i] > '9') return false;
    for (; s[i] != '\0'; i++) {
        if (s[i] < '0' || s[i] > '9') return false;
        if (v > 1000000000L) return false;
        v = v * 10 + (s[i] - '0');
    }
    *out = neg ? -v : v;
    return true;
}

/* "Problem" <digits> ".xml", N from 1, no leading zero. Any other name is not
   a problem, which is what keeps notes.tno and a nested copy out of the list. */
static bool problem_number(const char *name, uint32_t *out) {
    static const char head[] = "Problem";
    static const char tail[] = ".xml";
    size_t n = sizeof head - 1, i;
    uint64_t v = 0;

    if (strncmp(name, head, n) != 0) return false;
    if (name[n] < '1' || name[n] > '9') return false;
    for (i = n; name[i] >= '0' && name[i] <= '9'; i++) {
        v = v * 10u + (uint64_t)(name[i] - '0');
        if (v > 0xFFFFFFFFu) return false;          /* no calculator writes these */
    }
    if (strcmp(name + i, tail) != 0) return false;
    *out = (uint32_t)v;
    return true;
}

static int rows_push(page_row **rows, size_t *n, size_t *cap, const page_row *row) {
    if (*n == *cap) {
        size_t next = *cap ? *cap * 2 : 16;
        page_row *grown = tiu_realloc(*rows, next * sizeof *grown);

        if (grown == NULL) {
            tiu_error_set(TIU_E_IO, "out of memory listing pages");
            return TIU_E_IO;
        }
        *rows = grown;
        *cap = next;
    }
    (*rows)[*n] = *row;
    (*n)++;
    return TIU_OK;
}

/* Every direct <card> of <prob> in one decoded ProblemN.xml, in document order,
   each with the type of its first direct <wdgt>. The bytes need not be valid
   XML and are never read outside [p, p + len); a tag that never closes ends the
   scan rather than failing it, so a damaged entry still reports what it holds. */
static int scan_problem(const unsigned char *p, size_t len, const char *entry,
                        page_row **rows, size_t *n, size_t *cap) {
    char names[TIU_PAGES_DEPTH][TIU_PAGES_TEXT];
    char pbname[TIU_PAGES_TEXT];
    size_t i = 0, depth = 0, last = (size_t)-1;
    uint32_t pages = 0;
    int rc = TIU_OK;

    memset(names, 0, sizeof names);
    pbname[0] = '\0';
    while (i < len && rc == TIU_OK) {
        size_t end, at, kept, tail;
        bool self_close;
        unsigned char c;

        if (p[i] != '<') {
            i++;
            continue;
        }
        if (i + 1 >= len) break;                    /* a '<' as the last byte */
        c = p[i + 1];
        if (c == '!' || c == '?') {                 /* comment, CDATA, DOCTYPE */
            i = skip_special(p, len, i);
            continue;
        }
        if (c == '/') {                             /* closing tag: depth down */
            end = find_gt(p, len, i + 2);
            if (end < len && depth > 0) depth--;
            i = end < len ? end + 1 : len;
            continue;
        }
        if (!starts_name(c)) {                      /* a stray '<' in text */
            end = find_gt(p, len, i + 1);
            i = end < len ? end + 1 : len;
            continue;
        }
        {
            char name[TIU_PAGES_TEXT];

            at = i + 1;
            kept = 0;
            while (at < len) {
                unsigned char ch = p[at];

                if (ch == '>' || ch == '/' || ch == '<' || is_space(ch)) break;
                if (kept + 1 < sizeof name) name[kept++] = (char)ch;
                at++;
            }
            name[kept] = '\0';
            end = find_gt(p, len, at);
            if (end >= len) break;                  /* unterminated: stop, never overrun */
            tail = end;
            while (tail > at && is_space(p[tail - 1])) tail--;
            self_close = tail > at && p[tail - 1] == '/';
            /* Remember the name before deciding, but only where it matters:
               the parent of an element at depth d is the name held at d - 1. */
            if (depth < TIU_PAGES_DEPTH) {
                snprintf(names[depth], sizeof names[depth], "%s", name);
            }
            if (depth == 0 && strcmp(name, "prob") == 0) {
                attr_value(p, i, end, "pbname", pbname, sizeof pbname);
            } else if (depth == 1 && strcmp(name, "card") == 0
                       && strcmp(names[0], "prob") == 0) {
                page_row row;
                char clay[TIU_PAGES_TEXT];

                memset(&row, 0, sizeof row);
                row.entry = entry;
                snprintf(row.pbname, sizeof row.pbname, "%s", pbname);
                pages++;
                row.page = pages;
                if (attr_value(p, i, end, "clay", clay, sizeof clay)) {
                    long v;

                    if (clay_value(clay, &v)) {
                        row.clay = v;
                        row.have_clay = true;
                    }
                }
                last = *n;
                rc = rows_push(rows, n, cap, &row);
            } else if (depth == 2 && strcmp(name, "wdgt") == 0
                       && strcmp(names[0], "prob") == 0
                       && strcmp(names[1], "card") == 0
                       && last < *n && (*rows)[last].widget[0] == '\0') {
                /* The first widget of the card is the one on the page. */
                attr_value(p, i, end, "type", (*rows)[last].widget,
                           sizeof (*rows)[last].widget);
            }
            if (!self_close) depth++;
            i = end + 1;
        }
    }
    return rc;
}

/* Inflate cap when the header leaves uncompressed_size at zero. A deflate
   stream cannot expand more than 1032 times. */
static size_t plain_limit(const tiu_zip_entry *e, size_t stored) {
    if (e->usize) return (size_t)e->usize;
    if (stored > ((size_t)-1 - 65536) / 1032) return (size_t)-1;
    return stored * 1032 + 65536;
}

/* The header's CRC and size describe the readable bytes, so an entry that lies
   about them is corrupt even when it decodes. A page list read out of it would
   be fiction, which is worse than an error. */
static int check_entry(const tiu_zip_entry *e, const tiu_buf *plain) {
    uint32_t crc;

    if (e->usize != 0 && plain->len != (size_t)e->usize) {
        tiu_error_set(TIU_E_FORMAT, "decodes to %zu bytes, the header says %lu",
                      plain->len, (unsigned long)e->usize);
        return TIU_E_FORMAT;
    }
    crc = tiu_crc32(plain->data, plain->len);
    if (crc != e->crc32) {
        tiu_error_set(TIU_E_FORMAT, "crc32 of the decoded bytes is %08x, the header says %08x",
                      (unsigned)crc, (unsigned)e->crc32);
        return TIU_E_FORMAT;
    }
    return TIU_OK;
}

/* Numeric order, so Problem2 is listed before Problem10: the container's own
   order is whatever the writer left behind, and string order would put 10
   first. Insertion sort, because a document holds a handful of problems. */
static void sort_slots(prob_slot *slots, size_t n) {
    size_t i;

    for (i = 1; i < n; i++) {
        prob_slot key = slots[i];
        size_t j = i;

        while (j > 0 && slots[j - 1].number > key.number) {
            slots[j] = slots[j - 1];
            j--;
        }
        slots[j] = key;
    }
}

static void print_pages(const page_row *rows, size_t n) {
    size_t pb_w = sizeof "problem" - 1, k;

    if (n == 0) return;                             /* a document with no pages says nothing */
    for (k = 0; k < n; k++) {
        size_t w = strlen(rows[k].pbname);

        if (w > pb_w) pb_w = w;
    }
    printf("%-*s  %-4s  %-4s  %s\n", (int)pb_w, "problem", "clay", "page", "widget");
    for (k = 0; k < n; k++) {
        char clay[16];

        if (rows[k].have_clay) snprintf(clay, sizeof clay, "%ld", rows[k].clay);
        else snprintf(clay, sizeof clay, "-");
        printf("%-*s  %-4s  %-4lu  %s\n", (int)pb_w,
               rows[k].pbname[0] ? rows[k].pbname : "-", clay, (unsigned long)rows[k].page,
               rows[k].widget[0] ? rows[k].widget : "-");
    }
}

static int print_json(const char *file, const page_row *rows, size_t n) {
    tiu_json j;
    size_t k;

    tiu_json_init(&j);
    tiu_json_obj_open(&j);
    tiu_json_key(&j, "file");
    tiu_json_str(&j, file);
    tiu_json_key(&j, "pages");
    tiu_json_arr_open(&j);
    for (k = 0; k < n; k++) {
        tiu_json_obj_open(&j);
        tiu_json_key(&j, "entry");
        tiu_json_str(&j, rows[k].entry);
        tiu_json_key(&j, "pbname");
        tiu_json_str(&j, rows[k].pbname);
        tiu_json_key(&j, "clay");
        if (rows[k].have_clay) tiu_json_int(&j, rows[k].clay);
        else tiu_json_raw(&j, "null");
        tiu_json_key(&j, "page");
        tiu_json_uint(&j, rows[k].page);
        tiu_json_key(&j, "widget");
        if (rows[k].widget[0]) tiu_json_str(&j, rows[k].widget);
        else tiu_json_raw(&j, "null");
        tiu_json_obj_close(&j);
    }
    tiu_json_arr_close(&j);
    tiu_json_obj_close(&j);
    return tiu_tns_cmd_json_flush(&j);
}

static void usage(void) {
    fprintf(stderr, "usage: ti doc pages FILE [--json]\n");
    fprintf(stderr, "\nA page is a <card> directly under <prob> in a ProblemN.xml entry.\n");
    fprintf(stderr, "FILE \"-\" reads the container from stdin.\n");
}

int tiu_cmd_doc_pages(int argc, char **argv) {
    const char *file = NULL;
    bool json = tiu_g.json, opts = true;
    tiu_buf raw, stored, plain;
    tiu_zip z;
    tiu_kind kind;
    bool zopen = false;
    prob_slot *slots = NULL;
    page_row *rows = NULL;
    size_t nslots = 0, nrows = 0, rowcap = 0, k;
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
            tiu_error_set(TIU_E_USAGE, "unknown option %s", a);
            usage();
            return TIU_E_USAGE;
        }
        if (npos++) {
            tiu_error_set(TIU_E_USAGE, "unexpected argument %s", a);
            usage();
            return TIU_E_USAGE;
        }
        file = a;
    }
    if (file == NULL) {
        usage();
        return TIU_E_USAGE;
    }

    tiu_buf_init(&raw);
    tiu_buf_init(&stored);
    tiu_buf_init(&plain);
    memset(&z, 0, sizeof z);

    rc = tiu_tns_cmd_load(file, &raw, &kind, &z, &zopen);
    if (rc != TIU_OK) goto done;
    if (!zopen) {
        tiu_error_set(TIU_E_FORMAT, "%s: %s, not a document container", file, tiu_kind_name(kind));
        rc = TIU_E_FORMAT;
        goto done;
    }

    slots = tiu_zalloc((z.count ? z.count : 1) * sizeof *slots);
    if (slots == NULL) {
        rc = TIU_E_IO;
        goto done;
    }
    for (k = 0; k < z.count; k++) {
        uint32_t number;

        if (!problem_number(z.entries[k].name, &number)) continue;
        slots[nslots].index = k;
        slots[nslots].number = number;
        nslots++;
    }
    sort_slots(slots, nslots);

    for (k = 0; k < nslots && rc == TIU_OK; k++) {
        const tiu_zip_entry *e = &z.entries[slots[k].index];

        tiu_buf_reset(&stored);
        tiu_buf_reset(&plain);
        rc = tiu_zip_raw(&z, e, &stored);
        if (rc == TIU_OK) {
            rc = tiu_tns_decode_entry(e, &stored, plain_limit(e, stored.len), &plain);
        }
        if (rc == TIU_OK) rc = check_entry(e, &plain);
        if (rc == TIU_OK) rc = scan_problem(plain.data, plain.len, e->name, &rows, &nrows, &rowcap);
        if (rc != TIU_OK) {
            /* The codec can only name the format; name the entry it refused. */
            char detail[TIU_ERRMSG];

            snprintf(detail, sizeof detail, "%s", tiu_error_str());
            tiu_error_set(rc, "%s: %s: %s", file, e->name, detail);
        }
    }
    if (rc != TIU_OK) goto done;

    if (json) rc = print_json(file, rows, nrows);
    else print_pages(rows, nrows);

done:
    tiu_free(slots);
    tiu_free(rows);
    if (zopen) tiu_zip_close(&z);
    tiu_buf_free(&plain);
    tiu_buf_free(&stored);
    tiu_buf_free(&raw);
    return rc;
}
