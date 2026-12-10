/* ti doc show -- the element tree of every XML entry in a document.
 *
 * A tag scanner, not an XML parser: no DOM, no entity resolution, no
 * validation, one forward pass over the decoded bytes, no allocation per
 * element. Attributes, comments, processing instructions, DOCTYPE and closing
 * tags are not printed; a closing tag is where the depth goes back down.
 *
 * An entry is adopted as XML when its name ends in .xml. A .tns document also
 * carries images and TIXC payloads, and those are reported as skipped rather
 * than scanned: bytes that are not text would print as noise, and a skipped
 * entry is information, not an error.
 *
 * Output, one block per entry, blocks separated by one blank line:
 *
 *     Document.xml:
 *       doc
 *         properties
 *
 * The heading is the entry name plus a colon, so a heading can never be read
 * as a depth-0 element, which is printed with no indent.
 */
#include "cli.h"
#include "common/buf.h"
#include "common/err.h"
#include "tns/container.h"
#include "tns/decode.h"
#include "tns/zip.h"
#include <stdbool.h>
#include <stdio.h>
#include <string.h>

/* Defined in cmd_info.c; the tns group owns no header in this task. */
int tiu_tns_cmd_load(const char *path, tiu_buf *raw, tiu_kind *kind, tiu_zip *z, bool *zopen);

/* Bytes of a tag name that are printed. The rest is read and dropped, so a
   hostile name cannot push one line across the screen. */
#define TIU_DOC_SHOW_NAME 40
/* Deepest level printed. Elements below it are counted and reported once, so a
   pathological entry cannot produce a hundred thousand indented lines. */
#define TIU_DOC_SHOW_DEPTH 16
#define TIU_DOC_SHOW_INDENT "  "

/* The four bytes XML allows between and around markup. */
static bool is_space(unsigned char c) {
    return c == ' ' || c == '\t' || c == '\r' || c == '\n';
}

/* A tag name starts with a letter; '_', ':' and any non-ASCII byte are accepted
   so namespaced and UTF-8 names scan. Anything else after '<' is text that
   happens to hold a '<', not a tag. */
static bool starts_name(unsigned char c) {
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_' || c == ':' || c >= 0x80;
}

/* Index of the '>' that ends the tag whose body starts at `from`, or len when
   the buffer ends first. *clean is cleared when a '<' comes first: the walk was
   loose in a text node or inside an attribute value, so this is no tag at all,
   and the caller resumes at the next '>' instead of losing the rest of the
   entry. */
static size_t tag_end(const unsigned char *p, size_t len, size_t from, bool *clean) {
    size_t i = from;

    while (i < len && p[i] != '>' && p[i] != '<') i++;
    if (i < len && p[i] == '<') {
        *clean = false;
        while (i < len && p[i] != '>') i++;
    }
    return i;
}

/* Index just past "-->", or len when the comment never closes. A comment may
   hold '>' and whole tags, which is why it is not scanned as a tag. */
static size_t comment_end(const unsigned char *p, size_t len, size_t from) {
    size_t i = from;

    while (i + 2 < len) {
        if (p[i] == '-' && p[i + 1] == '-' && p[i + 2] == '>') return i + 3;
        i++;
    }
    return len;
}

/* Print the element tree of one decoded payload. `text` need not be NUL
   terminated and need not be valid XML; nothing is read outside [text, len).
   Elements deeper than TIU_DOC_SHOW_DEPTH are counted, not printed, and the
   count is reported on one line at the end. */
void tiu_doc_show_tree(FILE *out, const void *text, size_t len) {
    const unsigned char *p = text;
    size_t i = 0, depth = 0, deeper = 0;

    if (p == NULL) return;
    while (i < len) {
        size_t end, k;
        bool clean = true;
        unsigned char c;

        if (p[i] != '<') {
            i++;
            continue;
        }
        if (i + 1 >= len) break;            /* a '<' as the last byte */
        c = p[i + 1];
        if (c == '?') {                     /* processing instruction */
            end = tag_end(p, len, i + 2, &clean);
            i = end < len ? end + 1 : len;
            continue;
        }
        if (c == '!') {                     /* comment, DOCTYPE, CDATA */
            if (i + 4 <= len && p[i + 2] == '-' && p[i + 3] == '-') {
                i = comment_end(p, len, i + 4);     /* past "<!--" */
            } else {
                end = tag_end(p, len, i + 2, &clean);
                i = end < len ? end + 1 : len;
            }
            continue;
        }
        if (c == '/') {                     /* closing tag: depth goes down */
            end = tag_end(p, len, i + 2, &clean);
            if (clean && end < len && depth > 0) depth--;
            i = end < len ? end + 1 : len;
            continue;
        }
        if (!starts_name(c)) {              /* a stray '<' in text */
            end = tag_end(p, len, i + 1, &clean);
            i = end < len ? end + 1 : len;
            continue;
        }
        {
            char name[TIU_DOC_SHOW_NAME];
            size_t kept = 0, at = i + 1, tail;
            bool self_close;

            /* A tag name ends at whitespace, '/', '>' or, defensively, at a
               '<': past that point the tag is not ours to read. */
            while (at < len) {
                unsigned char n = p[at];
                if (n == '>' || n == '/' || n == '<' || is_space(n)) break;
                if (kept < sizeof name) name[kept++] = (char)n;
                at++;
            }
            end = tag_end(p, len, at, &clean);
            if (end >= len) break;          /* unterminated: never read past the buffer */
            if (clean) {
                /* "/>" closes on the spot and leaves the depth alone. Space
                   between the slash and the '>' is tolerated although no real
                   writer emits it. */
                tail = end;
                while (tail > at && is_space(p[tail - 1])) tail--;
                self_close = tail > at && p[tail - 1] == '/';
                if (depth <= TIU_DOC_SHOW_DEPTH) {
                    for (k = 0; k < depth; k++) fputs(TIU_DOC_SHOW_INDENT, out);
                    fwrite(name, 1, kept, out);
                    fputc('\n', out);
                } else {
                    deeper++;
                }
                if (!self_close) depth++;
            }
            i = end + 1;
        }
    }
    if (deeper != 0) {
        fprintf(out, TIU_DOC_SHOW_INDENT "... %zu elements deeper than depth %d not shown\n",
                deeper, TIU_DOC_SHOW_DEPTH);
    }
}

/* Inflate cap when the header leaves uncompressed_size at zero. A deflate
   stream cannot expand more than 1032 times. */
static size_t plain_limit(const tiu_zip_entry *e, size_t stored) {
    if (e->usize) return (size_t)e->usize;
    if (stored > ((size_t)-1 - 65536) / 1032) return (size_t)-1;
    return stored * 1032 + 65536;
}

/* The container's own naming is the only signal that a payload is XML. */
static bool is_xml_name(const char *name) {
    static const char tail[] = ".xml";
    size_t n = strlen(name), k;

    if (n < sizeof tail - 1) return false;
    for (k = 0; k < sizeof tail - 1; k++) {
        unsigned char c = (unsigned char)name[n - (sizeof tail - 1) + k];
        if (c >= 'A' && c <= 'Z') c = (unsigned char)(c - 'A' + 'a');
        if (c != (unsigned char)tail[k]) return false;
    }
    return true;
}

static void usage(void) {
    fprintf(stderr, "usage: ti doc show FILE\n");
}

int tiu_cmd_doc_show(int argc, char **argv) {
    const char *file = NULL;
    bool opts = true, first = true;
    tiu_buf raw, stored, plain;
    tiu_zip z;
    tiu_kind kind;
    bool zopen = false;
    int i, rc, npos = 0;
    size_t k;

    for (i = 0; i < argc; i++) {
        const char *a = argv[i];
        if (opts && !strcmp(a, "--")) {
            opts = false;
            continue;
        }
        if (opts && a[0] == '-' && a[1] != '\0') {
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

    rc = tiu_tns_cmd_load(file, &raw, &kind, &z, &zopen);
    if (rc != TIU_OK) {
        tiu_buf_free(&raw);
        return rc;
    }
    if (!zopen) {
        tiu_error_set(TIU_E_FORMAT, "%s: %s, not a document container", file, tiu_kind_name(kind));
        rc = TIU_E_FORMAT;
        goto out;
    }

    for (k = 0; k < z.count; k++) {
        const tiu_zip_entry *e = &z.entries[k];

        if (!first) putchar('\n');
        first = false;
        if (!is_xml_name(e->name)) {
            printf("%s: skipped, not an XML entry\n", e->name);
            continue;
        }
        tiu_buf_init(&stored);
        tiu_buf_init(&plain);
        rc = tiu_zip_raw(&z, e, &stored);
        if (rc == TIU_OK) {
            rc = tiu_tns_decode_entry(e, &stored, plain_limit(e, stored.len), &plain);
        }
        if (rc == TIU_E_IO) {
            tiu_buf_free(&plain);
            tiu_buf_free(&stored);
            goto out;
        }
        if (rc != TIU_OK) {
            /* An entry this build cannot decode is skipped like a non-XML one:
               the point of show is to read what is readable. */
            printf("%s: skipped, %s\n", e->name, tiu_error_str());
            tiu_error_clear();
            rc = TIU_OK;
            tiu_buf_free(&plain);
            tiu_buf_free(&stored);
            continue;
        }
        printf("%s:\n", e->name);
        tiu_doc_show_tree(stdout, plain.data, plain.len);
        tiu_buf_free(&plain);
        tiu_buf_free(&stored);
    }

out:
    if (zopen) tiu_zip_close(&z);
    tiu_buf_free(&raw);
    return rc;
}
