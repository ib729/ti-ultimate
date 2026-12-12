/* ti doc settings -- read or write the <settings> block of Document.xml.
 *
 * A setting is a direct child element of the block carrying its value as
 * character data, the shape every real document writes:
 *
 *     <settings><lang>es</lang><ddig>7</ddig></settings>
 *
 * Read form prints one "name = value" line per child, in document order. The
 * value is the bytes between the tags with the whitespace around them cut;
 * entities are not resolved and names are cut at 64 bytes like a tag name in
 * doc show. A document without a settings block prints nothing.
 *
 * Write form splices bytes; there is no DOM and no re-serialisation. A child
 * that exists is replaced in place -- attributes included -- by
 * <KEY>VALUE</KEY> at its own position; a missing one is inserted right before
 * the closing tag, which is where the last child ends. The value is escaped,
 * so '&', '<', '>' and '"' travel as references and the value's own bytes
 * survive the codec. The write is refused when the file carries no complete
 * <settings> block, when it carries more than one, when a key or value holds a
 * byte no element name or text can carry, when FILE is "-", and when the
 * edited document would not survive the document codec. A write replaces the
 * file on disk, so it needs -f or a yes on a tty.
 *
 * The rewrite goes through the container writer: other entries keep their
 * stored bytes, methods, CRCs and DOS timestamps, and the container version
 * survives. Document.xml is re-encoded by the envelope it arrived in -- method
 * 13 goes back through the TIXC stream and the seed and key material read from
 * the file, so a write that changes no value reproduces the stored bytes
 * exactly, method 8 re-deflates, method 0 stores. A false close tag inside a
 * comment, CDATA section or attribute value is skipped as markup; a splice
 * that would still unbalance the document is caught by the codec round trip.
 */
#include "cli.h"
#include "cli/commands.h"
#include "common/alloc.h"
#include "common/buf.h"
#include "common/err.h"
#include "common/path.h"
#include "common/zio.h"
#include "crypto/m13.h"
#include "tns/container.h"
#include "tns/decode.h"
#include "tns/zip.h"
#include "tns/zipw.h"
#include "tixc/tixc.h"
#include <stdbool.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

/* Defined in cmd_info.c; the tns group owns no header in this task. */
int tiu_tns_cmd_load(const char *path, tiu_buf *raw, tiu_kind *kind, tiu_zip *z, bool *zopen);

/* A hostile container may declare any 32-bit compressed size. Refuse the
 * absurd ones instead of trying to allocate them. */
#define TIU_SETTINGS_MAX_PAYLOAD ((size_t)512 * 1024 * 1024)
/* Longest setting name printed. Longer names read as their first 64 bytes. */
#define TIU_SETTINGS_NAME_CAP 64

/* The four bytes XML allows between and around markup. */
static bool is_space(unsigned char c) {
    return c == ' ' || c == '\t' || c == '\r' || c == '\n';
}

/* The byte after a tag name: whitespace, a self-close or the tag end. */
static bool name_delim(unsigned char c) {
    return is_space(c) || c == '/' || c == '>';
}

/* First '>' at or after `at`, or len when the tag never closes. Attribute
 * values are not quoted-aware: a '>' inside one ends the tag on the bytes. */
static size_t find_gt(const unsigned char *p, size_t len, size_t at) {
    while (at < len && p[at] != '>') at++;
    return at;
}

/* [at, at + n) is exactly `name` and the next byte ends a name, so "lang"
 * matches neither "langx" nor the "lang" in "<language>". */
static bool is_name(const unsigned char *p, size_t len, size_t at, const char *name, size_t n) {
    return at + n <= len && memcmp(p + at, name, n) == 0
           && (at + n == len || name_delim(p[at + n]));
}

/* Index just past a comment, CDATA section or processing instruction that
 * opens at `at` (p[at] == '<'), or len when it never closes. A close tag
 * spelled inside one of these is text, not markup. */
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

/* Where a <settings> block sits in the bytes. body_at..end_at is the block
 * body; for a self-closing tag both ends are the same. */
typedef struct {
    size_t open_at;    /* '<' of the opening tag */
    size_t body_at;    /* just past the opening tag's '>' */
    size_t end_at;     /* '<' of the closing tag */
    size_t close_at;   /* just past the closing tag's '>' */
    bool   self_closed;
} settings_span;

/* The first complete <settings> block at or after `from`. The tag name is
 * exact ("<settingsFoo" is another element), the open tag may be self-closing,
 * and the closing tag is "</settings" plus optional space and '>'. */
static int find_settings(const unsigned char *p, size_t len, size_t from, settings_span *s) {
    size_t i = from;

    while (i + 9 <= len) {
        size_t gt, j;

        if (p[i] != '<' || memcmp(p + i, "<settings", 9) != 0
                || (i + 9 < len && !name_delim(p[i + 9]))) {
            i++;
            continue;
        }
        gt = find_gt(p, len, i + 9);
        if (gt == len) {                            /* the name never gets its '>' */
            i++;
            continue;
        }
        s->open_at = i;
        s->body_at = gt + 1;
        j = gt;
        while (j > i + 9 && is_space(p[j - 1])) j--;
        s->self_closed = j > i + 9 && p[j - 1] == '/';
        if (s->self_closed) {
            s->end_at = s->body_at;
            s->close_at = s->body_at;
            return TIU_OK;
        }
        for (j = s->body_at; j + 10 <= len; ) {
            size_t k;

            if (p[j] == '<' && j + 1 < len && (p[j + 1] == '!' || p[j + 1] == '?')) {
                j = skip_special(p, len, j);
                continue;
            }
            if (p[j] != '<' || memcmp(p + j, "</settings", 10) != 0) {
                j++;
                continue;
            }
            k = j + 10;
            while (k < len && is_space(p[k])) k++;
            if (k < len && p[k] == '>') {
                s->end_at = j;
                s->close_at = k + 1;
                return TIU_OK;
            }
            j++;
        }
        return TIU_E_FORMAT;                        /* opened, never closed */
    }
    return TIU_E_FORMAT;
}

/* One direct child element of the block body. */
typedef struct {
    size_t lt;         /* '<' of the open tag */
    size_t name_at;    /* first byte of the name */
    size_t name_len;
    size_t gt;         /* '>' of the open tag */
    size_t close_lt;   /* '<' of the close tag */
    size_t close_gt;   /* just past the close tag's '>' */
} child_span;

typedef enum { CHILD_NONE, CHILD_FOUND, CHILD_BROKEN } child_scan;

/* The close tag of the element whose body starts at `at`, name name[0..n).
 * Same-name open tags nest; a self-closing one closes itself. Writes the '<'
 * of the close tag and one past its '>'. */
static bool close_of_element(const unsigned char *p, size_t len, size_t at,
                             const char *name, size_t n, size_t *close_lt, size_t *close_gt) {
    unsigned depth = 1;

    while (at + 1 < len) {
        size_t gt, tail;

        if (p[at] != '<') {
            at++;
            continue;
        }
        if (p[at + 1] == '!' || p[at + 1] == '?') {
            at = skip_special(p, len, at);
            continue;
        }
        gt = find_gt(p, len, at);
        if (gt == len) return false;
        if (p[at + 1] == '/') {
            if (is_name(p, len, at + 2, name, n)) {
                depth--;
                if (depth == 0) {
                    *close_lt = at;
                    *close_gt = gt + 1;
                    return true;
                }
            }
            at = gt + 1;
            continue;
        }
        if (is_name(p, len, at + 1, name, n)) {
            tail = gt;
            while (tail > at && is_space(p[tail - 1])) tail--;
            if (!(tail > at && p[tail - 1] == '/')) depth++;
        }
        at = gt + 1;
    }
    return false;
}

/* The next direct child element starting at or after `from`, inside the block
 * body [.., limit). Text between elements, stray closing tags, comments, CDATA
 * and processing instructions are passed over; a tag that never closes inside
 * the body marks the scan broken. */
static child_scan next_child(const unsigned char *p, size_t len, size_t from, size_t limit,
                             child_span *c) {
    size_t at = from;

    while (at < limit) {
        size_t at2, gt, tail;

        if (p[at] != '<') {
            at++;
            continue;
        }
        if (at + 1 >= len) return CHILD_BROKEN;
        if (p[at + 1] == '!' || p[at + 1] == '?') {
            size_t next = skip_special(p, len, at);

            if (next > limit) return CHILD_BROKEN;
            at = next;
            continue;
        }
        if (p[at + 1] == '/') {
            gt = find_gt(p, len, at + 2);
            if (gt >= limit) return CHILD_BROKEN;
            at = gt + 1;
            continue;
        }
        at2 = at + 1;
        while (at2 < len && p[at2] != '<' && !name_delim(p[at2])) at2++;
        gt = find_gt(p, len, at2);
        if (gt >= limit) return CHILD_BROKEN;       /* the tag crosses the block end */
        c->lt = at;
        c->name_at = at + 1;
        c->name_len = at2 - (at + 1);
        c->gt = gt;
        tail = gt;
        while (tail > at2 && is_space(p[tail - 1])) tail--;
        if (tail > at2 && p[tail - 1] == '/') {     /* <key/> carries an empty value */
            c->close_lt = gt + 1;
            c->close_gt = gt + 1;
            return CHILD_FOUND;
        }
        if (c->name_len == 0) {
            at = gt + 1;                            /* '<>' and friends: not an element */
            continue;
        }
        if (!close_of_element(p, len, gt + 1, (const char *)p + c->name_at, c->name_len,
                              &c->close_lt, &c->close_gt)) {
            return CHILD_BROKEN;
        }
        if (c->close_gt > limit) return CHILD_BROKEN;
        return CHILD_FOUND;
    }
    return CHILD_NONE;
}

/* One "name = value" line per direct child, in document order. The value is
 * the bytes between the tags, trimmed; entities are not resolved. */
static void print_settings(const unsigned char *p, size_t len, const settings_span *s) {
    size_t at = s->body_at;
    child_span c;

    while (next_child(p, len, at, s->end_at, &c) == CHILD_FOUND) {
        size_t va = c.gt + 1, vb = c.close_lt, shown;

        while (va < vb && is_space(p[va])) va++;
        while (vb > va && is_space(p[vb - 1])) vb--;
        shown = c.name_len < TIU_SETTINGS_NAME_CAP ? c.name_len : TIU_SETTINGS_NAME_CAP;
        fwrite(p + c.name_at, 1, shown, stdout);
        fputs(" = ", stdout);
        fwrite(p + va, 1, vb - va, stdout);
        fputc('\n', stdout);
        at = c.close_gt;
    }
}

typedef struct {
    const char *key;
    const char *value;
} setting_set;

/* xml <- xml[0..cut_from) + ins + xml[cut_to..len), as one buffer swap, so a
 * failed append leaves the caller's bytes alone. */
static int splice(tiu_buf *xml, size_t cut_from, size_t cut_to, const tiu_buf *ins) {
    tiu_buf out;
    int rc;

    tiu_buf_init(&out);
    rc = tiu_buf_append(&out, xml->data, cut_from);
    if (rc == TIU_OK && ins->len != 0) rc = tiu_buf_append(&out, ins->data, ins->len);
    if (rc == TIU_OK) rc = tiu_buf_append(&out, xml->data + cut_to, xml->len - cut_to);
    if (rc != TIU_OK) {
        tiu_buf_free(&out);
        return rc;
    }
    tiu_buf_free(xml);
    *xml = out;
    return TIU_OK;
}

/* The self-close of the block makes room for its first child: the tag keeps
 * its bytes minus the "/>", the child follows, and a real close tag ends the
 * block. The '>' is walked back over whitespace to the '/' that closes the tag,
 * so "<settings/>" and "<settings />" both open the same way. */
static int splice_open_selfclosed(tiu_buf *xml, const settings_span *s, const tiu_buf *ins) {
    tiu_buf out;
    size_t cut = s->body_at - 1;                    /* the '>' of the open tag */
    int rc;

    while (cut > s->open_at && is_space(xml->data[cut - 1])) cut--;
    if (cut == 0 || xml->data[cut - 1] != '/') {
        tiu_error_set(TIU_E_FORMAT, "the <settings> open tag carries no self-close");
        return TIU_E_FORMAT;
    }
    cut--;                                          /* the '/' itself */

    tiu_buf_init(&out);
    rc = tiu_buf_append(&out, xml->data, cut);
    if (rc == TIU_OK) rc = tiu_buf_append(&out, ">", 1);
    if (rc == TIU_OK && ins->len != 0) rc = tiu_buf_append(&out, ins->data, ins->len);
    if (rc == TIU_OK) rc = tiu_buf_append(&out, "</settings>", 11);
    if (rc == TIU_OK) rc = tiu_buf_append(&out, xml->data + s->close_at, xml->len - s->close_at);
    if (rc != TIU_OK) {
        tiu_buf_free(&out);
        return rc;
    }
    tiu_buf_free(xml);
    *xml = out;
    return TIU_OK;
}

/* The value's bytes as element text: the four that would end the element or
 * open a reference become references. Every other byte, tabs and newlines
 * included, is written as it came. */
static int append_text(tiu_buf *out, const char *s) {
    size_t i;

    for (i = 0; s[i] != '\0'; i++) {
        const char *ref = NULL;
        int rc;

        switch (s[i]) {
        case '&': ref = "&amp;"; break;
        case '<': ref = "&lt;"; break;
        case '>': ref = "&gt;"; break;
        case '"': ref = "&quot;"; break;
        default: break;
        }
        rc = ref != NULL ? tiu_buf_append(out, ref, strlen(ref))
                         : tiu_buf_append(out, s + i, 1);
        if (rc != TIU_OK) return rc;
    }
    return TIU_OK;
}

/* Apply every --set in order. The block is found again after each splice, so
 * earlier edits shift nothing for later ones and a key named twice on one
 * command line applies twice. */
static int apply_sets(const char *file, tiu_buf *xml, const setting_set *sets, size_t nsets) {
    size_t k;

    for (k = 0; k < nsets; k++) {
        const char *key = sets[k].key;
        size_t klen = strlen(key);
        settings_span s;
        child_span c;
        child_scan scan;
        tiu_buf elem;
        int rc;

        rc = find_settings(xml->data, xml->len, 0, &s);
        if (rc != TIU_OK) {
            /* Unreachable while every splice keeps the block; said anyway so a
               failure here cannot print as a bare "ti:". */
            tiu_error_set(TIU_E_FORMAT, "%s: Document.xml has no <settings> block", file);
            return rc;
        }
        tiu_buf_init(&elem);
        rc = tiu_buf_appendf(&elem, "<%s>", key);
        if (rc == TIU_OK) rc = append_text(&elem, sets[k].value);
        if (rc == TIU_OK) rc = tiu_buf_appendf(&elem, "</%s>", key);
        if (rc != TIU_OK) {
            tiu_buf_free(&elem);
            return rc;
        }
        scan = CHILD_NONE;
        {
            size_t at = s.body_at;

            while ((scan = next_child(xml->data, xml->len, at, s.end_at, &c)) == CHILD_FOUND) {
                if (c.name_len == klen && memcmp(xml->data + c.name_at, key, klen) == 0) break;
                at = c.close_gt;
            }
        }
        if (scan == CHILD_BROKEN) {
            tiu_error_set(TIU_E_FORMAT, "%s: Document.xml: markup in the <settings> block "
                          "never closes", file);
            tiu_buf_free(&elem);
            return TIU_E_FORMAT;
        }
        if (scan == CHILD_FOUND) {
            /* The element is replaced whole, attributes included. */
            rc = splice(xml, c.lt, c.close_gt, &elem);
        } else if (s.self_closed) {
            rc = splice_open_selfclosed(xml, &s, &elem);
        } else {
            rc = splice(xml, s.end_at, s.end_at, &elem);
        }
        tiu_buf_free(&elem);
        if (rc != TIU_OK) return rc;
    }
    return TIU_OK;
}

/* Inflate cap when the header leaves uncompressed_size at zero. A deflate
   stream cannot expand more than 1032 times. */
static size_t plain_limit(const tiu_zip_entry *e, size_t stored) {
    if (e->usize) return (size_t)e->usize;
    if (stored > ((size_t)-1 - 65536) / 1032) return (size_t)-1;
    return stored * 1032 + 65536;
}

/* The patched text goes back into the envelope it came out of. The document
 * codec must take the text and hand it back byte for byte: a splice that
 * unbalanced the markup, or a construct the stream cannot carry, is refused
 * instead of written unchecked -- whatever the entry's method. Method 13 must
 * encode: the stream is on the wire. The seed and key material are the ones
 * read from the file, so a write that changes no value reproduces the stored
 * bytes exactly. */
static int patch_to_payload(const tiu_zip_entry *e, const tiu_buf *stored, const tiu_buf *plain,
                            tiu_buf *out) {
    tiu_buf tok, back;
    int rc;

    tiu_buf_init(&tok);
    tiu_buf_init(&back);
    rc = tiu_tixc_encode(plain->data, plain->len, &tok);
    if (rc == TIU_OK) {
        rc = tiu_tixc_decode(tok.data, tok.len, &back);
        if (rc == TIU_OK && (back.len != plain->len
                             || memcmp(back.data, plain->data, back.len) != 0)) {
            tiu_error_set(TIU_E_FORMAT, "the edited document does not survive the "
                          "TIXC stream unchanged");
            rc = TIU_E_FORMAT;
        }
    }
    if (rc == TIU_OK) {
        switch (e->method) {
        case 13: {
            tiu_m13_header h;

            rc = tiu_m13_parse(stored->data, stored->len, &h);
            if (rc == TIU_OK) rc = tiu_m13_encode(tok.data, tok.len, &h, out);
            break;
        }
        case 8:
            rc = tiu_deflate(plain->data, plain->len, 9, out);
            break;
        case 0:
            rc = tiu_buf_append(out, plain->data, plain->len);
            break;
        default:
            /* tiu_tns_decode_entry refused the method before any of this ran. */
            tiu_error_set(TIU_E_FORMAT, "entry %s: compression method %u is not encodable",
                          e->name, (unsigned)e->method);
            rc = TIU_E_FORMAT;
            break;
        }
    }

    tiu_buf_free(&tok);
    tiu_buf_free(&back);
    return rc;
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
    if (strcmp(z->entries[0].name, "Document.xml") != 0) {
        tiu_error_set(TIU_E_FORMAT, "first entry is \"%s\", not Document.xml", z->entries[0].name);
        return TIU_E_FORMAT;
    }
    return TIU_OK;
}

static void usage(void) {
    fprintf(stderr, "usage: ti doc settings FILE [-f] [--set KEY VALUE ...]\n");
    fprintf(stderr, "\nWithout --set, prints every setting in Document.xml as \"name = value\".\n");
    fprintf(stderr, "--set replaces the element KEY in the <settings> block, or appends it\n");
    fprintf(stderr, "before the closing tag when it is not there yet, with the value's\n");
    fprintf(stderr, "markup bytes written as references. A write asks first; -f, --force\n");
    fprintf(stderr, "answers for it. FILE \"-\" can only be read.\n");
}

/* A write replaces the document on disk, so it needs -f or a real answer.
 * stdin redirected is not an answer: a run that cannot be asked fails instead
 * of reading whatever happens to be there. */
static int confirm_rewrite(const char *file, const setting_set *sets, size_t nsets) {
    char answer[8];
    size_t k;

    if (!isatty(STDIN_FILENO)) {
        tiu_error_set(TIU_E_USAGE, "refusing to rewrite %s without -f "
                      "(stdin is not a tty)", file);
        return TIU_E_USAGE;
    }
    fprintf(stderr, "rewrite %s, setting:", file);
    for (k = 0; k < nsets; k++) fprintf(stderr, " %s", sets[k].key);
    fprintf(stderr, " [y/N] ");
    if (fgets(answer, sizeof answer, stdin) == NULL
            || (answer[0] != 'y' && answer[0] != 'Y')) {
        tiu_error_set(TIU_E_USAGE, "aborted");
        return TIU_E_USAGE;
    }
    return TIU_OK;
}

/* A key becomes an element name and a value its text: a byte that cannot sit
 * there would write a document no reader can parse. A value may carry '&',
 * '>' and '"' because apply_sets escapes them. */
static int check_pair(const setting_set *s) {
    size_t i;

    if (s->key[0] == '\0') {
        tiu_error_set(TIU_E_USAGE, "--set: the key is empty");
        return TIU_E_USAGE;
    }
    if (s->key[0] == '-' || s->key[0] == '?' || s->key[0] == '!'
            || (s->key[0] >= '0' && s->key[0] <= '9')) {
        tiu_error_set(TIU_E_USAGE, "--set: key \"%s\" cannot start with '%c'", s->key, s->key[0]);
        return TIU_E_USAGE;
    }
    for (i = 0; s->key[i] != '\0'; i++) {
        unsigned char c = (unsigned char)s->key[i];

        if (c == '<' || c == '>' || c == '/' || is_space(c)) {
            tiu_error_set(TIU_E_USAGE, "--set: key \"%s\" cannot carry a '%c'", s->key, c);
            return TIU_E_USAGE;
        }
        if (c == '=' || c == '"' || c == '\'' || c == '&' || c < 0x20) {
            tiu_error_set(TIU_E_USAGE, "--set: key \"%s\" cannot carry byte 0x%02X", s->key,
                          (unsigned)c);
            return TIU_E_USAGE;
        }
    }
    if (strchr(s->value, '<') != NULL) {
        tiu_error_set(TIU_E_USAGE, "--set: the value of \"%s\" cannot carry a '<'", s->key);
        return TIU_E_USAGE;
    }
    for (i = 0; s->value[i] != '\0'; i++) {
        unsigned char c = (unsigned char)s->value[i];

        if (c < 0x20 && c != '\t' && c != '\r' && c != '\n') {
            tiu_error_set(TIU_E_USAGE, "--set: the value of \"%s\" cannot carry byte 0x%02X",
                          s->key, (unsigned)c);
            return TIU_E_USAGE;
        }
    }
    return TIU_OK;
}

int tiu_cmd_doc_settings(int argc, char **argv) {
    const char *file = NULL;
    setting_set *sets = NULL;
    size_t nsets = 0, scap = 0;
    tiu_buf raw, stored, plain, new_stored, out;
    tiu_zip z;
    tiu_kind kind;
    bool zopen = false, opts = true, force = false;
    tiu_zip_item *items = NULL;
    tiu_buf *bufs = NULL;
    size_t k;
    int i, rc, npos = 0;

    tiu_buf_init(&raw);
    tiu_buf_init(&stored);
    tiu_buf_init(&plain);
    tiu_buf_init(&new_stored);
    tiu_buf_init(&out);
    memset(&z, 0, sizeof z);

    for (i = 0; i < argc; i++) {
        const char *a = argv[i];

        if (opts && !strcmp(a, "--")) {
            opts = false;
            continue;
        }
        if (opts && !strcmp(a, "--set")) {
            if (i + 2 >= argc) {
                tiu_error_set(TIU_E_USAGE, "--set needs a KEY and a VALUE");
                usage();
                rc = TIU_E_USAGE;
                goto done;
            }
            if (nsets == scap) {
                size_t cap = scap ? scap * 2 : 8;
                setting_set *grown = tiu_realloc(sets, cap * sizeof *grown);

                if (!grown) {
                    rc = TIU_E_IO;
                    goto done;
                }
                sets = grown;
                scap = cap;
            }
            sets[nsets].key = argv[i + 1];
            sets[nsets].value = argv[i + 2];
            nsets++;
            i += 2;
            continue;
        }
        if (opts && (!strcmp(a, "-f") || !strcmp(a, "--force"))) {
            force = true;
            continue;
        }
        if (opts && a[0] == '-' && a[1] != '\0') {
            tiu_error_set(TIU_E_USAGE, "unknown option %s", a);
            usage();
            rc = TIU_E_USAGE;
            goto done;
        }
        if (npos++) {
            tiu_error_set(TIU_E_USAGE, "unexpected argument %s", a);
            usage();
            rc = TIU_E_USAGE;
            goto done;
        }
        file = a;
    }
    if (!file) {
        usage();
        rc = TIU_E_USAGE;
        goto done;
    }
    /* A write needs a file on disk to replace; stdin is not one. */
    if (nsets != 0 && strcmp(file, "-") == 0) {
        tiu_error_set(TIU_E_USAGE, "--set cannot rewrite \"-\": stdin is not a file");
        rc = TIU_E_USAGE;
        goto done;
    }
    for (k = 0; k < nsets; k++) {
        rc = check_pair(&sets[k]);
        if (rc != TIU_OK) goto done;
    }

    rc = tiu_tns_cmd_load(file, &raw, &kind, &z, &zopen);
    if (rc != TIU_OK) goto done;
    if (!zopen) {
        tiu_error_set(TIU_E_FORMAT, "%s: %s, not a document container", file, tiu_kind_name(kind));
        rc = TIU_E_FORMAT;
        goto done;
    }
    rc = check_document(&z);
    if (rc != TIU_OK) goto done;

    /* Document.xml is entry 0; every other entry is copied as stored. */
    {
        const tiu_zip_entry *e = &z.entries[0];

        if ((size_t)e->csize > TIU_SETTINGS_MAX_PAYLOAD) {
            tiu_error_set(TIU_E_FORMAT, "entry \"%s\" declares %lu bytes, refusing", e->name,
                          (unsigned long)e->csize);
            rc = TIU_E_FORMAT;
            goto done;
        }
        rc = tiu_zip_raw(&z, e, &stored);
        if (rc == TIU_OK) rc = tiu_tns_decode_entry(e, &stored, plain_limit(e, stored.len), &plain);
        if (rc != TIU_OK) {
            char detail[TIU_ERRMSG];

            snprintf(detail, sizeof detail, "%s", tiu_error_str());
            tiu_error_set(rc, "%s: Document.xml: %s", file, detail);
            goto done;
        }

        if (nsets == 0) {
            /* Read: no block found is an empty report, not an error. */
            settings_span s;

            if (find_settings(plain.data, plain.len, 0, &s) == TIU_OK) {
                print_settings(plain.data, plain.len, &s);
            }
            rc = TIU_OK;
            goto done;
        }

        /* Write: exactly one block, found before anything is decided. */
        {
            settings_span s, more;

            rc = find_settings(plain.data, plain.len, 0, &s);
            if (rc != TIU_OK) {
                tiu_error_set(TIU_E_FORMAT, "%s: Document.xml has no <settings> block", file);
                rc = TIU_E_FORMAT;
                goto done;
            }
            if (find_settings(plain.data, plain.len, s.close_at, &more) == TIU_OK) {
                tiu_error_set(TIU_E_FORMAT, "%s: Document.xml has more than one <settings> block",
                              file);
                rc = TIU_E_FORMAT;
                goto done;
            }
        }
        rc = apply_sets(file, &plain, sets, nsets);
        if (rc != TIU_OK) goto done;

        rc = patch_to_payload(e, &stored, &plain, &new_stored);
        if (rc != TIU_OK) {
            char detail[TIU_ERRMSG];

            snprintf(detail, sizeof detail, "%s", tiu_error_str());
            tiu_error_set(rc, "%s: Document.xml: %s", file, detail);
            goto done;
        }

        items = tiu_zalloc(z.count * sizeof *items);
        bufs = tiu_zalloc(z.count * sizeof *bufs);
        if (items == NULL || bufs == NULL) {
            rc = TIU_E_IO;
            goto done;
        }
        for (k = 0; k < z.count; k++) {
            const tiu_zip_entry *x = &z.entries[k];
            tiu_zip_item *it = &items[k];

            if ((size_t)x->csize > TIU_SETTINGS_MAX_PAYLOAD) {
                tiu_error_set(TIU_E_FORMAT, "entry \"%s\" declares %lu bytes, refusing", x->name,
                              (unsigned long)x->csize);
                rc = TIU_E_FORMAT;
                goto done;
            }
            rc = tiu_zip_raw(&z, x, &bufs[k]);
            if (rc != TIU_OK) goto done;
            snprintf(it->name, sizeof it->name, "%s", x->name);
            it->data = bufs[k].data;
            it->size = bufs[k].len;
            it->method = x->method;
            it->dos_time = x->dos_time;
            it->dos_date = x->dos_date;
            it->crc32 = x->crc32;
            it->usize = x->usize;
        }
        items[0].data = new_stored.data;
        items[0].size = new_stored.len;
        /* crc32 and uncompressed size describe the readable document, the way
           verify reads them back. */
        items[0].crc32 = tiu_crc32(plain.data, plain.len);
        items[0].usize = (uint32_t)plain.len;

        /* A rewrite replaces the document on disk: -f, or a real yes. A dry
           run writes nothing, so it asks nothing. */
        if (!force && !tiu_g.dry_run) {
            rc = confirm_rewrite(file, sets, nsets);
            if (rc != TIU_OK) goto done;
        }
        rc = tiu_zip_write(items, z.count, z.version, &out);
        if (rc != TIU_OK) goto done;
        rc = tiu_check_write(file);
        if (rc != TIU_OK) goto done;
        if (!tiu_g.dry_run) rc = tiu_write_atomic(file, out.data, out.len);
        if (rc != TIU_OK) goto done;
        if (!tiu_g.dry_run) tiu_progress("wrote %d settings into %s", (int)nsets, file);
    }

done:
    tiu_free(sets);
    if (bufs != NULL) {
        for (k = 0; k < z.count; k++) tiu_buf_free(&bufs[k]);
        tiu_free(bufs);
    }
    tiu_free(items);
    if (zopen) tiu_zip_close(&z);
    tiu_buf_free(&out);
    tiu_buf_free(&new_stored);
    tiu_buf_free(&plain);
    tiu_buf_free(&stored);
    tiu_buf_free(&raw);
    return rc;
}
