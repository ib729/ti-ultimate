/*
 * TIXC0100 compressed-XML codec, both directions.
 *
 * A token stream is
 *
 *     "TIXC" <4 digits> "-" <XML version> "?>" <body>
 *
 * and the body carries a whole XML document:
 *
 *   - opening tags are copied literally;
 *   - a closing tag becomes 0x0E <id>, the id being the byte-wide number of the
 *     matching opening tag, handed out 0-based in the order the opening tags
 *     are seen.  Ids of 256 and above fall back to the literal "</name>", which
 *     is why a decode has to understand literal close tags too;
 *   - 0x0C <i> opens an element whose name comes from a 256-entry dictionary of
 *     the literal names met so far, and 0x0F <i> does the same for an attribute
 *     name.  Both are decode-only here: this encoder writes literal names,
 *     which every reader of the format accepts;
 *   - text and attribute values are packed.  Printable ASCII is literal, runs
 *     of frequent characters may use two 32-entry nibble alphabets, and
 *     anything else is a UTF-8 escape: 0x01..0x07 + one byte for U+0080..U+07FF,
 *     0x80 + two bytes for U+0800..U+FFFF, 0x08 + three bytes above that.  All
 *     of them are high byte first;
 *   - a CDATA section travels verbatim, markers included.  A literal "]]>"
 *     cannot sit in a section body, because it would end the section; a script
 *     that contains one is written as two sections ("]]" then "><![CDATA[>"),
 *     which this encoder copies through unchanged.
 *
 * The two directions are exact inverses: whatever encode accepts, decode gives
 * back byte for byte, and whatever decode produces, encode accepts.  That costs
 * some strictness on the way in, because the stream cannot carry everything an
 * XML file can:
 *
 *   - the declaration must read <?xml version="<v>" encoding="UTF-8" ?> with
 *     single spaces, because that is the shape the reader writes back;
 *   - only spaces may separate the parts of a tag, and no space may sit around
 *     an attribute's '='; a tab or a newline between attributes has no
 *     representation, and the reader would take it for part of a name;
 *   - comments, doctypes and processing instructions are refused;
 *   - the body must start at the root element, and every element has to be
 *     closed again, because the reader picks the body up at the root and would
 *     reject a document that still has elements open at the end.
 *
 * Written from the wire format described in .scan/tns-tool-wasm-formats.md.md
 * sections 5.11-5.13 and .scan/luna.md.md section 5.2.
 */
#include "tixc/tixc.h"
#include "common/err.h"
#include <stdarg.h>
#include <stdio.h>
#include <string.h>

/* Opening tags nested deeper than this are refused, in both directions. */
#define TIXC_MAX_DEPTH 100
/* Names remembered for the 0x0C / 0x0F dictionary references. */
#define TIXC_DICT_MAX 256

/* Nibble alphabets of the packed text layer.  Index 10 is the run-end control
   character of the ETA alphabet and the extended-bank control of the digit one;
   index 15 is the other way round.  Neither control character is ever output. */
static const char tixc_eta[] = " etaionsrhAlcduFmfpgybwvkxqjz,.'";
static const char tixc_digit[] = "0123456789AN,.EFx; (){}[]^+-/*PB";
_Static_assert(sizeof tixc_eta == 33, "eta alphabet has 32 nibbles");
_Static_assert(sizeof tixc_digit == 33, "digit alphabet has 32 nibbles");

/* CDATA markers, minus the "<" that got us here. */
static const char tixc_cdata_open[] = "<![CDATA[";

enum {
    TIXC_TX_PLAIN = 0,
    TIXC_TX_ETA_PAIR,
    TIXC_TX_ETA_EXT,
    TIXC_TX_DIGIT_PAIR,
    TIXC_TX_DIGIT_EXT,
    TIXC_TX_UTF2,
    TIXC_TX_UTF3_HIGH,
    TIXC_TX_UTF3_LOW,
    TIXC_TX_UTF4_HIGH,
    TIXC_TX_UTF4_MID,
    TIXC_TX_UTF4_LOW
};

enum {
    TIXC_ST_BODY = 0,     /* content: text or the start of markup */
    TIXC_ST_LT,           /* saw "<" in content */
    TIXC_ST_NAME,         /* inside a literal tag name */
    TIXC_ST_ATTR_NAME,    /* inside an attribute name */
    TIXC_ST_ATTR_EQ,      /* after '=' */
    TIXC_ST_ATTR_VAL,     /* inside an attribute value */
    TIXC_ST_AFTER_VAL,    /* after the closing quote of a value */
    TIXC_ST_SELFCLOSE,    /* saw '/' in a tag, expect '>' */
    TIXC_ST_LITERAL,      /* literal close tag, copy up to '>' */
    TIXC_ST_TAGREF,       /* need a tag dictionary index after 0x0C */
    TIXC_ST_CLOSEREF,     /* need an opening-tag id after 0x0E */
    TIXC_ST_ATTRREF,      /* need an attribute dictionary index after 0x0F */
    TIXC_ST_AFTER_TAGREF, /* after 0x0C <i>, no '>' seen yet */
    TIXC_ST_CDATA_OPEN,   /* matching "<![CDATA[" */
    TIXC_ST_CDATA,        /* inside a CDATA section */
    TIXC_ST_CDATA_CLOSE   /* matching "]]>" */
};

typedef struct {
    int state;
    unsigned left;    /* 3-byte escapes still queued in the run */
    unsigned hold;    /* pending payload byte(s) */
    unsigned hold2;
} tixc_text;

typedef struct {
    const char *p;
    size_t len;
} tixc_name;

typedef struct {
    const char *p;
    size_t len;
    unsigned id;
} tixc_frame;

/* Buffer writer that remembers the first failure, so the parsers can stay
   linear instead of checking every single byte. */
typedef struct {
    tiu_buf *b;
    int rc;
    size_t cap; /* 0 means unbounded; else hard output ceiling */
} tixc_out;

static int tixc_error(const char *fmt, ...) {
    char msg[TIU_ERRMSG];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(msg, sizeof msg, fmt, ap);
    va_end(ap);
    tiu_error_set(TIU_E_FORMAT, "%s", msg);
    return TIU_E_FORMAT;
}

static void out_raw(tixc_out *o, const void *p, size_t n) {
    if (o->rc != TIU_OK) return;
    if (o->cap && o->b->len + n > o->cap) {
        o->rc = tixc_error("tixc: expansion exceeds the %zu byte ceiling", o->cap);
        return;
    }
    o->rc = tiu_buf_append(o->b, p, n);
}

static void out_lit(tixc_out *o, const char *s) { out_raw(o, s, strlen(s)); }

static void out_u8(tixc_out *o, unsigned v) {
    uint8_t c = (uint8_t)v;
    out_raw(o, &c, 1);
}

static void out_utf8(tixc_out *o, unsigned cp) {
    uint8_t t[4];
    size_t k;
    if (cp < 0x800) {
        t[0] = (uint8_t)(0xC0 | (cp >> 6));
        t[1] = (uint8_t)(0x80 | (cp & 0x3F));
        k = 2;
    } else if (cp < 0x10000) {
        t[0] = (uint8_t)(0xE0 | (cp >> 12));
        t[1] = (uint8_t)(0x80 | ((cp >> 6) & 0x3F));
        t[2] = (uint8_t)(0x80 | (cp & 0x3F));
        k = 3;
    } else {
        t[0] = (uint8_t)(0xF0 | (cp >> 18));
        t[1] = (uint8_t)(0x80 | ((cp >> 12) & 0x3F));
        t[2] = (uint8_t)(0x80 | ((cp >> 6) & 0x3F));
        t[3] = (uint8_t)(0x80 | (cp & 0x3F));
        k = 4;
    }
    out_raw(o, t, k);
}

/* The digit alphabet carries four glyphs that do not stand for themselves. */
static void out_digit(tixc_out *o, char c) {
    switch (c) {
    case 'N': out_raw(o, "\xE2\x88\x92", 3); break; /* U+2212 MINUS SIGN */
    case 'E': out_raw(o, "\xEF\x80\x80", 3); break; /* U+F000 private use */
    case 'P': out_raw(o, "))", 2); break;
    case 'B': out_raw(o, "][", 2); break;
    default: out_u8(o, (unsigned char)c); break;
    }
}

static void text_reset(tixc_text *t) {
    t->state = TIXC_TX_PLAIN;
    t->left = 0;
    t->hold = 0;
    t->hold2 = 0;
}

/* One byte of the packed text layer.  Returns TIU_E_FORMAT on a byte the format
   does not define. */
static int text_byte(tixc_text *t, uint8_t b, tixc_out *o) {
    switch (t->state) {
    case TIXC_TX_PLAIN:
        if (b == 0x09 || b == 0x0A || b == 0x0D) return (out_u8(o, b), o->rc);
        if (b >= 0x10 && b <= 0x7E) return (out_u8(o, b), o->rc);
        if (b <= 0x07) { /* 2-byte UTF-8, high byte first */
            t->hold = b;
            t->state = TIXC_TX_UTF2;
            return TIU_OK;
        }
        if (b == 0x08) { /* 4-byte UTF-8, three payload bytes */
            t->state = TIXC_TX_UTF4_HIGH;
            return TIU_OK;
        }
        if (b >= 0x80 && b <= 0x8F) { /* run of 3-byte UTF-8 characters */
            t->left = (unsigned)(b & 0x0F) + 1;
            t->state = TIXC_TX_UTF3_HIGH;
            return TIU_OK;
        }
        if (b >= 0xA0 && b <= 0xAF) {
            unsigned i = b & 0x0F;
            if (i == 15) { t->state = TIXC_TX_ETA_EXT; return TIU_OK; }
            if (i == 10) { t->state = TIXC_TX_PLAIN; return TIU_OK; }
            t->state = TIXC_TX_ETA_PAIR;
            return (out_u8(o, (unsigned char)tixc_eta[i]), o->rc);
        }
        if (b >= 0xF0) {
            unsigned i = b & 0x0F;
            if (i == 10) { t->state = TIXC_TX_DIGIT_EXT; return TIU_OK; }
            if (i == 15) { t->state = TIXC_TX_PLAIN; return TIU_OK; }
            t->state = TIXC_TX_DIGIT_PAIR;
            out_digit(o, tixc_digit[i]);
            return o->rc;
        }
        return tixc_error("tixc: unsupported text control byte 0x%02X", (unsigned)b);

    case TIXC_TX_ETA_PAIR: {
        char hi = tixc_eta[b >> 4];
        char lo;
        if (hi == 'F') return (out_u8(o, (unsigned char)tixc_eta[(b & 0x0F) + 16]), o->rc);
        if (hi == 'A') { t->state = TIXC_TX_PLAIN; return TIU_OK; }
        out_u8(o, (unsigned char)hi);
        lo = tixc_eta[b & 0x0F];
        if (lo == 'F') { t->state = TIXC_TX_ETA_EXT; return o->rc; }
        if (lo == 'A') { t->state = TIXC_TX_PLAIN; return o->rc; }
        out_u8(o, (unsigned char)lo);
        return o->rc;
    }

    case TIXC_TX_ETA_EXT: {
        char lo;
        out_u8(o, (unsigned char)tixc_eta[(b >> 4) + 16]);
        lo = tixc_eta[b & 0x0F];
        if (lo == 'F') return o->rc;
        if (lo == 'A') { t->state = TIXC_TX_PLAIN; return o->rc; }
        t->state = TIXC_TX_ETA_PAIR;
        out_u8(o, (unsigned char)lo);
        return o->rc;
    }

    case TIXC_TX_DIGIT_PAIR: {
        char hi = tixc_digit[b >> 4];
        char lo;
        if (hi == 'A') { out_digit(o, tixc_digit[(b & 0x0F) + 16]); return o->rc; }
        if (hi == 'F') { t->state = TIXC_TX_PLAIN; return TIU_OK; }
        out_digit(o, hi);
        lo = tixc_digit[b & 0x0F];
        if (lo == 'A') { t->state = TIXC_TX_DIGIT_EXT; return o->rc; }
        if (lo == 'F') { t->state = TIXC_TX_PLAIN; return o->rc; }
        out_digit(o, lo);
        return o->rc;
    }

    case TIXC_TX_DIGIT_EXT: {
        char lo;
        out_digit(o, tixc_digit[(b >> 4) + 16]);
        lo = tixc_digit[b & 0x0F];
        if (lo == 'A') return o->rc;
        if (lo == 'F') { t->state = TIXC_TX_PLAIN; return o->rc; }
        t->state = TIXC_TX_DIGIT_PAIR;
        out_digit(o, lo);
        return o->rc;
    }

    case TIXC_TX_UTF2: {
        unsigned cp = (t->hold << 8) | b;
        t->state = TIXC_TX_PLAIN;
        t->hold = 0;
        if (cp < 0x80) return tixc_error("tixc: overlong 2-byte text escape");
        out_utf8(o, cp);
        return o->rc;
    }

    case TIXC_TX_UTF3_HIGH:
        t->hold = b;
        t->state = TIXC_TX_UTF3_LOW;
        return TIU_OK;

    case TIXC_TX_UTF3_LOW: {
        unsigned cp = (t->hold << 8) | b;
        t->hold = 0;
        if (cp < 0x800 || (cp >= 0xD800 && cp <= 0xDFFF))
            return tixc_error("tixc: invalid 3-byte text escape U+%04X", cp);
        if (t->left > 1) {
            t->left--;
            t->state = TIXC_TX_UTF3_HIGH;
        } else {
            t->left = 0;
            t->state = TIXC_TX_PLAIN;
        }
        out_utf8(o, cp);
        return o->rc;
    }

    case TIXC_TX_UTF4_HIGH:
        t->hold = b;
        t->state = TIXC_TX_UTF4_MID;
        return TIU_OK;

    case TIXC_TX_UTF4_MID:
        t->hold2 = b;
        t->state = TIXC_TX_UTF4_LOW;
        return TIU_OK;

    case TIXC_TX_UTF4_LOW: {
        unsigned cp = (t->hold << 16) | (t->hold2 << 8) | b;
        t->hold = 0;
        t->hold2 = 0;
        t->state = TIXC_TX_PLAIN;
        if (cp < 0x10000 || cp > 0x10FFFF)
            return tixc_error("tixc: invalid 4-byte text escape U+%X", cp);
        out_utf8(o, cp);
        return o->rc;
    }

    default:
        return tixc_error("tixc: text decoder in an impossible state");
    }
}

static void dict_add(tixc_name *dict, size_t *count, const char *p, size_t len) {
    if (*count >= TIXC_DICT_MAX) return;
    dict[*count].p = p;
    dict[*count].len = len;
    (*count)++;
}

/* An opening tag was completed: it burns an id and, unless it closed itself,
   stays on the stack until its closing tag shows up. */
static int push_tag(tixc_frame *stack, size_t *depth, unsigned *next_id,
                    const char *name, size_t len) {
    if (*depth >= TIXC_MAX_DEPTH)
        return tixc_error("tixc: nesting deeper than %d elements", TIXC_MAX_DEPTH);
    stack[*depth].p = name;
    stack[*depth].len = len;
    stack[*depth].id = (*next_id)++;
    (*depth)++;
    return TIU_OK;
}

/* "TIXC" <digits> "-" <version> "?>" -- returning the offset of the version and
   of the first body byte. */
static int parse_header(const uint8_t *d, size_t n, size_t *body, size_t *ver_at, size_t *ver_len) {
    size_t pos, start;
    if (n < 8 || memcmp(d, "TIXC", 4) != 0)
        return tixc_error("tixc: stream does not start with \"TIXC\"");
    pos = 4;
    while (pos < n && d[pos] >= '0' && d[pos] <= '9') pos++;
    if (pos == 4) return tixc_error("tixc: TIXC header has no stream version digits");
    if (pos >= n || d[pos] != '-') return tixc_error("tixc: malformed TIXC header");
    start = ++pos;
    while (pos < n && d[pos] != '?') {
        if (d[pos] < 0x20 || d[pos] > 0x7E)
            return tixc_error("tixc: malformed XML version in the TIXC header");
        pos++;
    }
    if (pos + 1 >= n || d[pos] != '?' || d[pos + 1] != '>')
        return tixc_error("tixc: TIXC header is not terminated by \"?>\"");
    *ver_at = start;
    *ver_len = pos - start;
    if (*ver_len == 0 || *ver_len > 15)
        return tixc_error("tixc: XML version in the TIXC header is empty or too long");
    *body = pos + 2;
    return TIU_OK;
}

int tiu_tixc_decode(const void *in, size_t n, tiu_buf *out) {
    const uint8_t *d = (const uint8_t *)in;
    tixc_name tags[TIXC_DICT_MAX];
    tixc_name attrs[TIXC_DICT_MAX];
    tixc_frame stack[TIXC_MAX_DEPTH];
    tixc_text tx;
    tixc_out o;
    tiu_buf x;
    size_t ntags = 0, nattrs = 0, nframes = 0;
    size_t pos = 0, ver_at = 0, ver_len = 0, tok = 0, name_len = 0, cd = 0;
    int tok_space = 1; /* the attribute token so far is padding only */
    const char *name = NULL;
    unsigned next_id = 0;
    int rooted = 0;
    int st = TIXC_ST_NAME, rc = TIU_OK;

    if (!in || !out) {
        tiu_error_set(TIU_E_USAGE, "tixc: no input or output buffer");
        return TIU_E_USAGE;
    }
    tiu_buf_init(&x);
    o.b = &x;
    o.rc = TIU_OK;
    /* A 2-byte dictionary reference re-emits a name of the input's choosing,
       so expansion is not linear in a hostile stream. 16x plus slack is far
       above any real document and still bounds a bomb. */
    o.cap = n > (SIZE_MAX - 65536) / 16 ? 0 : 16 * n + 65536;
    text_reset(&tx);

    rc = parse_header(d, n, &pos, &ver_at, &ver_len);
    if (rc != TIU_OK) goto done;
    out_lit(&o, "<?xml version=\"");
    out_raw(&o, d + ver_at, ver_len);
    out_lit(&o, "\" encoding=\"UTF-8\" ?>");

    /* The body always resumes at the root element, never mid-document. */
    if (pos >= n || d[pos] != '<') {
        rc = tixc_error("tixc: token body does not start with the root element");
        goto done;
    }
    out_u8(&o, '<');
    pos++;
    text_reset(&tx);
    st = TIXC_ST_LT;

    while (pos < n) {
        uint8_t b = d[pos];
        switch (st) {
        case TIXC_ST_BODY:
            if (tx.state != TIXC_TX_PLAIN) {
                rc = text_byte(&tx, b, &o);
                if (rc != TIU_OK) goto done;
                pos++;
            } else if (b == '<') {
                out_u8(&o, '<');
                pos++;
                st = TIXC_ST_LT;
            } else if (b == 0x0C) {
                pos++;
                st = TIXC_ST_TAGREF;
            } else if (b == 0x0E) {
                pos++;
                st = TIXC_ST_CLOSEREF;
            } else {
                rc = text_byte(&tx, b, &o);
                if (rc != TIU_OK) goto done;
                pos++;
            }
            break;

        case TIXC_ST_LT:
            if (b == '!') {
                out_u8(&o, b);
                pos++;
                cd = 2; /* "<!" already matched */
                st = TIXC_ST_CDATA_OPEN;
            } else if (b == '/') {
                out_u8(&o, b);
                pos++;
                name = (const char *)d + pos;
                name_len = 0;
                st = TIXC_ST_LITERAL;
            } else if (b == '?' || b == '-') {
                /* No tag name starts with these: read back, they would look
                   like a processing instruction or a comment. */
                rc = tixc_error("tixc: byte 0x%02X cannot start a tag name", (unsigned)b);
                goto done;
            } else {
                name = (const char *)d + pos;
                name_len = 0;
                rooted = 1;
                st = TIXC_ST_NAME;
            }
            break;

        case TIXC_ST_NAME:
            if (b != 0x20 && b != 0x3E && b != 0x2F && b != 0x0E && b != 0x0F) {
                /* The same byte set the encoder accepts, so that anything the
                   decoder produces can be encoded again. */
                if (b < 0x21 || b == '<') {
                    rc = tixc_error("tixc: byte 0x%02X cannot appear in a tag name", (unsigned)b);
                    goto done;
                }
                out_u8(&o, b);
                name_len++;
                pos++;
                break;
            }
            if (name_len == 0) {
                rc = tixc_error("tixc: empty tag name at offset %zu", pos);
                goto done;
            }
            dict_add(tags, &ntags, name, name_len);
            if (b == 0x20) {
                out_u8(&o, ' ');
                pos++;
                tok = pos;
                tok_space = 1;
                st = TIXC_ST_ATTR_NAME;
            } else if (b == 0x3E) {
                out_u8(&o, '>');
                pos++;
                rc = push_tag(stack, &nframes, &next_id, name, name_len);
                if (rc != TIU_OK) goto done;
                text_reset(&tx);
                st = TIXC_ST_BODY;
            } else if (b == 0x2F) {
                pos++;
                st = TIXC_ST_SELFCLOSE;
            } else if (b == 0x0E) {
                /* the '>' of the opening tag is implied, its close follows */
                out_u8(&o, '>');
                pos++;
                rc = push_tag(stack, &nframes, &next_id, name, name_len);
                if (rc != TIU_OK) goto done;
                st = TIXC_ST_CLOSEREF;
            } else {
                out_u8(&o, ' ');
                pos++;
                st = TIXC_ST_ATTRREF;
            }
            break;

        case TIXC_ST_ATTR_NAME:
            if (b == '=') {
                if (tok_space) {
                    rc = tixc_error("tixc: empty attribute name at offset %zu", tok);
                    goto done;
                }
                out_u8(&o, '=');
                dict_add(attrs, &nattrs, (const char *)d + tok, pos - tok);
                pos++;
                st = TIXC_ST_ATTR_EQ;
            } else if (b == '/' || b == '>') {
                /* Padding spaces only: a name here would be an attribute
                   without a value, which is not part of the format. */
                if (!tok_space) {
                    rc = tixc_error("tixc: attribute without a value at offset %zu", tok);
                    goto done;
                }
                if (b == '/') {
                    pos++;
                    st = TIXC_ST_SELFCLOSE;
                } else {
                    out_u8(&o, '>');
                    pos++;
                    rc = push_tag(stack, &nframes, &next_id, name, name_len);
                    if (rc != TIU_OK) goto done;
                    text_reset(&tx);
                    st = TIXC_ST_BODY;
                }
            } else if (b == ' ') {
                /* Padding is allowed before the name, never inside it. */
                if (!tok_space) {
                    rc = tixc_error("tixc: space inside an attribute name at offset %zu", pos);
                    goto done;
                }
                out_u8(&o, b);
                pos++;
            } else {
                if (b < 0x21 || b == '<') {
                    rc = tixc_error("tixc: byte 0x%02X cannot appear in an attribute name",
                                    (unsigned)b);
                    goto done;
                }
                out_u8(&o, b);
                tok_space = 0;
                pos++;
            }
            break;

        case TIXC_ST_ATTR_EQ:
            if (b == '"') {
                out_u8(&o, '"');
                text_reset(&tx);
                pos++;
                st = TIXC_ST_ATTR_VAL;
            } else if (b == ' ') {
                pos++;
            } else {
                rc = tixc_error("tixc: expected '\"' after '=' at offset %zu", pos);
                goto done;
            }
            break;

        case TIXC_ST_ATTR_VAL:
            if (b == '"' && tx.state == TIXC_TX_PLAIN) {
                out_u8(&o, '"');
                pos++;
                st = TIXC_ST_AFTER_VAL;
            } else {
                rc = text_byte(&tx, b, &o);
                if (rc != TIU_OK) goto done;
                pos++;
            }
            break;

        case TIXC_ST_AFTER_VAL:
            if (b == '>') {
                out_u8(&o, '>');
                pos++;
                rc = push_tag(stack, &nframes, &next_id, name, name_len);
                if (rc != TIU_OK) goto done;
                text_reset(&tx);
                st = TIXC_ST_BODY;
            } else if (b == '/') {
                pos++;
                st = TIXC_ST_SELFCLOSE;
            } else if (b == ' ') {
                out_u8(&o, ' ');
                pos++;
                tok = pos;
                tok_space = 1;
                st = TIXC_ST_ATTR_NAME;
            } else if (b == 0x0F) {
                out_u8(&o, ' ');
                pos++;
                st = TIXC_ST_ATTRREF;
            } else {
                rc = tixc_error("tixc: unexpected byte 0x%02X after an attribute value", (unsigned)b);
                goto done;
            }
            break;

        case TIXC_ST_SELFCLOSE:
            if (b != '>') {
                rc = tixc_error("tixc: expected '>' after '/' in a tag");
                goto done;
            }
            out_lit(&o, "/>");
            pos++;
            next_id++; /* a self-closing tag still burns an opening-tag id */
            text_reset(&tx);
            st = TIXC_ST_BODY;
            break;

        case TIXC_ST_LITERAL:
            out_u8(&o, b);
            pos++;
            if (b != '>') {
                name_len++;
                break;
            }
            if (nframes == 0) {
                rc = tixc_error("tixc: literal close tag with no open element");
                goto done;
            }
            if (stack[nframes - 1].len != name_len ||
                memcmp(stack[nframes - 1].p, name, name_len) != 0) {
                rc = tixc_error("tixc: literal close tag does not match the open element");
                goto done;
            }
            nframes--;
            text_reset(&tx);
            st = TIXC_ST_BODY;
            break;

        case TIXC_ST_TAGREF:
            if (b >= ntags) {
                rc = tixc_error("tixc: tag dictionary reference %u out of range", (unsigned)b);
                goto done;
            }
            out_u8(&o, '<');
            out_raw(&o, tags[b].p, tags[b].len);
            name = tags[b].p;
            name_len = tags[b].len;
            rooted = 1;
            pos++;
            st = TIXC_ST_AFTER_TAGREF;
            break;

        case TIXC_ST_AFTER_TAGREF:
            if (b == ' ') {
                out_u8(&o, ' ');
                pos++;
                tok = pos;
                tok_space = 1;
                st = TIXC_ST_ATTR_NAME;
            } else if (b == '/') {
                pos++;
                st = TIXC_ST_SELFCLOSE;
            } else if (b == 0x0F) {
                out_u8(&o, ' ');
                pos++;
                st = TIXC_ST_ATTRREF;
            } else {
                /* the '>' is implied, this byte is the first of the content */
                out_u8(&o, '>');
                rc = push_tag(stack, &nframes, &next_id, name, name_len);
                if (rc != TIU_OK) goto done;
                text_reset(&tx);
                st = TIXC_ST_BODY;
            }
            break;

        case TIXC_ST_ATTRREF:
            if (b >= nattrs) {
                rc = tixc_error("tixc: attribute dictionary reference %u out of range", (unsigned)b);
                goto done;
            }
            out_raw(&o, attrs[b].p, attrs[b].len);
            out_lit(&o, "=\"");
            pos++;
            text_reset(&tx);
            st = TIXC_ST_ATTR_VAL;
            break;

        case TIXC_ST_CLOSEREF: {
            tixc_frame *f;
            if (nframes == 0) {
                rc = tixc_error("tixc: close reference %u with no open element", (unsigned)b);
                goto done;
            }
            f = &stack[nframes - 1];
            if (f->id != (unsigned)b) {
                /* Writers that number close tags by dictionary entry rather
                   than by opening tag are still readable: same element. */
                if (!(b < ntags && tags[b].len == f->len &&
                      memcmp(tags[b].p, f->p, f->len) == 0)) {
                    rc = tixc_error("tixc: close reference %u does not match the open element", (unsigned)b);
                    goto done;
                }
            }
            out_raw(&o, "</", 2);
            out_raw(&o, f->p, f->len);
            out_u8(&o, '>');
            nframes--;
            pos++;
            text_reset(&tx);
            st = TIXC_ST_BODY;
            break;
        }

        case TIXC_ST_CDATA_OPEN:
            if (b != (uint8_t)tixc_cdata_open[cd]) {
                rc = tixc_error("tixc: invalid CDATA opener at offset %zu", pos);
                goto done;
            }
            out_u8(&o, b);
            pos++;
            cd++;
            if (cd == sizeof tixc_cdata_open - 1) st = TIXC_ST_CDATA;
            break;

        case TIXC_ST_CDATA:
            out_u8(&o, b);
            pos++;
            if (b == ']') {
                cd = 1;
                st = TIXC_ST_CDATA_CLOSE;
            }
            break;

        case TIXC_ST_CDATA_CLOSE:
            out_u8(&o, b);
            pos++;
            if (b == ']') {
                cd++;
            } else if (b == '>' && cd >= 2) {
                cd = 0;
                text_reset(&tx);
                st = TIXC_ST_BODY;
            } else {
                cd = 0;
                st = TIXC_ST_CDATA;
            }
            break;

        default:
            rc = tixc_error("tixc: parser in an impossible state");
            goto done;
        }
    }

done:
    if (rc == TIU_OK && o.rc != TIU_OK) rc = o.rc;
    if (rc == TIU_OK) {
        if (st != TIXC_ST_BODY || tx.state != TIXC_TX_PLAIN)
            rc = tixc_error("tixc: TIXC stream ends in the middle of a token");
        else if (nframes != 0)
            rc = tixc_error("tixc: TIXC stream ends with %zu element(s) still open", nframes);
        else if (!rooted)
            rc = tixc_error("tixc: token body has no root element");
    }
    if (rc == TIU_OK) rc = tiu_buf_append(out, x.data, x.len);
    tiu_buf_free(&x);
    return rc;
}

/* ------------------------------------------------------------------ encode */

/* A start tag is separated by single spaces only: the reader has no state for
   a tab or a newline inside a tag, so the writer must not invent one. */
static int is_space(uint8_t c) { return c == ' '; }

static int starts_with(const uint8_t *s, size_t n, size_t pos, const char *lit) {
    size_t l = strlen(lit);
    return pos <= n && n - pos >= l && memcmp(s + pos, lit, l) == 0;
}

/* Text and attribute values: literal ASCII and UTF-8 escapes, nothing else. */
static int enc_text(tixc_out *o, const uint8_t *p, size_t n) {
    size_t i = 0;
    while (i < n) {
        uint8_t b = p[i];
        unsigned cp;
        size_t k, j;
        if (b < 0x80) {
            /* 0x09, 0x0A, 0x0D and 0x20..0x7E are XML text; 0x10..0x1F are not,
               but the text layer leaves them literal and a stream that carries
               one would otherwise decode into a document that cannot encode. */
            if ((b >= 0x20 && b <= 0x7E) || b == 0x09 || b == 0x0A || b == 0x0D ||
                (b >= 0x10 && b <= 0x1F)) {
                out_u8(o, b);
                i++;
                continue;
            }
            return tixc_error("tixc: text byte 0x%02X cannot be encoded", (unsigned)b);
        }
        if (b >= 0xC2 && b <= 0xDF) {
            k = 2;
        } else if (b >= 0xE0 && b <= 0xEF) {
            k = 3;
        } else if (b >= 0xF0 && b <= 0xF4) {
            k = 4;
        } else {
            return tixc_error("tixc: invalid UTF-8 lead byte 0x%02X in text", (unsigned)b);
        }
        if (n - i < k) return tixc_error("tixc: truncated UTF-8 sequence in text");
        for (j = 1; j < k; j++) {
            if ((p[i + j] & 0xC0) != 0x80)
                return tixc_error("tixc: invalid UTF-8 continuation byte in text");
        }
        if (k == 2) {
            cp = ((unsigned)(b & 0x1F) << 6) | (unsigned)(p[i + 1] & 0x3F);
            out_u8(o, (cp >> 8) & 0xFF); /* 0x00..0x07, high byte first */
            out_u8(o, cp & 0xFF);
        } else if (k == 3) {
            cp = ((unsigned)(b & 0x0F) << 12) | ((unsigned)(p[i + 1] & 0x3F) << 6) |
                 (unsigned)(p[i + 2] & 0x3F);
            if (cp < 0x800 || (cp >= 0xD800 && cp <= 0xDFFF))
                return tixc_error("tixc: invalid UTF-8 3-byte sequence in text");
            out_u8(o, 0x80);
            out_u8(o, (cp >> 8) & 0xFF);
            out_u8(o, cp & 0xFF);
        } else {
            cp = ((unsigned)(b & 0x07) << 18) | ((unsigned)(p[i + 1] & 0x3F) << 12) |
                 ((unsigned)(p[i + 2] & 0x3F) << 6) | (unsigned)(p[i + 3] & 0x3F);
            if (cp < 0x10000 || cp > 0x10FFFF)
                return tixc_error("tixc: invalid UTF-8 4-byte sequence in text");
            out_u8(o, 0x08);
            out_u8(o, (cp >> 16) & 0xFF);
            out_u8(o, (cp >> 8) & 0xFF);
            out_u8(o, cp & 0xFF);
        }
        i += k;
    }
    return o->rc;
}

/* The declaration has to read exactly <?xml version="<v>" encoding="UTF-8" ?>
   because that is the shape the decoder writes back; anything else would come
   back normalised instead of unchanged. */
static int parse_decl(const uint8_t *s, size_t n, size_t *body, size_t *ver_at, size_t *ver_len) {
    static const char decl_open[] = "<?xml version=\"";
    static const char decl_close[] = "\" encoding=\"UTF-8\" ?>";
    size_t pos = 0, start;
    if (n >= 3 && s[0] == 0xEF && s[1] == 0xBB && s[2] == 0xBF) pos = 3; /* UTF-8 BOM */
    if (!starts_with(s, n, pos, decl_open))
        return tixc_error("tixc: XML must open with <?xml version=\"...\" encoding=\"UTF-8\" ?>");
    pos += sizeof decl_open - 1;
    start = pos;
    while (pos < n && s[pos] != '"') {
        if (s[pos] < 0x20 || s[pos] > 0x7E || s[pos] == '?')
            return tixc_error("tixc: unsupported character in the XML version");
        pos++;
    }
    if (pos >= n) return tixc_error("tixc: unterminated XML declaration");
    *ver_at = start;
    *ver_len = pos - start;
    if (*ver_len == 0 || *ver_len > 15)
        return tixc_error("tixc: XML version must be 1 to 15 characters");
    if (!starts_with(s, n, pos, decl_close))
        return tixc_error("tixc: XML declaration must read <?xml version=\"...\" "
                          "encoding=\"UTF-8\" ?>");
    *body = pos + sizeof decl_close - 1;
    return TIU_OK;
}

int tiu_tixc_encode(const void *xml, size_t n, tiu_buf *out) {
    const uint8_t *s = (const uint8_t *)xml;
    tixc_frame stack[TIXC_MAX_DEPTH];
    tixc_out o;
    tiu_buf x;
    size_t pos = 0, depth = 0, ver_at = 0, ver_len = 0;
    unsigned next_id = 0;
    int rooted = 0;
    int rc = TIU_OK;

    if (!xml || !out) {
        tiu_error_set(TIU_E_USAGE, "tixc: no input or output buffer");
        return TIU_E_USAGE;
    }
    tiu_buf_init(&x);
    o.b = &x;
    o.rc = TIU_OK;
    /* A 2-byte dictionary reference re-emits a name of the input's choosing,
       so expansion is not linear in a hostile stream. 16x plus slack is far
       above any real document and still bounds a bomb. */
    o.cap = n > (SIZE_MAX - 65536) / 16 ? 0 : 16 * n + 65536;

    rc = parse_decl(s, n, &pos, &ver_at, &ver_len);
    if (rc != TIU_OK) goto done;
    /* The reader picks the token body up at the root element, so text before
       the root has no representation in the stream. */
    if (pos >= n || s[pos] != '<') {
        rc = tixc_error("tixc: the document body must start with the root element");
        goto done;
    }
    out_lit(&o, "TIXC0100-");
    out_raw(&o, s + ver_at, ver_len);
    out_lit(&o, "?>");

    while (pos < n) {
        if (s[pos] != '<') {
            size_t end = pos;
            while (end < n && s[end] != '<') end++;
            rc = enc_text(&o, s + pos, end - pos);
            if (rc != TIU_OK) goto done;
            pos = end;
            continue;
        }
        if (starts_with(s, n, pos, "<!--")) {
            rc = tixc_error("tixc: XML comments are not supported");
            goto done;
        }
        if (pos + 1 >= n) {
            rc = tixc_error("tixc: XML ends inside a tag");
            goto done;
        }
        if (s[pos + 1] == '/') {
            /* closing tag */
            size_t end = pos + 2, clen;
            tixc_frame *f;
            while (end < n && s[end] != '>') end++;
            if (end >= n) {
                rc = tixc_error("tixc: unterminated close tag at offset %zu", pos);
                goto done;
            }
            if (depth == 0) {
                rc = tixc_error("tixc: close tag at offset %zu has no open element", pos);
                goto done;
            }
            clen = end - (pos + 2);
            f = &stack[depth - 1];
            if (f->len != clen || memcmp(f->p, s + pos + 2, clen) != 0) {
                rc = tixc_error("tixc: close tag at offset %zu does not match the open element", pos);
                goto done;
            }
            if (f->id < TIXC_DICT_MAX) {
                out_u8(&o, 0x0E);
                out_u8(&o, f->id);
            } else {
                out_raw(&o, "</", 2);
                out_raw(&o, f->p, f->len);
                out_u8(&o, '>');
            }
            depth--;
            pos = end + 1;
            continue;
        }
        if (s[pos + 1] == '!') {
            /* CDATA travels verbatim, markers included */
            size_t i;
            if (!starts_with(s, n, pos, tixc_cdata_open)) {
                if (starts_with(s, n, pos, "<!--"))
                    rc = tixc_error("tixc: XML comments are not supported");
                else
                    rc = tixc_error("tixc: unsupported markup construct at offset %zu", pos);
                goto done;
            }
            i = pos + sizeof tixc_cdata_open - 1;
            while (i + 2 < n && !(s[i] == ']' && s[i + 1] == ']' && s[i + 2] == '>')) i++;
            if (i + 2 >= n) {
                rc = tixc_error("tixc: unterminated CDATA section at offset %zu", pos);
                goto done;
            }
            out_raw(&o, s + pos, i + 3 - pos);
            pos = i + 3;
            continue;
        }
        if (s[pos + 1] == '?') {
            rc = tixc_error("tixc: processing instructions are only allowed in the XML declaration");
            goto done;
        }
        {
            /* opening tag: name, attributes, then '>' or '/>' */
            size_t nstart = pos + 1, nend = nstart, nlen;
            if (s[nstart] == '-' || s[nstart] == '!' || s[nstart] == '?') {
                rc = tixc_error("tixc: byte '%c' cannot start a tag name", s[nstart]);
                goto done;
            }
            while (nend < n && !is_space(s[nend]) && s[nend] != '/' && s[nend] != '>') {
                if (s[nend] < 0x21 || s[nend] == '<') {
                    rc = tixc_error("tixc: byte 0x%02X cannot appear in a tag name",
                                    (unsigned)s[nend]);
                    goto done;
                }
                nend++;
            }
            if (nend == nstart) {
                rc = tixc_error("tixc: empty tag name at offset %zu", pos);
                goto done;
            }
            nlen = nend - nstart;
            rooted = 1;
            out_raw(&o, s + pos, nend - pos);
            pos = nend;
            for (;;) {
                size_t ws_start = pos, a_start;
                while (pos < n && is_space(s[pos])) pos++;
                if (pos >= n) {
                    rc = tixc_error("tixc: unterminated start tag at offset %zu", nstart - 1);
                    goto done;
                }
                if (s[pos] == '>') {
                    out_raw(&o, s + ws_start, pos - ws_start);
                    out_u8(&o, '>');
                    pos++;
                    rc = push_tag(stack, &depth, &next_id, (const char *)s + nstart, nlen);
                    if (rc != TIU_OK) goto done;
                    break;
                }
                if (s[pos] == '/') {
                    if (pos + 1 >= n || s[pos + 1] != '>') {
                        rc = tixc_error("tixc: expected '>' after '/' at offset %zu", pos);
                        goto done;
                    }
                    out_raw(&o, s + ws_start, pos - ws_start);
                    out_lit(&o, "/>");
                    pos += 2;
                    next_id++; /* the id is burnt even though nothing stays open */
                    break;
                }
                a_start = pos;
                while (pos < n && !is_space(s[pos]) && s[pos] != '=' && s[pos] != '>' &&
                       s[pos] != '/') {
                    if (s[pos] < 0x21 || s[pos] == '<') {
                        rc = tixc_error("tixc: byte 0x%02X cannot appear in an attribute name",
                                        (unsigned)s[pos]);
                        goto done;
                    }
                    pos++;
                }
                if (pos == a_start) {
                    rc = tixc_error("tixc: empty attribute name at offset %zu", pos);
                    goto done;
                }
                out_raw(&o, s + ws_start, pos - ws_start);
                if (pos >= n || s[pos] != '=') {
                    rc = tixc_error("tixc: expected '=' right after the attribute name at offset %zu",
                                    pos);
                    goto done;
                }
                pos++;
                out_u8(&o, '=');
                if (pos >= n || s[pos] != '"') {
                    rc = tixc_error("tixc: attribute value must be double quoted");
                    goto done;
                }
                pos++;
                out_u8(&o, '"');
                {
                    size_t v_start = pos;
                    while (pos < n && s[pos] != '"') pos++;
                    if (pos >= n) {
                        rc = tixc_error("tixc: unterminated attribute value at offset %zu",
                                        v_start - 2);
                        goto done;
                    }
                    rc = enc_text(&o, s + v_start, pos - v_start);
                    if (rc != TIU_OK) goto done;
                }
                out_u8(&o, '"');
                pos++;
            }
        }
    }

    if (depth != 0) rc = tixc_error("tixc: XML ends with %zu element(s) still open", depth);
    else if (!rooted) rc = tixc_error("tixc: XML has no root element");

done:
    if (rc == TIU_OK && o.rc != TIU_OK) rc = o.rc;
    if (rc == TIU_OK) rc = tiu_buf_append(out, x.data, x.len);
    tiu_buf_free(&x);
    return rc;
}
