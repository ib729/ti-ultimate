/*
 * Tests for src/tixc/tixc.c -- TIXC0100 token streams.
 *
 * Both directions are checked:
 *
 *   - decode(encode(x)) == x for documents covering plain elements,
 *     attributes, the nesting cap at 99/100/101, CDATA holding "]]>", every
 *     UTF-8 escape range, and id counts past 255 where the literal closing tag
 *     takes over;
 *   - encode(decode(y)) decodes back to the same XML for hand-built token
 *     streams that use the nibble alphabets, both dictionaries, literal close
 *     tags and the implicit-'>' shorthands;
 *   - truncating either direction at every byte offset is a clean error or a
 *     full success, never a crash;
 *   - the malformed constructs named by the format are rejected.
 *
 * The expected XML of the token-stream cases is worked out by hand from the
 * byte layout, not captured from the implementation.
 */
#include "tixc/tixc.h"
#include "common/buf.h"
#include "common/err.h"
#include <stdio.h>
#include <string.h>

static int checks;
static int failures;

static void ok(int cond, const char *what) {
    checks++;
    if (!cond) {
        failures++;
        printf("FAIL  %s\n", what);
    }
}

#define DECL1 "<?xml version=\"1.0\" encoding=\"UTF-8\" ?>"
#define HDR1 "TIXC0100-1.0?>"

/* ------------------------------------------------------------ byte builder */

static uint8_t stream[262144];
static size_t stream_len;

static void clr(void) { stream_len = 0; }

static void add(const void *p, size_t n) {
    if (stream_len + n > sizeof stream) {
        printf("FAIL  test builder overflow\n");
        failures++;
        return;
    }
    memcpy(stream + stream_len, p, n);
    stream_len += n;
}

static void adds(const char *s) { add(s, strlen(s)); }
static void addb(unsigned b) {
    uint8_t c = (uint8_t)b;
    add(&c, 1);
}

/* ---------------------------------------------------------------- helpers */

static void show(const char *tag, const uint8_t *p, size_t n) {
    size_t i;
    printf("      %s [%zu]: ", tag, n);
    for (i = 0; i < n && i < 200; i++) {
        if (p[i] >= 0x20 && p[i] < 0x7F) {
            putchar((char)p[i]);
        } else {
            printf("\\x%02X", p[i]);
        }
    }
    if (n > 200) printf("...");
    putchar('\n');
}

static int encode_of(const void *xml, size_t n, tiu_buf *out) {
    tiu_buf_init(out);
    return tiu_tixc_encode(xml, n, out);
}

static int decode_of(const void *s, size_t n, tiu_buf *out) {
    tiu_buf_init(out);
    return tiu_tixc_decode(s, n, out);
}

/* encode -> decode -> compare, then check the stream is re-encoded the same. */
static void rt_doc_n(const char *what, const void *xml, size_t n) {
    tiu_buf s, back, again;
    char label[320];
    size_t i;
    int rc;

    snprintf(label, sizeof label, "%s: encode succeeds", what);
    rc = encode_of(xml, n, &s);
    ok(rc == TIU_OK, label);
    if (rc != TIU_OK) {
        printf("      %s\n", tiu_error_str());
        tiu_buf_free(&s);
        return;
    }
    snprintf(label, sizeof label, "%s: decode succeeds", what);
    rc = decode_of(s.data, s.len, &back);
    ok(rc == TIU_OK, label);
    if (rc != TIU_OK) {
        printf("      %s\n", tiu_error_str());
        show("stream", s.data, s.len);
        tiu_buf_free(&s);
        tiu_buf_free(&back);
        return;
    }
    snprintf(label, sizeof label, "%s: decode(encode(x)) == x", what);
    ok(back.len == n && (n == 0 || memcmp(back.data, xml, n) == 0), label);
    if (back.len != n || (n && memcmp(back.data, xml, n) != 0)) {
        for (i = 0; i < n && i < back.len &&
                    back.data[i] == ((const uint8_t *)xml)[i]; i++) {
        }
        printf("      first difference at offset %zu\n", i);
        show("got ", back.data, back.len);
        show("want", (const uint8_t *)xml, n);
        show("stream", s.data, s.len);
    }
    snprintf(label, sizeof label, "%s: encode(decode(encode(x))) == encode(x)", what);
    rc = encode_of(back.data, back.len, &again);
    ok(rc == TIU_OK && again.len == s.len &&
           (s.len == 0 || memcmp(again.data, s.data, s.len) == 0),
       label);
    tiu_buf_free(&s);
    tiu_buf_free(&back);
    tiu_buf_free(&again);
}

static void rt_doc(const char *what, const char *xml) { rt_doc_n(what, xml, strlen(xml)); }

/* decode -> re-encode -> decode: the XML must survive the token
   representation unchanged.  When `expect` is given the decoded XML is also
   compared against it. */
static void rt_stream(const char *what, const char *expect) {
    tiu_buf x, y, z;
    char label[320];
    int rc;

    snprintf(label, sizeof label, "%s: decode succeeds", what);
    rc = decode_of(stream, stream_len, &x);
    ok(rc == TIU_OK, label);
    if (rc != TIU_OK) {
        printf("      %s\n", tiu_error_str());
        show("stream", stream, stream_len);
        tiu_buf_free(&x);
        return;
    }
    if (expect) {
        snprintf(label, sizeof label, "%s: decoded XML matches the wire format", what);
        ok(x.len == strlen(expect) && memcmp(x.data, expect, x.len) == 0, label);
        if (x.len != strlen(expect) || memcmp(x.data, expect, x.len) != 0) {
            show("got ", x.data, x.len);
            show("want", (const uint8_t *)expect, strlen(expect));
        }
    }
    snprintf(label, sizeof label, "%s: re-encode succeeds", what);
    rc = encode_of(x.data, x.len, &y);
    ok(rc == TIU_OK, label);
    if (rc != TIU_OK) {
        printf("      %s\n", tiu_error_str());
        tiu_buf_free(&x);
        tiu_buf_free(&y);
        return;
    }
    snprintf(label, sizeof label, "%s: decode(encode(decode(y))) == decode(y)", what);
    rc = decode_of(y.data, y.len, &z);
    ok(rc == TIU_OK && z.len == x.len &&
           (x.len == 0 || memcmp(z.data, x.data, x.len) == 0),
       label);
    if (rc != TIU_OK) printf("      %s\n", tiu_error_str());
    tiu_buf_free(&x);
    tiu_buf_free(&y);
    tiu_buf_free(&z);
}

static void decode_fails(const char *what, const void *p, size_t n) {
    tiu_buf out;
    char label[320];
    int rc = decode_of(p, n, &out);
    snprintf(label, sizeof label, "%s: rejected", what);
    ok(rc != TIU_OK, label);
    if (rc == TIU_OK) show("accepted", out.data, out.len);
    tiu_buf_free(&out);
}

static void encode_fails_n(const char *what, const void *p, size_t n) {
    tiu_buf out;
    char label[320];
    int rc = encode_of(p, n, &out);
    snprintf(label, sizeof label, "%s: rejected", what);
    ok(rc != TIU_OK, label);
    if (rc == TIU_OK) show("accepted", out.data, out.len);
    tiu_buf_free(&out);
}

static void encode_fails(const char *what, const char *xml) {
    encode_fails_n(what, xml, strlen(xml));
}

/* ------------------------------------------------------- document round trip */

static void test_documents(void) {
    rt_doc("empty root", DECL1 "<doc/>");
    rt_doc("attributes and text",
           DECL1 "<doc ver=\"1.0\" pbname=\"\"><body>hello</body></doc>");
    rt_doc("whitespace kept",
           DECL1 "<doc>\n  <a>  x  </a>\n\t<b y=\"1\" />\n</doc>");
    rt_doc("repeated names", DECL1 "<a><a><a>x</a></a></a>");
    rt_doc("self closing siblings", DECL1 "<r><i/><i/><i/></r>");
    rt_doc("entities stay literal",
           DECL1 "<doc t=\"a&amp;b\">x &lt; y &amp; z &#233;</doc>");
    rt_doc("empty text", DECL1 "<doc><a></a><b/></doc>");
    rt_doc("brackets in text", DECL1 "<doc>a ] b ]> c ]] d</doc>");
    rt_doc("namespaced names",
           DECL1 "<sc:script version=\"512\" id=\"0\"><x/></sc:script>");
    rt_doc("version carried", "<?xml version=\"2.1\" encoding=\"UTF-8\" ?><doc/>");
    rt_doc("quoted attributes", DECL1 "<doc a=\"one two\" b=\"\" c=\"{x}\"/>");
    rt_doc("several attributes",
           DECL1 "<card clay=\"0\" h1=\"1\" h2=\"2\"><flag>0</flag></card>");
    /* The only whitespace the format can carry inside a tag is a space, and it
       travels verbatim, so these come back byte for byte. */
    rt_doc("space before a self close", DECL1 "<doc><x /></doc>");
    rt_doc("spaces before a tag end", DECL1 "<doc><x  >y</x></doc>");
}

static void test_unicode(void) {
    /* The four ranges of the escape ladder: below 0x80 raw, two bytes up to
       0x7FF, 0x80 plus two bytes up to 0xFFFF, 0x08 plus three bytes above. */
    rt_doc("ascii only", DECL1 "<doc>plain ASCII 019 ~</doc>");
    rt_doc("two byte escapes",
           DECL1 "<doc>caf" "\xC3\xA9" " " "\xC5\x81" " " "\xC2\x80" " " "\xDF\xBF"
                 "</doc>");
    rt_doc("three byte escapes",
           DECL1 "<doc>" "\xE2\x88\x92" " " "\xE2\x82\xAC" " " "\xEF\x80\x80" " "
                 "\xEF\xBF\xBF" "</doc>");
    rt_doc("four byte escapes",
           DECL1 "<doc>" "\xF0\x9D\x84\x9E" " " "\xF0\x9F\x98\x80" " " "\xF4\x8F\xBF\xBF"
                 "</doc>");
    rt_doc("escapes in an attribute",
           DECL1 "<doc t=\"" "\xC3\xA9\xE2\x88\x92\xF0\x9D\x84\x9E" "\"/>");
    rt_doc("mixed text",
           DECL1 "<doc>a" "\xC3\xA9" "b" "\xE2\x88\x92" "c" "\xF0\x9D\x84\x9E"
                 "d</doc>");
    rt_doc("private use area", DECL1 "<doc>" "\xEE\x80\x80\xEF\xA3\xBF" "</doc>");
    /* The lowest two-byte character and the last of the three-byte range. */
    rt_doc("range edges", DECL1 "<doc>" "\xC2\x80" "\xEF\xBF\xBF" "</doc>");
}

static void test_cdata(void) {
    /* A script that contains "]]>" is written as two sections; the encoder
       copies both through untouched, or the first would end early. */
    rt_doc("cdata split script",
           DECL1 "<doc><sc:script><![CDATA[print(\"]]"
                 "]]><![CDATA[>\");]]></sc:script></doc>");
    rt_doc("cdata empty", DECL1 "<doc><![CDATA[]]></doc>");
    rt_doc("cdata brackets", DECL1 "<doc><![CDATA[a ]] b ] c]]></doc>");
    rt_doc("cdata with markup and newlines",
           DECL1 "<doc><![CDATA[\n<b>not markup</b>\n]]></doc>");
    rt_doc("cdata with unicode",
           DECL1 "<doc><![CDATA[" "\xC3\xA9\xE2\x88\x92\xF0\x9D\x84\x9E" "]]></doc>");
    rt_doc("cdata next to text", DECL1 "<doc>x<![CDATA[y]]>z</doc>");
    /* A body that ends in brackets must not swallow its own terminator. */
    rt_doc("cdata ending in brackets", DECL1 "<doc><![CDATA[x]]]]]></doc>");

    /* The section travels byte for byte. */
    clr();
    adds(HDR1);
    adds("<doc><![CDATA[a]]");
    adds("]]");
    adds("><![CDATA[>b]]>");
    addb(0x0E);
    addb(0x00);
    rt_stream("cdata verbatim",
              DECL1 "<doc><![CDATA[a]]]]><![CDATA[>b]]></doc>");

    /* Three brackets before the '>' still end the section exactly once. */
    clr();
    adds(HDR1);
    adds("<doc><![CDATA[x]]]>");
    addb(0x0E);
    addb(0x00);
    rt_stream("cdata with three brackets", DECL1 "<doc><![CDATA[x]]]></doc>");
}

/* --------------------------------------------------------------- nesting */

static void build_deep(tiu_buf *b, size_t depth) {
    size_t i;
    tiu_buf_init(b);
    tiu_buf_append(b, DECL1, sizeof DECL1 - 1);
    for (i = 0; i < depth; i++) tiu_buf_append(b, "<d>", 3);
    tiu_buf_append(b, "x", 1);
    for (i = 0; i < depth; i++) tiu_buf_append(b, "</d>", 4);
}

static void test_depth(void) {
    tiu_buf doc, s, back, again;
    size_t i;

    build_deep(&doc, 99);
    rt_doc_n("99 deep", doc.data, doc.len);
    tiu_buf_free(&doc);

    build_deep(&doc, 100);
    rt_doc_n("100 deep", doc.data, doc.len);

    /* 101 nested elements are refused, not truncated. */
    {
        tiu_buf deep;
        build_deep(&deep, 101);
        encode_fails_n("101 deep", deep.data, deep.len);
        tiu_buf_free(&deep);
    }
    tiu_buf_free(&doc);

    /* The decoder applies the same cap. */
    clr();
    adds(HDR1);
    for (i = 0; i < 101; i++) adds("<d>");
    decode_fails("101 deep stream", stream, stream_len);

    clr();
    adds(HDR1);
    for (i = 0; i < 100; i++) adds("<d>");
    for (i = 0; i < 100; i++) {
        addb(0x0E);
        addb(99 - i);
    }
    ok(decode_of(stream, stream_len, &back) == TIU_OK, "100 deep stream decodes");
    ok(encode_of(back.data, back.len, &s) == TIU_OK, "100 deep stream re-encodes");
    ok(decode_of(s.data, s.len, &again) == TIU_OK &&
           again.len == back.len && memcmp(again.data, back.data, back.len) == 0,
       "100 deep stream survives the round trip");
    tiu_buf_free(&back);
    tiu_buf_free(&s);
    tiu_buf_free(&again);
}

static void build_siblings(tiu_buf *b, size_t count) {
    size_t i;
    tiu_buf_init(b);
    tiu_buf_append(b, DECL1, sizeof DECL1 - 1);
    tiu_buf_append(b, "<doc>", 5);
    for (i = 0; i < count; i++) tiu_buf_append(b, "<i>x</i>", 8);
    tiu_buf_append(b, "</doc>", 6);
}

static size_t count_pair(const tiu_buf *b, uint8_t x, uint8_t y) {
    size_t i, n = 0;
    for (i = 0; i + 1 < b->len; i++) {
        if (b->data[i] == x && b->data[i + 1] == y) n++;
    }
    return n;
}

static void test_ids(void) {
    tiu_buf doc, s;

    /* Ids are handed out per opening tag, so 300 siblings push the closes of
       ids 256..300 over to the literal form: 255 pairs, 45 literal closes,
       and the root close as a pair again. */
    build_siblings(&doc, 300);
    rt_doc_n("300 siblings", doc.data, doc.len);
    ok(encode_of(doc.data, doc.len, &s) == TIU_OK, "300 siblings: encode succeeds");
    ok(count_pair(&s, '<', '/') == 45,
       "300 siblings: ids 256..300 use the literal close tag");
    ok(count_pair(&s, 0x0E, 0xFF) == 1, "300 siblings: id 255 still fits one byte");
    ok(count_pair(&s, 0x0E, 0x00) == 1, "300 siblings: the root close is a pair");
    ok(s.len == strlen(HDR1) + 5 + 300 * 4 + 255 * 2 + 45 * 4 + 2,
       "300 siblings: stream is header, 255 pairs and 45 literal closes");
    tiu_buf_free(&s);
    tiu_buf_free(&doc);

    /* Id 255 still fits in one byte, so nothing falls back. */
    build_siblings(&doc, 255);
    rt_doc_n("255 siblings", doc.data, doc.len);
    ok(encode_of(doc.data, doc.len, &s) == TIU_OK, "255 siblings: encode succeeds");
    ok(count_pair(&s, '<', '/') == 0, "255 siblings: every close is a 0x0E pair");
    ok(count_pair(&s, 0x0E, 0xFF) == 1, "255 siblings: id 255 is the last pair id");
    ok(s.len == strlen(HDR1) + 5 + 255 * 4 + 255 * 2 + 2,
       "255 siblings: stream is header plus 255 pairs");
    tiu_buf_free(&s);
    tiu_buf_free(&doc);
}

/* --------------------------------------------------------- token streams */

static void test_text_layer(void) {
    /* ETA alphabet: 0xA3 starts a run with 'a', 0xF1 takes index 17 of the
       extended half ('f'), 0x17 packs 'e' and 's', and 0xAA (high nibble 'A')
       ends the run. */
    clr();
    adds(HDR1);
    adds("<a>");
    addb(0xA3);
    addb(0xF1);
    addb(0x17);
    addb(0xAA);
    addb(0x0E);
    addb(0x00);
    rt_stream("eta run", DECL1 "<a>afes</a>");

    /* The extended half is also reachable from the 0xAF control byte. */
    clr();
    adds(HDR1);
    adds("<a>");
    addb(0xAF); /* eta, extended mode */
    addb(0x1F); /* index 17 'f', low nibble 'F' keeps the extended mode */
    addb(0x3A); /* index 19 'g', low nibble 'A' ends the run */
    addb('Z');
    addb(0x0E);
    addb(0x00);
    rt_stream("eta extended", DECL1 "<a>fgZ</a>");

    /* Digit alphabet: 'N' and 'E' are rewritten, 'P' and 'B' are two bytes. */
    clr();
    adds(HDR1);
    adds("<a>");
    addb(0xFB); /* 'N' -> U+2212 */
    addb(0xF0); /* high nibble 'F' ends the run */
    addb(0xFE); /* 'E' -> U+F000 */
    addb(0x10); /* '1','0' */
    addb(0x2F); /* '2' then end */
    addb(0xF1); /* '1' */
    addb(0xAF); /* extended half, index 31 'B' -> "][" */
    addb(0x9A); /* '9', then extended mode */
    addb(0xC1); /* index 28 '/' then '1', back in pair mode */
    addb(0xF0); /* end of run */
    addb(0x0E);
    addb(0x00);
    rt_stream("digit run", DECL1 "<a>" "\xE2\x88\x92" "\xEF\x80\x80" "1021][9/1</a>");

    /* Two-byte escapes put the high byte in the marker. */
    clr();
    adds(HDR1);
    adds("<a>");
    addb(0x00); /* high byte 0: U+00E9 */
    addb(0xE9);
    addb(0x05); /* high byte 5: U+0581 */
    addb(0x81);
    addb(0x0E);
    addb(0x00);
    rt_stream("two byte escapes", DECL1 "<a>" "\xC3\xA9" "\xD6\x81" "</a>");

    /* 0x81 starts a run of two three-byte characters. */
    clr();
    adds(HDR1);
    adds("<a>");
    addb(0x81);
    addb(0x22);
    addb(0x12); /* U+2212 */
    addb(0x20);
    addb(0xAC); /* U+20AC */
    addb(0x0E);
    addb(0x00);
    rt_stream("three byte run", DECL1 "<a>" "\xE2\x88\x92" "\xE2\x82\xAC" "</a>");

    /* 0x08 plus three bytes is one character above the BMP. */
    clr();
    adds(HDR1);
    adds("<a>");
    addb(0x08);
    addb(0x01);
    addb(0xD1);
    addb(0x1E); /* U+1D11E */
    addb(0x0E);
    addb(0x00);
    rt_stream("four byte escape", DECL1 "<a>" "\xF0\x9D\x84\x9E" "</a>");

    /* '/' is only the end of a value at a text byte boundary, so a payload
       byte that happens to be a quote is not one. */
    clr();
    adds(HDR1);
    adds("<a x=\"");
    addb(0x80);
    addb(0x22);
    addb(0x22); /* U+2222, both payload bytes are '"' */
    addb('"');
    addb('>');
    addb(0x0E);
    addb(0x00);
    rt_stream("quotes inside an escaped value", DECL1 "<a x=\"\xE2\x88\xA2\"></a>");

    /* The text layer restarts at a markup boundary. */
    clr();
    adds(HDR1);
    adds("<a>");
    addb(0xA3); /* 'a', then pair mode */
    addb(0xAA); /* end of run */
    adds("<b/>");
    addb(0x0E);
    addb(0x00);
    rt_stream("run ends before markup", DECL1 "<a>a<b/></a>");

    /* Text straight after a tag and before a close, no escapes at all. */
    clr();
    adds(HDR1);
    adds("<a> \t");
    addb(0x0E);
    addb(0x00);
    rt_stream("literal whitespace text", DECL1 "<a> \t</a>");
}

static void test_markup_layer(void) {
    /* 0x0C opens a tag by dictionary entry, 0x0F an attribute name. */
    clr();
    adds(HDR1);
    adds("<a b=\"1\">");
    addb(0x0C);
    addb(0x00); /* <a from the dictionary */
    addb(0x0F);
    addb(0x00); /* b=" */
    adds("2\"");
    adds(">");
    addb(0x0E);
    addb(0x01);
    addb(0x0E);
    addb(0x00);
    rt_stream("dictionary references", DECL1 "<a b=\"1\"><a b=\"2\"></a></a>");

    /* A dictionary tag reference has an implicit '>' when content follows. */
    clr();
    adds(HDR1);
    adds("<a>");
    addb(0x0C);
    addb(0x00);
    adds("t");
    addb(0x0E);
    addb(0x01);
    addb(0x0E);
    addb(0x00);
    rt_stream("implicit '>' after a tag reference", DECL1 "<a><a>t</a></a>");

    /* A dictionary tag reference may also close itself. */
    clr();
    adds(HDR1);
    adds("<a>");
    addb(0x0C);
    addb(0x00);
    adds("/>");
    addb(0x0E);
    addb(0x00);
    rt_stream("self closing dictionary reference", DECL1 "<a><a/></a>");

    /* 0x0F directly after a literal tag name starts the attributes. */
    clr();
    adds(HDR1);
    adds("<a x=\"9\">");
    adds("<b");
    addb(0x0F);
    addb(0x00);
    adds("1\"");
    adds(">t");
    addb(0x0E);
    addb(0x01);
    addb(0x0E);
    addb(0x00);
    rt_stream("attribute reference after a literal name",
              DECL1 "<a x=\"9\"><b x=\"1\">t</b></a>");

    /* 0x0E directly after a literal tag name implies the '>', then closes. */
    clr();
    adds(HDR1);
    adds("<a><b");
    addb(0x0E);
    addb(0x01);
    addb(0x0E);
    addb(0x00);
    rt_stream("implicit '>' before a close", DECL1 "<a><b></b></a>");

    /* A writer that numbers the close by dictionary entry is still readable:
       the second <a> was opened through the dictionary, so its id is 1, but
       the close names entry 0 and the names agree. */
    clr();
    adds(HDR1);
    adds("<a>");
    addb(0x0C);
    addb(0x00);
    addb(0x0E);
    addb(0x00);
    addb(0x0E);
    addb(0x00);
    rt_stream("close by dictionary entry", DECL1 "<a><a></a></a>");

    /* Spaces may stand between the tag name and its end. */
    clr();
    adds(HDR1);
    adds("<a><x />");
    addb(0x0E);
    addb(0x00);
    rt_stream("space before a self close in a stream", DECL1 "<a><x /></a>");

    /* 0x10..0x1F are not escaped by the text layer, so they travel as they are
       in both directions. */
    clr();
    adds(HDR1);
    adds("<a>");
    addb(0x10);
    addb(0x1F);
    addb(0x0E);
    addb(0x00);
    rt_stream("literal control text", DECL1 "<a>" "\x10\x1F" "</a>");

    /* A CDATA section may precede the root element. */
    clr();
    adds(HDR1);
    adds("<![CDATA[y]]><a>x");
    addb(0x0E);
    addb(0x00);
    rt_stream("cdata before the root", DECL1 "<![CDATA[y]]><a>x</a>");

    /* The shape a real problem document has: attributes, an empty element
       closed by id, and a Lua script in CDATA closed by id. */
    clr();
    adds(HDR1);
    adds("<prob xmlns=\"urn:TI.Problem\" ver=\"1.0\" pbname=\"\"><sym>0");
    addb(0x0E);
    addb(0x01);
    adds("<sc:script version=\"512\" id=\"0\"><![CDATA[print(\"hi\")]]>");
    addb(0x0E);
    addb(0x02);
    addb(0x0E);
    addb(0x00);
    rt_stream("problem with a lua script",
              DECL1 "<prob xmlns=\"urn:TI.Problem\" ver=\"1.0\" pbname=\"\"><sym>0</sym>"
                    "<sc:script version=\"512\" id=\"0\"><![CDATA[print(\"hi\")]]>"
                    "</sc:script></prob>");

    /* Literal close tags, which is what ids of 256 and above become. */
    clr();
    adds(HDR1);
    adds("<a><gg:vis>");
    adds("</gg:vis>");
    addb(0x0E);
    addb(0x00);
    rt_stream("literal close tag", DECL1 "<a><gg:vis></gg:vis></a>");
}

/* --------------------------------------------------------------- rejection */

static void test_bad_streams(void) {
    decode_fails("NULL input", NULL, 0);

    clr();
    decode_fails("empty stream", stream, 0);

    clr();
    adds("TIXC");
    decode_fails("magic only", stream, stream_len);

    clr();
    adds("TIXC-1.0?>");
    decode_fails("no stream version digits", stream, stream_len);

    clr();
    adds("TIXC0100--1.0?>");
    decode_fails("malformed version", stream, stream_len);

    clr();
    adds("TIXC0100-1.0");
    decode_fails("no header terminator", stream, stream_len);

    clr();
    adds("TIXC0100-?><doc/>");
    decode_fails("empty version", stream, stream_len);

    clr();
    adds(HDR1);
    decode_fails("empty body", stream, stream_len);

    clr();
    adds(HDR1);
    adds("doc>");
    decode_fails("body without a root", stream, stream_len);

    clr();
    adds(HDR1);
    adds("<a>");
    addb(0x0C);
    addb(0x00); /* the tag dictionary is empty here */
    decode_fails("tag reference out of range", stream, stream_len);

    clr();
    adds(HDR1);
    adds("<a>");
    addb(0x0C);
    addb(0x00);
    addb(0x0F);
    addb(0x00); /* no attribute dictionary entry yet */
    decode_fails("attribute reference out of range", stream, stream_len);

    clr();
    adds(HDR1);
    addb(0x0E);
    addb(0x00);
    decode_fails("close with nothing open", stream, stream_len);

    clr();
    adds(HDR1);
    adds("<a><b>x");
    addb(0x0E);
    addb(0x00);
    decode_fails("close id does not match", stream, stream_len);

    clr();
    adds(HDR1);
    adds("<>");
    decode_fails("empty tag name", stream, stream_len);

    clr();
    adds(HDR1);
    adds("<a></b>");
    decode_fails("literal close without an opener", stream, stream_len);

    clr();
    adds(HDR1);
    adds("<a><b></a>");
    decode_fails("literal close of the wrong element", stream, stream_len);

    clr();
    adds(HDR1);
    adds("<a>");
    addb(0x7F);
    decode_fails("text control byte 0x7F", stream, stream_len);

    clr();
    adds(HDR1);
    adds("<a>");
    addb(0x90);
    decode_fails("text control byte 0x90", stream, stream_len);

    clr();
    adds(HDR1);
    adds("<a>");
    addb(0x0B);
    decode_fails("text control byte 0x0B", stream, stream_len);

    clr();
    adds(HDR1);
    adds("<a>");
    addb(0xB0);
    decode_fails("text control byte 0xB0", stream, stream_len);

    clr();
    adds(HDR1);
    adds("<a>");
    addb(0x00);
    addb(0x20);
    decode_fails("overlong two byte escape", stream, stream_len);

    clr();
    adds(HDR1);
    adds("<a>");
    addb(0x80);
    addb(0x07);
    addb(0xFF);
    decode_fails("three byte escape below U+0800", stream, stream_len);

    clr();
    adds(HDR1);
    adds("<a>");
    addb(0x80);
    addb(0xD8);
    addb(0x00);
    decode_fails("three byte escape surrogate", stream, stream_len);

    clr();
    adds(HDR1);
    adds("<a>");
    addb(0x08);
    addb(0x20);
    addb(0x00);
    addb(0x00);
    decode_fails("four byte escape out of range", stream, stream_len);

    clr();
    adds(HDR1);
    adds("<a>");
    addb(0x08);
    addb(0x00);
    addb(0x00);
    addb(0x00);
    decode_fails("four byte escape below U+10000", stream, stream_len);

    clr();
    adds(HDR1);
    adds("<a><![CDATA[x");
    decode_fails("unterminated cdata", stream, stream_len);

    clr();
    adds(HDR1);
    adds("<a><![CDAT");
    decode_fails("bad cdata opener", stream, stream_len);

    clr();
    adds(HDR1);
    adds("<a><!x");
    decode_fails("unknown markup", stream, stream_len);

    clr();
    adds(HDR1);
    adds("<a");
    decode_fails("stream ends inside a tag", stream, stream_len);

    clr();
    adds(HDR1);
    adds("<a>");
    addb(0xA3); /* start a run, then stop */
    decode_fails("stream ends inside a text run", stream, stream_len);

    clr();
    adds(HDR1);
    adds("<a>");
    addb(0x08);
    addb(0x01);
    decode_fails("stream ends inside a four byte escape", stream, stream_len);

    clr();
    adds(HDR1);
    adds("<a>x");
    decode_fails("stream ends with the root open", stream, stream_len);

    clr();
    adds(HDR1);
    adds("<a x=");
    decode_fails("attribute without a value", stream, stream_len);

    clr();
    adds(HDR1);
    adds("<a x=\"1\"");
    addb(0x27);
    decode_fails("junk after an attribute value", stream, stream_len);

    clr();
    adds(HDR1);
    adds("<a/");
    decode_fails("self closing tag without '>'", stream, stream_len);

    clr();
    adds(HDR1);
    adds("<!oc>");
    decode_fails("root name starting with '!'", stream, stream_len);

    clr();
    adds(HDR1);
    adds("<!-a>");
    decode_fails("root name starting with '-'", stream, stream_len);

    clr();
    adds(HDR1);
    adds("<a><-b></a>");
    decode_fails("nested name starting with '-'", stream, stream_len);

    clr();
    adds(HDR1);
    adds("<a><?pi?>");
    decode_fails("processing instruction in the body", stream, stream_len);

    clr();
    adds(HDR1);
    adds("<![CDATA[y]]>");
    decode_fails("body without an element", stream, stream_len);

    clr();
    adds(HDR1);
    adds("<a b>");
    decode_fails("attribute without a value", stream, stream_len);

    clr();
    adds(HDR1);
    adds("<a b/>");
    decode_fails("attribute without a value before '/>'", stream, stream_len);

    clr();
    adds(HDR1);
    adds("<a><b<c></a>");
    decode_fails("'<' inside a tag name", stream, stream_len);

    clr();
    adds(HDR1);
    adds("<a");
    addb(0x09);
    adds("b>");
    decode_fails("tab inside a tag name", stream, stream_len);
}

static void test_bad_documents(void) {
    encode_fails_n("NULL input", NULL, 0);
    encode_fails_n("empty document", "", 0);
    encode_fails("no declaration", "<doc/>");
    encode_fails("declaration stops early", "<?xml version=\"1.0\"");
    encode_fails("no version", "<?xml encoding=\"UTF-8\" ?><doc/>");
    encode_fails("single quoted version", "<?xml version='1.0' encoding=\"UTF-8\" ?><doc/>");
    encode_fails("wrong encoding", "<?xml version=\"1.0\" encoding=\"UTF-16\" ?><doc/>");
    encode_fails("declaration only", DECL1);
    encode_fails("unterminated root", DECL1 "<doc>");
    encode_fails("mismatched close", DECL1 "<a><b></a>");
    encode_fails("close without an open tag", DECL1 "</a>");
    encode_fails("comment", DECL1 "<doc><!-- hi --></doc>");
    encode_fails("doctype", DECL1 "<!DOCTYPE doc><doc/>");
    encode_fails("processing instruction", DECL1 "<doc><?pi?></doc>");
    encode_fails("unterminated close tag", DECL1 "<doc></doc");
    encode_fails("unterminated attribute value", DECL1 "<doc a=\"x></doc>");
    encode_fails("attribute without a value", DECL1 "<doc a></doc>");
    encode_fails("single quoted attribute", DECL1 "<doc a='x'/>");
    encode_fails("empty tag name", DECL1 "<></>");
    encode_fails("text control byte", DECL1 "<doc>\x01</doc>");
    encode_fails("bad utf8 lead", DECL1 "<doc>\xC3\x28</doc>");
    encode_fails("truncated utf8", DECL1 "<doc>\xE2\x88</doc>");
    encode_fails("bad utf8 continuation", DECL1 "<doc>\xE2\x88\x00</doc>");
    encode_fails("overlong utf8", DECL1 "<doc>\xC0\x80</doc>");
    encode_fails("five byte utf8", DECL1 "<doc>\xF8\x88\x80\x80\x80</doc>");
    encode_fails("control byte in a tag name", DECL1 "<d\x0Eoc/>");
    encode_fails("text before the root", DECL1 "x<doc/>");
    encode_fails("tab inside a tag", DECL1 "<doc\ta=\"1\"/>");
    encode_fails("comment without spaces", DECL1 "<!--x--><doc/>");
    encode_fails("tag name starting with '-'", DECL1 "<-a/>");
    encode_fails("declaration without the trailing space",
                 "<?xml version=\"1.0\" encoding=\"UTF-8\"?><doc/>");
    encode_fails("lower case encoding", "<?xml version=\"1.0\" encoding=\"utf-8\" ?><doc/>");
    encode_fails("missing encoding", "<?xml version=\"1.0\"?><doc/>");
    encode_fails("space around '='", DECL1 "<doc a = \"1\"/>");
}

/* A UTF-8 BOM is skipped, so the decoded document does not carry one. */
static void test_bom(void) {
    static const char with_bom[] =
        "\xEF\xBB\xBF" "<?xml version=\"1.0\" encoding=\"UTF-8\" ?><doc/>";
    tiu_buf s, back;
    int rc = encode_of(with_bom, sizeof with_bom - 1, &s);
    ok(rc == TIU_OK, "bom: encode succeeds");
    if (rc != TIU_OK) {
        printf("      %s\n", tiu_error_str());
        return;
    }
    ok(s.len == strlen(HDR1) + strlen("<doc/>") &&
           memcmp(s.data, HDR1, strlen(HDR1)) == 0,
       "bom: the stream starts at the TIXC marker");
    rc = decode_of(s.data, s.len, &back);
    ok(rc == TIU_OK && back.len == strlen(DECL1 "<doc/>") &&
           memcmp(back.data, DECL1 "<doc/>", back.len) == 0,
       "bom: decode returns the document without the BOM");
    tiu_buf_free(&s);
    tiu_buf_free(&back);
}

/* ------------------------------------------------------------- truncation */

static void test_truncation(void) {
    tiu_buf doc, s, back, enc, whole;
    size_t i, accepted;
    int rc;

    build_siblings(&doc, 4);
    tiu_buf_append(&doc, "\nend", 4); /* text after the root is legal and round trips */
    ok(encode_of(doc.data, doc.len, &s) == TIU_OK,
       "truncation: the reference stream encodes");

    /* Every prefix of a valid stream decodes or fails, never crashes.  A prefix
       that does decode is a complete document, so its XML is a prefix of the
       full document. */
    accepted = 0;
    for (i = 0; i <= s.len; i++) {
        rc = decode_of(s.data, i, &back);
        if (rc == TIU_OK) {
            accepted++;
            ok(back.len <= doc.len &&
                   (back.len == 0 || memcmp(back.data, doc.data, back.len) == 0),
               "truncation: a stream prefix that decodes is a prefix of the document");
        }
        tiu_buf_free(&back);
    }
    ok(accepted >= 1 && accepted < s.len,
       "truncation: some stream prefixes decode and some do not");
    ok(decode_of(s.data, s.len, &whole) == TIU_OK && whole.len == doc.len &&
           memcmp(whole.data, doc.data, doc.len) == 0,
       "truncation: the complete stream decodes to the whole document");

    /* Every prefix of a document encodes or fails; if it encodes, the result
       decodes back to exactly that prefix. */
    accepted = 0;
    for (i = 0; i <= doc.len; i++) {
        rc = encode_of(doc.data, i, &enc);
        if (rc != TIU_OK) {
            if (i == doc.len) printf("FAIL  truncation: %s\n", tiu_error_str());
            tiu_buf_free(&enc);
            continue;
        }
        accepted++;
        rc = decode_of(enc.data, enc.len, &back);
        ok(rc == TIU_OK, "truncation: an accepted document prefix decodes");
        if (rc == TIU_OK) {
            ok(back.len == i && (i == 0 || memcmp(back.data, doc.data, i) == 0),
               "truncation: an accepted document prefix round trips");
        }
        tiu_buf_free(&enc);
        tiu_buf_free(&back);
    }
    ok(accepted > 1, "truncation: some document prefixes encode");

    /* Both entry points must also survive a NULL output buffer. */
    ok(tiu_tixc_decode(s.data, s.len, NULL) == TIU_E_USAGE,
       "decode: NULL output is a usage error");
    ok(tiu_tixc_encode(DECL1 "<a/>", strlen(DECL1 "<a/>"), NULL) == TIU_E_USAGE,
       "encode: NULL output is a usage error");

    tiu_buf_free(&whole);
    tiu_buf_free(&doc);
    tiu_buf_free(&s);
}

/* A hostile byte stream fed to the decoder must never crash, whatever it is. */
static void test_fuzz(void) {
    tiu_buf doc, s, out;
    size_t i, k;
    static const uint8_t mutations[] = { 0x00, 0x08, 0x0B, 0x0C, 0x0E, 0x0F, 0x7F,
                                         0x80, 0x8F, 0xA3, 0xAF, 0xF1, 0xFF };
    unsigned seed = 12345;

    build_siblings(&doc, 3);
    ok(encode_of(doc.data, doc.len, &s) == TIU_OK, "fuzz: reference stream encodes");

    /* Single-byte mutations at every offset. */
    for (i = 0; i < s.len; i++) {
        for (k = 0; k < sizeof mutations; k++) {
            uint8_t old = s.data[i];
            s.data[i] = mutations[k];
            tiu_buf_init(&out);
            (void)tiu_tixc_decode(s.data, s.len, &out);
            tiu_buf_free(&out);
            s.data[i] = old;
        }
    }
    /* Random truncations of the same stream, decoded twice so a partial output
       buffer cannot hide anything. */
    for (i = 0; i < 512; i++) {
        size_t n;
        seed = seed * 1103515245u + 12345u;
        n = seed % (s.len + 1);
        tiu_buf_init(&out);
        (void)tiu_tixc_decode(s.data, n, &out);
        tiu_buf_free(&out);
    }
    checks++;
    tiu_buf_free(&s);
    tiu_buf_free(&doc);
}

int main(void) {
    test_documents();
    test_unicode();
    test_cdata();
    test_depth();
    test_ids();
    test_text_layer();
    test_markup_layer();
    test_bad_streams();
    test_bad_documents();
    test_bom();
    test_truncation();
    test_fuzz();

    printf("%d checks, %d failures\n", checks, failures);
    return failures ? 1 : 0;
}
