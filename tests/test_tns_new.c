/* ti tns new -- a text file into a Notes document.
 *
 * The command is driven through its real entry point, and what it wrote is read
 * back through the container reader rather than through the writer's own
 * helpers, so a payload that only round-trips against itself cannot pass.
 *
 * What is pinned down:
 *   - the container: two entries, Document.xml first, both method 13, version
 *     0900, and a CRC that describes the plaintext each entry decodes to;
 *   - the shapes copied from a document TI wrote: product 28 / platform 2 /
 *     nps 1 in Document.xml, mFlags 1024 / value 3 / the Notepad widget / the
 *     formatManager the app needs to lay the text out, and the whole r2dtotree
 *     for a two-line input, byte for byte;
 *   - the text: recovered from np:fmtxt by undoing one level of escaping to get
 *     the r2dtotree, then one more per leaf, and compared to the input for
 *     ASCII, metacharacters, CRLF, a lone CR, no trailing newline, a trailing
 *     newline, an empty file and UTF-8;
 *   - the argument contract: required -o, the -f guard over an existing
 *     destination, the refusal of "-", a missing input, and -n writing nothing.
 */
#include "cli.h"
#include "cli/commands.h"
#include "common/buf.h"
#include "common/err.h"
#include "common/zio.h"
#include "img/img.h"
#include "tns/decode.h"
#include "tns/zip.h"
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static int checks;
static int failures;

static void check(int ok, const char *what, int line) {
    checks++;
    if (!ok) {
        failures++;
        printf("FAIL line %d: %s\n", line, what);
    }
}

static void eq_str(const char *got, const char *want, const char *what, int line) {
    checks++;
    if (got == NULL || want == NULL || strcmp(got, want) != 0) {
        failures++;
        printf("FAIL line %d: %s\n        got  %s\n        want %s\n", line, what,
               got ? got : "(null)", want ? want : "(null)");
    }
}

#define CHECK(cond) check((cond) ? 1 : 0, #cond, __LINE__)
#define EQ(got, want) eq_str((got), (want), #got, __LINE__)

/* ------------------------------------------------------------ temp files */

static char workdir[80];

static void setup(void) {
    snprintf(workdir, sizeof workdir, "/tmp/ti-tns-new-XXXXXX");
    if (mkdtemp(workdir) == NULL) {
        printf("test_tns_new: cannot make a work directory\n");
        exit(1);
    }
}

/* Caller-owned, so a path can never be aliased by the next one asked for. */
#define WORK_CAP 160

static void work(char *dst, size_t cap, const char *name) {
    snprintf(dst, cap, "%s/%s", workdir, name);
}

static void put_str(const char *name, const char *s) {
    char path[WORK_CAP];
    FILE *f;

    work(path, sizeof path, name);
    f = fopen(path, "wb");
    if (f == NULL) {
        printf("test_tns_new: cannot write %s\n", path);
        exit(1);
    }
    if (*s) fwrite(s, 1, strlen(s), f);
    fclose(f);
}

/* --------------------------------------------------------------- reading */

static char *zdup(const tiu_buf *b) {
    char *s = malloc(b->len + 1);
    if (s == NULL) exit(1);
    if (b->len) memcpy(s, b->data, b->len);
    s[b->len] = '\0';
    return s;
}

static bool open_doc(const char *path, tiu_buf *raw, tiu_zip *z) {
    tiu_buf_init(raw);
    memset(z, 0, sizeof *z);
    if (tiu_buf_read_file(path, raw) != TIU_OK) return false;
    if (tiu_zip_open(raw->data, raw->len, z) != TIU_OK) {
        tiu_buf_free(raw);
        return false;
    }
    return true;
}

/* Plain bytes of one entry, NUL-terminated. Caller frees. */
static char *entry_text(const tiu_zip *z, const char *name) {
    const tiu_zip_entry *e = tiu_zip_find(z, name);
    tiu_buf stored, plain;
    char *s = NULL;

    if (e == NULL) return NULL;
    tiu_buf_init(&stored);
    tiu_buf_init(&plain);
    if (tiu_zip_raw(z, e, &stored) == TIU_OK &&
        tiu_tns_decode_entry(e, &stored, TIU_TNS_MAX_PLAIN, &plain) == TIU_OK) {
        s = zdup(&plain);
    }
    tiu_buf_free(&stored);
    tiu_buf_free(&plain);
    return s;
}

/* ------------------------------------------------------------- unescaping */

/* One level of character references, in a single pass: an escaped ampersand
   must not be read as the start of the reference after it. */
static char *unescape_once(const char *s, size_t n) {
    tiu_buf out;
    size_t i = 0;

    tiu_buf_init(&out);
    while (i < n) {
        const char *rep = NULL;
        size_t skip = 0;

        if (s[i] == '&') {
            if (n - i >= 5 && !memcmp(s + i, "&amp;", 5)) { rep = "&"; skip = 5; }
            else if (n - i >= 4 && !memcmp(s + i, "&lt;", 4)) { rep = "<"; skip = 4; }
            else if (n - i >= 4 && !memcmp(s + i, "&gt;", 4)) { rep = ">"; skip = 4; }
            else if (n - i >= 6 && !memcmp(s + i, "&quot;", 6)) { rep = "\""; skip = 6; }
            else if (n - i >= 6 && !memcmp(s + i, "&apos;", 6)) { rep = "'"; skip = 6; }
        }
        if (skip) {
            tiu_buf_append(&out, rep, 1);
            i += skip;
        } else {
            tiu_buf_append(&out, s + i, 1);
            i++;
        }
    }
    {
        char *r = zdup(&out);
        tiu_buf_free(&out);
        return r;
    }
}

/* np:fmtxt holds the r2dtotree escaped once. Undoing that gives the tree. */
static char *fmtxt_tree(const char *problem_xml) {
    static const char open_tag[] = "<np:fmtxt>";
    static const char close_tag[] = "</np:fmtxt>";
    const char *p = strstr(problem_xml, open_tag);
    const char *q;

    if (p == NULL) return NULL;
    p += sizeof open_tag - 1;
    q = strstr(p, close_tag);
    if (q == NULL) return NULL;
    return unescape_once(p, (size_t)(q - p));
}

/* The caret sits inside the last leaf but is markup, not text: a viewer drops
   it, and so does the comparison. */
static void strip_caret(char *s) {
    static const char caret[] = "<cursor index=\"0\"/>";
    char *p;

    while ((p = strstr(s, caret)) != NULL) memmove(p, p + sizeof caret - 1, strlen(p + sizeof caret - 1) + 1);
}

/* One line per 1para, read the way a viewer reads it: the 1word leaves of the
   paragraph, concatenated. Caller frees. */
static char *recovered_text(const char *tree) {
    static const char leaf_open[] = "<leaf name=\"1word\"";
    const char *p = tree;
    tiu_buf out;
    bool first = true;
    char *s;

    tiu_buf_init(&out);
    while ((p = strstr(p, leaf_open)) != NULL) {
        const char *gt = strchr(p, '>');
        const char *end;
        char *line;

        if (gt == NULL) break;
        end = strstr(gt, "</leaf>");
        if (end == NULL) break;
        line = unescape_once(gt + 1, (size_t)(end - gt - 1));
        strip_caret(line);
        if (!first) tiu_buf_append(&out, "\n", 1);
        tiu_buf_append(&out, line, strlen(line));
        free(line);
        first = false;
        p = end + 1;
    }
    s = zdup(&out);
    tiu_buf_free(&out);
    return s;
}

/* ---------------------------------------------------------------- driving */

/* Write `text` to a file and run the verb over it. Returns the Problem1.xml
   plaintext, or NULL if the command refused. Caller frees. */
static char *build(const char *text, const char *outname) {
    char in[WORK_CAP], out[WORK_CAP];
    char *argv[3];
    char *prob = NULL;
    tiu_buf raw;
    tiu_zip z;
    int rc;

    work(in, sizeof in, "in.txt");
    work(out, sizeof out, outname);
    put_str("in.txt", text);
    unlink(out);
    argv[0] = in;
    argv[1] = (char *)"-o";
    argv[2] = out;
    rc = tiu_cmd_tns_new(3, argv);
    checks++;
    if (rc != TIU_OK) {
        failures++;
        printf("FAIL: ti tns new returned %d: %s\n", rc, tiu_error_str());
        return NULL;
    }
    if (!open_doc(out, &raw, &z)) {
        check(0, "the written container opens", __LINE__);
        return NULL;
    }
    prob = entry_text(&z, "Problem1.xml");
    tiu_zip_close(&z);
    tiu_buf_free(&raw);
    return prob;
}

static void expect_text(const char *what, const char *text, const char *want) {
    char *prob = build(text, "round.tns");
    char *tree, *back;
    char label[160];

    if (prob == NULL) return;
    tree = fmtxt_tree(prob);
    back = tree ? recovered_text(tree) : NULL;
    snprintf(label, sizeof label, "%s: text survives", what);
    eq_str(back, want, label, __LINE__);
    free(prob);
    free(tree);
    free(back);
}

/* ------------------------------------------------------------- the shapes */

/* The tree a two-line document must carry, written out by hand from the format
   TI's own writer produces: one 1para per line, one 1rtline inside it, one
   1word leaf holding the line, and the cursor closing the last leaf. */
static const char EXPECTED_AB[] =
    "<r2dtotree version=\"1\"><formatManager tableSize=\"1\" capacity=\"10\">"
    "<formatEntry entryIndex=\"0\" entryID=\"0\" entryRefCnt=\"6\" tc=\"1\" "
    "fc=\"268435199\" fs=\"11\" fst=\"0\" cc=\"0\" fest=\"0\" feun=\"0\" fesub=\"0\" "
    "fesup=\"0\" fn0=\"TI-Nspire Sans\"></formatEntry></formatManager>"
    "<node name=\"1doc\">"
    "<node name=\"1para\"><node name=\"1rtline\">"
    "<leaf name=\"1word\" np=\"1\" id0=\"0\" pp0=\"1\">a</leaf></node></node>"
    "<node name=\"1para\"><node name=\"1rtline\">"
    "<leaf name=\"1word\" np=\"1\" id0=\"0\" pp0=\"1\">b<cursor index=\"0\"/></leaf>"
    "</node></node></node></r2dtotree>";

static void test_shapes(void) {
    char out[WORK_CAP], in[WORK_CAP];
    tiu_buf raw;
    tiu_zip z;
    char *doc, *prob, *tree;
    const tiu_zip_entry *e0, *e1;
    bool ok;

    {
        char *argv[3];
        work(in, sizeof in, "in.txt");
        work(out, sizeof out, "shape.tns");
        put_str("in.txt", "a\nb");
        unlink(out);
        argv[0] = in;
        argv[1] = (char *)"-o";
        argv[2] = out;
        check(tiu_cmd_tns_new(3, argv) == TIU_OK, "build for shape checks", __LINE__);
    }

    ok = open_doc(out, &raw, &z);
    CHECK(ok);
    if (!ok) return;

    CHECK(z.count == 2);
    CHECK(z.version == 0x0900);
    e0 = z.count > 0 ? &z.entries[0] : NULL;
    e1 = z.count > 1 ? &z.entries[1] : NULL;
    if (e0 && e1) {
        EQ(e0->name, "Document.xml");
        EQ(e1->name, "Problem1.xml");
        CHECK(e0->method == 13);
        CHECK(e1->method == 13);
    }

    doc = entry_text(&z, "Document.xml");
    prob = entry_text(&z, "Problem1.xml");
    CHECK(doc != NULL && prob != NULL);
    if (doc) {
        /* The TIXC stream has no encoding for a document without this header. */
        CHECK(strncmp(doc, "<?xml version=\"1.0\" encoding=\"UTF-8\" ?>", 38) == 0);
        CHECK(strstr(doc, "<product>28</product><platform>2</platform>") != NULL);
        CHECK(strstr(doc, "<nps>1</nps>") != NULL);
        CHECK(strstr(doc, "<lang>en</lang>") != NULL);
        CHECK(strstr(doc, "<cardIntendedWidth>320</cardIntendedWidth>") != NULL);
    }
    if (prob) {
        CHECK(strstr(prob, "<wdgt xmlns:np=\"urn:TI.Notepad\" type=\"TI.Notepad\"") != NULL);
        CHECK(strstr(prob, "<np:mFlags>1024</np:mFlags>") != NULL);
        CHECK(strstr(prob, "<np:value>3</np:value>") != NULL);
        CHECK(strstr(prob, "pbname=\"Notes\"") != NULL);
        tree = fmtxt_tree(prob);
        CHECK(tree != NULL);
        if (tree) EQ(tree, EXPECTED_AB);
        free(tree);
    }

    /* The recorded CRC and size must describe the plaintext, or the calculator
       rejects the entry after inflating it. */
    if (e0 && e1 && doc && prob) {
        CHECK(e0->crc32 == tiu_crc32(doc, strlen(doc)));
        CHECK(e1->crc32 == tiu_crc32(prob, strlen(prob)));
    }

    free(doc);
    free(prob);
    tiu_zip_close(&z);
    tiu_buf_free(&raw);
}

static void test_text(void) {
    expect_text("two lines", "a\nb", "a\nb");
    expect_text("trailing newline", "a\n", "a\n");
    expect_text("empty file", "", "");
    expect_text("metacharacters", "&& <> \"\" '' end", "&& <> \"\" '' end");
    expect_text("ampersand runs", "&amp; stays literal", "&amp; stays literal");
    /* A line ends at CRLF or at a lone CR, so the recovered text is the folded
       form: that is what the paragraph model can express. */
    expect_text("crlf", "x\r\ny\r\nz", "x\ny\nz");
    expect_text("lone cr", "x\ry\rz", "x\ny\nz");
    expect_text("blank line", "top\n\nbottom", "top\n\nbottom");
    expect_text("utf8", "caf\xC3\xA9 \xC2\xB1 \xE2\x80\x94", "caf\xC3\xA9 \xC2\xB1 \xE2\x80\x94");
}

static void test_utf8_length(void) {
    /* pp0 is a character count, not a byte count: three characters here even
       though they take seven bytes. */
    char *prob = build("caf\xC3\xA9 \xC2\xB1", "wide.tns");
    char *tree;

    if (prob == NULL) return;
    tree = fmtxt_tree(prob);
    CHECK(tree != NULL);
    if (tree) CHECK(strstr(tree, "pp0=\"6\">") != NULL);
    free(tree);
    free(prob);
}

/* ----------------------------------------------------------- the contract */

static void test_contract(void) {
    char out[WORK_CAP], in[WORK_CAP], absent[WORK_CAP], dry[WORK_CAP];
    char *argv[3];
    struct stat st;
    off_t before;

    work(out, sizeof out, "exists.tns");
    work(in, sizeof in, "in.txt");
    work(absent, sizeof absent, "absent.txt");
    work(dry, sizeof dry, "dry.tns");

    /* A missing -o is a usage error, not a guess at a file name. */
    {
        char *a[] = { in };
        put_str("in.txt", "hello");
        CHECK(tiu_cmd_tns_new(1, a) == TIU_E_USAGE);
    }
    /* No input file at all. */
    CHECK(tiu_cmd_tns_new(0, NULL) == TIU_E_USAGE);

    /* "-" is not a file: a container is binary. */
    {
        char *a[] = { in, (char *)"-o", (char *)"-" };
        CHECK(tiu_cmd_tns_new(3, a) == TIU_E_USAGE);
    }

    /* A source that does not exist. */
    {
        char *a[] = { absent, (char *)"-o", out };
        CHECK(tiu_cmd_tns_new(3, a) != TIU_OK);
    }

    /* An existing destination survives without -f, and is replaced with it. */
    put_str("exists.tns", "do not lose me");
    CHECK(stat(out, &st) == 0);
    before = stat(out, &st) == 0 ? st.st_size : 0;
    put_str("in.txt", "replacement text");
    argv[0] = in;
    argv[1] = (char *)"-o";
    argv[2] = out;
    CHECK(tiu_cmd_tns_new(3, argv) == TIU_E_USAGE);
    {
        char keep[64] = {0};
        FILE *f = fopen(out, "rb");
        size_t n = f ? fread(keep, 1, sizeof keep - 1, f) : 0;
        if (f) fclose(f);
        CHECK(stat(out, &st) == 0 && st.st_size == before);
        EQ(keep, "do not lose me");
        (void)n;
    }
    {
        char *a[] = { in, (char *)"-o", out, (char *)"-f" };
        CHECK(tiu_cmd_tns_new(4, a) == TIU_OK);
        CHECK(stat(out, &st) == 0 && st.st_size != before);
    }

    /* -n reports and writes nothing. */
    {
        char *a[] = { in, (char *)"-o", dry };
        unlink(dry);
        tiu_g.dry_run = true;
        CHECK(tiu_cmd_tns_new(3, a) == TIU_OK);
        tiu_g.dry_run = false;
        CHECK(access(dry, F_OK) != 0);
    }

    /* Unknown --type and missing --type value. */
    {
        char *a1[] = { in, (char *)"-o", dry, (char *)"--type", (char *)"bogus" };
        char *a2[] = { in, (char *)"-o", dry, (char *)"--type" };
        CHECK(tiu_cmd_tns_new(5, a1) == TIU_E_USAGE);
        CHECK(tiu_cmd_tns_new(4, a2) == TIU_E_USAGE);
    }
}

/* Reassemble CDATA sections inside <sc:script ...>...</sc:script>. */
static char *extract_lua_script(const char *prob) {
    const char *p = strstr(prob, "<sc:script ");
    const char *end;
    tiu_buf out;
    char *s;

    if (p == NULL) return NULL;
    p = strchr(p, '>');
    if (p == NULL) return NULL;
    p++;
    end = strstr(p, "</sc:script>");
    if (end == NULL) return NULL;

    tiu_buf_init(&out);
    while (p < end) {
        if ((size_t)(end - p) >= 9 && memcmp(p, "<![CDATA[", 9) == 0) {
            const char *close = strstr(p + 9, "]]>");
            if (close == NULL || close >= end) break;
            tiu_buf_append(&out, p + 9, (size_t)(close - (p + 9)));
            p = close + 3;
        } else {
            tiu_buf_append(&out, p, 1);
            p++;
        }
    }
    s = zdup(&out);
    tiu_buf_free(&out);
    return s;
}

static void test_lua(void) {
    static const char lua_src[] =
        "function on.paint(gc)\n"
        "  local s = \"a < b & c > d ]]>\xC3\xA9\"\n"
        "  gc:drawString(s, 10, 10)\n"
        "end\n";
    char in[WORK_CAP], txt[WORK_CAP], out[WORK_CAP], nul[WORK_CAP];
    tiu_buf raw;
    tiu_zip z;
    char *prob, *got;

    work(in, sizeof in, "script.lua");
    work(txt, sizeof txt, "script.txt");
    work(out, sizeof out, "lua.tns");
    work(nul, sizeof nul, "nul.lua");
    put_str("script.lua", lua_src);
    put_str("script.txt", lua_src);

    /* Extension auto-detection (.lua). */
    {
        char *a[] = { in, (char *)"-o", out, (char *)"-f" };
        CHECK(tiu_cmd_tns_new(4, a) == TIU_OK);
    }
    if (open_doc(out, &raw, &z)) {
        CHECK(z.count == 2);
        EQ(z.entries[0].name, "Document.xml");
        EQ(z.entries[1].name, "Problem1.xml");
        prob = entry_text(&z, "Problem1.xml");
        CHECK(prob != NULL);
        if (prob) {
            CHECK(strstr(prob, "type=\"TI.ScriptApp\"") != NULL);
            CHECK(strstr(prob, "pbname=\"Lua\"") != NULL);
            CHECK(strstr(prob, "<sc:guid>") != NULL);
            got = extract_lua_script(prob);
            EQ(got, lua_src);
            free(got);
            free(prob);
        }
        tiu_zip_close(&z);
        tiu_buf_free(&raw);
    } else {
        CHECK(0);
    }

    /* --type=lua overrides .txt extension; extra positional fails. */
    {
        char *a[] = { txt, (char *)"-o", out, (char *)"--type=lua", (char *)"-f" };
        char *bad[] = { in, txt, (char *)"-o", out, (char *)"-f" };
        CHECK(tiu_cmd_tns_new(5, a) == TIU_OK);
        CHECK(tiu_cmd_tns_new(5, bad) == TIU_E_USAGE);
    }

    /* NUL byte in Lua source is rejected cleanly. */
    {
        FILE *f = fopen(nul, "wb");
        char *a[] = { nul, (char *)"-o", out, (char *)"-f" };
        if (f) {
            fwrite("x\0y", 1, 3, f);
            fclose(f);
        }
        CHECK(tiu_cmd_tns_new(4, a) != TIU_OK);
    }
}

static void test_python(void) {
    static const char py_main[] = "import helper\nprint(helper.msg())\n";
    static const char py_help[] = "def msg():\n    return 'hi & <ok>'\n";
    char p1[WORK_CAP], p2[WORK_CAP], sub[WORK_CAP], dup[WORK_CAP], out[WORK_CAP];
    tiu_buf raw;
    tiu_zip z;
    char *prob, *g1, *g2;

    work(p1, sizeof p1, "main.py");
    work(sub, sizeof sub, "sub");
    mkdir(sub, 0755);
    work(p2, sizeof p2, "sub/helper.py");
    work(dup, sizeof dup, "sub/main.py");
    work(out, sizeof out, "py.tns");
    put_str("main.py", py_main);
    {
        FILE *f = fopen(p2, "wb");
        if (f) { fwrite(py_help, 1, strlen(py_help), f); fclose(f); }
        f = fopen(dup, "wb");
        if (f) { fwrite(py_main, 1, strlen(py_main), f); fclose(f); }
    }

    /* Multiple .py files: first becomes primary in Problem1.xml. */
    {
        char *a[] = { p1, p2, (char *)"-o", out, (char *)"-f" };
        CHECK(tiu_cmd_tns_new(5, a) == TIU_OK);
    }
    if (open_doc(out, &raw, &z)) {
        CHECK(z.count == 4);
        EQ(z.entries[0].name, "Document.xml");
        EQ(z.entries[1].name, "Problem1.xml");
        EQ(z.entries[2].name, "main.py");
        EQ(z.entries[3].name, "helper.py");
        CHECK(z.entries[2].method == 8);
        CHECK(z.entries[3].method == 8);
        prob = entry_text(&z, "Problem1.xml");
        CHECK(prob != NULL);
        if (prob) {
            CHECK(strstr(prob, "type=\"TI.PythonEditor\"") != NULL);
            CHECK(strstr(prob, "<py:name>main.py</py:name>") != NULL);
            CHECK(strstr(prob, "<py:dirf>-10000000</py:dirf>") != NULL);
            free(prob);
        }
        g1 = entry_text(&z, "main.py");
        g2 = entry_text(&z, "helper.py");
        EQ(g1, py_main);
        EQ(g2, py_help);
        free(g1);
        free(g2);
        tiu_zip_close(&z);
        tiu_buf_free(&raw);
    } else {
        CHECK(0);
    }

    /* Duplicate basename and reserved XML basename are refused. */
    {
        char docxml[WORK_CAP];
        char *a_dup[] = { p1, dup, (char *)"-o", out, (char *)"-f" };
        char *a_res[] = { docxml, (char *)"--type", (char *)"py", (char *)"-o", out, (char *)"-f" };
        work(docxml, sizeof docxml, "Document.xml");
        put_str("Document.xml", "x");
        CHECK(tiu_cmd_tns_new(5, a_dup) == TIU_E_USAGE);
        CHECK(tiu_cmd_tns_new(6, a_res) == TIU_E_USAGE);
    }
}

static void put_png(const char *name, uint32_t w, uint32_t h, uint32_t rgba) {
    char path[WORK_CAP];
    tiu_img img;
    tiu_buf png;
    uint32_t *px;
    FILE *f;

    px = malloc((size_t)w * h * sizeof *px);
    if (!px) exit(1);
    for (size_t i = 0; i < (size_t)w * h; i++) px[i] = rgba;
    img.width = w;
    img.height = h;
    img.rgba = px;
    tiu_buf_init(&png);
    if (tiu_img_png_encode(&img, &png) != TIU_OK) exit(1);

    work(path, sizeof path, name);
    f = fopen(path, "wb");
    if (!f) exit(1);
    fwrite(png.data, 1, png.len, f);
    fclose(f);
    tiu_buf_free(&png);
    free(px);
}

static void test_images_and_lua_res(void) {
    char p1[WORK_CAP], p2[WORK_CAP], lua[WORK_CAP], out[WORK_CAP], txt[WORK_CAP];
    tiu_buf raw;
    tiu_zip z;
    tiu_img_inventory inv;
    char *prob;

    work(p1, sizeof p1, "pic1.png");
    work(p2, sizeof p2, "pic2.png");
    work(lua, sizeof lua, "app.lua");
    work(txt, sizeof txt, "plain.txt");
    work(out, sizeof out, "img.tns");
    put_png("pic1.png", 3, 2, 0xFF0000FFu);
    put_png("pic2.png", 2, 4, 0x00FF00FFu);
    put_str("app.lua", "function on.paint(gc) end\n");
    put_str("plain.txt", "hi");

    /* Single PNG -> viewer .tns with page0.bmp + _RES. */
    {
        char *a[] = { p1, (char *)"-o", out, (char *)"-f" };
        CHECK(tiu_cmd_tns_new(4, a) == TIU_OK);
    }
    if (open_doc(out, &raw, &z)) {
        CHECK(z.count == 3);
        EQ(z.entries[2].name, "page0.bmp");
        CHECK(z.entries[2].method == 8);
        prob = entry_text(&z, "Problem1.xml");
        CHECK(prob != NULL);
        if (prob) {
            CHECK(strstr(prob, "<sc:iname>page0.bmp</sc:iname>") != NULL);
            CHECK(strstr(prob, "AACAAJpage0.bmpAADimg</sc:mde>") != NULL);
            CHECK(strstr(prob, "_R.IMG.img") != NULL);
            free(prob);
        }
        CHECK(tiu_img_scan_container(&z, &inv) == TIU_OK);
        CHECK(inv.ok == 1 && inv.members[0].width == 3 && inv.members[0].height == 2);
        tiu_img_inventory_free(&inv);
        tiu_zip_close(&z);
        tiu_buf_free(&raw);
    } else {
        CHECK(0);
    }

    /* Multiple PNGs -> page0.bmp, page1.bmp. */
    {
        char *a[] = { p1, p2, (char *)"-o", out, (char *)"-f" };
        CHECK(tiu_cmd_tns_new(5, a) == TIU_OK);
    }
    if (open_doc(out, &raw, &z)) {
        CHECK(z.count == 4);
        EQ(z.entries[2].name, "page0.bmp");
        EQ(z.entries[3].name, "page1.bmp");
        CHECK(tiu_img_scan_container(&z, &inv) == TIU_OK);
        CHECK(inv.ok == 2 && inv.members[1].width == 2 && inv.members[1].height == 4);
        tiu_img_inventory_free(&inv);
        tiu_zip_close(&z);
        tiu_buf_free(&raw);
    } else {
        CHECK(0);
    }

    /* Lua with --res PATH and --res VAR=PATH. */
    {
        char bg[WORK_CAP + 8];
        char *a[] = { lua, (char *)"--res", p1, (char *)"--res", bg, (char *)"-o", out, (char *)"-f" };
        snprintf(bg, sizeof bg, "bg=%s", p2);
        CHECK(tiu_cmd_tns_new(8, a) == TIU_OK);
    }
    if (open_doc(out, &raw, &z)) {
        CHECK(z.count == 4);
        EQ(z.entries[2].name, "pic1.bmp");
        EQ(z.entries[3].name, "bg.bmp");
        prob = entry_text(&z, "Problem1.xml");
        CHECK(prob != NULL);
        if (prob) {
            CHECK(strstr(prob, "<sc:iname>pic1.bmp</sc:iname><sc:iname>bg.bmp</sc:iname>") != NULL);
            CHECK(strstr(prob, "AACAAIpic1.bmpAAEpic1AAGbg.bmpAACbg</sc:mde>") != NULL);
            free(prob);
        }
        tiu_zip_close(&z);
        tiu_buf_free(&raw);
    } else {
        CHECK(0);
    }

    /* Reject --res with non-lua and reject duplicate/invalid var names. */
    {
        char bad_var[WORK_CAP + 8];
        char *a_nonlua[] = { txt, (char *)"--res", p1, (char *)"-o", out, (char *)"-f" };
        char *a_badvar[] = { lua, (char *)"--res", bad_var, (char *)"-o", out, (char *)"-f" };
        char *a_dup[] = { lua, (char *)"--res", p1, (char *)"--res", p1, (char *)"-o", out, (char *)"-f" };
        snprintf(bad_var, sizeof bad_var, "1bad=%s", p1);
        CHECK(tiu_cmd_tns_new(6, a_nonlua) == TIU_E_USAGE);
        CHECK(tiu_cmd_tns_new(6, a_badvar) == TIU_E_USAGE);
        CHECK(tiu_cmd_tns_new(8, a_dup) == TIU_E_USAGE);
    }
}

int main(void) {
    setup();
    test_shapes();
    test_text();
    test_utf8_length();
    test_contract();
    test_lua();
    test_python();
    test_images_and_lua_res();

    if (failures) {
        printf("test_tns_new: %d failures in %d checks\n", failures, checks);
        return 1;
    }
    printf("test_tns_new: all %d checks passed\n", checks);
    return 0;
}
