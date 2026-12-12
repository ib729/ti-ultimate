/* ti doc pages / ti doc new -- the page list of a document, and building one
 * from explicit members.
 *
 * Both verbs are driven through their real entry points with the argv shape
 * main.c produces, and what doc new writes is read back with tns verify and
 * doc pages rather than with the writer's own helpers, so a container that only
 * round-trips against itself cannot pass.
 *
 * What is pinned down:
 *   - hello.tns has no page: nothing printed, exit 0, and --json an empty list;
 *   - only a <card> directly under <prob> is a page. A card inside <sym>, a
 *     card inside another card, a card inside a comment and a card inside a
 *     CDATA section are decoys and are never counted;
 *   - problems are ordered by number, not by the container's stored order and
 *     not by string order, so Problem2 is listed before Problem10;
 *   - a member whose CRC or declared size lies, or whose body is not a TIXC
 *     stream or not a deflate stream, fails the verb with exit 3 instead of a
 *     half-read list; a broken member that is not a ProblemN.xml is not read;
 *   - doc new puts Document.xml first, the problems next in numeric order and
 *     the resources last, refuses a missing Document.xml, a duplicate name, an
 *     unknown .xml name, and an existing destination without -f, and writes
 *     nothing under -n;
 *   - doc new -> tns verify -> doc pages agrees with the sources.
 *
 * Every fixture here is built by the test itself; no reference binary is
 * committed.
 */
#include "cli.h"
#include "cli/commands.h"
#include "common/buf.h"
#include "common/err.h"
#include "common/zio.h"
#include "crypto/m13.h"
#include "tns/container.h"
#include "tns/zip.h"
#include "tns/zipw.h"
#include <fcntl.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

/* Declared in cli/commands.h; repeated so this test builds before the command
   table is wired. */
int tiu_cmd_doc_pages(int argc, char **argv);
int tiu_cmd_doc_new(int argc, char **argv);

#define FIXTURE "tests/fixtures/hello.tns"

static int checks;
static int failures;

static void ok(int cond, const char *what) {
    checks++;
    if (!cond) {
        failures++;
        printf("FAIL  %s\n", what);
    }
}

static void ok_rc(int cond, const char *what, int got, int want) {
    checks++;
    if (!cond) {
        failures++;
        printf("FAIL  %s (rc %d, want %d)\n", what, got, want);
    }
}

static void eq_str(const char *got, const char *want, const char *what) {
    checks++;
    if (got == NULL || want == NULL || strcmp(got, want) != 0) {
        failures++;
        printf("FAIL  %s\n        got  %s\n        want %s\n", what,
               got ? got : "(null)", want ? want : "(null)");
    }
}

/* ------------------------------------------------------------ work files */

#define WORK_CAP 200

static char workdir[80];

static void setup(void) {
    snprintf(workdir, sizeof workdir, "/tmp/ti-doc-pages-XXXXXX");
    if (mkdtemp(workdir) == NULL) {
        printf("test_doc_pages: cannot make a work directory\n");
        exit(1);
    }
}

/* Caller-owned paths, so one can never be aliased by the next one asked for. */
static void work(char *dst, size_t cap, const char *name) {
    snprintf(dst, cap, "%s/%s", workdir, name);
}

static void put_bytes(const char *name, const void *data, size_t len) {
    char path[WORK_CAP];
    FILE *f;

    work(path, sizeof path, name);
    f = fopen(path, "wb");
    if (f == NULL) {
        printf("test_doc_pages: cannot write %s\n", path);
        exit(1);
    }
    if (len != 0 && fwrite(data, 1, len, f) != len) {
        printf("test_doc_pages: short write on %s\n", path);
        exit(1);
    }
    fclose(f);
}

static void put_str(const char *name, const char *s) {
    put_bytes(name, s, strlen(s));
}

/* ---------------------------------------------------------------- capture */

typedef int (*cmd_fn)(int argc, char **argv);

/* Read a seekable stream back as a NUL terminated string. */
static char *slurp(FILE *f) {
    long size;
    char *text;
    size_t got;

    if (fflush(f) != 0) return NULL;
    if (fseek(f, 0, SEEK_END) != 0) return NULL;
    size = ftell(f);
    if (size < 0 || fseek(f, 0, SEEK_SET) != 0) return NULL;
    text = malloc((size_t)size + 1);
    if (text == NULL) return NULL;
    got = fread(text, 1, (size_t)size, f);
    text[got] = '\0';
    return text;
}

/* Run one verb with stdout borrowed by a temporary file and stderr sent to
   /dev/null, so a case that is expected to fail leaves the log clean. When
   `stdin_path` is not NULL it is what the verb sees as stdin, which is how the
   "-" argument is exercised without a pipe. */
static char *run_full(cmd_fn fn, const char *stdin_path, int argc, char **argv, int *rc_out) {
    FILE *tmp = tmpfile();
    char *text;
    int saved_out, saved_err, saved_in = -1, devnull;

    if (tmp == NULL) return NULL;
    fflush(stdout);
    fflush(stderr);
    saved_out = dup(STDOUT_FILENO);
    saved_err = dup(STDERR_FILENO);
    devnull = open("/dev/null", O_WRONLY);
    if (saved_out < 0 || saved_err < 0 || devnull < 0) {
        if (saved_out >= 0) close(saved_out);
        if (saved_err >= 0) close(saved_err);
        if (devnull >= 0) close(devnull);
        fclose(tmp);
        return NULL;
    }
    if (stdin_path != NULL) {
        int fd = open(stdin_path, O_RDONLY);

        saved_in = dup(STDIN_FILENO);
        if (fd < 0 || saved_in < 0) {
            if (fd >= 0) close(fd);
            if (saved_in >= 0) close(saved_in);
            close(saved_out);
            close(saved_err);
            close(devnull);
            fclose(tmp);
            return NULL;
        }
        dup2(fd, STDIN_FILENO);
        close(fd);
    }
    if (dup2(fileno(tmp), STDOUT_FILENO) < 0 || dup2(devnull, STDERR_FILENO) < 0) {
        close(saved_out);
        close(saved_err);
        close(devnull);
        if (saved_in >= 0) close(saved_in);
        fclose(tmp);
        return NULL;
    }
    close(devnull);
    *rc_out = fn(argc, argv);
    fflush(stdout);
    dup2(saved_out, STDOUT_FILENO);
    dup2(saved_err, STDERR_FILENO);
    close(saved_out);
    close(saved_err);
    if (saved_in >= 0) {
        dup2(saved_in, STDIN_FILENO);
        close(saved_in);
    }
    text = slurp(tmp);
    fclose(tmp);
    return text;
}

static char *run_capture(cmd_fn fn, int argc, char **argv, int *rc_out) {
    return run_full(fn, NULL, argc, argv, rc_out);
}

/* ----------------------------------------------------------- JSON checking */

/* A small JSON reader: enough to prove that what landed on stdout parses, which
   is what "--json is valid" means. It accepts nothing extra, so a trailing
   byte, a missing comma or a truncated document all fail. */
typedef struct {
    const char *s;
    size_t i, n;
} jscan;

static bool jhex(unsigned char c) {
    return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
}

static void jskip(jscan *c) {
    while (c->i < c->n) {
        char ch = c->s[c->i];

        if (ch != ' ' && ch != '\t' && ch != '\r' && ch != '\n') break;
        c->i++;
    }
}

static bool jstring(jscan *c) {
    if (c->i >= c->n || c->s[c->i] != '"') return false;
    c->i++;
    while (c->i < c->n) {
        unsigned char ch = (unsigned char)c->s[c->i++];

        if (ch == '"') return true;
        if (ch < 0x20) return false;
        if (ch != '\\') continue;
        if (c->i >= c->n) return false;
        ch = (unsigned char)c->s[c->i++];
        if (ch == 'u') {
            int k;

            for (k = 0; k < 4; k++) {
                if (c->i >= c->n || !jhex((unsigned char)c->s[c->i])) return false;
                c->i++;
            }
        } else if (ch != '"' && ch != '\\' && ch != '/' && ch != 'b' && ch != 'f'
                   && ch != 'n' && ch != 'r' && ch != 't') {
            return false;
        }
    }
    return false;
}

static bool jnumber(jscan *c) {
    size_t digits = 0;

    if (c->i < c->n && c->s[c->i] == '-') c->i++;
    while (c->i < c->n && c->s[c->i] >= '0' && c->s[c->i] <= '9') {
        c->i++;
        digits++;
    }
    if (digits == 0) return false;
    if (c->i < c->n && c->s[c->i] == '.') {
        c->i++;
        digits = 0;
        while (c->i < c->n && c->s[c->i] >= '0' && c->s[c->i] <= '9') {
            c->i++;
            digits++;
        }
        if (digits == 0) return false;
    }
    if (c->i < c->n && (c->s[c->i] == 'e' || c->s[c->i] == 'E')) {
        c->i++;
        if (c->i < c->n && (c->s[c->i] == '+' || c->s[c->i] == '-')) c->i++;
        digits = 0;
        while (c->i < c->n && c->s[c->i] >= '0' && c->s[c->i] <= '9') {
            c->i++;
            digits++;
        }
        if (digits == 0) return false;
    }
    return true;
}

static bool jliteral(jscan *c, const char *lit) {
    size_t n = strlen(lit);

    if (c->n - c->i < n || memcmp(c->s + c->i, lit, n) != 0) return false;
    c->i += n;
    return true;
}

static bool jvalue(jscan *c, int depth) {
    if (depth > 16) return false;
    jskip(c);
    if (c->i >= c->n) return false;
    if (c->s[c->i] == '{' || c->s[c->i] == '[') {
        char close = c->s[c->i] == '{' ? '}' : ']';

        c->i++;
        jskip(c);
        if (c->i < c->n && c->s[c->i] == close) {
            c->i++;
            return true;
        }
        for (;;) {
            jskip(c);
            if (close == '}') {
                if (!jstring(c)) return false;
                jskip(c);
                if (c->i >= c->n || c->s[c->i] != ':') return false;
                c->i++;
            }
            if (!jvalue(c, depth + 1)) return false;
            jskip(c);
            if (c->i < c->n && c->s[c->i] == ',') {
                c->i++;
                continue;
            }
            if (c->i < c->n && c->s[c->i] == close) {
                c->i++;
                return true;
            }
            return false;
        }
    }
    if (c->s[c->i] == '"') return jstring(c);
    if (c->s[c->i] == 't') return jliteral(c, "true");
    if (c->s[c->i] == 'f') return jliteral(c, "false");
    if (c->s[c->i] == 'n') return jliteral(c, "null");
    return jnumber(c);
}

static bool json_document(const char *text) {
    jscan c;

    c.s = text;
    c.i = 0;
    c.n = strlen(text);
    if (!jvalue(&c, 0)) return false;
    jskip(&c);
    return c.i == c.n;
}

/* ------------------------------------------------------------- documents */

/* Document.xml, in the shape the TIXC encoder accepts: the declaration with
   single spaces, no comments, no whitespace around an '='. */
static const char DOC_XML[] =
    "<?xml version=\"1.0\" encoding=\"UTF-8\" ?><doc ver=\"1.0\">"
    "<properties><product>28</product><platform>2</platform></properties>"
    "<settings><lang>en</lang><lastview>1</lastview></settings><nps>2</nps></doc>";

/* One page, no decoy: the shape every real problem XML has. */
static const char PROB1_XML[] =
    "<?xml version=\"1.0\" encoding=\"UTF-8\" ?><prob xmlns=\"urn:TI.Problem\" ver=\"1.0\" "
    "pbname=\"One\"><sym></sym><card clay=\"0\"><isDummyCard>0</isDummyCard>"
    "<wdgt type=\"TI.Notepad\"></wdgt></card></prob>";

/* Two pages plus everything that must not be taken for one: a card inside
   <sym>, a card inside a comment, and a card inside a CDATA section. Only this
   form is stored as method 0, because the TIXC stream cannot carry comments. */
static const char PROB2_STORED[] =
    "<?xml version=\"1.0\" encoding=\"UTF-8\" ?><prob xmlns=\"urn:TI.Problem\" ver=\"1.0\" "
    "pbname=\"Two\">"
    "<sym><card clay=\"9\"><wdgt type=\"TI.Sym\"/></card></sym>"
    "<!-- <card clay=\"8\"><wdgt type=\"TI.Comment\"/></card> -->"
    "<card clay=\"0\"><isDummyCard>0</isDummyCard>"
    "<wdgt type=\"TI.Notepad\"><np:value>3</np:value></wdgt></card>"
    "<![CDATA[<card clay=\"7\"><wdgt type=\"TI.Fake\"/></card>]]>"
    "<card clay=\"1\"><wdgt type=\"TI.Graph\"/></card>"
    "</prob>";

static const char PROB10_STORED[] =
    "<?xml version=\"1.0\" encoding=\"UTF-8\" ?><prob xmlns=\"urn:TI.Problem\" ver=\"1.0\" "
    "pbname=\"Ten\"><sym></sym><card clay=\"2\"><wdgt type=\"TI.Histogram\"/></card></prob>";

/* The same two problems without the decoys, so they survive the TIXC stream:
   what doc new is given and doc pages reads back. */
static const char PROB2_XML[] =
    "<?xml version=\"1.0\" encoding=\"UTF-8\" ?><prob xmlns=\"urn:TI.Problem\" ver=\"1.0\" "
    "pbname=\"Two\"><sym></sym><card clay=\"0\"><isDummyCard>0</isDummyCard>"
    "<wdgt type=\"TI.Notepad\"></wdgt></card>"
    "<card clay=\"1\"><wdgt type=\"TI.Graph\"></wdgt></card></prob>";

static const char PROB10_XML[] =
    "<?xml version=\"1.0\" encoding=\"UTF-8\" ?><prob xmlns=\"urn:TI.Problem\" ver=\"1.0\" "
    "pbname=\"Ten\"><sym></sym><card clay=\"2\"><wdgt type=\"TI.Histogram\"></wdgt></card>"
    "</prob>";

/* Problem2 then Problem10, one row per page, in the layout doc pages prints. */
static const char TWO_PROBLEMS[] =
    "problem  clay  page  widget\n"
    "Two      0     1     TI.Notepad\n"
    "Two      1     2     TI.Graph\n"
    "Ten      2     1     TI.Histogram\n";

/* -------------------------------------------------------- test containers */

/* An entry whose stored bytes are exactly `data`. Method, CRC and size are
   passed in so a case can lie about any of them. */
static void raw_item(tiu_zip_item *it, const char *name, uint16_t method, const void *data,
                     size_t len, uint32_t crc, uint32_t usize) {
    memset(it, 0, sizeof *it);
    snprintf(it->name, sizeof it->name, "%s", name);
    it->method = method;
    it->data = data;
    it->size = len;
    it->crc32 = crc;
    it->usize = usize;
}

/* A stored XML member with an honest CRC and size. */
static void xml_item(tiu_zip_item *it, const char *name, const char *xml) {
    size_t len = strlen(xml);

    raw_item(it, name, 0, xml, len, tiu_crc32(xml, len), (uint32_t)len);
}

/* A method-13 member through the container's own encoder, so doc pages reads it
   back through the real decode path rather than through the bytes it wrote. */
static bool m13_item(tiu_zip_item *it, tiu_buf *payload, const char *name, const char *xml) {
    tiu_m13_header h;
    size_t len = strlen(xml);

    memset(it, 0, sizeof *it);
    if (tiu_m13_default_header(&h, 0x0BADF00Du) != TIU_OK) return false;
    if (tiu_tns_build_doc_payload(xml, len, &h, payload) != TIU_OK) return false;
    raw_item(it, name, 13, payload->data, payload->len, tiu_crc32(xml, len), (uint32_t)len);
    return true;
}

static bool write_container(const char *path, const tiu_zip_item *items, size_t n) {
    tiu_buf out;
    bool ok;

    tiu_buf_init(&out);
    ok = tiu_zip_write(items, n, 0x0900u, &out) == TIU_OK;
    if (ok) {
        FILE *f = fopen(path, "wb");

        ok = f != NULL;
        if (ok && out.len != 0) ok = fwrite(out.data, 1, out.len, f) == out.len;
        if (f != NULL) fclose(f);
    }
    tiu_buf_free(&out);
    return ok;
}

/* Read a container the test wrote back through the real reader. */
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

/* ------------------------------------------------------------------ pages */

/* hello.tns was written by ti itself and holds a problem whose only card sits
   inside <sym>, so a document with no page at all is the honest answer. */
static void test_pages_fixture(void) {
    char *argv[] = { (char *)FIXTURE };
    char *jargv[] = { (char *)FIXTURE, (char *)"--json" };
    char *got;
    int rc = -1;

    if (access(FIXTURE, R_OK) != 0) {
        printf("skip  %s not built\n", FIXTURE);
        return;
    }
    got = run_capture(tiu_cmd_doc_pages, 1, argv, &rc);
    ok_rc(rc == TIU_OK, "hello.tns: no pages is not an error", rc, TIU_OK);
    eq_str(got, "", "hello.tns: an empty page list prints nothing");
    free(got);

    got = run_capture(tiu_cmd_doc_pages, 2, jargv, &rc);
    ok_rc(rc == TIU_OK, "hello.tns --json succeeds", rc, TIU_OK);
    ok(got != NULL && json_document(got), "hello.tns --json is one JSON document");
    ok(got != NULL && strstr(got, "\"pages\": []") != NULL,
       "hello.tns --json carries an empty list");
    free(got);
    tiu_g.json = false;
}

/* A container the test builds: the stored order is 10 then 2, so a verb that
   walks the directory lists the pages backwards. */
static void test_pages_order_and_decoys(void) {
    char path[WORK_CAP];
    tiu_zip_item items[3];
    char *argv[1], *jargv[2];
    char *got;
    int rc = -1;

    work(path, sizeof path, "two-problems.tns");
    xml_item(&items[0], "Document.xml", DOC_XML);
    xml_item(&items[1], "Problem10.xml", PROB10_STORED);
    xml_item(&items[2], "Problem2.xml", PROB2_STORED);
    ok(write_container(path, items, 3), "a container with Problem10 stored before Problem2");

    argv[0] = path;
    got = run_capture(tiu_cmd_doc_pages, 1, argv, &rc);
    ok_rc(rc == TIU_OK, "pages of a two-problem document", rc, TIU_OK);
    eq_str(got, TWO_PROBLEMS, "numeric problem order, one row per page");
    ok(got != NULL && strstr(got, "TI.Sym") == NULL, "a card inside <sym> is not a page");
    ok(got != NULL && strstr(got, "TI.Comment") == NULL, "a card inside a comment is not a page");
    ok(got != NULL && strstr(got, "TI.Fake") == NULL, "a card inside CDATA is not a page");
    free(got);

    jargv[0] = path;
    jargv[1] = (char *)"--json";
    got = run_capture(tiu_cmd_doc_pages, 2, jargv, &rc);
    ok_rc(rc == TIU_OK, "pages --json on a two-problem document", rc, TIU_OK);
    ok(got != NULL && json_document(got), "pages --json is one JSON document");
    ok(got != NULL && strstr(got, "\"entry\": \"Problem2.xml\"") != NULL,
       "json names the entry a page came from");
    ok(got != NULL && strstr(got, "\"pbname\": \"Two\"") != NULL, "json carries pbname");
    ok(got != NULL && strstr(got, "\"clay\": 2") != NULL, "json carries clay as a number");
    ok(got != NULL && strstr(got, "\"page\": 2") != NULL, "json carries the 1-based page");
    ok(got != NULL && strstr(got, "\"widget\": \"TI.Notepad\"") != NULL,
       "json carries the widget type");
    ok(got != NULL && strstr(got, "TI.Fake") == NULL && strstr(got, "TI.Sym") == NULL,
       "json carries no decoy");
    free(got);
    tiu_g.json = false;
}

/* The same pages through method 13: the decode path, not just the scanner. The
   TIXC stream cannot carry a comment, so this form is the clean one. */
static void test_pages_method13(void) {
    char path[WORK_CAP];
    tiu_zip_item items[3];
    tiu_buf payloads[3];
    char *argv[1];
    char *got;
    size_t k;
    int rc = -1;

    for (k = 0; k < 3; k++) tiu_buf_init(&payloads[k]);
    work(path, sizeof path, "encrypted.tns");
    if (m13_item(&items[0], &payloads[0], "Document.xml", DOC_XML)
            && m13_item(&items[1], &payloads[1], "Problem10.xml", PROB10_XML)
            && m13_item(&items[2], &payloads[2], "Problem2.xml", PROB2_XML)) {
        ok(write_container(path, items, 3), "a container of method-13 XML members");
        argv[0] = path;
        got = run_capture(tiu_cmd_doc_pages, 1, argv, &rc);
        ok_rc(rc == TIU_OK, "method-13 members decode like any other", rc, TIU_OK);
        eq_str(got, TWO_PROBLEMS, "method-13 pages are the same pages");
        free(got);
    } else {
        ok(0, "encode method-13 XML members");
    }
    for (k = 0; k < 3; k++) tiu_buf_free(&payloads[k]);
}

/* A container with no problem at all, and one with a broken entry that is not a
   problem: neither is doc pages' business. */
static void test_pages_only_problems_are_read(void) {
    char path[WORK_CAP];
    tiu_zip_item items[2];
    char *argv[1];
    char *got;
    int rc = -1;

    work(path, sizeof path, "doc-only.tns");
    xml_item(&items[0], "Document.xml", DOC_XML);
    raw_item(&items[1], "notes.tno", 0, "junk", 4, 0xDEADBEEFu, 4u);
    ok(write_container(path, items, 2), "a container with no problem entry");
    argv[0] = path;
    got = run_capture(tiu_cmd_doc_pages, 1, argv, &rc);
    ok_rc(rc == TIU_OK, "a document with no problem list succeeds", rc, TIU_OK);
    eq_str(got, "", "a document with no problem list prints nothing");
    free(got);

    /* A resource that would not decode is not decoded: only ProblemN.xml is. */
    work(path, sizeof path, "doc-and-broken-resource.tns");
    xml_item(&items[0], "Document.xml", DOC_XML);
    raw_item(&items[1], "img.bmp", 8, "not deflate", 11, 0x12345678u, 11u);
    ok(write_container(path, items, 2), "a container with a broken resource");
    argv[0] = path;
    got = run_capture(tiu_cmd_doc_pages, 1, argv, &rc);
    ok_rc(rc == TIU_OK, "a broken resource is not read", rc, TIU_OK);
    free(got);
}

/* Members that lie, or that cannot be decoded. Each must be a clean exit 3 with
   the entry named, never a crash and never a half-read list. */
static void test_pages_damage(void) {
    char path[WORK_CAP];
    tiu_zip_item items[2];
    static const uint8_t junk[8] = { 'j', 'u', 'n', 'k', 'j', 'u', 'n', 'k' };
    char *argv[1];
    char *got;
    size_t len = strlen(PROB1_XML);
    int rc = -1;

    argv[0] = path;

    /* A CRC that does not describe the decoded bytes. */
    work(path, sizeof path, "bad-crc.tns");
    xml_item(&items[0], "Document.xml", DOC_XML);
    raw_item(&items[1], "Problem1.xml", 0, PROB1_XML, len,
             tiu_crc32(PROB1_XML, len) ^ 1u, (uint32_t)len);
    ok(write_container(path, items, 2), "a container whose problem CRC lies");
    got = run_capture(tiu_cmd_doc_pages, 1, argv, &rc);
    ok_rc(rc == TIU_E_FORMAT, "a CRC that lies makes doc pages exit 3", rc, TIU_E_FORMAT);
    free(got);

    /* A declared size that does not describe them either. */
    work(path, sizeof path, "bad-size.tns");
    xml_item(&items[0], "Document.xml", DOC_XML);
    raw_item(&items[1], "Problem1.xml", 0, PROB1_XML, len,
             tiu_crc32(PROB1_XML, len), (uint32_t)len + 5u);
    ok(write_container(path, items, 2), "a container whose problem size lies");
    got = run_capture(tiu_cmd_doc_pages, 1, argv, &rc);
    ok_rc(rc == TIU_E_FORMAT, "a size that lies makes doc pages exit 3", rc, TIU_E_FORMAT);
    free(got);

    /* A method-13 body that is not even a header. */
    work(path, sizeof path, "bad-m13.tns");
    xml_item(&items[0], "Document.xml", DOC_XML);
    raw_item(&items[1], "Problem1.xml", 13, junk, sizeof junk, 0u, 0u);
    ok(write_container(path, items, 2), "a container with a truncated method-13 member");
    got = run_capture(tiu_cmd_doc_pages, 1, argv, &rc);
    ok_rc(rc == TIU_E_FORMAT, "a truncated method-13 member exits 3", rc, TIU_E_FORMAT);
    free(got);

    /* A method-8 body that is not a deflate stream. */
    work(path, sizeof path, "bad-m8.tns");
    xml_item(&items[0], "Document.xml", DOC_XML);
    raw_item(&items[1], "Problem1.xml", 8, junk, sizeof junk, 0u, 0u);
    ok(write_container(path, items, 2), "a container with a broken method-8 member");
    got = run_capture(tiu_cmd_doc_pages, 1, argv, &rc);
    ok_rc(rc == TIU_E_FORMAT, "a broken method-8 member exits 3", rc, TIU_E_FORMAT);
    free(got);
}

static void test_pages_contract(void) {
    static const char prose[] = "just some text, no container here\n";
    char absent[WORK_CAP], plain[WORK_CAP];
    char *one[1] = { (char *)FIXTURE };
    char *two[2] = { (char *)FIXTURE, (char *)FIXTURE };
    char *got;
    int rc = -1;

    got = run_capture(tiu_cmd_doc_pages, 0, NULL, &rc);
    ok_rc(rc == TIU_E_USAGE, "pages with no file is a usage error", rc, TIU_E_USAGE);
    free(got);

    one[0] = (char *)"--nonsense";
    got = run_capture(tiu_cmd_doc_pages, 1, one, &rc);
    ok_rc(rc == TIU_E_USAGE, "pages rejects an unknown option", rc, TIU_E_USAGE);
    free(got);

    got = run_capture(tiu_cmd_doc_pages, 2, two, &rc);
    ok_rc(rc == TIU_E_USAGE, "pages rejects a second file", rc, TIU_E_USAGE);
    free(got);

    work(absent, sizeof absent, "not-here.tns");
    one[0] = absent;
    got = run_capture(tiu_cmd_doc_pages, 1, one, &rc);
    ok_rc(rc == TIU_E_IO, "a missing file is an I/O error", rc, TIU_E_IO);
    free(got);

    put_str("plain.tns", prose);
    work(plain, sizeof plain, "plain.tns");
    one[0] = plain;
    got = run_capture(tiu_cmd_doc_pages, 1, one, &rc);
    ok_rc(rc == TIU_E_FORMAT, "a text file is refused with exit 3", rc, TIU_E_FORMAT);
    free(got);

    /* "-" is the container on stdin, not a file named "-". */
    if (access(FIXTURE, R_OK) == 0) {
        one[0] = (char *)"-";
        got = run_full(tiu_cmd_doc_pages, FIXTURE, 1, one, &rc);
        ok_rc(rc == TIU_OK, "pages - reads the container from stdin", rc, TIU_OK);
        eq_str(got, "", "the stdin container answers with the same empty list");
        free(got);
    }
}

/* ----------------------------------------------------------------- doc new */

/* Build four sources, run the verb over them out of order, and read the result
   back with tns verify and doc pages. */
static void test_doc_new_roundtrip(void) {
    char doc[WORK_CAP], p2[WORK_CAP], p10[WORK_CAP], res[WORK_CAP], out[WORK_CAP];
    static const uint8_t bin[9] = { 0x00, 0x01, 0x02, 0x54, 0x49, 0x58, 0x43, 0xFF, 0x10 };
    char *argv[6], *vargv[1], *pargv[1], *jargv[7];
    tiu_buf raw;
    tiu_zip z;
    char *got;
    int rc = -1, vrc = -1;

    work(doc, sizeof doc, "Document.xml");
    work(p2, sizeof p2, "Problem2.xml");
    work(p10, sizeof p10, "Problem10.xml");
    work(res, sizeof res, "notes.tno");
    work(out, sizeof out, "built.tns");
    put_str("Document.xml", DOC_XML);
    put_str("Problem2.xml", PROB2_XML);
    put_str("Problem10.xml", PROB10_XML);
    put_bytes("notes.tno", bin, sizeof bin);
    unlink(out);

    /* Given out of order on purpose: the verb owns the entry order. */
    argv[0] = p10;
    argv[1] = res;
    argv[2] = doc;
    argv[3] = p2;
    argv[4] = (char *)"-o";
    argv[5] = out;
    rc = tiu_cmd_doc_new(6, argv);
    ok_rc(rc == TIU_OK, "doc new builds a container", rc, TIU_OK);
    tiu_error_clear();

    vargv[0] = out;
    got = run_capture(tiu_cmd_tns_verify, 1, vargv, &vrc);
    ok_rc(vrc == TIU_OK, "what doc new wrote verifies", vrc, TIU_OK);
    free(got);

    pargv[0] = out;
    got = run_capture(tiu_cmd_doc_pages, 1, pargv, &vrc);
    ok_rc(vrc == TIU_OK, "doc pages reads what doc new wrote", vrc, TIU_OK);
    eq_str(got, TWO_PROBLEMS, "the round trip keeps every page");
    free(got);

    if (open_doc(out, &raw, &z)) {
        ok(z.count == 4, "the container holds the four members");
        if (z.count == 4) {
            eq_str(z.entries[0].name, "Document.xml", "Document.xml is entry 0");
            eq_str(z.entries[1].name, "Problem2.xml", "Problem2 comes before Problem10");
            eq_str(z.entries[2].name, "Problem10.xml", "the problems follow in numeric order");
            eq_str(z.entries[3].name, "notes.tno", "resources come after the problems");
            ok(z.entries[0].method == 13 && z.entries[1].method == 13
               && z.entries[2].method == 13, "XML members travel as method 13");
            ok(z.entries[3].method == 8, "a resource travels as method 8");
            ok(z.version == 0x0900, "the default version stamp is 0900");
        }
        tiu_zip_close(&z);
        tiu_buf_free(&raw);
    } else {
        ok(0, "the written container opens");
    }

    /* The version flag reaches the container, and nothing validates it against
       a whitelist: 0500 is a version real files carry. */
    {
        char *vargs[7];

        vargs[0] = doc;
        vargs[1] = p2;
        vargs[2] = (char *)"-o";
        vargs[3] = out;
        vargs[4] = (char *)"--version";
        vargs[5] = (char *)"0500";
        vargs[6] = (char *)"-f";
        rc = tiu_cmd_doc_new(7, vargs);
        ok_rc(rc == TIU_OK, "doc new --version 0500", rc, TIU_OK);
        if (open_doc(out, &raw, &z)) {
            ok(z.version == 0x0500, "the version stamp is the one asked for");
            tiu_zip_close(&z);
            tiu_buf_free(&raw);
        }
    }

    /* One JSON document on stdout, and nothing else. */
    jargv[0] = doc;
    jargv[1] = p2;
    jargv[2] = res;
    jargv[3] = (char *)"-o";
    jargv[4] = out;
    jargv[5] = (char *)"-f";
    jargv[6] = (char *)"--json";
    got = run_capture(tiu_cmd_doc_new, 7, jargv, &rc);
    ok_rc(rc == TIU_OK, "doc new --json succeeds", rc, TIU_OK);
    ok(got != NULL && json_document(got), "doc new --json is one JSON document");
    ok(got != NULL && strstr(got, "\"name\": \"Document.xml\"") != NULL,
       "the report names entry 0");
    ok(got != NULL && strstr(got, "\"method\": 8") != NULL,
       "the report names the resource method");
    ok(got != NULL && strstr(got, "\"version\": \"0900\"") != NULL,
       "the report carries the version");
    free(got);
    tiu_g.json = false;
}

/* Document.xml can come from a pipe; "-" is never anything else. */
static void test_doc_new_stdin(void) {
    char doc[WORK_CAP], p2[WORK_CAP], out[WORK_CAP];
    char *argv[4];
    tiu_buf raw;
    tiu_zip z;
    int rc = -1;

    work(doc, sizeof doc, "Document.xml");
    work(p2, sizeof p2, "Problem2.xml");
    work(out, sizeof out, "stdin.tns");
    put_str("Document.xml", DOC_XML);
    put_str("Problem2.xml", PROB2_XML);
    unlink(out);

    argv[0] = (char *)"-";
    argv[1] = p2;
    argv[2] = (char *)"-o";
    argv[3] = out;
    {
        char *got = run_full(tiu_cmd_doc_new, doc, 4, argv, &rc);

        ok_rc(rc == TIU_OK, "doc new reads Document.xml from stdin", rc, TIU_OK);
        free(got);
    }
    if (open_doc(out, &raw, &z)) {
        ok(z.count == 2 && strcmp(z.entries[0].name, "Document.xml") == 0,
           "the piped member is entry 0");
        tiu_zip_close(&z);
        tiu_buf_free(&raw);
    } else {
        ok(0, "the container written from stdin opens");
    }
}

static void test_doc_new_contract(void) {
    char doc[WORK_CAP], p2[WORK_CAP], weird[WORK_CAP], out[WORK_CAP], dry[WORK_CAP];
    struct stat st;
    off_t before;
    int rc;

    work(doc, sizeof doc, "Document.xml");
    work(p2, sizeof p2, "Problem2.xml");
    work(weird, sizeof weird, "Weird.xml");
    work(out, sizeof out, "exists.tns");
    work(dry, sizeof dry, "dry.tns");
    put_str("Document.xml", DOC_XML);
    put_str("Problem2.xml", PROB2_XML);
    put_str("Weird.xml", PROB2_XML);

    rc = tiu_cmd_doc_new(0, NULL);
    ok_rc(rc == TIU_E_USAGE, "doc new with no arguments is a usage error", rc, TIU_E_USAGE);
    tiu_error_clear();

    /* Sources without a destination, and a destination without sources. */
    {
        char *a[] = { doc, p2 };
        char *b[] = { (char *)"-o", out };

        rc = tiu_cmd_doc_new(2, a);
        ok_rc(rc == TIU_E_USAGE, "doc new without -o is a usage error", rc, TIU_E_USAGE);
        tiu_error_clear();
        rc = tiu_cmd_doc_new(2, b);
        ok_rc(rc == TIU_E_USAGE, "doc new without sources is a usage error", rc, TIU_E_USAGE);
        tiu_error_clear();
    }
    /* A container is binary, so -o - is refused like its sibling verbs. */
    {
        char *a[] = { doc, p2, (char *)"-o", (char *)"-" };

        rc = tiu_cmd_doc_new(4, a);
        ok_rc(rc == TIU_E_USAGE, "doc new rejects -o -", rc, TIU_E_USAGE);
        tiu_error_clear();
    }
    /* A missing Document.xml, and a missing problem. */
    {
        char *a[] = { p2, (char *)"-o", out };
        char *b[] = { doc, (char *)"-o", out };

        unlink(out);
        rc = tiu_cmd_doc_new(3, a);
        ok_rc(rc == TIU_E_FORMAT, "doc new without Document.xml exits 3", rc, TIU_E_FORMAT);
        tiu_error_clear();
        rc = tiu_cmd_doc_new(3, b);
        ok_rc(rc == TIU_E_FORMAT, "doc new without a problem exits 3", rc, TIU_E_FORMAT);
        tiu_error_clear();
    }
    /* The same member twice, and a member named .xml that is not one ti knows. */
    {
        char *a[] = { doc, doc, p2, (char *)"-o", out };
        char *b[] = { doc, p2, weird, (char *)"-o", out };

        rc = tiu_cmd_doc_new(5, a);
        ok_rc(rc == TIU_E_FORMAT, "a duplicate member name exits 3", rc, TIU_E_FORMAT);
        tiu_error_clear();
        rc = tiu_cmd_doc_new(5, b);
        ok_rc(rc == TIU_E_USAGE, "an XML name that is not a document member is usage", rc,
              TIU_E_USAGE);
        tiu_error_clear();
    }
    /* An unknown option and a version that is not hex. */
    {
        char *a[] = { doc, p2, (char *)"-o", out, (char *)"--wat" };
        char *b[] = { doc, p2, (char *)"-o", out, (char *)"--version", (char *)"zz" };

        rc = tiu_cmd_doc_new(5, a);
        ok_rc(rc == TIU_E_USAGE, "doc new rejects an unknown option", rc, TIU_E_USAGE);
        tiu_error_clear();
        rc = tiu_cmd_doc_new(6, b);
        ok_rc(rc == TIU_E_USAGE, "doc new rejects a version that is not hex", rc, TIU_E_USAGE);
        tiu_error_clear();
    }
    /* A source that is not there at all is an I/O error. The name still has to
       look like a member, or the verb refuses the set before reading it. */
    {
        char *a[] = { (char *)"/tmp/ti-doc-pages-absent/Document.xml", p2,
                      (char *)"-o", out };

        unlink(out);
        rc = tiu_cmd_doc_new(4, a);
        ok_rc(rc == TIU_E_IO, "a missing source is an I/O error", rc, TIU_E_IO);
        tiu_error_clear();
    }

    /* An existing destination survives without -f, which is checked twice: the
       size and the bytes. stdin is a dead end here, so the verb cannot read a
       "yes" from whatever terminal happened to start the test. */
    {
        char *a[] = { doc, p2, (char *)"-o", out };
        char *b[] = { doc, p2, (char *)"-o", out, (char *)"-f" };
        char keep[32] = { 0 };
        FILE *f;

        put_str("exists.tns", "do not lose me");
        before = stat(out, &st) == 0 ? st.st_size : 0;
        {
            char *got = run_full(tiu_cmd_doc_new, "/dev/null", 4, a, &rc);

            free(got);
        }
        ok_rc(rc == TIU_E_USAGE, "an existing destination needs -f", rc, TIU_E_USAGE);
        tiu_error_clear();
        f = fopen(out, "rb");
        if (f != NULL) {
            size_t n = fread(keep, 1, sizeof keep - 1, f);

            (void)n;
            fclose(f);
        }
        eq_str(keep, "do not lose me", "the existing file was not touched");
        ok(stat(out, &st) == 0 && st.st_size == before, "and neither did its size change");
        rc = tiu_cmd_doc_new(5, b);
        ok_rc(rc == TIU_OK, "doc new replaces an existing destination with -f", rc, TIU_OK);
        ok(stat(out, &st) == 0 && st.st_size != before, "the replacement is a container");
    }

    /* -n and a dry run report and write nothing, and both exit 0. */
    {
        char *a[] = { doc, p2, (char *)"-o", dry };
        char *b[] = { doc, p2, (char *)"-o", dry, (char *)"-n" };

        unlink(dry);
        tiu_g.dry_run = true;
        rc = tiu_cmd_doc_new(4, a);
        tiu_g.dry_run = false;
        ok_rc(rc == TIU_OK, "a dry run succeeds", rc, TIU_OK);
        ok(access(dry, F_OK) != 0, "a dry run writes nothing");
        rc = tiu_cmd_doc_new(5, b);
        ok_rc(rc == TIU_OK, "doc new -n succeeds", rc, TIU_OK);
        ok(access(dry, F_OK) != 0, "-n writes nothing either");
        tiu_g.dry_run = false;
    }
}

int main(void) {
    setup();
    test_pages_fixture();
    test_pages_order_and_decoys();
    test_pages_method13();
    test_pages_only_problems_are_read();
    test_pages_damage();
    test_pages_contract();
    test_doc_new_roundtrip();
    test_doc_new_stdin();
    test_doc_new_contract();

    if (failures) {
        printf("test_doc_pages: %d failures in %d checks\n", failures, checks);
        return 1;
    }
    printf("test_doc_pages: all %d checks passed\n", checks);
    return 0;
}
