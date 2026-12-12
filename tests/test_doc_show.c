/* ti doc show: the element tree of every XML entry.
 *
 * The command is driven through the real container reader against the fixture,
 * with stdout borrowed from a temporary file so the printed lines can be
 * compared exactly. The scanner is also fed small buffers directly: the
 * recovery rules only show up under malformed markup, and they are easier to
 * pin down without a container around them.
 */
#include "cli.h"
#include "cli/commands.h"
#include "common/buf.h"
#include "common/zio.h"
#include "tns/zipw.h"
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

/* Defined in src/tns/cmd_show.c; the tns group owns no header in this task. */
void tiu_doc_show_tree(FILE *out, const void *text, size_t len);

#define FIXTURE "tests/fixtures/hello.tns"

/* hello.tns carries two method-13 entries; both decode to one document XML
   each, and neither has markup deeper than two levels. */
static const char FIXTURE_TREE[] =
    "Document.xml:\n"
    "doc\n"
    "  properties\n"
    "    product\n"
    "    platform\n"
    "  problems\n"
    "    problem\n"
    "\n"
    "Problem1.xml:\n"
    "prob\n"
    "  sym\n"
    "    card\n"
    "      flag\n";

static int failures;
static int checks;

static void check(int cond, const char *what, int line) {
    checks++;
    if (!cond) {
        failures++;
        printf("FAIL line %d: %s\n", line, what);
    }
}

#define CHECK(cond) check((cond) ? 1 : 0, #cond, __LINE__)

static void expect(const char *got, const char *want, int line) {
    checks++;
    if (got == NULL) {
        failures++;
        printf("FAIL line %d: nothing captured\n", line);
        return;
    }
    if (strcmp(got, want) != 0) {
        failures++;
        printf("FAIL line %d: output differs\n--- want ---\n%s--- got ---\n%s--- end ---\n",
               line, want, got);
    }
}

#define EXPECT(got, want) expect((got), (want), __LINE__)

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

/* Run the command with stdout borrowed by a temporary file and stderr sent to
   /dev/null, so a case that is expected to fail leaves the test log clean. */
static char *run_capture(int argc, char **argv, int *rc_out) {
    FILE *tmp = tmpfile();
    char *text;
    int saved_out, saved_err, devnull;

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
    if (dup2(fileno(tmp), STDOUT_FILENO) < 0 || dup2(devnull, STDERR_FILENO) < 0) {
        close(saved_out);
        close(saved_err);
        close(devnull);
        fclose(tmp);
        return NULL;
    }
    close(devnull);
    *rc_out = tiu_cmd_doc_show(argc, argv);
    fflush(stdout);
    dup2(saved_out, STDOUT_FILENO);
    dup2(saved_err, STDERR_FILENO);
    close(saved_out);
    close(saved_err);
    text = slurp(tmp);
    fclose(tmp);
    return text;
}

/* The printer takes a FILE *, so the scanner cases need no redirection. */
static char *scan_text(const void *text, size_t len) {
    FILE *tmp = tmpfile();
    char *got;

    if (tmp == NULL) return NULL;
    tiu_doc_show_tree(tmp, text, len);
    got = slurp(tmp);
    fclose(tmp);
    return got;
}

static void scan_case(const char *text, const char *want, int line) {
    char *got = scan_text(text, strlen(text));

    expect(got, want, line);
    free(got);
}

#define EXPECT_SCAN(text, want) scan_case((text), (want), __LINE__)

/* mkstemp plus a full write, so the command can be pointed at bytes a test
   built. path must hold at least 23 bytes. */
static bool temp_with(const void *data, size_t len, char *path, size_t cap) {
    static const char tmpl[] = "/tmp/ti-doc-show-XXXXXX";
    size_t off = 0;
    int fd;

    if (cap < sizeof tmpl) return false;
    memcpy(path, tmpl, sizeof tmpl);
    fd = mkstemp(path);
    if (fd < 0) return false;
    while (off < len) {
        ssize_t n = write(fd, (const unsigned char *)data + off, len - off);

        if (n <= 0) break;
        off += (size_t)n;
    }
    if (off != len) {
        close(fd);
        unlink(path);
        return false;
    }
    close(fd);
    return true;
}

static void test_fixture(void) {
    char *argv[] = { (char *)FIXTURE };
    char *got;
    int rc = -1;

    if (access(FIXTURE, R_OK) != 0) {
        printf("skip  %s not built\n", FIXTURE);
        return;
    }
    got = run_capture(1, argv, &rc);
    CHECK(rc == TIU_OK);
    EXPECT(got, FIXTURE_TREE);
    free(got);
}

/* Markup a well formed document uses: nesting, attributes, a self-closing
   element, a comment, a processing instruction and a DOCTYPE. */
static void test_scanner_markup(void) {
    EXPECT_SCAN("<a><b x=\"1\">text</b><c/></a>", "a\n  b\n  c\n");
    EXPECT_SCAN("<a/><b/>", "a\nb\n");
    EXPECT_SCAN("<!-- <hidden> --><a/>", "a\n");
    EXPECT_SCAN("<?xml version=\"1.0\"?><!DOCTYPE doc><a/>", "a\n");
    EXPECT_SCAN("</x><y/>", "y\n");
    EXPECT_SCAN("", "");
    EXPECT_SCAN("<a:ns><b:c/></a:ns>", "a:ns\n  b:c\n");
}

/* Markup that is broken or hostile. None of these may read past the buffer,
   and none may cost the rest of the entry. */
static void test_scanner_damage(void) {
    /* A '<' inside an attribute value: the element is dropped, the next '>'
       resynchronises, and the following element still prints. */
    EXPECT_SCAN("<a x=\"1<b\">t</a><z/>", "z\n");
    /* A '<' in a text node. */
    EXPECT_SCAN("a < b > c<a/>", "a\n");
    /* Unterminated tags at the very end: stop, print nothing more. */
    EXPECT_SCAN("<a><b", "a\n");
    EXPECT_SCAN("<a><", "a\n");
    EXPECT_SCAN("<a", "");
    EXPECT_SCAN("<", "");
    EXPECT_SCAN("<a x=\"y", "");
    EXPECT_SCAN("tel: <555", "");
}

static void test_name_cap(void) {
    char text[80], want[48];
    char *got;
    size_t o = 0, k;

    text[o++] = '<';
    for (k = 0; k < 60; k++) text[o++] = 'a';
    text[o++] = '/';
    text[o++] = '>';
    /* Only the first 40 bytes of the name are kept. */
    for (k = 0; k < 40; k++) want[k] = 'a';
    want[40] = '\n';
    want[41] = '\0';
    got = scan_text(text, o);
    EXPECT(got, want);
    free(got);
}

static void test_depth_cap(void) {
    enum { LEVELS = 20, CAP = 16 };
    /* 20 levels opened, levels 0..16 printed: three are past the cap. */
    static const char tail[] = "  ... 3 elements deeper than depth 16 not shown\n";
    char text[256], want[1024];
    char *got;
    size_t t = 0, w = 0;
    int level, k;

    for (level = 0; level < LEVELS; level++) {
        memcpy(text + t, "<d>", 3);
        t += 3;
    }
    for (level = 0; level < LEVELS; level++) {
        memcpy(text + t, "</d>", 4);
        t += 4;
    }
    for (level = 0; level <= CAP; level++) {
        for (k = 0; k < level; k++) {
            memcpy(want + w, "  ", 2);
            w += 2;
        }
        want[w++] = 'd';
        want[w++] = '\n';
    }
    memcpy(want + w, tail, sizeof tail - 1);
    w += sizeof tail - 1;
    want[w] = '\0';
    got = scan_text(text, t);
    EXPECT(got, want);
    free(got);
}

/* ------------------------------------------------------- truncation sweep */

/* A well formed document, deep enough that several prefixes of it end inside a
   tag rather than between two. */
static const char VALID_XML[] =
    "<?xml version=\"1.0\" encoding=\"UTF-8\"?><doc>"
    "<properties><product>28</product></properties>"
    "<problems><problem><sym/></problem></problems>"
    "</doc>";

#define VALID_TREE \
    "doc\n  properties\n    product\n  problems\n    problem\n      sym\n"

/* A copy of `data` whose last byte sits right against a PROT_NONE page, so a
   printer that reads past `len` faults here instead of quietly returning
   whatever follows the buffer.  No test framework can see a read past the end;
   this is what makes the sweep below an assertion.  Returns the mapping to
   munmap, or NULL where the platform will not give one. */
static uint8_t *guarded_copy(const void *data, size_t len, const uint8_t **text,
                            size_t *map_len) {
    long page_size = sysconf(_SC_PAGESIZE);
    size_t page, pages, span;
    uint8_t *at;
    void *map;
    int fd;

    if (page_size <= 0) return NULL;
    page = (size_t)page_size;
    pages = (len + page - 1) / page + 1;
    span = pages * page;
    /* /dev/zero rather than MAP_ANONYMOUS: that flag needs _DEFAULT_SOURCE,
       and the whole tree is built with strict _POSIX_C_SOURCE. */
    fd = open("/dev/zero", O_RDWR);
    if (fd < 0) return NULL;
    map = mmap(NULL, span, PROT_READ | PROT_WRITE, MAP_PRIVATE, fd, 0);
    close(fd);
    if (map == MAP_FAILED) return NULL;
    if (mprotect((uint8_t *)map + span - page, page, PROT_NONE) != 0) {
        munmap(map, span);
        return NULL;
    }
    at = (uint8_t *)map + span - page - len;
    if (len != 0) memcpy(at, data, len);
    *text = at;
    *map_len = span;
    return map;
}

/* Every prefix of a good document, not a chosen few: the printer must stop
   cleanly at the cut.  What "cleanly" means for a function that only prints is
   exact: what came out is a prefix of what the whole document prints, so no cut
   can invent an element or print half a line. */
static void test_xml_truncation(void) {
    const uint8_t *text = NULL;
    size_t map_len = 0, full = sizeof VALID_XML - 1, cut;
    uint8_t *map;
    char *want, *got;

    map = guarded_copy(VALID_XML, full, &text, &map_len);
    if (map == NULL) {
        printf("skip  no guarded mapping here, the truncation sweep needs one\n");
        return;
    }
    want = scan_text(text, full);
    EXPECT(want, VALID_TREE);
    for (cut = 0; want != NULL && cut < full; cut++) {
        got = scan_text(text, cut);
        if (got == NULL || strncmp(got, want, strlen(got)) != 0) {
            printf("  cut at %zu printed %s\n", cut, got ? got : "nothing");
            free(got);
            break;
        }
        free(got);
    }
    CHECK(cut == full);
    free(want);
    munmap(map, map_len);
}

static void test_command_errors(void) {
    char *none[] = { (char *)"/tmp/ti-doc-show-absent.tns" };
    static const char prose[] = "just some text, no container here\n";
    char path[64];
    char *argv[1];
    char *got;
    int rc = -1;

    got = run_capture(0, NULL, &rc);
    CHECK(rc == TIU_E_USAGE);
    free(got);

    got = run_capture(1, none, &rc);
    CHECK(rc == TIU_E_IO);
    free(got);

    /* A text file wearing the extension is not a document container. */
    if (temp_with(prose, sizeof prose - 1, path, sizeof path)) {
        argv[0] = path;
        got = run_capture(1, argv, &rc);
        CHECK(rc == TIU_E_FORMAT);
        free(got);
        unlink(path);
    }
}

/* A container built here: one stored XML entry that prints and one non-XML
   entry that only says it was skipped. The command must still succeed. */
static void test_container_skip(void) {
    static const char xml[] = "<doc><a x=\"1\"/><b>text</b></doc>";
    static const uint8_t bin[] = { 0x00, 0x01, 0x02, 0x54, 0x49, 0x58, 0x43, 0x00, 0xFF };
    static const char want[] =
        "Document.xml:\n"
        "doc\n"
        "  a\n"
        "  b\n"
        "\n"
        "notes.tno: skipped, not an XML entry\n";
    tiu_zip_item items[2];
    tiu_buf img;
    char path[64];
    char *argv[1];
    char *got = NULL;
    int rc = -1;

    tiu_buf_init(&img);
    memset(items, 0, sizeof items);
    memcpy(items[0].name, "Document.xml", sizeof "Document.xml");
    items[0].data = (const uint8_t *)xml;
    items[0].size = sizeof xml - 1;
    items[0].usize = items[0].size;
    items[0].method = 0;
    items[0].crc32 = tiu_crc32(xml, items[0].size);
    memcpy(items[1].name, "notes.tno", sizeof "notes.tno");
    items[1].data = bin;
    items[1].size = sizeof bin;
    items[1].usize = items[1].size;
    items[1].method = 0;
    items[1].crc32 = tiu_crc32(bin, items[1].size);

    CHECK(tiu_zip_write(items, 2, 0x0900u, &img) == TIU_OK);
    if (img.len != 0 && temp_with(img.data, img.len, path, sizeof path)) {
        argv[0] = path;
        got = run_capture(1, argv, &rc);
        CHECK(rc == TIU_OK);
        EXPECT(got, want);
        free(got);
        unlink(path);
    } else {
        CHECK(0);
    }
    tiu_buf_free(&img);
}

int main(void) {
    test_fixture();
    test_scanner_markup();
    test_scanner_damage();
    test_name_cap();
    test_depth_cap();
    test_xml_truncation();
    test_command_errors();
    test_container_skip();

    if (failures) {
        printf("test_doc_show: %d failures in %d checks\n", failures, checks);
        return 1;
    }
    printf("test_doc_show: all %d checks passed\n", checks);
    return 0;
}
