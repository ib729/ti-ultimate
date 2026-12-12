/* ti doc settings -- the read and write forms.
 *
 * Every case is driven through the real entry point with the argv shape
 * main.c produces (argv[0] is the first real argument), stdout borrowed from a
 * temporary file and stderr sent to /dev/null, so printed lines and exit codes
 * can be compared exactly. Containers are built in the test by the same
 * writer the command rewrites with, in both stored and method-13 flavours,
 * with a companion entry whose bytes must survive every write untouched.
 *
 * What is pinned down:
 *   - read: one "name = value" line per direct child, in document order,
 *     whitespace-trimmed, nested markup passed through raw, comments and
 *     attributes ignored, an absent block an empty report;
 *   - write: replace in place, append before the closing tag, several --set
 *     in one call, a key named twice applying twice, the first element of a
 *     name winning over a longer neighbour, a value's markup bytes escaped to
 *     references (every write passes -f: stdin here is not a tty);
 *   - byte preservation: the decoded document outside the splice, the
 *     companion entry, the container version and the entry timestamps; a
 *     method-13 write that changes no value reproduces the file byte for byte;
 *   - refusals: no complete settings block, a second block, keys and values
 *     that cannot live in element markup, --set on "-", non-documents -- all
 *     leaving the file exactly as it was;
 *   - survival: the scanner fed every cut of a document, read and write,
 *     returning a clean code and never crashing.
 */
#include "cli.h"
#include "cli/commands.h"
#include "common/buf.h"
#include "common/zio.h"
#include "crypto/m13.h"
#include "tns/decode.h"
#include "tns/zip.h"
#include "tns/zipw.h"
#include "tixc/tixc.h"
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define DECL "<?xml version=\"1.0\" encoding=\"UTF-8\" ?>"

/* The document the write cases start from: three flat settings, the shape
   every real Document.xml writes. */
static const char SETTINGS_DOC[] =
    DECL "<doc ver=\"1.0\"><properties><product>28</product></properties>"
    "<settings><assessmentMode>0</assessmentMode><lang>es</lang><ddig>7</ddig></settings>"
    "<nps>1</nps></doc>";

static const char SETTINGS_DOC_LANG_FR[] =
    DECL "<doc ver=\"1.0\"><properties><product>28</product></properties>"
    "<settings><assessmentMode>0</assessmentMode><lang>fr</lang><ddig>7</ddig></settings>"
    "<nps>1</nps></doc>";

static const char SETTINGS_DOC_EXAMCODE[] =
    DECL "<doc ver=\"1.0\"><properties><product>28</product></properties>"
    "<settings><assessmentMode>0</assessmentMode><lang>es</lang><ddig>7</ddig>"
    "<examCode>3</examCode></settings><nps>1</nps></doc>";

static const char SETTINGS_DOC_BOTH[] =
    DECL "<doc ver=\"1.0\"><properties><product>28</product></properties>"
    "<settings><assessmentMode>0</assessmentMode><lang>fr</lang><ddig>7</ddig>"
    "<examCode>3</examCode></settings><nps>1</nps></doc>";

static const char SETTINGS_DOC_LANG_AB[] =
    DECL "<doc ver=\"1.0\"><properties><product>28</product></properties>"
    "<settings><assessmentMode>0</assessmentMode><lang>b</lang><ddig>7</ddig></settings>"
    "<nps>1</nps></doc>";

/* A value carrying every byte escaping touches, and the document that holds it
   once the value has been written as references. */
static const char SETTINGS_DOC_ESCAPED[] =
    DECL "<doc ver=\"1.0\"><properties><product>28</product></properties>"
    "<settings><assessmentMode>0</assessmentMode><lang>es</lang><ddig>7</ddig>"
    "<k>a&amp;b&gt;c&quot;d</k></settings><nps>1</nps></doc>";

/* The read form of the patched documents above. */
static const char READ_LANG_FR[] = "assessmentMode = 0\nlang = fr\nddig = 7\n";
static const char READ_BASE[] = "assessmentMode = 0\nlang = es\nddig = 7\n";
static const char READ_EXAMCODE[] = "assessmentMode = 0\nlang = es\nddig = 7\nexamCode = 3\n";
static const char READ_BOTH[] = "assessmentMode = 0\nlang = fr\nddig = 7\nexamCode = 3\n";
static const char READ_LANG_LAST_WINS[] = "assessmentMode = 0\nlang = b\nddig = 7\n";
static const char READ_ESCAPED[] =
    "assessmentMode = 0\nlang = es\nddig = 7\nk = a&amp;b&gt;c&quot;d\n";

/* A companion entry: arbitrary stored bytes that no settings write may touch. */
static const uint8_t COMPANION[] = { 0x00, 0x01, 0x02, 0x54, 0x49, 0x58, 0x43, 0x00, 0xFF };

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

/* A decoded buffer against a C string. */
static void expect_buf(const tiu_buf *b, const char *want, int line) {
    checks++;
    if (b->data == NULL || b->len != strlen(want) || memcmp(b->data, want, b->len) != 0) {
        failures++;
        printf("FAIL line %d: document differs\n--- want ---\n%s--- got ---\n%.*s--- end ---\n",
               line, want, (int)b->len, b->data != NULL ? (const char *)b->data : "");
    }
}

#define EXPECT_BUF(b, want) expect_buf((b), (want), __LINE__)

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

/* Run a command with stdout borrowed by a temporary file and stderr sent to
   /dev/null, so an expected refusal leaves the log clean. */
static char *run_capture_fn(cmd_fn fn, int argc, char **argv, int *rc_out) {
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
    *rc_out = fn(argc, argv);
    fflush(stdout);
    dup2(saved_out, STDOUT_FILENO);
    dup2(saved_err, STDERR_FILENO);
    close(saved_out);
    close(saved_err);
    text = slurp(tmp);
    fclose(tmp);
    return text;
}

static char *run_capture(int argc, char **argv, int *rc_out) {
    return run_capture_fn(tiu_cmd_doc_settings, argc, argv, rc_out);
}

/* mkstemp plus a full write, so a test can point the command at bytes it
   built. path must hold at least 23 bytes. */
static bool temp_with(const void *data, size_t len, char *path, size_t cap) {
    static const char tmpl[] = "/tmp/ti-doc-settings-XXXXXX";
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

/* Document.xml as a method-13 payload, the envelope real documents carry: the
   TIXC stream raw-deflated, then XORed behind a 40-byte TIEN header. The seed
   is fixed so builds are reproducible. */
static int build_m13(const char *xml, tiu_buf *payload) {
    tiu_buf tok;
    tiu_m13_header h;
    int rc;

    tiu_buf_init(&tok);
    rc = tiu_tixc_encode(xml, strlen(xml), &tok);
    if (rc == TIU_OK) rc = tiu_m13_default_header(&h, 0x12345678u);
    if (rc == TIU_OK) rc = tiu_m13_encode(tok.data, tok.len, &h, payload);
    tiu_buf_free(&tok);
    return rc;
}

/* A two-entry container: Document.xml carrying `xml` by `method`, then a
   companion entry as stored bytes. crc32 and the uncompressed size describe
   the readable document, the reading verify applies. */
static int build_container(const char *xml, uint16_t method, tiu_buf *out) {
    tiu_zip_item items[2];
    tiu_buf payload;
    int rc = TIU_OK;

    tiu_buf_init(&payload);
    memset(items, 0, sizeof items);
    memcpy(items[0].name, "Document.xml", sizeof "Document.xml");
    memcpy(items[1].name, "Problem1.xml", sizeof "Problem1.xml");
    items[0].dos_time = 0x3333;
    items[0].dos_date = 0x4444;
    items[1].data = COMPANION;
    items[1].size = sizeof COMPANION;
    items[1].usize = sizeof COMPANION;
    items[1].method = 0;
    items[1].crc32 = tiu_crc32(COMPANION, sizeof COMPANION);
    items[1].dos_time = 0x1111;
    items[1].dos_date = 0x2222;

    if (method == 13) {
        items[0].method = 13;
        rc = build_m13(xml, &payload);
    } else {
        items[0].method = 0;
        rc = tiu_buf_append(&payload, xml, strlen(xml));
    }
    if (rc == TIU_OK) {
        items[0].data = payload.data;
        items[0].size = payload.len;
        items[0].crc32 = tiu_crc32(xml, strlen(xml));
        items[0].usize = (uint32_t)strlen(xml);
        rc = tiu_zip_write(items, 2, 0x0900u, out);
    }
    tiu_buf_free(&payload);
    return rc;
}

/* Open `path` and decode Document.xml. The caller owns raw, z and plain and
   releases them with tiu_buf_free / tiu_zip_close. */
static int open_doc(const char *path, tiu_buf *raw, tiu_zip *z, tiu_buf *plain) {
    tiu_buf stored;
    int rc;

    tiu_buf_init(raw);
    tiu_buf_init(&stored);
    tiu_buf_init(plain);
    memset(z, 0, sizeof *z);
    rc = tiu_buf_read_file(path, raw);
    if (rc != TIU_OK) goto out;
    rc = tiu_zip_open(raw->data, raw->len, z);
    if (rc != TIU_OK) goto out;
    if (z->count != 2) {
        rc = TIU_E_FORMAT;
        goto out;
    }
    rc = tiu_zip_raw(z, &z->entries[0], &stored);
    if (rc == TIU_OK) rc = tiu_tns_decode_entry(&z->entries[0], &stored, 0, plain);
out:
    tiu_buf_free(&stored);
    return rc;
}

/* One read form: the container built from `xml` by `method`, the report
   compared against `want`. */
static void read_case(const char *xml, uint16_t method, const char *want, int line) {
    tiu_buf bytes;
    char path[64];
    char *argv[1];
    char *got;
    int rc = -1;

    tiu_buf_init(&bytes);
    if (build_container(xml, method, &bytes) != TIU_OK) {
        CHECK(0);
        tiu_buf_free(&bytes);
        return;
    }
    if (!temp_with(bytes.data, bytes.len, path, sizeof path)) {
        CHECK(0);
        tiu_buf_free(&bytes);
        return;
    }
    argv[0] = path;
    got = run_capture(1, argv, &rc);
    check(rc == TIU_OK, "read exits 0", line);
    expect(got, want, line);
    free(got);
    unlink(path);
    tiu_buf_free(&bytes);
}

#define READ_CASE(xml, method, want) read_case((xml), (method), (want), __LINE__)

/* One write form: up to four --set pairs against a fresh copy of `xml`, the
   exit code, and -- when the write succeeds -- the document that reads back
   and the report the read form then gives. A refused write must leave the
   file byte for byte as it was. */
static void write_case(const char *xml, uint16_t method, const char *pairs[][2], int npairs,
                       int want_rc, const char *want_xml, const char *want_read, int line) {
    tiu_buf bytes, raw, plain, other, after;
    tiu_zip z;
    char path[64];
    char *argv[2 + 3 * 4];
    int argc = 1, p;
    char *got;
    int rc = -1;

    tiu_buf_init(&bytes);
    tiu_buf_init(&after);
    if (build_container(xml, method, &bytes) != TIU_OK) {
        CHECK(0);
        goto out;
    }
    if (!temp_with(bytes.data, bytes.len, path, sizeof path)) {
        CHECK(0);
        goto out;
    }
    argv[0] = path;
    /* stdin here is not a tty, so the rewrite has to be forced. */
    argv[argc++] = (char *)"-f";
    for (p = 0; p < npairs; p++) {
        argv[argc++] = (char *)"--set";
        argv[argc++] = (char *)pairs[p][0];
        argv[argc++] = (char *)pairs[p][1];
    }
    got = run_capture(argc, argv, &rc);
    check(rc == want_rc, "exit code", line);
    if (want_rc == TIU_OK) {
        /* The write form is silent on stdout; the read form owns the report. */
        expect(got, "", line);
        if (open_doc(path, &raw, &z, &plain) == TIU_OK) {
            CHECK(z.count == 2);
            CHECK(z.version == 0x0900u);
            if (want_xml != NULL) EXPECT_BUF(&plain, want_xml);
            /* Everything the write did not name is exactly as it was: the
               companion bytes, the timestamps of both entries. */
            if (tiu_zip_raw(&z, &z.entries[1], &other) == TIU_OK) {
                CHECK(other.len == sizeof COMPANION
                      && memcmp(other.data, COMPANION, other.len) == 0);
            } else {
                CHECK(0);
            }
            CHECK(z.entries[0].dos_time == 0x3333 && z.entries[0].dos_date == 0x4444);
            CHECK(z.entries[1].dos_time == 0x1111 && z.entries[1].dos_date == 0x2222);
            tiu_buf_free(&other);
        } else {
            CHECK(0);
        }
        tiu_zip_close(&z);
        tiu_buf_free(&raw);
        tiu_buf_free(&plain);
        if (want_read != NULL) {
            char *rargv[1];
            int rrc = -1;
            char *rgot;

            rargv[0] = path;
            rgot = run_capture(1, rargv, &rrc);
            check(rrc == TIU_OK, "read back exits 0", line);
            expect(rgot, want_read, line);
            free(rgot);
        }
    } else {
        /* Refused before any byte moved. */
        if (tiu_buf_read_file(path, &after) == TIU_OK) {
            CHECK(after.len == bytes.len
                  && (after.len == 0 || memcmp(after.data, bytes.data, after.len) == 0));
        } else {
            CHECK(0);
        }
    }
    free(got);
    unlink(path);
out:
    tiu_buf_free(&after);
    tiu_buf_free(&bytes);
}

#define WRITE_CASE(xml, method, pairs, want_rc, want_xml, want_read) \
    write_case((xml), (method), (pairs), (int)(sizeof pairs / sizeof pairs[0]), \
               (want_rc), (want_xml), (want_read), __LINE__)

static void test_read(void) {
    /* Document order, not sorted. */
    READ_CASE(SETTINGS_DOC, 0, READ_BASE);
    READ_CASE(SETTINGS_DOC, 13, READ_BASE);
    /* The whitespace around a value is cut; the value is the bytes between the
       tags. */
    READ_CASE(DECL "<doc><settings>\n  <lang>\n    fr\n  </lang>\n"
              "  <ddig>7</ddig>\n</settings></doc>", 0, "lang = fr\nddig = 7\n");
    /* An empty value and a self-closing child both read as empty. */
    READ_CASE(DECL "<doc><settings x=\"1\"><a/><b></b></settings></doc>", 0, "a = \nb = \n");
    /* Only direct children are settings; nested markup is the parent's value,
       raw, with no entity resolution. */
    READ_CASE(DECL "<doc><settings><outer>pre<nested>in</nested>post</outer></settings></doc>",
              0, "outer = pre<nested>in</nested>post\n");
    /* A close tag spelled inside a comment is not markup. */
    READ_CASE(DECL "<doc><settings><!-- </lang> --><lang>es</lang></settings></doc>",
              0, "lang = es\n");
    /* Two blocks: the first is the document's. */
    READ_CASE(DECL "<doc><settings><lang>es</lang></settings>"
              "<settings><ddig>7</ddig></settings></doc>", 0, "lang = es\n");
    /* A block that never closes is not a block. */
    READ_CASE(DECL "<doc><settings><lang>es</lang></doc>", 0, "");
    /* No settings at all: an empty report, not an error. */
    READ_CASE(DECL "<doc><problems/></doc>", 0, "");
}

static void test_read_fixture(void) {
    static const char fixture[] = "tests/fixtures/hello.tns";
    char *argv[1];
    char *got;
    int rc = -1;

    if (access(fixture, R_OK) != 0) {
        printf("skip  %s not built\n", fixture);
        return;
    }
    argv[0] = (char *)fixture;
    got = run_capture(1, argv, &rc);
    CHECK(rc == TIU_OK);
    /* hello.tns carries no settings block: an empty report. */
    EXPECT(got, "");
    free(got);
}

static void test_replace(void) {
    static const char *one[][2] = { { "lang", "fr" } };
    static const char *twice[][2] = { { "lang", "a" }, { "lang", "b" } };

    WRITE_CASE(SETTINGS_DOC, 0, one, TIU_OK, SETTINGS_DOC_LANG_FR, READ_LANG_FR);
    /* The same key twice on one line applies twice: the last value wins. */
    WRITE_CASE(SETTINGS_DOC, 0, twice, TIU_OK, SETTINGS_DOC_LANG_AB, READ_LANG_LAST_WINS);
}

static void test_append(void) {
    static const char *one[][2] = { { "examCode", "3" } };
    static const char *empty[][2] = { { "lang", "fr" } };

    /* A key that is not there yet goes in before the closing tag, after the
       last child. */
    WRITE_CASE(SETTINGS_DOC, 0, one, TIU_OK, SETTINGS_DOC_EXAMCODE, READ_EXAMCODE);
    WRITE_CASE(DECL "<doc><settings></settings></doc>", 0, empty, TIU_OK,
               DECL "<doc><settings><lang>fr</lang></settings></doc>", "lang = fr\n");
    /* A self-closing block takes its first child by losing the self-close. */
    WRITE_CASE(DECL "<doc><settings/><nps>1</nps></doc>", 0, empty, TIU_OK,
               DECL "<doc><settings><lang>fr</lang></settings><nps>1</nps></doc>",
               "lang = fr\n");
    /* Whitespace between the '/' and the '>' does not hide the self-close. */
    WRITE_CASE(DECL "<doc><settings / ><nps>1</nps></doc>", 0, empty, TIU_OK,
               DECL "<doc><settings ><lang>fr</lang></settings><nps>1</nps></doc>",
               "lang = fr\n");
}

static void test_multi_set(void) {
    static const char *two[][2] = { { "lang", "fr" }, { "examCode", "3" } };

    /* One call, a replace and an append: both land, in one rewrite. */
    WRITE_CASE(SETTINGS_DOC, 0, two, TIU_OK, SETTINGS_DOC_BOTH, READ_BOTH);
}

static void test_prefix_neighbour(void) {
    static const char doc[] =
        DECL "<doc><settings><langx>9</langx><lang>es</lang></settings></doc>";
    static const char patched[] =
        DECL "<doc><settings><langx>9</langx><lang>fr</lang></settings></doc>";
    static const char *one[][2] = { { "lang", "fr" } };

    /* "lang" is not a prefix of "langx": only the exact name is replaced. */
    WRITE_CASE(doc, 0, one, TIU_OK, patched, "langx = 9\nlang = fr\n");
}

static void test_method13_write(void) {
    static const char *one[][2] = { { "lang", "fr" } };

    /* The patched text goes back through the TIXC stream and the envelope the
       file arrived in. */
    WRITE_CASE(SETTINGS_DOC, 13, one, TIU_OK, SETTINGS_DOC_LANG_FR, READ_LANG_FR);
}

static void test_escape(void) {
    static const char *one[][2] = { { "k", "a&b>c\"d" } };

    /* '&', '>' and '"' are legal text once escaped: the document holds the
       references, the codec hands that text back byte for byte in both
       flavours, and the read form reports the escaped value. */
    WRITE_CASE(SETTINGS_DOC, 13, one, TIU_OK, SETTINGS_DOC_ESCAPED, READ_ESCAPED);
    WRITE_CASE(SETTINGS_DOC, 0, one, TIU_OK, SETTINGS_DOC_ESCAPED, READ_ESCAPED);
}

static void test_noop_write_is_identical(void) {
    tiu_buf bytes, after;
    char path[64];
    char *argv[5];
    char *got;
    int rc = -1;

    tiu_buf_init(&bytes);
    tiu_buf_init(&after);
    if (build_container(SETTINGS_DOC, 13, &bytes) != TIU_OK) {
        CHECK(0);
        goto out;
    }
    if (!temp_with(bytes.data, bytes.len, path, sizeof path)) {
        CHECK(0);
        goto out;
    }
    /* Writing a value the document already holds changes no byte: the envelope
       keeps its seed, the entries their timestamps, the writer reproduces the
       framing. stdin is not a tty here, so the rewrite is forced. */
    argv[0] = path;
    argv[1] = (char *)"-f";
    argv[2] = (char *)"--set";
    argv[3] = (char *)"lang";
    argv[4] = (char *)"es";
    got = run_capture(5, argv, &rc);
    CHECK(rc == TIU_OK);
    expect(got, "", __LINE__);
    free(got);
    if (tiu_buf_read_file(path, &after) == TIU_OK) {
        CHECK(after.len == bytes.len
              && (after.len == 0 || memcmp(after.data, bytes.data, after.len) == 0));
    } else {
        CHECK(0);
    }
    unlink(path);
out:
    tiu_buf_free(&after);
    tiu_buf_free(&bytes);
}

/* The rewritten container is one verify would sign off: CRC and sizes describe
   the readable document, entries decode. */
static void test_verify_after_write(void) {
    tiu_buf bytes;
    char path[64];
    char *argv[5];
    char *got;
    int rc = -1;

    tiu_buf_init(&bytes);
    if (build_container(SETTINGS_DOC, 13, &bytes) != TIU_OK) {
        CHECK(0);
        tiu_buf_free(&bytes);
        return;
    }
    if (!temp_with(bytes.data, bytes.len, path, sizeof path)) {
        CHECK(0);
        tiu_buf_free(&bytes);
        return;
    }
    argv[0] = path;
    argv[1] = (char *)"-f";
    argv[2] = (char *)"--set";
    argv[3] = (char *)"lang";
    argv[4] = (char *)"fr";
    got = run_capture(5, argv, &rc);
    CHECK(rc == TIU_OK);
    free(got);
    got = run_capture_fn(tiu_cmd_tns_verify, 1, argv, &rc);
    CHECK(rc == TIU_OK);
    free(got);
    unlink(path);
    tiu_buf_free(&bytes);
}

static void test_refusals(void) {
    static const char unclosed[] = DECL "<doc><settings><lang>es</lang></doc>";
    static const char twoblocks[] =
        DECL "<doc><settings><lang>es</lang></settings><settings><ddig>7</ddig></settings></doc>";
    static const char *setlang[][2] = { { "lang", "fr" } };

    /* No complete block: the write is refused and the file is untouched. (A
       method-13 entry cannot carry unbalanced markup -- the codec refuses it
       before a container exists -- so this shape is stored.) */
    WRITE_CASE(unclosed, 0, setlang, TIU_E_FORMAT, NULL, NULL);
    /* A file whose XML has no settings at all. */
    WRITE_CASE(DECL "<doc><problems/></doc>", 0, setlang, TIU_E_FORMAT, NULL, NULL);
    WRITE_CASE(DECL "<doc><problems/></doc>", 13, setlang, TIU_E_FORMAT, NULL, NULL);
    /* Two blocks: which one to edit is a guess, so no write happens. */
    WRITE_CASE(twoblocks, 0, setlang, TIU_E_FORMAT, NULL, NULL);
}

static void test_argument_errors(void) {
    tiu_buf bytes;
    char path[64];
    char *got;
    int rc = -1;

    tiu_buf_init(&bytes);
    if (build_container(SETTINGS_DOC, 0, &bytes) != TIU_OK
            || !temp_with(bytes.data, bytes.len, path, sizeof path)) {
        CHECK(0);
        tiu_buf_free(&bytes);
        return;
    }
    tiu_buf_free(&bytes);

    {
        char *argv[] = { path, (char *)"--set", (char *)"lang" };
        got = run_capture(3, argv, &rc);
        CHECK(rc == TIU_E_USAGE);          /* --set needs a KEY and a VALUE */
        free(got);
    }
    {
        char *argv[] = { path, (char *)"--set", (char *)"a b", (char *)"v" };
        got = run_capture(4, argv, &rc);
        CHECK(rc == TIU_E_USAGE);          /* a space cannot sit in a name */
        free(got);
    }
    {
        char *argv[] = { path, (char *)"--set", (char *)"a<b", (char *)"v" };
        got = run_capture(4, argv, &rc);
        CHECK(rc == TIU_E_USAGE);
        free(got);
    }
    {
        char *argv[] = { path, (char *)"--set", (char *)"bad=key", (char *)"v" };
        got = run_capture(4, argv, &rc);
        CHECK(rc == TIU_E_USAGE);          /* '=' cannot sit in a name */
        free(got);
    }
    {
        char *argv[] = { path, (char *)"--set", (char *)"1abc", (char *)"v" };
        got = run_capture(4, argv, &rc);
        CHECK(rc == TIU_E_USAGE);          /* and a name cannot start with a digit */
        free(got);
    }
    {
        char *argv[] = { path, (char *)"--set", (char *)"bad\"key", (char *)"v" };
        got = run_capture(4, argv, &rc);
        CHECK(rc == TIU_E_USAGE);          /* nor can a quote */
        free(got);
    }
    {
        char *argv[] = { path, (char *)"--set", (char *)"lang", (char *)"a<b" };
        got = run_capture(4, argv, &rc);
        CHECK(rc == TIU_E_USAGE);          /* '<' cannot sit in text */
        free(got);
    }
    {
        char *argv[] = { (char *)"-", (char *)"-f", (char *)"--set", (char *)"lang",
                         (char *)"fr" };

        got = run_capture(5, argv, &rc);
        CHECK(rc == TIU_E_USAGE);          /* stdin is read, never rewritten */
        free(got);
    }
    {
        char *argv[] = { path, (char *)"--nonsense" };
        got = run_capture(2, argv, &rc);
        CHECK(rc == TIU_E_USAGE);
        free(got);
    }
    {
        char *argv[] = { path, path };
        got = run_capture(2, argv, &rc);
        CHECK(rc == TIU_E_USAGE);          /* one file per call */
        free(got);
    }
    {
        char *argv[] = { path, (char *)"--", (char *)"--set" };

        got = run_capture(3, argv, &rc);
        CHECK(rc == TIU_E_USAGE);          /* after --, --set is a file name */
        free(got);
        /* The double dash still guards a file name that reads like an option. */
        {
            char *argv2[] = { (char *)"--", path };

            got = run_capture(2, argv2, &rc);
            CHECK(rc == TIU_OK);           /* the settings of path, read normally */
            free(got);
        }
    }
    unlink(path);
}

static void test_non_document(void) {
    static const char prose[] = "just some text, no container here\n";
    static const uint8_t zipish[] = { 'P', 'K', 3, 4, 0, 0, 0, 0, 1, 2, 3, 4, 5, 6, 7, 8 };
    char path[64];
    char *argv[1];
    char *got;
    int rc = -1;

    if (temp_with(prose, sizeof prose - 1, path, sizeof path)) {
        argv[0] = path;
        got = run_capture(1, argv, &rc);
        CHECK(rc == TIU_E_FORMAT);         /* a text file is not a container */
        free(got);
        unlink(path);
    }
    if (temp_with(zipish, sizeof zipish, path, sizeof path)) {
        argv[0] = path;
        got = run_capture(1, argv, &rc);
        CHECK(rc == TIU_E_FORMAT);         /* a plain ZIP is not a document */
        free(got);
        unlink(path);
    }
    {
        char *argv2[] = { (char *)"/tmp/ti-doc-settings-absent.tns" };

        got = run_capture(1, argv2, &rc);
        CHECK(rc == TIU_E_IO);             /* no file at all */
        free(got);
    }
    {
        char *argv2[] = { (char *)"/tmp/ti-doc-settings-absent.tns", (char *)"--set",
                          (char *)"lang", (char *)"fr" };

        got = run_capture(4, argv2, &rc);
        CHECK(rc == TIU_E_IO);
        free(got);
    }
}

/* Every cut of a document, read and write: a clean exit code, no crash. The
   scanner never reads outside the bytes it is given, so a truncation can only
   shorten what it sees. */
static void test_cut_survival(void) {
    static const char with_settings[] = DECL "<doc><settings><lang>es</lang></settings></doc>";
    static const char without[] = DECL "<doc><problems/></doc>";
    int pass;

    for (pass = 0; pass < 2; pass++) {
        const char *doc = pass == 0 ? with_settings : without;
        size_t len = strlen(doc), cut;
        char *cut_doc = malloc(len + 1);

        if (cut_doc == NULL) {
            CHECK(0);
            return;
        }
        for (cut = 0; cut <= len; cut++) {
            tiu_buf bytes;
            char path[64];
            char *argv[1];
            char *got;
            int rc = -1;

            /* The container carries the document cut at `cut`. */
            memcpy(cut_doc, doc, cut);
            cut_doc[cut] = '\0';
            tiu_buf_init(&bytes);
            if (build_container(cut_doc, 0, &bytes) != TIU_OK) {
                CHECK(0);
                tiu_buf_free(&bytes);
                break;
            }
            if (!temp_with(bytes.data, bytes.len, path, sizeof path)) {
                CHECK(0);
                tiu_buf_free(&bytes);
                break;
            }
            tiu_buf_free(&bytes);
            /* A stored entry always decodes, so the read form never fails. */
            argv[0] = path;
            got = run_capture(1, argv, &rc);
            CHECK(rc == TIU_OK);
            free(got);
            /* The write form either splices or refuses; nothing else. */
            {
                char *wargv[5];

                wargv[0] = path;
                wargv[1] = (char *)"-f";
                wargv[2] = (char *)"--set";
                wargv[3] = (char *)"lang";
                wargv[4] = (char *)"fr";
                got = run_capture(5, wargv, &rc);
                CHECK(rc == TIU_OK || rc == TIU_E_FORMAT);
                free(got);
            }
            unlink(path);
        }
        free(cut_doc);
    }
}

int main(void) {
    test_read();
    test_read_fixture();
    test_replace();
    test_append();
    test_multi_set();
    test_prefix_neighbour();
    test_method13_write();
    test_escape();
    test_noop_write_is_identical();
    test_verify_after_write();
    test_refusals();
    test_argument_errors();
    test_non_document();
    test_cut_survival();

    if (failures) {
        printf("test_doc_settings: %d failures in %d checks\n", failures, checks);
        return 1;
    }
    printf("test_doc_settings: all %d checks passed\n", checks);
    return 0;
}
