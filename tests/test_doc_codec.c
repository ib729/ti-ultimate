/* ti doc decode / ti doc encode -- the two codec verbs.
 *
 * The verbs are driven through their real entry points, with the argv shape
 * main.c produces (argv[0] is the first real argument) and stdout, stderr and
 * stdin borrowed through temporary files, so output bytes, JSON reports and
 * refusal messages can all be compared exactly.
 *
 * What is pinned down:
 *   - the round trip through the verbs in both directions, byte for byte,
 *     including a stream rebuilt by hand from the wire format, not by the
 *     encoder under test;
 *   - malformed input in both directions: empty files, damaged streams, the
 *     XML the subset refuses, and every cut of a token stream;
 *   - the wrong-input rejection: each verb fed the other's bytes, a ZIP and a
 *     real .tns container must fail as a format error and leave the
 *     destination untouched;
 *   - the argument contract: required -o, --/--output= forms, -f over an
 *     existing destination, -n writing nothing, --json never sharing stdout
 *     with the payload.
 */
#include "cli.h"
#include "cli/commands.h"
#include "common/err.h"
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define DECL "<?xml version=\"1.0\" encoding=\"UTF-8\" ?>"
#define BOM "\xEF\xBB\xBF"

#define FIXTURE "tests/fixtures/hello.tns"

typedef int (*cmd_fn)(int argc, char **argv);

/* The XML a TI problem page carries: attributes, a script in CDATA, text
   after the root. Encode must take it and decode must give it back whole. */
static const char DOC[] =
    DECL "<prob xmlns=\"urn:TI.Problem\" ver=\"1.0\" pbname=\"\"><sym>0</sym>"
    "<sc:script version=\"512\" id=\"0\"><![CDATA[print(\"hi\")]]></sc:script></prob>\n";

/* Hand-computed from the wire format, not produced by the encoder: version
   "1.0" in the header, the root tag literal, nothing else. */
static const char SMALL_XML[] = DECL "<doc/>";
static const char SMALL_STREAM[] = "TIXC0100-1.0?><doc/>";
static const char BOM_XML[] = BOM DECL "<doc/>";

/* The self-close of <x> is literal, the close of the root travels as the
   0x0E <id> pair -- the shape test_tixc pins down at the codec level. */
static const uint8_t HAND_STREAM[] = {
    'T', 'I', 'X', 'C', '0', '1', '0', '0', '-', '1', '.', '0', '?', '>',
    '<', 'a', '>', '<', 'x', ' ', '/', '>',
    0x0E, 0x00
};
static const char HAND_XML[] = DECL "<a><x /></a>";

/* A ZIP: what a .tns document really is, and what neither verb accepts. */
static const uint8_t ZIP_BYTES[] = { 'P', 'K', 3, 4, 0, 0, 0, 0, 1, 2, 3, 4, 5, 6, 7, 8 };

static int checks;
static int failures;

static void check(int cond, const char *what, int line) {
    checks++;
    if (!cond) {
        failures++;
        printf("FAIL line %d: %s\n", line, what);
    }
}

#define CHECK(cond) check((cond) ? 1 : 0, #cond, __LINE__)

/* ------------------------------------------------------------ temp files */

#define TMPL "/tmp/ti-doc-codec-XXXXXX"
static char tmppaths[64][64];
static int ntmp;

/* A fresh name that does not exist, so a destination starts absent. */
static const char *ttemp(int line) {
    int fd;
    if (ntmp >= (int)(sizeof tmppaths / sizeof tmppaths[0])) {
        printf("FAIL line %d: out of temp paths\n", line);
        failures++;
        return NULL;
    }
    snprintf(tmppaths[ntmp], sizeof tmppaths[0], TMPL);
    fd = mkstemp(tmppaths[ntmp]);
    if (fd < 0) {
        printf("FAIL line %d: mkstemp failed\n", line);
        failures++;
        return NULL;
    }
    close(fd);
    unlink(tmppaths[ntmp]);
    return tmppaths[ntmp++];
}

static void cleanup_tmp(void) {
    while (ntmp > 0) unlink(tmppaths[--ntmp]);
}

static int spill(const char *path, const void *data, size_t len) {
    FILE *f = fopen(path, "wb");
    size_t put;
    if (!f) return -1;
    put = fwrite(data, 1, len, f);
    if (fclose(f) != 0 || put != len) return -1;
    return 0;
}

/* Independent of the reader the commands use: plain stdio. */
static uint8_t *read_path(const char *path, size_t *len_out) {
    FILE *f = fopen(path, "rb");
    long size;
    uint8_t *data;
    *len_out = 0;
    if (!f) return NULL;
    if (fseek(f, 0, SEEK_END) != 0 || (size = ftell(f)) < 0 || fseek(f, 0, SEEK_SET) != 0) {
        fclose(f);
        return NULL;
    }
    data = malloc((size_t)size + 1);
    if (!data) {
        fclose(f);
        return NULL;
    }
    if (fread(data, 1, (size_t)size, f) != (size_t)size) {
        free(data);
        fclose(f);
        return NULL;
    }
    fclose(f);
    data[size] = 0;
    *len_out = (size_t)size;
    return data;
}

static bool file_is(const char *path, const void *want, size_t want_len) {
    size_t got_len;
    uint8_t *got = read_path(path, &got_len);
    bool same = got != NULL && got_len == want_len && memcmp(got, want, want_len) == 0;
    free(got);
    return same;
}

static bool file_exists(const char *path) {
    struct stat st;
    return stat(path, &st) == 0;
}

/* --------------------------------------------------------------- harness */

static char *slurp(FILE *f) {
    long size;
    char *text;
    size_t got;

    if (!f) return NULL;
    if (fflush(f) != 0 || fseek(f, 0, SEEK_END) != 0) return NULL;
    size = ftell(f);
    if (size < 0 || fseek(f, 0, SEEK_SET) != 0) return NULL;
    text = malloc((size_t)size + 1);
    if (!text) return NULL;
    got = fread(text, 1, (size_t)size, f);
    text[got] = '\0';
    return text;
}

/* Run one verb with stdout and stderr captured; when stdin_data is given the
   command reads it from stdin. Returns the verb's exit code. */
static int run_cmd(cmd_fn fn, int argc, char **argv, const void *stdin_data, size_t stdin_len,
                   char **out_text, char **err_text) {
    FILE *outcap = NULL, *errcap = NULL, *incap = NULL;
    int saved_out = -1, saved_err = -1, saved_in = -1;
    int rc = -1;

    *out_text = NULL;
    *err_text = NULL;
    outcap = tmpfile();
    errcap = tmpfile();
    if (!outcap || !errcap) goto done;
    if (stdin_data != NULL) {
        incap = tmpfile();
        if (!incap || fwrite(stdin_data, 1, stdin_len, incap) != stdin_len ||
            fflush(incap) != 0 || fseek(incap, 0, SEEK_SET) != 0) {
            goto done;
        }
    }
    fflush(stdout);
    fflush(stderr);
    saved_out = dup(STDOUT_FILENO);
    saved_err = dup(STDERR_FILENO);
    if (saved_out < 0 || saved_err < 0) goto restore;
    if (dup2(fileno(outcap), STDOUT_FILENO) < 0 || dup2(fileno(errcap), STDERR_FILENO) < 0) {
        goto restore;
    }
    if (incap) {
        saved_in = dup(STDIN_FILENO);
        if (saved_in < 0 || dup2(fileno(incap), STDIN_FILENO) < 0) goto restore;
    }
    rc = fn(argc, argv);
    fflush(stdout);
    fflush(stderr);

restore:
    dup2(saved_out, STDOUT_FILENO);
    dup2(saved_err, STDERR_FILENO);
    if (saved_in >= 0) {
        dup2(saved_in, STDIN_FILENO);
        close(saved_in);
    }
    if (saved_out >= 0) close(saved_out);
    if (saved_err >= 0) close(saved_err);

done:
    *out_text = slurp(outcap);
    *err_text = slurp(errcap);
    if (outcap) fclose(outcap);
    if (errcap) fclose(errcap);
    if (incap) fclose(incap);
    return rc;
}

/* Round trip through the verbs: doc XML -> stream -> doc XML. */
static void test_round_trip(int line) {
    const char *doc_path = ttemp(line), *stream_path = ttemp(line);
    const char *back_path = ttemp(line), *again_path = ttemp(line);
    char *out = NULL, *err = NULL;
    char *argv[6];
    uint8_t *stream, *back, *again;
    size_t stream_len, back_len, again_len;

    CHECK(spill(doc_path, DOC, sizeof DOC - 1) == 0);

    /* encode: the stream opens with the wire header and is smaller than the
       XML, whose closing tags it replaced with two-byte pairs. */
    argv[0] = (char *)doc_path; argv[1] = (char *)"-o"; argv[2] = (char *)stream_path;
    CHECK(run_cmd(tiu_cmd_doc_encode, 3, argv, NULL, 0, &out, &err) == TIU_OK);
    free(out); free(err);
    stream = read_path(stream_path, &stream_len);
    CHECK(stream != NULL);
    CHECK(stream_len > 14 && memcmp(stream, "TIXC0100-1.0?>", 14) == 0);
    CHECK(stream_len < sizeof DOC - 1);

    /* decode: exactly the document the verb was given, byte for byte. */
    argv[0] = (char *)stream_path; argv[1] = (char *)"-o"; argv[2] = (char *)back_path;
    CHECK(run_cmd(tiu_cmd_doc_decode, 3, argv, NULL, 0, &out, &err) == TIU_OK);
    free(out); free(err);
    back = read_path(back_path, &back_len);
    CHECK(back != NULL && back_len == sizeof DOC - 1 && memcmp(back, DOC, back_len) == 0);

    /* encode the decoded document: the same stream again, so the round trip
       has a fixed point and re-encoded entries stay comparable. */
    argv[0] = (char *)back_path; argv[1] = (char *)"-o"; argv[2] = (char *)again_path;
    CHECK(run_cmd(tiu_cmd_doc_encode, 3, argv, NULL, 0, &out, &err) == TIU_OK);
    free(out); free(err);
    again = read_path(again_path, &again_len);
    CHECK(again != NULL && again_len == stream_len && memcmp(again, stream, stream_len) == 0);

    free(stream); free(back); free(again);
}

/* Known bytes, both ways: what the encoder must produce for a minimal
   document, and what the decoder must return for a hand-built stream. Each
   success case gets a fresh destination: an existing one is refused without
   -f, which is the write policy under test below. */
static void test_known_bytes(int line) {
    const char *doc_path = ttemp(line), *stream_path = ttemp(line);
    const char *hand_path = ttemp(line);
    const char *out1 = ttemp(line), *out2 = ttemp(line), *out3 = ttemp(line);
    char *out = NULL, *err = NULL;
    char *argv[3];

    CHECK(spill(doc_path, SMALL_XML, sizeof SMALL_XML - 1) == 0);
    argv[0] = (char *)doc_path; argv[1] = (char *)"-o"; argv[2] = (char *)stream_path;
    CHECK(run_cmd(tiu_cmd_doc_encode, 3, argv, NULL, 0, &out, &err) == TIU_OK);
    free(out); free(err);
    CHECK(file_is(stream_path, SMALL_STREAM, sizeof SMALL_STREAM - 1));

    argv[0] = (char *)stream_path; argv[1] = (char *)"-o"; argv[2] = (char *)out1;
    CHECK(run_cmd(tiu_cmd_doc_decode, 3, argv, NULL, 0, &out, &err) == TIU_OK);
    free(out); free(err);
    CHECK(file_is(out1, SMALL_XML, sizeof SMALL_XML - 1));

    /* A stream built by hand, not by the encoder: the close pair form. */
    CHECK(spill(hand_path, HAND_STREAM, sizeof HAND_STREAM) == 0);
    argv[0] = (char *)hand_path; argv[1] = (char *)"-o"; argv[2] = (char *)out2;
    CHECK(run_cmd(tiu_cmd_doc_decode, 3, argv, NULL, 0, &out, &err) == TIU_OK);
    free(out); free(err);
    CHECK(file_is(out2, HAND_XML, sizeof HAND_XML - 1));

    /* A leading UTF-8 BOM is accepted and dropped, which the format documents
       as intended behaviour rather than corruption. */
    CHECK(spill(doc_path, BOM_XML, sizeof BOM_XML - 1) == 0);
    argv[0] = (char *)doc_path; argv[1] = (char *)"-o"; argv[2] = (char *)out3;
    CHECK(run_cmd(tiu_cmd_doc_encode, 3, argv, NULL, 0, &out, &err) == TIU_OK);
    free(out); free(err);
    CHECK(file_is(out3, SMALL_STREAM, sizeof SMALL_STREAM - 1));
}

/* stdin in, stdout out, and the -- and --output= spellings. */
static void test_streams_io(int line) {
    const char *stream_path = ttemp(line), *doc_path = ttemp(line);
    const char *out1 = ttemp(line), *out2 = ttemp(line), *out3 = ttemp(line);
    char *out = NULL, *err = NULL;
    char *argv[4];

    CHECK(spill(stream_path, SMALL_STREAM, sizeof SMALL_STREAM - 1) == 0);
    argv[0] = (char *)"-"; argv[1] = (char *)"-o"; argv[2] = (char *)out1;
    CHECK(run_cmd(tiu_cmd_doc_decode, 3, argv, SMALL_STREAM, sizeof SMALL_STREAM - 1,
                  &out, &err) == TIU_OK);
    free(out); free(err);
    CHECK(file_is(out1, SMALL_XML, sizeof SMALL_XML - 1));

    CHECK(spill(doc_path, SMALL_XML, sizeof SMALL_XML - 1) == 0);
    argv[0] = (char *)doc_path; argv[1] = (char *)"-o"; argv[2] = (char *)"-";
    CHECK(run_cmd(tiu_cmd_doc_encode, 3, argv, NULL, 0, &out, &err) == TIU_OK);
    CHECK(out != NULL && strcmp(out, SMALL_STREAM) == 0);
    free(out); free(err);

    /* After -- nothing is an option: -o becomes an operand, so this spelling
       is a usage error, while a dash-named input after -- is read as a file
       (here absent, so the read fails as I/O, not as an unknown option). */
    argv[0] = (char *)"--"; argv[1] = (char *)doc_path; argv[2] = (char *)"-o";
    argv[3] = (char *)out2;
    CHECK(run_cmd(tiu_cmd_doc_encode, 4, argv, NULL, 0, &out, &err) == TIU_E_USAGE);
    free(out); free(err);
    CHECK(!file_exists(out2));

    {
        char flag[64];
        snprintf(flag, sizeof flag, "--output=%s", out3);
        /* A dash-named operand after -- is read as a file, not parsed as an
           option; here it is absent, so the read fails as I/O. */
        argv[0] = flag; argv[1] = (char *)"--"; argv[2] = (char *)"-absent";
        CHECK(run_cmd(tiu_cmd_doc_decode, 3, argv, NULL, 0, &out, &err) == TIU_E_IO);
        free(out); free(err);
        CHECK(!file_exists(out3));

        /* The same spelling, pointing at a real stream, must succeed. */
        CHECK(spill(stream_path, SMALL_STREAM, sizeof SMALL_STREAM - 1) == 0);
        argv[0] = flag; argv[1] = (char *)stream_path;
        CHECK(run_cmd(tiu_cmd_doc_decode, 2, argv, NULL, 0, &out, &err) == TIU_OK);
        free(out); free(err);
        CHECK(file_is(out3, SMALL_XML, sizeof SMALL_XML - 1));
    }
}

/* Malformed and hostile input to decode: every one a clean format error, and
   every cut of a valid stream an error rather than a crash. */
static void test_malformed_decode(int line) {
    static const char *bad[] = {
        "TIXC",                        /* magic only */
        "TIXC0100-1.0?>",              /* header, no body */
        "TIXC0100-1.0?><doc",          /* ends inside a tag */
        "not a tixc stream at all",    /* wrong magic entirely */
    };
    const char *in_path = ttemp(line), *out_path = ttemp(line);
    const char *keep_path = ttemp(line);
    char *out = NULL, *err = NULL;
    char *argv[4];
    size_t i, got_len;
    int cut;

    /* An empty input is a format error, not a usage error. */
    CHECK(spill(in_path, "", 0) == 0);
    argv[0] = (char *)in_path; argv[1] = (char *)"-o"; argv[2] = (char *)out_path;
    CHECK(run_cmd(tiu_cmd_doc_decode, 3, argv, NULL, 0, &out, &err) == TIU_E_FORMAT);
    free(out); free(err);
    CHECK(!file_exists(out_path));

    for (i = 0; i < sizeof bad / sizeof bad[0]; i++) {
        CHECK(spill(in_path, bad[i], strlen(bad[i])) == 0);
        CHECK(run_cmd(tiu_cmd_doc_decode, 3, argv, NULL, 0, &out, &err) == TIU_E_FORMAT);
        free(out); free(err);
    }

    /* Every proper cut of the minimal stream is rejected with a format error
       and publishes nothing; the full stream is the only thing that decodes. */
    CHECK(spill(in_path, SMALL_STREAM, sizeof SMALL_STREAM - 1) == 0);
    for (cut = 0; cut < (int)sizeof SMALL_STREAM - 1; cut++) {
        uint8_t *got;
        CHECK(spill(in_path, SMALL_STREAM, (size_t)cut) == 0);
        CHECK(run_cmd(tiu_cmd_doc_decode, 3, argv, NULL, 0, &out, &err) == TIU_E_FORMAT);
        got = read_path(out_path, &got_len);
        CHECK(got == NULL);            /* no output was published */
        free(got);
        free(out); free(err);
    }

    /* A conversion failure must leave an existing destination untouched. */
    CHECK(spill(in_path, "TIXC0100-1.0?><doc", 17) == 0);
    CHECK(spill(keep_path, "KEEP", 4) == 0);
    argv[0] = (char *)in_path; argv[1] = (char *)"-o"; argv[2] = (char *)keep_path;
    argv[3] = (char *)"-f";
    CHECK(run_cmd(tiu_cmd_doc_decode, 4, argv, NULL, 0, &out, &err) == TIU_E_FORMAT);
    free(out); free(err);
    CHECK(file_is(keep_path, "KEEP", 4));
}

/* The XML shapes the subset refuses. The verb refuses them rather than
   normalising them behind the user's back. */
static void test_malformed_encode(int line) {
    static const char *bad[] = {
        "<doc/>",                                     /* no declaration */
        DECL "<!-- c --><doc/>",                      /* comment */
        DECL "<!DOCTYPE doc><doc/>",                  /* doctype */
        DECL "<doc><?pi?></doc>",                     /* processing instruction */
        DECL "<doc a='x'/>",                          /* single-quoted attribute */
        "<?xml version='1.0' encoding='UTF-8' ?><doc/>",   /* single-quoted declaration */
        DECL "<doc a=\"x></doc>",                     /* unterminated attribute */
        DECL "x<doc/>",                               /* text before the root */
        DECL "<doc>\xE2\x88</doc>",                   /* truncated UTF-8 */
    };
    const char *in_path = ttemp(line), *out_path = ttemp(line);
    const char *keep_path = ttemp(line);
    char *out = NULL, *err = NULL;
    char *argv[4];
    size_t i;

    CHECK(spill(in_path, "", 0) == 0);
    argv[0] = (char *)in_path; argv[1] = (char *)"-o"; argv[2] = (char *)out_path;
    CHECK(run_cmd(tiu_cmd_doc_encode, 3, argv, NULL, 0, &out, &err) == TIU_E_FORMAT);
    free(out); free(err);
    CHECK(!file_exists(out_path));

    for (i = 0; i < sizeof bad / sizeof bad[0]; i++) {
        CHECK(spill(in_path, bad[i], strlen(bad[i])) == 0);
        CHECK(run_cmd(tiu_cmd_doc_encode, 3, argv, NULL, 0, &out, &err) == TIU_E_FORMAT);
        free(out); free(err);
    }

    /* Same preservation promise in the other direction. */
    CHECK(spill(in_path, "<doc/>", 6) == 0);
    CHECK(spill(keep_path, "KEEP", 4) == 0);
    argv[0] = (char *)in_path; argv[1] = (char *)"-o"; argv[2] = (char *)keep_path;
    argv[3] = (char *)"-f";
    CHECK(run_cmd(tiu_cmd_doc_encode, 4, argv, NULL, 0, &out, &err) == TIU_E_FORMAT);
    free(out); free(err);
    CHECK(file_is(keep_path, "KEEP", 4));
}

/* The wrong-input rejection: each verb fed the other's bytes, a ZIP and a
   real container. All format errors; the destination is never created. */
static void test_wrong_input(int line) {
    const char *doc_path = ttemp(line), *stream_path = ttemp(line);
    const char *zip_path = ttemp(line), *out_path = ttemp(line);
    char *out = NULL, *err = NULL;
    char *argv[3];

    CHECK(spill(doc_path, SMALL_XML, sizeof SMALL_XML - 1) == 0);
    CHECK(spill(stream_path, SMALL_STREAM, sizeof SMALL_STREAM - 1) == 0);
    CHECK(spill(zip_path, ZIP_BYTES, sizeof ZIP_BYTES) == 0);

    argv[0] = (char *)doc_path; argv[1] = (char *)"-o"; argv[2] = (char *)out_path;
    CHECK(run_cmd(tiu_cmd_doc_decode, 3, argv, NULL, 0, &out, &err) == TIU_E_FORMAT);
    free(out); free(err);
    CHECK(!file_exists(out_path));

    argv[0] = (char *)stream_path;
    CHECK(run_cmd(tiu_cmd_doc_encode, 3, argv, NULL, 0, &out, &err) == TIU_E_FORMAT);
    free(out); free(err);
    CHECK(!file_exists(out_path));

    argv[0] = (char *)zip_path;
    CHECK(run_cmd(tiu_cmd_doc_decode, 3, argv, NULL, 0, &out, &err) == TIU_E_FORMAT);
    free(out); free(err);
    CHECK(!file_exists(out_path));

    if (access(FIXTURE, R_OK) == 0) {
        argv[0] = (char *)FIXTURE; argv[1] = (char *)"-o"; argv[2] = (char *)out_path;
        CHECK(run_cmd(tiu_cmd_doc_decode, 3, argv, NULL, 0, &out, &err) == TIU_E_FORMAT);
        free(out); free(err);
        CHECK(!file_exists(out_path));
        CHECK(run_cmd(tiu_cmd_doc_encode, 3, argv, NULL, 0, &out, &err) == TIU_E_FORMAT);
        free(out); free(err);
        CHECK(!file_exists(out_path));
    }
}

/* The argument contract. */
static void test_args(int line) {
    const char *doc_path = ttemp(line), *out_path = ttemp(line);
    const char *fresh_path = ttemp(line), *absent = ttemp(line);
    char *out = NULL, *err = NULL;
    char *argv[6];

    CHECK(run_cmd(tiu_cmd_doc_decode, 0, NULL, NULL, 0, &out, &err) == TIU_E_USAGE);
    free(out); free(err);

    argv[0] = (char *)doc_path;                                    /* no -o */
    CHECK(run_cmd(tiu_cmd_doc_encode, 1, argv, NULL, 0, &out, &err) == TIU_E_USAGE);
    free(out); free(err);

    argv[0] = (char *)"-o"; argv[1] = (char *)out_path;            /* no input */
    CHECK(run_cmd(tiu_cmd_doc_decode, 2, argv, NULL, 0, &out, &err) == TIU_E_USAGE);
    free(out); free(err);

    argv[0] = (char *)doc_path; argv[1] = (char *)"two";           /* two positionals */
    CHECK(run_cmd(tiu_cmd_doc_encode, 2, argv, NULL, 0, &out, &err) == TIU_E_USAGE);
    free(out); free(err);

    argv[0] = (char *)doc_path; argv[1] = (char *)"-o";            /* -o without a value */
    CHECK(run_cmd(tiu_cmd_doc_decode, 2, argv, NULL, 0, &out, &err) == TIU_E_USAGE);
    free(out); free(err);

    argv[0] = (char *)doc_path; argv[1] = (char *)"--output=";     /* empty output path */
    CHECK(run_cmd(tiu_cmd_doc_encode, 2, argv, NULL, 0, &out, &err) == TIU_E_USAGE);
    free(out); free(err);

    argv[0] = (char *)doc_path; argv[1] = (char *)"-o"; argv[2] = (char *)out_path;
    argv[3] = (char *)"-x";                                        /* unknown option */
    CHECK(run_cmd(tiu_cmd_doc_decode, 4, argv, NULL, 0, &out, &err) == TIU_E_USAGE);
    free(out); free(err);

    /* A missing input is an I/O error, and it must not create the output. */
    argv[0] = (char *)absent; argv[1] = (char *)"-o"; argv[2] = (char *)fresh_path;
    CHECK(run_cmd(tiu_cmd_doc_decode, 3, argv, NULL, 0, &out, &err) == TIU_E_IO);
    free(out); free(err);
    CHECK(!file_exists(fresh_path));

    /* An unwritable destination is an I/O error too. */
    argv[0] = (char *)doc_path; argv[1] = (char *)"-o";
    argv[2] = (char *)"/tmp/ti-doc-codec-no-such-dir/x";
    CHECK(run_cmd(tiu_cmd_doc_encode, 3, argv, NULL, 0, &out, &err) == TIU_E_IO);
    free(out); free(err);

    /* --json with stdout is refused before any I/O: the missing input file is
       never opened, which is why this is a usage error and not an I/O one. */
    argv[0] = (char *)absent; argv[1] = (char *)"--json"; argv[2] = (char *)"-o";
    argv[3] = (char *)"-";
    CHECK(run_cmd(tiu_cmd_doc_decode, 4, argv, NULL, 0, &out, &err) == TIU_E_USAGE);
    free(out); free(err);
}

/* -f over an existing destination, -n writing nothing. */
static void test_write_policy(int line) {
    const char *doc_path = ttemp(line), *keep_path = ttemp(line);
    const char *fresh_path = ttemp(line);
    char *out = NULL, *err = NULL;
    char *argv[4];
    int rc;
    bool saved_dry = tiu_g.dry_run;

    CHECK(spill(doc_path, SMALL_XML, sizeof SMALL_XML - 1) == 0);
    CHECK(spill(keep_path, "KEEP", 4) == 0);

    /* An existing destination is refused without -f, and kept. */
    argv[0] = (char *)doc_path; argv[1] = (char *)"-o"; argv[2] = (char *)keep_path;
    rc = run_cmd(tiu_cmd_doc_encode, 3, argv, NULL, 0, &out, &err);
    CHECK(rc == TIU_E_USAGE);
    CHECK(strstr(tiu_err.msg, "pass -f") != NULL);
    free(out); free(err);
    CHECK(file_is(keep_path, "KEEP", 4));

    /* With -f it is replaced, and the replacement is announced on stderr
       before it happens. */
    argv[3] = (char *)"-f";
    CHECK(run_cmd(tiu_cmd_doc_encode, 4, argv, NULL, 0, &out, &err) == TIU_OK);
    free(out);
    CHECK(err != NULL && strstr(err, "replacing") != NULL && strstr(err, keep_path) != NULL);
    free(err);
    CHECK(file_is(keep_path, SMALL_STREAM, sizeof SMALL_STREAM - 1));

    /* -n reports the write it would have done and creates nothing. */
    tiu_g.dry_run = true;
    argv[0] = (char *)doc_path; argv[1] = (char *)"-o"; argv[2] = (char *)fresh_path;
    rc = run_cmd(tiu_cmd_doc_encode, 3, argv, NULL, 0, &out, &err);
    CHECK(rc == TIU_E_USAGE);
    free(out); free(err);
    CHECK(!file_exists(fresh_path));
    tiu_g.dry_run = saved_dry;
}

/* --json emits one document describing the file and its byte count, and only
   with a named output. */
static void test_json(int line) {
    const char *doc_path = ttemp(line), *out1 = ttemp(line), *out2 = ttemp(line);
    char *out = NULL, *err = NULL;
    char *argv[4];
    char want[256];
    int rc;
    bool saved_json = tiu_g.json;

    CHECK(spill(doc_path, SMALL_XML, sizeof SMALL_XML - 1) == 0);

    /* Local --json, exact shape of the pretty printer. */
    snprintf(want, sizeof want,
             "{\n  \"path\": \"%s\",\n  \"output\": \"%s\",\n  \"bytes\": %zu\n}\n",
             doc_path, out1, sizeof SMALL_STREAM - 1);
    argv[0] = (char *)"--json"; argv[1] = (char *)doc_path; argv[2] = (char *)"-o";
    argv[3] = (char *)out1;
    rc = run_cmd(tiu_cmd_doc_encode, 4, argv, NULL, 0, &out, &err);
    CHECK(rc == TIU_OK);
    CHECK(out != NULL && strcmp(out, want) == 0);
    free(out); free(err);
    tiu_g.json = saved_json;

    /* The global form reaches the verb through tiu_g.json; the decode input is
       the stream the local --json run just produced. */
    tiu_g.json = true;
    argv[0] = (char *)out1; argv[1] = (char *)"-o"; argv[2] = (char *)out2;
    snprintf(want, sizeof want,
             "{\n  \"path\": \"%s\",\n  \"output\": \"%s\",\n  \"bytes\": %zu\n}\n",
             out1, out2, sizeof SMALL_XML - 1);
    rc = run_cmd(tiu_cmd_doc_decode, 3, argv, NULL, 0, &out, &err);
    CHECK(rc == TIU_OK);
    CHECK(out != NULL && strcmp(out, want) == 0);
    free(out); free(err);
    tiu_g.json = saved_json;
}

int main(void) {
    tiu_g.json = false;
    tiu_g.dry_run = false;
    tiu_g.verbose = 0;
    tiu_g.color = true;

    test_round_trip(__LINE__);
    test_known_bytes(__LINE__);
    test_streams_io(__LINE__);
    test_malformed_decode(__LINE__);
    test_malformed_encode(__LINE__);
    test_wrong_input(__LINE__);
    test_args(__LINE__);
    test_write_policy(__LINE__);
    test_json(__LINE__);

    cleanup_tmp();

    if (failures) {
        printf("test_doc_codec: %d failures in %d checks\n", failures, checks);
        return 1;
    }
    printf("test_doc_codec: all %d checks passed\n", checks);
    return 0;
}
