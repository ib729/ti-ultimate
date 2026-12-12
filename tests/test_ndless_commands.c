/* Tests for src/ndless/cmd.c: the three verbs over the Zehn container.
 *
 * Every fixture is built here, field by field, from the layout in
 * ndless/zehn.h: a bare Zehn with two relocations, four flags and a metadata
 * blob whose notice carries a control byte, a 12-byte PRG loader stub, a
 * pre-Zehn program, and an ELF. Nothing is read from a file the repository does
 * not already contain, and no fixture is a committed binary.
 *
 * The verbs are driven through their real entry points with the argv shape
 * main.c produces, so the round trip is the one a user gets: create(zehn, stub)
 * must be the stub followed by the image byte for byte, extract of that must be
 * the original image again, and wrapping the extracted image must reproduce the
 * same program. The refusals are checked on destinations that must not change:
 * an ELF, a stub that is too short, unaligned, past the loader's window or
 * already carrying a Zehn header, a legacy PRG handed to extract, a missing -f
 * on a redirected stdin, and a -n that must write nothing at all.
 */
#include "cli.h"
#include "common/buf.h"
#include "common/endian.h"
#include "common/err.h"
#include "ndless/zehn.h"
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

/* commands.h is the parent's to wire; the test declares what it calls. */
int tiu_cmd_ndless_info(int argc, char **argv);
int tiu_cmd_ndless_extract(int argc, char **argv);
int tiu_cmd_ndless_create(int argc, char **argv);

typedef int (*cmd_fn)(int argc, char **argv);

static int failures;
static int checks;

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
        printf("FAIL  %s (rc %d, want %d: %s)\n", what, got, want, tiu_error_str());
    }
}

/* ---- fixtures ----------------------------------------------------------- */

#define ZEHN_HDR TIU_NDLESS_ZEHN_HEADER_BYTES

/* name, author and notice, in the order the flag table below points at. The
   notice holds a control byte: it must be escaped, never emitted. */
static const char EXTRA[] = "demo\0Ada\0no \x01 warranty\0";
#define EXTRA_BYTES (sizeof EXTRA - 1u)
#define OFF_NAME    0u
#define OFF_AUTHOR  5u
#define OFF_NOTICE  9u

#define RELOC_COUNT 2u
#define FLAG_COUNT  4u
#define PAYLOAD_LEN 40u
#define RELOCS_OFF  ZEHN_HDR
#define FLAGS_OFF   (RELOCS_OFF + RELOC_COUNT * 4u)
#define EXTRA_OFF   (FLAGS_OFF + FLAG_COUNT * 4u)
#define EXEC_OFF    (EXTRA_OFF + EXTRA_BYTES)
#define ZEHN_BYTES  ((size_t)EXEC_OFF + PAYLOAD_LEN)

/* The loader stub these tests wrap with: a PRG signature and two words of
   0x11, so no aligned (magic, version) pair can appear inside it. */
#define STUB_BYTES 12u

static uint8_t zehn[256];
static uint8_t stub[32];
static uint8_t legacy[32];

/* A well-formed bare Zehn written into dst, returned length in bytes: two
   relocations, four flags (name, author, notice and one unknown type a reader
   must ignore), then the metadata blob and the executable. */
static size_t build_zehn(uint8_t *dst) {
    size_t total = ZEHN_BYTES;
    size_t i;

    memset(dst, 0, total);
    tiu_wr32le(dst + 0, 0x6e68655au);            /* "Zehn" */
    tiu_wr32le(dst + 4, 1u);
    tiu_wr32le(dst + 8, (uint32_t)total);
    tiu_wr32le(dst + 12, RELOC_COUNT);
    tiu_wr32le(dst + 16, FLAG_COUNT);
    tiu_wr32le(dst + 20, (uint32_t)EXTRA_BYTES);
    tiu_wr32le(dst + 24, (uint32_t)total + 64u); /* zero-fill the loader adds */
    tiu_wr32le(dst + 28, 8u);                    /* entry, inside the payload */

    /* relocs: ADD_BASE with value 0, then SET_ZERO(0x14) */
    tiu_wr32le(dst + RELOCS_OFF, 0x20u << 8);
    tiu_wr32le(dst + RELOCS_OFF + 4, (0x14u << 8) | 2u);
    /* flags: name, author, notice, and a type no reader knows */
    tiu_wr32le(dst + FLAGS_OFF + 0, (OFF_NAME << 8) | 8u);
    tiu_wr32le(dst + FLAGS_OFF + 4, (OFF_AUTHOR << 8) | 9u);
    tiu_wr32le(dst + FLAGS_OFF + 8, (OFF_NOTICE << 8) | 11u);
    tiu_wr32le(dst + FLAGS_OFF + 12, (0x123456u << 8) | 200u);
    memcpy(dst + EXTRA_OFF, EXTRA, EXTRA_BYTES);
    for (i = 0; i < PAYLOAD_LEN; i++) dst[EXEC_OFF + i] = (uint8_t)(0xA0u + i);
    return total;
}

/* "PRG\0" and two words of filler. */
static size_t build_stub(uint8_t *dst) {
    memset(dst, 0x11, STUB_BYTES);
    dst[0] = 'P';
    dst[1] = 'R';
    dst[2] = 'G';
    dst[3] = '\0';
    return STUB_BYTES;
}

/* A pre-Zehn program: the signature and eight opaque bytes. */
static size_t build_legacy(uint8_t *dst) {
    memset(dst, 0x22, 12);
    dst[0] = 'P';
    dst[1] = 'R';
    dst[2] = 'G';
    dst[3] = '\0';
    return 12;
}

/* The bytes create has to produce for this stub and this image. */
static size_t expected_wrap(uint8_t *out) {
    memcpy(out, stub, STUB_BYTES);
    memcpy(out + STUB_BYTES, zehn, ZEHN_BYTES);
    return (size_t)STUB_BYTES + ZEHN_BYTES;
}

/* ---- files -------------------------------------------------------------- */

static char zehn_path[64];
static char stub_path[64];
static char wrap_path[64];
static char out_path[64];
static char second_path[64];
static char short_path[64];
static char stub_bad_path[64];
static char elf_path[64];
static char legacy_path[64];

static void write_file(const char *path, const void *data, size_t len) {
    FILE *f = fopen(path, "wb");

    if (f == NULL) {
        printf("FAIL  cannot create %s\n", path);
        exit(1);
    }
    if (len != 0 && fwrite(data, 1, len, f) != len) {
        printf("FAIL  short write on %s\n", path);
        exit(1);
    }
    fclose(f);
}

static void make_temp(char *out, size_t cap, const char *tag) {
    int fd;

    snprintf(out, cap, "/tmp/ti-ndless-cmd-%s-XXXXXX", tag);
    fd = mkstemp(out);
    if (fd < 0) {
        printf("FAIL  mkstemp %s\n", out);
        exit(1);
    }
    close(fd);
    unlink(out);
}

/* The bytes of a file, or an empty buffer when it is not there. */
static void slurp(const char *path, tiu_buf *out) {
    tiu_buf_init(out);
    if (access(path, F_OK) != 0) return;
    if (tiu_buf_read_file(path, out) != TIU_OK) {
        printf("FAIL  cannot read %s\n", path);
        exit(1);
    }
}

static int file_is(const char *path, const void *want, size_t len) {
    tiu_buf got;
    int same;

    slurp(path, &got);
    same = got.len == len && (len == 0 || memcmp(got.data, want, len) == 0);
    tiu_buf_free(&got);
    return same;
}

/* A destination that must survive every refusal below. */
static const char SENTINEL[] = "untouched";

static void seed_file(const char *path) {
    write_file(path, SENTINEL, sizeof SENTINEL - 1);
}

static int untouched(const char *path) {
    return file_is(path, SENTINEL, sizeof SENTINEL - 1);
}

/* ---- running a verb ----------------------------------------------------- */

/* Before a run: the option globals a previous case may have left behind, and
   the diagnosis of a previous one. Progress lines go to stderr and this log
   should stay readable, so the verbs run quiet. */
static void globals_clear(void) {
    tiu_g.json = false;
    tiu_g.dry_run = false;
    tiu_g.verbose = -1;
    tiu_error_clear();
}

/* After a run only the options are cleared, so the failure stays readable. */
static void globals_restore(void) {
    tiu_g.json = false;
    tiu_g.dry_run = false;
}

/* Run one verb with stdout either discarded or borrowed by a temporary file,
   and stderr sent to /dev/null: a case that is expected to be refused must not
   clutter this test's own output. */
static int run_full(cmd_fn fn, int argc, char **argv, tiu_buf *out) {
    FILE *tmp = NULL;
    uint8_t chunk[512];
    size_t got;
    int devnull, sink, saved_out, saved_err, rc;

    if (out != NULL) tiu_buf_init(out);
    globals_clear();
    fflush(stdout);
    fflush(stderr);
    saved_out = dup(STDOUT_FILENO);
    saved_err = dup(STDERR_FILENO);
    devnull = open("/dev/null", O_WRONLY);
    if (out != NULL) {
        tmp = tmpfile();
        sink = tmp != NULL ? fileno(tmp) : -1;
    } else {
        sink = devnull;
    }
    if (saved_out < 0 || saved_err < 0 || devnull < 0 || sink < 0) {
        printf("FAIL  cannot redirect a verb's streams\n");
        exit(1);
    }
    dup2(sink, STDOUT_FILENO);
    dup2(devnull, STDERR_FILENO);
    close(devnull);
    rc = fn(argc, argv);
    fflush(stdout);
    dup2(saved_out, STDOUT_FILENO);
    dup2(saved_err, STDERR_FILENO);
    close(saved_out);
    close(saved_err);
    globals_restore();
    if (tmp != NULL) {
        if (fseek(tmp, 0, SEEK_SET) != 0) {
            printf("FAIL  cannot rewind the captured stdout\n");
            exit(1);
        }
        while ((got = fread(chunk, 1, sizeof chunk, tmp)) > 0) {
            if (tiu_buf_append(out, chunk, got) != TIU_OK) {
                printf("FAIL  out of memory\n");
                exit(1);
            }
        }
        fclose(tmp);
    }
    return rc;
}

static int run_verb(cmd_fn fn, int argc, char **argv) {
    return run_full(fn, argc, argv, NULL);
}

static int run_capture(cmd_fn fn, int argc, char **argv, tiu_buf *out) {
    return run_full(fn, argc, argv, out);
}

/* Captured bytes as text: every document here fits one buffer, and the NUL
   goes past b->len so the bytes themselves are unchanged. */
static char text_buf[8192];

static const char *as_text(const tiu_buf *b) {
    size_t n = b->len < sizeof text_buf - 1 ? b->len : sizeof text_buf - 1;

    if (n != 0) memcpy(text_buf, b->data, n);
    text_buf[n] = '\0';
    return text_buf;
}

static int has(const tiu_buf *b, const char *needle) {
    return strstr(as_text(b), needle) != NULL;
}

static int holds_byte(const tiu_buf *b, uint8_t byte) {
    size_t i;

    for (i = 0; i < b->len; i++) {
        if (b->data[i] == byte) return 1;
    }
    return 0;
}

static int same_span(const tiu_buf *b, const void *want, size_t len) {
    return b->len == len && (len == 0 || memcmp(b->data, want, len) == 0);
}

/* stdin for "-" and for the overwrite refusals, which must never become a
   prompt no matter how this test was started: a tty here would read an answer
   from whoever ran it. */
static int saved_stdin = -1;

static void stdin_from(const char *path) {
    int fd = open(path, O_RDONLY);

    if (fd < 0) {
        printf("FAIL  cannot open %s\n", path);
        exit(1);
    }
    saved_stdin = dup(STDIN_FILENO);
    if (saved_stdin < 0 || dup2(fd, STDIN_FILENO) < 0) {
        printf("FAIL  cannot redirect stdin\n");
        exit(1);
    }
    close(fd);
    clearerr(stdin);
}

static void stdin_restore(void) {
    if (saved_stdin >= 0) {
        dup2(saved_stdin, STDIN_FILENO);
        close(saved_stdin);
        saved_stdin = -1;
    }
}

/* ---- JSON --------------------------------------------------------------- */

/* Strict enough to prove that what reached stdout is one complete document: it
   walks the whole value, follows strings through their escapes, and refuses
   anything trailing. A lenient reader would pass a truncated document. */
typedef struct {
    const char *s;
    size_t i;
} jscan;

static void jskip(jscan *c) {
    while (c->s[c->i] == ' ' || c->s[c->i] == '\t' || c->s[c->i] == '\r' ||
           c->s[c->i] == '\n') {
        c->i++;
    }
}

static int jdigit(char ch) {
    return ch >= '0' && ch <= '9';
}

static int jhex(char ch) {
    return jdigit(ch) || (ch >= 'a' && ch <= 'f') || (ch >= 'A' && ch <= 'F');
}

static int jliteral(jscan *c, const char *word) {
    size_t n = strlen(word);

    if (strncmp(c->s + c->i, word, n) != 0) return 0;
    c->i += n;
    return 1;
}

static int jstring(jscan *c) {
    if (c->s[c->i] != '"') return 0;
    c->i++;
    while (c->s[c->i] != '\0') {
        unsigned char ch = (unsigned char)c->s[c->i++];

        if (ch == '"') return 1;
        if (ch < 0x20) return 0;
        if (ch != '\\') continue;
        switch (c->s[c->i]) {
        case '"': case '\\': case '/': case 'b': case 'f': case 'n': case 'r': case 't':
            c->i++;
            break;
        case 'u': {
            int k;

            c->i++;
            for (k = 0; k < 4; k++) {
                if (!jhex(c->s[c->i])) return 0;
                c->i++;
            }
            break;
        }
        default:
            return 0;
        }
    }
    return 0;
}

static int jnumber(jscan *c) {
    if (c->s[c->i] == '-') c->i++;
    if (!jdigit(c->s[c->i])) return 0;
    while (jdigit(c->s[c->i])) c->i++;
    if (c->s[c->i] == '.') {
        c->i++;
        if (!jdigit(c->s[c->i])) return 0;
        while (jdigit(c->s[c->i])) c->i++;
    }
    if (c->s[c->i] == 'e' || c->s[c->i] == 'E') {
        c->i++;
        if (c->s[c->i] == '+' || c->s[c->i] == '-') c->i++;
        if (!jdigit(c->s[c->i])) return 0;
        while (jdigit(c->s[c->i])) c->i++;
    }
    return 1;
}

static int jvalue(jscan *c, int depth) {
    if (depth > 8) return 0;
    jskip(c);
    switch (c->s[c->i]) {
    case '{':
        c->i++;
        jskip(c);
        if (c->s[c->i] == '}') {
            c->i++;
            return 1;
        }
        for (;;) {
            jskip(c);
            if (!jstring(c)) return 0;
            jskip(c);
            if (c->s[c->i] != ':') return 0;
            c->i++;
            if (!jvalue(c, depth + 1)) return 0;
            jskip(c);
            if (c->s[c->i] == ',') {
                c->i++;
                continue;
            }
            if (c->s[c->i] == '}') {
                c->i++;
                return 1;
            }
            return 0;
        }
    case '[':
        c->i++;
        jskip(c);
        if (c->s[c->i] == ']') {
            c->i++;
            return 1;
        }
        for (;;) {
            if (!jvalue(c, depth + 1)) return 0;
            jskip(c);
            if (c->s[c->i] == ',') {
                c->i++;
                continue;
            }
            if (c->s[c->i] == ']') {
                c->i++;
                return 1;
            }
            return 0;
        }
    case '"':
        return jstring(c);
    case 't':
        return jliteral(c, "true");
    case 'f':
        return jliteral(c, "false");
    case 'n':
        return jliteral(c, "null");
    default:
        return jnumber(c);
    }
}

static int json_ok(const char *text) {
    jscan c;

    c.s = text;
    c.i = 0;
    if (!jvalue(&c, 0)) return 0;
    jskip(&c);
    /* One document and one newline, which is all --json may write. */
    if (c.s[c.i] == '\n') c.i++;
    return c.s[c.i] == '\0';
}

/* ---- info --------------------------------------------------------------- */

static void test_info(void) {
    tiu_buf out;
    char *argv[3];
    int rc;

    argv[0] = zehn_path;
    argv[1] = (char *)"--json";
    rc = run_capture(tiu_cmd_ndless_info, 2, argv, &out);
    ok_rc(rc == TIU_OK, "info --json on a bare Zehn succeeds", rc, TIU_OK);
    ok(json_ok(as_text(&out)), "info --json writes one complete JSON document");
    ok(has(&out, "\"kind\": \"bare-zehn\""), "info --json names the container kind");
    ok(has(&out, "\"compressed\": false"), "info --json reports the compression flag");
    ok(has(&out, "\"name\": \"demo\""), "info --json carries the name");
    ok(has(&out, "\"author\": \"Ada\""), "info --json carries the author");
    ok(has(&out, "\"notice\": \"no \\\\x01 warranty\""),
       "info --json escapes the control byte in the notice");
    ok(has(&out, "\"size_bytes\""), "info --json reports the total size");
    tiu_buf_free(&out);

    /* The same facts as text, with no raw control byte in sight. */
    rc = run_capture(tiu_cmd_ndless_info, 1, argv, &out);
    ok_rc(rc == TIU_OK, "info on a bare Zehn succeeds", rc, TIU_OK);
    ok(has(&out, "bare-zehn"), "info names the container kind");
    ok(has(&out, "\\x01"), "info escapes a non-printable byte as \\xHH");
    ok(!holds_byte(&out, 0x01), "info emits no raw control byte");
    ok(has(&out, "no warranty") == 0, "info does not invent text the image lacks");
    tiu_buf_free(&out);

    /* "-" is stdin. */
    stdin_from(zehn_path);
    argv[0] = (char *)"-";
    rc = run_capture(tiu_cmd_ndless_info, 2, argv, &out);
    ok_rc(rc == TIU_OK, "info - reads the program from stdin", rc, TIU_OK);
    ok(has(&out, "\"file\": \"stdin\""), "info names stdin instead of printing a dash");
    ok(json_ok(as_text(&out)), "the stdin document parses too");
    tiu_buf_free(&out);
    stdin_restore();

    /* A pre-Zehn program is valid input with nothing to describe. */
    argv[0] = legacy_path;
    rc = run_capture(tiu_cmd_ndless_info, 2, argv, &out);
    ok_rc(rc == TIU_OK, "info --json on a legacy PRG succeeds", rc, TIU_OK);
    ok(json_ok(as_text(&out)), "the legacy PRG document parses");
    ok(has(&out, "\"kind\": \"legacy-prg\""), "info names a pre-Zehn program");
    ok(has(&out, "stored_bytes") == 0, "a legacy PRG reports no header facts it lacks");
    tiu_buf_free(&out);

    /* Refusals: nothing to describe, no such option, not a native program. */
    rc = run_verb(tiu_cmd_ndless_info, 0, NULL);
    ok_rc(rc == TIU_E_USAGE, "info with no argument is a usage error", rc, TIU_E_USAGE);
    argv[0] = (char *)"--bogus";
    rc = run_verb(tiu_cmd_ndless_info, 1, argv);
    ok_rc(rc == TIU_E_USAGE, "info refuses an unknown option", rc, TIU_E_USAGE);
    argv[0] = elf_path;
    rc = run_verb(tiu_cmd_ndless_info, 1, argv);
    ok_rc(rc == TIU_E_FORMAT, "info refuses a file that is not a native program",
          rc, TIU_E_FORMAT);
}

/* ---- create and extract ------------------------------------------------- */

static void test_round_trip(void) {
    tiu_buf out;
    uint8_t want[512];
    size_t want_len = expected_wrap(want);
    char *argv[6];
    int rc;

    argv[0] = zehn_path;
    argv[1] = (char *)"--stub";
    argv[2] = stub_path;
    argv[3] = (char *)"-o";
    argv[4] = wrap_path;
    rc = run_verb(tiu_cmd_ndless_create, 5, argv);
    ok_rc(rc == TIU_OK, "create wraps a bare Zehn behind the stub", rc, TIU_OK);
    ok(file_is(wrap_path, want, want_len), "create writes the stub followed by the image");
    {
        tiu_ndless_image img;

        slurp(wrap_path, &out);
        ok(tiu_ndless_parse(out.data, out.len, &img) == TIU_OK &&
           img.kind == TIU_NDLESS_PRG_ZEHN && img.zehn_offset == STUB_BYTES,
           "the wrapped file reads back as prg-zehn at the stub boundary");
        tiu_buf_free(&out);
    }

    argv[0] = wrap_path;
    argv[1] = (char *)"-o";
    argv[2] = out_path;
    rc = run_verb(tiu_cmd_ndless_extract, 3, argv);
    ok_rc(rc == TIU_OK, "extract unwraps the program", rc, TIU_OK);
    ok(file_is(out_path, zehn, ZEHN_BYTES), "extract(create(zehn, stub)) is the Zehn itself");

    /* And the other way round: wrapping what extract wrote reproduces the
       program byte for byte. */
    argv[0] = out_path;
    argv[1] = (char *)"--stub";
    argv[2] = stub_path;
    argv[3] = (char *)"-o";
    argv[4] = second_path;
    rc = run_verb(tiu_cmd_ndless_create, 5, argv);
    ok_rc(rc == TIU_OK, "create of the extracted image succeeds", rc, TIU_OK);
    ok(file_is(second_path, want, want_len), "create(extract(wrapped), stub) is the program again");
    ok(file_is(wrap_path, want, want_len), "the first wrap was left as create wrote it");
}

static void test_extract_refusals(void) {
    tiu_buf wrapped;
    uint8_t cut[512];
    char *argv[6];
    int rc;

    seed_file(out_path);
    argv[0] = zehn_path;
    argv[1] = (char *)"-o";
    argv[2] = out_path;
    rc = run_verb(tiu_cmd_ndless_extract, 3, argv);
    ok_rc(rc == TIU_E_FORMAT, "extract refuses a bare Zehn", rc, TIU_E_FORMAT);
    ok(untouched(out_path), "a refused extract leaves the destination alone");

    argv[0] = legacy_path;
    rc = run_verb(tiu_cmd_ndless_extract, 3, argv);
    ok_rc(rc == TIU_E_FORMAT, "extract refuses a legacy PRG", rc, TIU_E_FORMAT);
    ok(untouched(out_path), "the legacy refusal leaves the destination alone");

    /* Four bytes short: the declared file_size no longer fits. */
    slurp(wrap_path, &wrapped);
    ok(wrapped.len > 8 && wrapped.len - 4 <= sizeof cut, "the wrapped fixture is intact");
    if (wrapped.len > 8 && wrapped.len - 4 <= sizeof cut) {
        memcpy(cut, wrapped.data, wrapped.len - 4);
        write_file(short_path, cut, wrapped.len - 4);
    }
    tiu_buf_free(&wrapped);
    argv[0] = short_path;
    rc = run_verb(tiu_cmd_ndless_extract, 3, argv);
    ok_rc(rc == TIU_E_FORMAT, "extract refuses a truncated program", rc, TIU_E_FORMAT);
    ok(untouched(out_path), "the truncation refusal leaves the destination alone");

    rc = run_verb(tiu_cmd_ndless_extract, 1, argv);
    ok_rc(rc == TIU_E_USAGE, "extract without -o is a usage error", rc, TIU_E_USAGE);

    argv[0] = wrap_path;
    argv[1] = (char *)"-o";
    argv[2] = (char *)"-";
    argv[3] = (char *)"--json";
    rc = run_verb(tiu_cmd_ndless_extract, 4, argv);
    ok_rc(rc == TIU_E_USAGE, "--json cannot share stdout with the image", rc, TIU_E_USAGE);
}

static void test_create_refusals(void) {
    static uint8_t big[TIU_NDLESS_ZEHN_OFFSET_MAX + 8u];
    static uint8_t pair[16];
    uint8_t tiny[8];
    char *argv[6];
    int rc;

    seed_file(out_path);

    argv[0] = elf_path;
    argv[1] = (char *)"--stub";
    argv[2] = stub_path;
    argv[3] = (char *)"-o";
    argv[4] = out_path;
    rc = run_verb(tiu_cmd_ndless_create, 5, argv);
    ok_rc(rc == TIU_E_FORMAT, "create refuses an ELF", rc, TIU_E_FORMAT);
    ok(strstr(tiu_error_str(), "ELF") != NULL, "the ELF refusal says what was handed over");
    ok(untouched(out_path), "the ELF refusal writes nothing");

    /* Stubs the loader could not resolve the image from. */
    tiny[0] = 'P'; tiny[1] = 'R'; tiny[2] = 'G'; tiny[3] = '\0';
    write_file(stub_bad_path, tiny, 4);
    argv[0] = zehn_path;
    argv[2] = stub_bad_path;
    rc = run_verb(tiu_cmd_ndless_create, 5, argv);
    ok_rc(rc == TIU_E_FORMAT, "create refuses a stub of four bytes", rc, TIU_E_FORMAT);

    tiny[4] = 0x11;
    write_file(stub_bad_path, tiny, 5);
    rc = run_verb(tiu_cmd_ndless_create, 5, argv);
    ok_rc(rc == TIU_E_FORMAT, "create refuses a stub that is not a word multiple",
          rc, TIU_E_FORMAT);

    memset(big, 0x11, sizeof big);
    big[0] = 'P'; big[1] = 'R'; big[2] = 'G'; big[3] = '\0';
    write_file(stub_bad_path, big, sizeof big);
    rc = run_verb(tiu_cmd_ndless_create, 5, argv);
    ok_rc(rc == TIU_E_FORMAT, "create refuses a stub past the loader's scan window",
          rc, TIU_E_FORMAT);
    ok(strstr(tiu_error_str(), "window") != NULL, "the window refusal says why");

    memset(pair, 0x33, sizeof pair);
    pair[0] = 'P'; pair[1] = 'R'; pair[2] = 'G'; pair[3] = '\0';
    memcpy(pair + 4, "Zehn", 4);
    tiu_wr32le(pair + 8, 1u);
    write_file(stub_bad_path, pair, sizeof pair);
    rc = run_verb(tiu_cmd_ndless_create, 5, argv);
    ok_rc(rc == TIU_E_FORMAT, "create refuses a stub that already carries a Zehn header",
          rc, TIU_E_FORMAT);
    ok(strstr(tiu_error_str(), "already") != NULL, "the pair refusal says what it found");

    memset(pair, 0x5A, 8);
    write_file(stub_bad_path, pair, 8);
    rc = run_verb(tiu_cmd_ndless_create, 5, argv);
    ok_rc(rc == TIU_E_FORMAT, "create refuses a stub with no PRG signature", rc, TIU_E_FORMAT);

    /* A wrapped program is not the bare Zehn create takes. */
    argv[0] = wrap_path;
    argv[2] = stub_path;
    rc = run_verb(tiu_cmd_ndless_create, 5, argv);
    ok_rc(rc == TIU_E_FORMAT, "create refuses an already wrapped program", rc, TIU_E_FORMAT);
    ok(untouched(out_path), "no refusal above wrote to the destination");

    argv[0] = zehn_path;
    rc = run_verb(tiu_cmd_ndless_create, 1, argv);
    ok_rc(rc == TIU_E_USAGE, "create without --stub and -o is a usage error", rc, TIU_E_USAGE);
    argv[1] = (char *)"--stub";
    argv[2] = stub_path;
    rc = run_verb(tiu_cmd_ndless_create, 3, argv);
    ok_rc(rc == TIU_E_USAGE, "create without -o is a usage error", rc, TIU_E_USAGE);
    argv[3] = (char *)"-o";
    argv[4] = out_path;
    argv[5] = (char *)"--bogus";
    rc = run_verb(tiu_cmd_ndless_create, 6, argv);
    ok_rc(rc == TIU_E_USAGE, "create refuses an unknown option", rc, TIU_E_USAGE);
    ok(untouched(out_path), "the usage refusals wrote nothing");
}

/* ---- overwriting, dry runs ---------------------------------------------- */

static void test_clobber_and_dry_run(void) {
    uint8_t want[512];
    size_t want_len = expected_wrap(want);
    char *argv[6];
    int rc;

    /* A tty on stdin would turn the refusals into prompts: be explicit. */
    stdin_from("/dev/null");

    seed_file(out_path);
    argv[0] = wrap_path;
    argv[1] = (char *)"-o";
    argv[2] = out_path;
    rc = run_verb(tiu_cmd_ndless_extract, 3, argv);
    ok_rc(rc == TIU_E_USAGE, "extract refuses to replace a file without -f", rc, TIU_E_USAGE);
    ok(strstr(tiu_error_str(), "-f") != NULL, "the refusal names the flag to pass instead");
    ok(untouched(out_path), "the existing file survives the refusal");

    argv[3] = (char *)"-f";
    rc = run_verb(tiu_cmd_ndless_extract, 4, argv);
    ok_rc(rc == TIU_OK, "extract -f replaces the file", rc, TIU_OK);
    ok(file_is(out_path, zehn, ZEHN_BYTES), "the replaced file is the Zehn image");

    seed_file(out_path);
    argv[0] = zehn_path;
    argv[1] = (char *)"--stub";
    argv[2] = stub_path;
    argv[3] = (char *)"-o";
    argv[4] = out_path;
    rc = run_verb(tiu_cmd_ndless_create, 5, argv);
    ok_rc(rc == TIU_E_USAGE, "create refuses to replace a file without -f", rc, TIU_E_USAGE);
    ok(untouched(out_path), "create leaves the existing file alone");
    argv[5] = (char *)"-f";
    rc = run_verb(tiu_cmd_ndless_create, 6, argv);
    ok_rc(rc == TIU_OK, "create -f replaces the file", rc, TIU_OK);
    ok(file_is(out_path, want, want_len), "the replaced file is the wrapped program");

    /* -n is a successful run that changes nothing, and it never prompts. */
    seed_file(out_path);
    argv[0] = wrap_path;
    argv[1] = (char *)"-o";
    argv[2] = out_path;
    argv[3] = (char *)"-n";
    rc = run_verb(tiu_cmd_ndless_extract, 4, argv);
    ok_rc(rc == TIU_OK, "extract -n exits 0", rc, TIU_OK);
    ok(untouched(out_path), "extract -n left the existing file alone");

    unlink(out_path);
    argv[0] = zehn_path;
    argv[1] = (char *)"--stub";
    argv[2] = stub_path;
    argv[3] = (char *)"-o";
    argv[4] = out_path;
    argv[5] = (char *)"-n";
    rc = run_verb(tiu_cmd_ndless_create, 6, argv);
    ok_rc(rc == TIU_OK, "create -n exits 0", rc, TIU_OK);
    ok(access(out_path, F_OK) != 0, "create -n wrote nothing at all");

    stdin_restore();
}

/* ---- stdin and stdout --------------------------------------------------- */

static void test_stdio(void) {
    uint8_t want[512];
    size_t want_len = expected_wrap(want);
    tiu_buf out;
    char *argv[8];
    char needle[64];
    int rc;

    argv[0] = wrap_path;
    argv[1] = (char *)"-o";
    argv[2] = (char *)"-";
    rc = run_capture(tiu_cmd_ndless_extract, 3, argv, &out);
    ok_rc(rc == TIU_OK, "extract -o - succeeds", rc, TIU_OK);
    ok(same_span(&out, zehn, ZEHN_BYTES), "extract -o - puts the image on stdout");
    tiu_buf_free(&out);

    argv[0] = zehn_path;
    argv[1] = (char *)"--stub";
    argv[2] = stub_path;
    argv[3] = (char *)"-o";
    argv[4] = (char *)"-";
    rc = run_capture(tiu_cmd_ndless_create, 5, argv, &out);
    ok_rc(rc == TIU_OK, "create -o - succeeds", rc, TIU_OK);
    ok(same_span(&out, want, want_len), "create -o - puts the program on stdout");
    tiu_buf_free(&out);

    /* The image may be read from stdin, which is what a pipeline looks like. */
    unlink(out_path);
    stdin_from(zehn_path);
    argv[0] = (char *)"-";
    argv[3] = (char *)"-o";
    argv[4] = out_path;
    rc = run_verb(tiu_cmd_ndless_create, 5, argv);
    ok_rc(rc == TIU_OK, "create reads the image from stdin", rc, TIU_OK);
    ok(file_is(out_path, want, want_len), "the program built from stdin is the same program");
    stdin_restore();

    /* --json describes the run, once, and the payload goes to a file. */
    unlink(out_path);
    argv[0] = wrap_path;
    argv[1] = (char *)"-o";
    argv[2] = out_path;
    argv[3] = (char *)"--json";
    rc = run_capture(tiu_cmd_ndless_extract, 4, argv, &out);
    ok_rc(rc == TIU_OK, "extract --json succeeds", rc, TIU_OK);
    ok(json_ok(as_text(&out)), "extract --json writes one complete JSON document");
    snprintf(needle, sizeof needle, "\"zehn_offset\": %u", (unsigned)STUB_BYTES);
    ok(has(&out, needle), "extract --json reports the Zehn offset");
    snprintf(needle, sizeof needle, "\"bytes\": %u", (unsigned)ZEHN_BYTES);
    ok(has(&out, needle), "extract --json reports how much it wrote");
    ok(has(&out, "\"dry_run\": false"), "extract --json reports a real run");
    ok(file_is(out_path, zehn, ZEHN_BYTES), "the described write really happened");
    tiu_buf_free(&out);

    unlink(out_path);
    argv[0] = zehn_path;
    argv[1] = (char *)"--stub";
    argv[2] = stub_path;
    argv[3] = (char *)"-o";
    argv[4] = out_path;
    argv[5] = (char *)"--json";
    rc = run_capture(tiu_cmd_ndless_create, 6, argv, &out);
    ok_rc(rc == TIU_OK, "create --json succeeds", rc, TIU_OK);
    ok(json_ok(as_text(&out)), "create --json writes one complete JSON document");
    snprintf(needle, sizeof needle, "\"stub_bytes\": %u", (unsigned)STUB_BYTES);
    ok(has(&out, needle), "create --json reports the stub size");
    snprintf(needle, sizeof needle, "\"zehn_offset\": %u", (unsigned)STUB_BYTES);
    ok(has(&out, needle), "create --json reports where the Zehn lands");
    tiu_buf_free(&out);

    /* -n with --json reports the run it did not do. */
    argv[6] = (char *)"-n";
    rc = run_capture(tiu_cmd_ndless_create, 7, argv, &out);
    ok_rc(rc == TIU_OK, "create --json -n exits 0", rc, TIU_OK);
    ok(json_ok(as_text(&out)), "the dry-run document parses");
    ok(has(&out, "\"dry_run\": true"), "the dry-run document says nothing was written");
    tiu_buf_free(&out);
}

/* ---- everything else ---------------------------------------------------- */

static void test_usage(void) {
    char *argv[4];
    int rc;

    argv[0] = (char *)"a";
    argv[1] = (char *)"b";
    rc = run_verb(tiu_cmd_ndless_extract, 2, argv);
    ok_rc(rc == TIU_E_USAGE, "extract refuses a second positional argument", rc, TIU_E_USAGE);
    rc = run_verb(tiu_cmd_ndless_info, 2, argv);
    ok_rc(rc == TIU_E_USAGE, "info refuses a second positional argument", rc, TIU_E_USAGE);

    argv[0] = zehn_path;
    argv[1] = (char *)"--output=-";
    argv[2] = (char *)"-o";
    argv[3] = out_path;
    rc = run_verb(tiu_cmd_ndless_extract, 4, argv);
    ok_rc(rc == TIU_E_USAGE, "extract refuses an output path given twice", rc, TIU_E_USAGE);
}

/* ---- main --------------------------------------------------------------- */

int main(void) {
    uint8_t elf[64];
    size_t zehn_len, stub_len, legacy_len;

    make_temp(zehn_path, sizeof zehn_path, "zehn");
    make_temp(stub_path, sizeof stub_path, "stub");
    make_temp(wrap_path, sizeof wrap_path, "wrap");
    make_temp(out_path, sizeof out_path, "out");
    make_temp(second_path, sizeof second_path, "wrap2");
    make_temp(short_path, sizeof short_path, "short");
    make_temp(stub_bad_path, sizeof stub_bad_path, "badstub");
    make_temp(elf_path, sizeof elf_path, "elf");
    make_temp(legacy_path, sizeof legacy_path, "legacy");

    zehn_len = build_zehn(zehn);
    stub_len = build_stub(stub);
    legacy_len = build_legacy(legacy);
    memset(elf, 0, sizeof elf);
    elf[0] = 0x7F;
    elf[1] = 'E';
    elf[2] = 'L';
    elf[3] = 'F';
    elf[4] = 1;      /* ELFCLASS32 */
    elf[5] = 1;      /* ELFDATA2LSB */
    elf[6] = 1;      /* EV_CURRENT  */

    write_file(zehn_path, zehn, zehn_len);
    write_file(stub_path, stub, stub_len);
    write_file(elf_path, elf, sizeof elf);
    write_file(legacy_path, legacy, legacy_len);

    test_info();
    test_round_trip();
    test_extract_refusals();
    test_create_refusals();
    test_clobber_and_dry_run();
    test_stdio();
    test_usage();

    unlink(zehn_path);
    unlink(stub_path);
    unlink(wrap_path);
    unlink(out_path);
    unlink(second_path);
    unlink(short_path);
    unlink(stub_bad_path);
    unlink(elf_path);
    unlink(legacy_path);

    printf("test_ndless_commands: %d checks, %d failures\n", checks, failures);
    return failures ? 1 : 0;
}
