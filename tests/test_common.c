/*
 * Tests for the bounds fixes in src/common/str.c, alloc.c, buf.c, zio.c and
 * path.c.
 *
 * The point of every check here is a length that a careless implementation
 * treats as "one more": a zero capacity that underflows, a hex bound that
 * leaves no room for the terminator, a strndup that copies past the NUL, and
 * buffer lengths that wrap size_t. Each one is a silent corruption or an
 * over-read in a naive version, so the assertions look at canary bytes rather
 * than only at the string that comes back.
 */
#include "common/alloc.h"
#include "common/buf.h"
#include "common/err.h"
#include "common/path.h"
#include "common/str.h"
#include "common/zio.h"
#include <dirent.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static int failures;
static int checks;

static void ok(int cond, const char *what) {
    checks++;
    if (!cond) {
        failures++;
        printf("FAIL  %s\n", what);
    }
}

/* ---- tiu_fmt_hex -------------------------------------------------------- */

static void test_fmt_hex(void) {
    char buf[8], canary[8];

    memset(canary, 0xA5, sizeof canary);

    /* cap == 0 used to underflow cap - 1 and write at SIZE_MAX. */
    memcpy(buf, canary, sizeof buf);
    tiu_fmt_hex(NULL, 0, "a", 1);
    ok(memcmp(buf, canary, sizeof buf) == 0, "fmt_hex: NULL dst and zero cap write nothing");
    tiu_fmt_hex(buf, 0, "a", 1);
    ok(memcmp(buf, canary, sizeof buf) == 0, "fmt_hex: zero cap writes nothing");

    /* One byte needs three of room: two digits and the terminator. */
    memcpy(buf, canary, sizeof buf);
    tiu_fmt_hex(buf, 3, "\xab", 1);
    ok(buf[0] == 'a' && buf[1] == 'b' && buf[2] == '\0', "fmt_hex: cap 3 yields \"ab\"");
    ok(memcmp(buf + 3, canary + 3, sizeof buf - 3) == 0, "fmt_hex: cap 3 stops at cap");

    /* Exact fit for two bytes: four digits plus the terminator. The old bound
       left the last byte pair out and returned "ab". */
    memcpy(buf, canary, sizeof buf);
    tiu_fmt_hex(buf, 5, "\xab\xcd", 2);
    ok(strcmp(buf, "abcd") == 0, "fmt_hex: an exact fit emits every digit");
    ok(memcmp(buf + 5, canary + 5, sizeof buf - 5) == 0, "fmt_hex: an exact fit stops at cap");

    /* One byte of room holds the terminator alone. */
    memcpy(buf, canary, sizeof buf);
    tiu_fmt_hex(buf, 1, "\x01", 1);
    ok(buf[0] == '\0', "fmt_hex: cap 1 truncates to an empty string");
    ok(memcmp(buf + 1, canary + 1, sizeof buf - 1) == 0, "fmt_hex: cap 1 stops at cap");

    /* A short cap still terminates a longer input. */
    memcpy(buf, canary, sizeof buf);
    tiu_fmt_hex(buf, 4, "\x12\x34\x56", 3);
    ok(strcmp(buf, "12") == 0, "fmt_hex: cap 4 keeps two digits");
    ok(memcmp(buf + 4, canary + 4, sizeof buf - 4) == 0, "fmt_hex: cap 4 stops at cap");

    /* Empty input is just the terminator. */
    memcpy(buf, canary, sizeof buf);
    tiu_fmt_hex(buf, sizeof buf, "", 0);
    ok(buf[0] == '\0', "fmt_hex: zero input bytes yield an empty string");
    ok(memcmp(buf + 1, canary + 1, sizeof buf - 1) == 0, "fmt_hex: zero input writes one byte");
}

/* ---- tiu_strndup -------------------------------------------------------- */

static void test_strndup(void) {
    char *p;

    /* n is far larger than the object: a blind memcpy of n bytes reads off the
       end of the literal and trips ASAN. */
    p = tiu_strndup("hi", 1000);
    ok(p != NULL, "strndup: \"hi\" with n 1000 allocates");
    ok(p && strcmp(p, "hi") == 0, "strndup: stops at the NUL, not at n");
    tiu_free(p);

    p = tiu_strndup("hello", 3);
    ok(p && strcmp(p, "hel") == 0, "strndup: still truncates to n");
    tiu_free(p);

    p = tiu_strndup("hello", 0);
    ok(p && p[0] == '\0', "strndup: n 0 yields an empty string");
    tiu_free(p);

    p = tiu_strndup("hi", 2);
    ok(p && strcmp(p, "hi") == 0, "strndup: n equal to the length keeps every byte");
    tiu_free(p);

    ok(tiu_strndup(NULL, 5) == NULL, "strndup: NULL is NULL");
}

/* ---- tiu_buf_append / tiu_buf_appendf ----------------------------------- */

static void test_buf_guards(void) {
    tiu_buf b;

    /* A length that cannot grow any further: the guard has to fire before
       b->len + n wraps around and a small reserve hides it. */
    tiu_buf_init(&b);
    b.len = (size_t)-1 - 3;
    tiu_error_clear();
    ok(tiu_buf_append(&b, "0123456789", 10) == TIU_E_IO, "append: rejects a wrapped length");
    ok(tiu_err.msg[0] != '\0', "append: explains the wrapped length");
    tiu_buf_free(&b);

    tiu_buf_init(&b);
    b.len = (size_t)-1 - 5;
    tiu_error_clear();
    ok(tiu_buf_appendf(&b, "%s", "hello") == TIU_E_IO, "appendf: rejects a wrapped length");
    ok(tiu_err.msg[0] != '\0', "appendf: explains the wrapped length");
    tiu_buf_free(&b);

    /* The guards must not have cost the normal path anything. */
    tiu_buf_init(&b);
    ok(tiu_buf_append(&b, "ab", 2) == TIU_OK, "append: still appends");
    ok(tiu_buf_appendf(&b, "%d", 42) == TIU_OK, "appendf: still appends");
    ok(b.len == 4 && memcmp(b.data, "ab42", 4) == 0, "append/appendf: bytes stay in order");
    tiu_buf_free(&b);
}

/* ---- tiu_buf_read_file -------------------------------------------------- */

static void test_buf_read_file(void) {
    tiu_buf b;

    tiu_buf_init(&b);
    tiu_error_clear();
    ok(tiu_buf_read_file(NULL, &b) == TIU_E_USAGE, "read_file: NULL path is a usage error");
    ok(tiu_err.msg[0] != '\0', "read_file: NULL path explains itself");
    tiu_buf_free(&b);
}

/* ---- tiu_inflate -------------------------------------------------------- */

static void test_inflate(void) {
    tiu_buf z, out;

    /* A zero-byte body is not an empty file, it is a stream with nothing in
       it. Reporting success made every caller treat a truncated member as a
       valid empty one. */
    tiu_buf_init(&out);
    tiu_error_clear();
    ok(tiu_inflate("", 0, 0, &out) == TIU_E_FORMAT, "inflate: an empty stream is a format error");
    ok(tiu_err.msg[0] != '\0', "inflate: an empty stream explains itself");
    ok(out.len == 0, "inflate: an empty stream stores nothing");
    tiu_buf_free(&out);

    /* A declared size is a limit, not a hint. The bytes must be refused before
       they reach the buffer, so out->len never passes the limit. */
    tiu_buf_init(&z);
    ok(tiu_deflate("0123456789", 10, 6, &z) == TIU_OK, "deflate: compresses a known string");
    tiu_buf_init(&out);
    tiu_error_clear();
    ok(tiu_inflate(z.data, z.len, 4, &out) == TIU_E_FORMAT,
       "inflate: a short out_limit is an error");
    ok(out.len <= 4, "inflate: never stores past out_limit");
    ok(tiu_err.msg[0] != '\0', "inflate: an oversized stream explains itself");
    tiu_buf_free(&out);

    /* The boundary itself must still pass. */
    tiu_buf_init(&out);
    ok(tiu_inflate(z.data, z.len, 10, &out) == TIU_OK, "inflate: an exact out_limit passes");
    ok(out.len == 10 && memcmp(out.data, "0123456789", 10) == 0,
       "inflate: an exact fit is byte exact");
    tiu_buf_free(&out);

    tiu_buf_init(&out);
    ok(tiu_inflate(z.data, z.len, 0, &out) == TIU_OK, "inflate: no out_limit still decodes");
    ok(out.len == 10, "inflate: an unlimited decode keeps every byte");
    tiu_buf_free(&out);
    tiu_buf_free(&z);
}

/* ---- tiu_path_join / tiu_path_dirname ----------------------------------- */

static void test_path_bounds(void) {
    char dst[8];

    /* A truncated path used to be reported as success, so the caller wrote the
       wrong file under a shorter name instead of stopping. */
    memset(dst, 0xA5, sizeof dst);
    tiu_error_clear();
    ok(tiu_path_join(dst, 4, "abcdef", "ghij") == TIU_E_IO, "join: a short cap is an I/O error");
    ok(tiu_err.msg[0] != '\0', "join: a short cap explains itself");
    tiu_error_clear();
    ok(tiu_path_dirname(dst, 4, "/abcdef/ghi") == TIU_E_IO, "dirname: a short cap is an I/O error");
    ok(tiu_err.msg[0] != '\0', "dirname: a short cap explains itself");
    ok(dst[3] == '\0', "dirname: a short cap still terminates the buffer");

    /* The normal paths keep working. */
    ok(tiu_path_join(dst, sizeof dst, "a/", "b") == TIU_OK, "join: still joins");
    ok(strcmp(dst, "a/b") == 0, "join: keeps one slash");
    ok(tiu_path_join(dst, sizeof dst, "a", "b") == TIU_OK, "join: still joins without a slash");
    ok(strcmp(dst, "a/b") == 0, "join: inserts the slash");
    ok(tiu_path_dirname(dst, sizeof dst, "/abcdef/ghi") == TIU_OK, "dirname: an exact fit works");
    ok(strcmp(dst, "/abcdef") == 0, "dirname: drops the last component");
    ok(tiu_path_dirname(dst, sizeof dst, "plain") == TIU_OK, "dirname: a bare name has no slash");
    ok(strcmp(dst, ".") == 0, "dirname: a bare name yields dot");
}

/* ---- tiu_write_atomic --------------------------------------------------- */

static int has_temp_sibling(const char *dir, const char *name) {
    char prefix[128];
    struct dirent *e;
    DIR *d;
    int found = 0;

    snprintf(prefix, sizeof prefix, "%s.ti-tmp-", name);
    d = opendir(dir);
    if (!d) return 1;
    while ((e = readdir(d)) != NULL) {
        if (strncmp(e->d_name, prefix, strlen(prefix)) == 0) {
            found = 1;
            break;
        }
    }
    closedir(d);
    return found;
}

static void test_write_atomic(void) {
    char dir[] = "/tmp/tiu-common-XXXXXX";
    char path[128];
    struct stat st;
    tiu_buf back;
    char *made;
    int n;

    made = mkdtemp(dir);
    ok(made != NULL, "write_atomic: a temp directory is available");
    if (!made) return;
    n = snprintf(path, sizeof path, "%s/note.txt", dir);
    ok(n > 0 && (size_t)n < sizeof path, "write_atomic: the path fits");

    tiu_error_clear();
    ok(tiu_write_atomic(path, "hello\n", 6) == TIU_OK, "write_atomic: writes a new file");
    tiu_buf_init(&back);
    ok(tiu_buf_read_file(path, &back) == TIU_OK, "write_atomic: the file reads back");
    ok(back.len == 6 && memcmp(back.data, "hello\n", 6) == 0, "write_atomic: the bytes are exact");
    tiu_buf_free(&back);
    ok(!has_temp_sibling(dir, "note.txt"), "write_atomic: no temp file survives a success");

    /* An overwrite goes through the same temp file, and must keep the mode the
       destination already had: mkstemp hands back 0600, not 0644. */
    ok(chmod(path, 0644) == 0, "write_atomic: the destination mode can be set");
    ok(tiu_write_atomic(path, "bye", 3) == TIU_OK, "write_atomic: overwrites an existing file");
    tiu_buf_init(&back);
    ok(tiu_buf_read_file(path, &back) == TIU_OK, "write_atomic: the overwrite reads back");
    ok(back.len == 3 && memcmp(back.data, "bye", 3) == 0, "write_atomic: the overwrite is exact");
    tiu_buf_free(&back);
    ok(stat(path, &st) == 0 && (st.st_mode & 0777) == 0644,
       "write_atomic: the overwrite keeps the destination mode");
    ok(!has_temp_sibling(dir, "note.txt"), "write_atomic: no temp file survives an overwrite");

    unlink(path);
    rmdir(dir);
}

int main(void) {
    test_fmt_hex();
    test_strndup();
    test_buf_guards();
    test_buf_read_file();
    test_inflate();
    test_path_bounds();
    test_write_atomic();

    if (failures) {
        printf("test_common: %d of %d checks failed\n", failures, checks);
        return 1;
    }
    printf("test_common: all %d checks passed\n", checks);
    return 0;
}
