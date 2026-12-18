/* Tests for TI-Basic (.tib) -> TI.ProgramEditor Problem1.xml and `ti tns new`. */
#include "cli.h"
#include "cli/commands.h"
#include "common/buf.h"
#include "common/err.h"
#include "tns/basic.h"
#include "tns/decode.h"
#include "tns/zip.h"
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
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

#define CHECK(cond) check((cond) ? 1 : 0, #cond, __LINE__)

static char workdir[80];

static void setup(void) {
    snprintf(workdir, sizeof workdir, "/tmp/ti-tns-basic-XXXXXX");
    if (mkdtemp(workdir) == NULL) {
        printf("test_tns_basic: cannot make workdir\n");
        exit(1);
    }
}

static void work(char *dst, size_t cap, const char *name) {
    snprintf(dst, cap, "%s/%s", workdir, name);
}

static void put_file(const char *name, const void *data, size_t len) {
    char path[160];
    FILE *f;

    work(path, sizeof path, name);
    f = fopen(path, "wb");
    if (!f) exit(1);
    if (len) fwrite(data, 1, len, f);
    fclose(f);
}

static char *entry_text(const char *tns_path, const char *entry_name) {
    ti_buf raw, stored, plain;
    ti_zip z;
    const ti_zip_entry *e;
    char *s = NULL;

    ti_buf_init(&raw);
    ti_buf_init(&stored);
    ti_buf_init(&plain);
    memset(&z, 0, sizeof z);
    if (ti_buf_read_file(tns_path, &raw) != TI_OK) goto done;
    if (ti_zip_open(raw.data, raw.len, &z) != TI_OK) goto done;
    e = ti_zip_find(&z, entry_name);
    if (e && ti_zip_raw(&z, e, &stored) == TI_OK &&
        ti_tns_decode_entry(e, &stored, TI_TNS_MAX_PLAIN, &plain) == TI_OK) {
        s = malloc(plain.len + 1);
        if (s) {
            if (plain.len) memcpy(s, plain.data, plain.len);
            s[plain.len] = '\0';
        }
    }
    ti_zip_close(&z);
done:
    ti_buf_free(&raw);
    ti_buf_free(&stored);
    ti_buf_free(&plain);
    return s;
}

static void test_basic_prgm_define(void) {
    static const char src[] =
        "Define LibPub doce(a, b)=\r\n"
        "Prgm\r\n"
        ":Disp \"hi & <ok>\"\r\n"
        "Disp a+b\r\n"
        ":EndPrgm\r\n";
    char in[160], out[160];
    char *prob;

    work(in, sizeof in, "doce.tib");
    work(out, sizeof out, "doce.tns");
    put_file("doce.tib", src, strlen(src));

    {
        char *a[] = { in, (char *)"-o", out, (char *)"-f" };
        CHECK(ti_cmd_tns_new(4, a) == TI_OK);
    }
    prob = entry_text(out, "Problem1.xml");
    CHECK(prob != NULL);
    if (prob) {
        CHECK(strstr(prob, "type=\"TI.ProgramEditor\"") != NULL);
        CHECK(strstr(prob, "<e t=\"7\" f=\"65536\" c=\"0\"><n>doce</n><p>a, b</p>") != NULL);
        CHECK(strstr(prob, "<pe:visibility>LibPub </pe:visibility>") != NULL);
        CHECK(strstr(prob, "<pe:name>doce</pe:name><pe:type>Prgm</pe:type>") != NULL);
        CHECK(strstr(prob, "Prgm&#13;:Disp &quot;hi &amp; &lt;ok&gt;&quot;&#13;:Disp a+b&#13;:EndPrgm") != NULL);
        CHECK(strstr(prob, "&lt;node name=&quot;0prgm&quot; readonly=&quot;1&quot;&gt;") != NULL);
        CHECK(strstr(prob, "&lt;cursor index=&quot;1&quot;/&gt;") != NULL);
        free(prob);
    }
}

static void test_basic_func_and_fallback_name(void) {
    static const char src[] =
        "Func\n"
        "Return x*x\n"
        "EndFunc\n";
    char in[160], out[160];
    char *prob;

    work(in, sizeof in, "9square-fn.txt");
    work(out, sizeof out, "fn.tns");
    put_file("9square-fn.txt", src, strlen(src));

    {
        char *a[] = { in, (char *)"--type", (char *)"basic", (char *)"-o", out, (char *)"-f" };
        CHECK(ti_cmd_tns_new(6, a) == TI_OK);
    }
    prob = entry_text(out, "Problem1.xml");
    CHECK(prob != NULL);
    if (prob) {
        CHECK(strstr(prob, "<e t=\"6\" f=\"0\" c=\"0\"><n>_square_fn</n><p></p>") != NULL);
        CHECK(strstr(prob, "<pe:type>Func</pe:type>") != NULL);
        CHECK(strstr(prob, "Func&#13;:Return x*x&#13;:EndFunc") != NULL);
        CHECK(strstr(prob, "&lt;node name=&quot;0func&quot; readonly=&quot;1&quot;&gt;") != NULL);
        free(prob);
    }
}

static void test_basic_edge_cases(void) {
    ti_buf out;

    /* Empty input produces a valid empty Prgm skeleton. */
    ti_buf_init(&out);
    CHECK(ti_tns_build_basic_prob("-", (const uint8_t *)"", 0, &out) == TI_OK);
    CHECK(out.len > 0);
    if (out.len > 0) {
        char *s = malloc(out.len + 1);
        if (s) {
            memcpy(s, out.data, out.len);
            s[out.len] = '\0';
            CHECK(strstr(s, "<n>program</n>") != NULL);
            CHECK(strstr(s, "Prgm&#13;:&#13;:EndPrgm") != NULL);
            free(s);
        }
    }
    ti_buf_free(&out);

    /* NUL byte is rejected cleanly. */
    ti_buf_init(&out);
    CHECK(ti_tns_build_basic_prob("a.tib", (const uint8_t *)"a\0b", 3, &out) == TI_E_FORMAT);
    ti_buf_free(&out);
}

int main(void) {
    setup();
    test_basic_prgm_define();
    test_basic_func_and_fallback_name();
    test_basic_edge_cases();

    if (failures) {
        printf("test_tns_basic: %d failures in %d checks\n", failures, checks);
        return 1;
    }
    printf("test_tns_basic: all %d checks passed\n", checks);
    return 0;
}
