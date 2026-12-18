/* Tests for CSV -> Lists & Spreadsheet (tabulator) Problem1.xml and `ti tns new`. */
#include "cli/commands.h"
#include "common/buf.h"
#include "common/err.h"
#include "tns/decode.h"
#include "tns/sheet.h"
#include "tns/zip.h"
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
    snprintf(workdir, sizeof workdir, "/tmp/ti-tns-sheet-XXXXXX");
    if (mkdtemp(workdir) == NULL) exit(1);
}

static void work(char *dst, size_t cap, const char *name) {
    snprintf(dst, cap, "%s/%s", workdir, name);
}

static char *entry_text(const char *tns_path, const char *entry_name) {
    tiu_buf raw, stored, plain;
    tiu_zip z;
    const tiu_zip_entry *e;
    char *s = NULL;

    tiu_buf_init(&raw);
    tiu_buf_init(&stored);
    tiu_buf_init(&plain);
    memset(&z, 0, sizeof z);
    if (tiu_buf_read_file(tns_path, &raw) != TIU_OK) goto done;
    if (tiu_zip_open(raw.data, raw.len, &z) != TIU_OK) goto done;
    e = tiu_zip_find(&z, entry_name);
    if (e && tiu_zip_raw(&z, e, &stored) == TIU_OK &&
        tiu_tns_decode_entry(e, &stored, TIU_TNS_MAX_PLAIN, &plain) == TIU_OK) {
        s = malloc(plain.len + 1);
        if (s) {
            if (plain.len) memcpy(s, plain.data, plain.len);
            s[plain.len] = '\0';
        }
    }
    tiu_zip_close(&z);
done:
    tiu_buf_free(&raw);
    tiu_buf_free(&stored);
    tiu_buf_free(&plain);
    return s;
}

static void test_csv_roundtrip(void) {
    static const char csv[] =
        "item,val,note\r\n"
        "\"a, \"\"b\"\" & <c>\",42,=b2*2\r\n"
        ",99,\r\n";
    char in[160], out[160];
    FILE *f;
    char *prob;

    work(in, sizeof in, "data.csv");
    work(out, sizeof out, "sheet.tns");
    f = fopen(in, "wb");
    if (!f) exit(1);
    fwrite(csv, 1, strlen(csv), f);
    fclose(f);

    {
        char *a[] = { in, (char *)"-o", out, (char *)"-f" };
        CHECK(tiu_cmd_tns_new(4, a) == TIU_OK);
    }
    prob = entry_text(out, "Problem1.xml");
    CHECK(prob != NULL);
    if (prob) {
        CHECK(strstr(prob, "type=\"tabulator\"") != NULL);
        CHECK(strstr(prob, "pbname=\"Spreadsheet\"") != NULL);
        CHECK(strstr(prob, "<tb:cell><tb:rowId>1</tb:rowId><tb:formula>item</tb:formula><tb:data>item</tb:data></tb:cell>") != NULL);
        CHECK(strstr(prob, "<tb:cell><tb:rowId>2</tb:rowId><tb:formula>a, &quot;b&quot; &amp; &lt;c&gt;</tb:formula><tb:data>a, &quot;b&quot; &amp; &lt;c&gt;</tb:data></tb:cell>") != NULL);
        CHECK(strstr(prob, "<tb:cell><tb:rowId>2</tb:rowId><tb:formula>=b2*2</tb:formula><tb:data></tb:data></tb:cell>") != NULL);
        CHECK(strstr(prob, "<tb:cell><tb:rowId>3</tb:rowId><tb:formula>99</tb:formula><tb:data>99</tb:data></tb:cell>") != NULL);
        free(prob);
    }
}

static void test_csv_limits_and_errors(void) {
    tiu_buf out;

    /* Empty CSV produces a valid empty 26-column sheet. */
    tiu_buf_init(&out);
    CHECK(tiu_tns_build_sheet_prob((const uint8_t *)"", 0, &out) == TIU_OK);
    CHECK(out.len > 0);
    tiu_buf_free(&out);

    /* Unterminated quote and NUL byte fail cleanly. */
    tiu_buf_init(&out);
    CHECK(tiu_tns_build_sheet_prob((const uint8_t *)"\"abc", 4, &out) == TIU_E_FORMAT);
    tiu_buf_free(&out);

    tiu_buf_init(&out);
    CHECK(tiu_tns_build_sheet_prob((const uint8_t *)"a\0b", 3, &out) == TIU_E_FORMAT);
    tiu_buf_free(&out);

    /* 27 columns exceed A..Z. */
    tiu_buf_init(&out);
    {
        const char *wide = "1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,26,27";
        CHECK(tiu_tns_build_sheet_prob((const uint8_t *)wide, strlen(wide), &out) == TIU_E_FORMAT);
    }
    tiu_buf_free(&out);
}

int main(void) {
    setup();
    test_csv_roundtrip();
    test_csv_limits_and_errors();

    if (failures) {
        printf("test_tns_sheet: %d failures in %d checks\n", failures, checks);
        return 1;
    }
    printf("test_tns_sheet: all %d checks passed\n", checks);
    return 0;
}
