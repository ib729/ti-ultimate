/* CSV -> Problem1.xml (Lists & Spreadsheet, type="tabulator").
 *
 * The tabulator widget stores 26 columns (A..Z) of sparse <tb:cell> entries
 * keyed by 1-based <tb:rowId>, followed by the default color table and
 * <ft:functiontable> block emitted by TI-Nspire (tns-tool-wasm/web/app.js).
 */
#include "tns/sheet.h"
#include "common/alloc.h"
#include "common/err.h"
#include <stdbool.h>
#include <stdio.h>
#include <string.h>

#define TI_SHEET_MAX_COLS 26u
#define TI_SHEET_MAX_ROWS 9999u

typedef struct {
    uint32_t row; /* 1-based */
    uint32_t col; /* 0-based (0..25) */
    size_t   off; /* offset in text pool */
    size_t   len; /* byte length in text pool */
} sheet_cell;

static int append_lit(ti_buf *b, const char *s) {
    return ti_buf_append(b, s, strlen(s));
}

static int append_xml_escaped(ti_buf *b, const char *s, size_t n) {
    size_t i, run = 0;

    for (i = 0; i < n; i++) {
        const char *rep;
        switch (s[i]) {
        case '&':  rep = "&amp;";  break;
        case '<':  rep = "&lt;";   break;
        case '>':  rep = "&gt;";   break;
        case '"':  rep = "&quot;"; break;
        default:   continue;
        }
        if (i > run) {
            int rc = ti_buf_append(b, s + run, i - run);
            if (rc != TI_OK) return rc;
        }
        if (append_lit(b, rep) != TI_OK) return TI_E_IO;
        run = i + 1;
    }
    if (n > run) return ti_buf_append(b, s + run, n - run);
    return TI_OK;
}

static int push_cell(sheet_cell **cells, size_t *count, size_t *cap,
                     uint32_t row, uint32_t col, size_t off, size_t len) {
    if (len == 0) return TI_OK;
    if (*count == *cap) {
        size_t next = *cap ? (*cap * 2) : 32;
        sheet_cell *grown = ti_realloc(*cells, next * sizeof *grown);
        if (grown == NULL) return TI_E_IO;
        *cells = grown;
        *cap = next;
    }
    (*cells)[*count].row = row;
    (*cells)[*count].col = col;
    (*cells)[*count].off = off;
    (*cells)[*count].len = len;
    (*count)++;
    return TI_OK;
}

/* Parse RFC-4180 CSV into sparse cells backed by `pool`. Rejects NUL bytes,
   unterminated quotes, >26 columns, and >9999 rows. */
static int parse_csv(const uint8_t *src, size_t len, ti_buf *pool,
                     sheet_cell **cells_out, size_t *ncells_out) {
    sheet_cell *cells = NULL;
    size_t count = 0, cap = 0, i = 0;
    uint32_t row = 1, col = 0;
    int rc = TI_OK;

    for (i = 0; i < len; i++) {
        if (src[i] == '\0') {
            ti_error_set(TI_E_FORMAT, "csv contains a NUL byte");
            return TI_E_FORMAT;
        }
    }

    i = 0;
    while (i < len) {
        size_t start_off = pool->len;
        bool quoted = false;

        if (row > TI_SHEET_MAX_ROWS) {
            ti_error_set(TI_E_FORMAT, "csv exceeds %u rows", TI_SHEET_MAX_ROWS);
            rc = TI_E_FORMAT;
            goto fail;
        }
        if (col >= TI_SHEET_MAX_COLS) {
            ti_error_set(TI_E_FORMAT, "csv exceeds %u columns (A..Z)", TI_SHEET_MAX_COLS);
            rc = TI_E_FORMAT;
            goto fail;
        }

        if (src[i] == '"') {
            quoted = true;
            i++;
            while (i < len) {
                if (src[i] == '"') {
                    if (i + 1 < len && src[i + 1] == '"') {
                        rc = ti_buf_append(pool, "\"", 1);
                        if (rc != TI_OK) goto fail;
                        i += 2;
                    } else {
                        i++;
                        quoted = false;
                        break;
                    }
                } else {
                    rc = ti_buf_append(pool, &src[i], 1);
                    if (rc != TI_OK) goto fail;
                    i++;
                }
            }
            if (quoted) {
                ti_error_set(TI_E_FORMAT, "csv: unterminated quoted field on row %u", row);
                rc = TI_E_FORMAT;
                goto fail;
            }
            while (i < len && src[i] != ',' && src[i] != '\n' && src[i] != '\r') {
                if (src[i] != ' ' && src[i] != '\t') {
                    ti_error_set(TI_E_FORMAT, "csv: unexpected character after closing quote on row %u", row);
                    rc = TI_E_FORMAT;
                    goto fail;
                }
                i++;
            }
        } else {
            size_t run = i;
            while (i < len && src[i] != ',' && src[i] != '\n' && src[i] != '\r') i++;
            if (i > run) {
                rc = ti_buf_append(pool, src + run, i - run);
                if (rc != TI_OK) goto fail;
            }
        }

        rc = push_cell(&cells, &count, &cap, row, col, start_off, pool->len - start_off);
        if (rc != TI_OK) goto fail;

        if (i < len && src[i] == ',') {
            col++;
            i++;
            /* Trailing comma on a line or at EOF leaves an empty trailing cell;
               the next loop handles row end or EOF cleanly. */
        } else if (i < len && (src[i] == '\r' || src[i] == '\n')) {
            i += (src[i] == '\r' && i + 1 < len && src[i + 1] == '\n') ? 2u : 1u;
            row++;
            col = 0;
        }
    }

    *cells_out = cells;
    *ncells_out = count;
    return TI_OK;

fail:
    ti_free(cells);
    return rc;
}

int ti_tns_build_sheet_prob(const uint8_t *src, size_t len, ti_buf *prob_out) {
    static const char head[] =
        "<?xml version=\"1.0\" encoding=\"UTF-8\" ?><prob xmlns=\"urn:TI.Problem\" "
        "ver=\"1.0\" pbname=\"Spreadsheet\"><sym></sym><card clay=\"0\" h1=\"10000\" "
        "h2=\"10000\" w1=\"10000\" w2=\"10000\"><isDummyCard>0</isDummyCard>"
        "<flag>0</flag><wdgt xmlns:tb=\"urn:tabulator\" "
        "xmlns:ft=\"urn:TI.FunctionTable\" type=\"tabulator\" ver=\"1.0\">"
        "<tb:mFlags>1024</tb:mFlags><tb:value>2</tb:value><tb:cry>0</tb:cry>"
        "<tb:legal>none</tb:legal><tb:schk>false</tb:schk>"
        "<tb:guid>00000000000000000000000000000000</tb:guid>"
        "<tb:showingLnS>1</tb:showingLnS><tb:table><tb:rowHeights></tb:rowHeights>"
        "<tb:columns>";
    static const char tail[] =
        "</tb:columns></tb:table><tb:color version=\"2.0\"><tb:columns>"
        "0000000000000000000000000000000000000000000000000000"
        "</tb:columns></tb:color><ft:functiontable>"
        "<ft:defaultColumnWidth>70</ft:defaultColumnWidth>"
        "<ft:defaultIndependantStartValue>0.0</ft:defaultIndependantStartValue>"
        "<ft:defaultIndependantStepValue>1.0</ft:defaultIndependantStepValue>"
        "<ft:defaultIndependantAutoModeValue>1</ft:defaultIndependantAutoModeValue>"
        "<ft:defaultDependantAutoModeValue>1</ft:defaultDependantAutoModeValue>"
        "<ft:table><ft:columns>"
        "<ft:column type=\"function table independant column\">"
        "<ft:columnWidthNative>70</ft:columnWidthNative><ft:columnWidth>70</ft:columnWidth>"
        "<ft:columnFlags>0</ft:columnFlags><ft:nvColumnWidth>0</ft:nvColumnWidth>"
        "<ft:autoSize>1</ft:autoSize></ft:column>"
        "<ft:column type=\"function table dependant column\">"
        "<ft:columnWidthNative>234</ft:columnWidthNative><ft:columnWidth>234</ft:columnWidth>"
        "<ft:columnFlags>0</ft:columnFlags><ft:nvColumnWidth>0</ft:nvColumnWidth>"
        "</ft:column></ft:columns></ft:table></ft:functiontable>"
        "</wdgt></card></prob>";
    ti_buf pool;
    sheet_cell *cells = NULL;
    size_t ncells = 0;
    int rc;

    ti_buf_init(&pool);
    rc = parse_csv(src, len, &pool, &cells, &ncells);
    if (rc != TI_OK) goto done;

    rc = ti_buf_append(prob_out, head, sizeof head - 1);
    for (uint32_t col = 0; rc == TI_OK && col < TI_SHEET_MAX_COLS; col++) {
        rc = append_lit(prob_out,
                        "<tb:column type=\"cell-column\">"
                        "<tb:columnWidthNative>70</tb:columnWidthNative>"
                        "<tb:columnWidth>70</tb:columnWidth>"
                        "<tb:columnFlags>0</tb:columnFlags><tb:cells>");
        for (size_t i = 0; rc == TI_OK && i < ncells; i++) {
            const char *txt;
            bool is_formula;

            if (cells[i].col != col) continue;
            txt = (const char *)pool.data + cells[i].off;
            is_formula = txt[0] == '=';
            rc = ti_buf_appendf(prob_out, "<tb:cell><tb:rowId>%u</tb:rowId><tb:formula>",
                                 cells[i].row);
            if (rc == TI_OK) rc = append_xml_escaped(prob_out, txt, cells[i].len);
            if (rc == TI_OK) rc = append_lit(prob_out, "</tb:formula><tb:data>");
            if (rc == TI_OK && !is_formula) {
                rc = append_xml_escaped(prob_out, txt, cells[i].len);
            }
            if (rc == TI_OK) rc = append_lit(prob_out, "</tb:data></tb:cell>");
        }
        if (rc == TI_OK) rc = append_lit(prob_out, "</tb:cells></tb:column>");
    }
    if (rc == TI_OK) rc = ti_buf_append(prob_out, tail, sizeof tail - 1);

done:
    ti_free(cells);
    ti_buf_free(&pool);
    return rc;
}
