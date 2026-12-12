/* ti tns new -- a Notes document from a plain text file.
 *
 * A .tns is not a text format. Document.xml and Problem1.xml are TIXC token
 * streams inside a ZIP-shaped container, and the text itself lives in a
 * TI.Notepad widget whose np:fmtxt holds an XML-escaped r2dtotree: one 1para
 * per line, one 1word leaf per line, and a cursor closing the last one.
 *
 * Both shapes are copied from documents TI wrote rather than invented.
 * Document.xml is the header tns-tool-wasm/convert/plantilla.tns carries
 * (product 28, platform 2, the full settings block, nps 1); the notepad card is
 * the one that project's editor emits (mFlags 1024, value 3, a formatManager
 * holding the 11 pt TI-Nspire Sans default). Only properties TI cannot know are
 * ours: the problem name and today's date.
 *
 * The text is escaped twice because it is read twice: once as character data
 * inside the r2dtotree, once inside Problem1.xml. Both entries leave through
 * the same method-13 path as "ti tns create", so this writes exactly the kind
 * of container the rest of the tool reads back.
 */
#include "cli.h"
#include "common/buf.h"
#include "common/err.h"
#include "common/path.h"
#include "common/zio.h"
#include "tns/container.h"
#include "tns/decode.h"
#include "tns/zipw.h"
#include <stdbool.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>

static void usage(void) {
    fprintf(stderr, "usage: ti tns new TEXT -o FILE.tns [-f]\n");
    fprintf(stderr, "\nTEXT is a plain text file; one line becomes one Notes paragraph.\n");
}

/* The document header, split where the date goes. Carried over from a
   document TI's own software wrote, minus swver: this build cannot know which
   release it would have come from, and claiming one is worse than omitting it. */
static const char k_doc_head[] =
    "<?xml version=\"1.0\" encoding=\"UTF-8\" ?><doc ver=\"1.0\">"
    "<properties><product>28</product><platform>2</platform><date>";
static const char k_doc_tail[] =
    "</date></properties>"
    "<settings><assessmentMode>0</assessmentMode><lastview>1</lastview>"
    "<readOnlyMode>0</readOnlyMode><lang>en</lang><dfmt>0</dfmt><tfmt>0</tfmt>"
    "<curr>0</curr><expf>1</expf><ddig>7</ddig><angf>1</angf><exapp>1</exapp>"
    "<cplxf>1</cplxf><unit>1</unit><casAndExactMode>1</casAndExactMode>"
    "<vectf>1</vectf><base>1</base><gg_ddig>4</gg_ddig><gg_graphang>0</gg_graphang>"
    "<gg_geomang>2</gg_geomang><gg_axisendv>1</gg_axisendv>"
    "<gg_tooltipfunman>0</gg_tooltipfunman><gg_autopoi>1</gg_autopoi>"
    "<gg_calcmenu>0</gg_calcmenu><gg_integerangles>0</gg_integerangles>"
    "<gg_grid>0</gg_grid><gg_autolabeling>0</gg_autolabeling>"
    "<ds_dispdig>0</ds_dispdig><ds_diagnostics>0</ds_diagnostics>"
    "<gg_hideplotlabels>0</gg_hideplotlabels><boldnessFactor>100</boldnessFactor>"
    "</settings><cardIntendedData><cardIntendedWidth>320</cardIntendedWidth>"
    "<cardIntendedHeight>217</cardIntendedHeight>"
    "<cardIntendedDensity>125.000000</cardIntendedDensity></cardIntendedData>"
    "<rights></rights><nps>1</nps><imgsize>0</imgsize></doc>";

/* A blank problem whose single page is a full-size Notes widget. */
static const char k_prob_head[] =
    "<?xml version=\"1.0\" encoding=\"UTF-8\" ?><prob xmlns=\"urn:TI.Problem\" "
    "ver=\"1.0\" pbname=\"Notes\"><sym></sym><card clay=\"0\" h1=\"10000\" h2=\"10000\" "
    "w1=\"10000\" w2=\"10000\"><isDummyCard>0</isDummyCard><flag>0</flag>"
    "<wdgt xmlns:np=\"urn:TI.Notepad\" type=\"TI.Notepad\" ver=\"2.0\">"
    "<np:mFlags>1024</np:mFlags><np:value>3</np:value><np:fmtxt>";
static const char k_prob_tail[] =
    "</np:fmtxt></wdgt></card></prob>";

/* The r2dtotree wrapper. formatEntry is the run of text the whole document
   shares: tc=1 solid, fc=268435199 (black, full opacity), 11 pt TI-Nspire Sans. */
static const char k_rich_head[] =
    "<r2dtotree version=\"1\"><formatManager tableSize=\"1\" capacity=\"10\">"
    "<formatEntry entryIndex=\"0\" entryID=\"0\" entryRefCnt=\"6\" tc=\"1\" "
    "fc=\"268435199\" fs=\"11\" fst=\"0\" cc=\"0\" fest=\"0\" feun=\"0\" fesub=\"0\" "
    "fesup=\"0\" fn0=\"TI-Nspire Sans\"></formatEntry></formatManager>"
    "<node name=\"1doc\">";
static const char k_rich_tail[] = "</node></r2dtotree>";
static const char k_para_tail[] = "</leaf></node></node>";
/* The caret a freshly opened page puts on the last line. */
static const char k_cursor[] = "<cursor index=\"0\"/>";

/* &, <, > and " as character references. An apostrophe needs no escape in a
   text node or in a double-quoted attribute, so it is left alone. */
static int append_escaped(tiu_buf *b, const char *s, size_t n) {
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
            int rc = tiu_buf_append(b, s + run, i - run);
            if (rc != TIU_OK) return rc;
        }
        {
            int rc = tiu_buf_append(b, rep, strlen(rep));
            if (rc != TIU_OK) return rc;
        }
        run = i + 1;
    }
    if (n > run) return tiu_buf_append(b, s + run, n - run);
    return TIU_OK;
}

/* Bytes of one line, counting UTF-8 lead bytes only: pp0 is a character count,
   and a multi-byte line should not claim three times its length. */
static size_t char_count(const uint8_t *s, size_t n) {
    size_t i, count = 0;

    for (i = 0; i < n; i++) {
        if ((s[i] & 0xC0u) != 0x80u) count++;
    }
    return count;
}

/* One 1para per line, CRLF and a lone CR both ending a line. A trailing newline
   is one more, empty paragraph, which is what the reference writer produces and
   what an empty file needs: the page still has to hold the cursor. */
static int append_paragraphs(tiu_buf *rich, const uint8_t *text, size_t n, size_t *lines) {
    size_t i = 0;
    int rc = TIU_OK;

    *lines = 0;
    for (;;) {
        size_t start = i, end, chars;
        bool last;

        while (i < n && text[i] != '\n' && text[i] != '\r') i++;
        end = i;
        chars = char_count(text + start, end - start);
        if (i < n) {
            i += (text[i] == '\r' && i + 1 < n && text[i + 1] == '\n') ? 2u : 1u;
            last = false;
        } else {
            last = true;
        }

        rc = tiu_buf_appendf(rich,
                             "<node name=\"1para\"><node name=\"1rtline\">"
                             "<leaf name=\"1word\" np=\"1\" id0=\"0\" pp0=\"%zu\">",
                             chars);
        if (rc == TIU_OK) rc = append_escaped(rich, (const char *)text + start, end - start);
        if (rc == TIU_OK && last) {
            rc = tiu_buf_append(rich, k_cursor, sizeof k_cursor - 1);
        }
        if (rc == TIU_OK) rc = tiu_buf_append(rich, k_para_tail, sizeof k_para_tail - 1);
        if (rc != TIU_OK) return rc;
        (*lines)++;
        if (last) return TIU_OK;
    }
}

/* The writer renames over the destination, so a file that must survive has to
   be refused here, before anything is built. */
static int guard_destination(const char *out_path, bool force) {
    struct stat st;

    if (tiu_g.dry_run) return TIU_OK;      /* tiu_check_write reports this run */
    if (stat(out_path, &st) != 0) return TIU_OK;
    if (!force) {
        tiu_error_set(TIU_E_USAGE, "%s exists: pass -f to replace it", out_path);
        return TIU_E_USAGE;
    }
    fprintf(stderr, "ti: replacing %s\n", out_path);
    return TIU_OK;
}

int tiu_cmd_tns_new(int argc, char **argv) {
    const char *in_path = NULL, *out_path = NULL;
    bool force = false, opts = true;
    tiu_buf text, rich, prob, doc, pdoc, pprob, out;
    tiu_zip_item items[2];
    tiu_m13_header hdoc, hprob;
    uint16_t dos_time = 0, dos_date = 0;
    size_t lines = 0;
    time_t now;
    struct tm today;
    int i, rc, npos = 0;

    for (i = 0; i < argc; i++) {
        const char *a = argv[i];
        if (opts && !strcmp(a, "--")) {
            opts = false;
            continue;
        }
        if (opts && a[0] == '-' && a[1] != '\0') {
            if (!strcmp(a, "-f") || !strcmp(a, "--force")) {
                force = true;
                continue;
            }
            if (!strcmp(a, "-o") || !strcmp(a, "--output")) {
                if (++i >= argc) {
                    tiu_error_set(TIU_E_USAGE, "-o needs a file name");
                    usage();
                    return TIU_E_USAGE;
                }
                out_path = argv[i];
                continue;
            }
            if (!strncmp(a, "--output=", 9)) {
                out_path = a + 9;
                continue;
            }
            tiu_error_set(TIU_E_USAGE, "unknown option %s", a);
            usage();
            return TIU_E_USAGE;
        }
        if (npos++) {
            tiu_error_set(TIU_E_USAGE, "unexpected argument %s", a);
            usage();
            return TIU_E_USAGE;
        }
        in_path = a;
    }
    if (!in_path || !out_path) {
        usage();
        return TIU_E_USAGE;
    }
    if (!out_path[0] || !strcmp(out_path, "-")) {
        tiu_error_set(TIU_E_USAGE, "-o needs a file: a document container is binary");
        return TIU_E_USAGE;
    }
    rc = guard_destination(out_path, force);
    if (rc != TIU_OK) return rc;

    tiu_buf_init(&text);
    tiu_buf_init(&rich);
    tiu_buf_init(&prob);
    tiu_buf_init(&doc);
    tiu_buf_init(&pdoc);
    tiu_buf_init(&pprob);
    tiu_buf_init(&out);

    rc = tiu_buf_read_file(in_path, &text);
    if (rc != TIU_OK) goto done;

    rc = tiu_buf_append(&rich, k_rich_head, sizeof k_rich_head - 1);
    if (rc == TIU_OK) rc = append_paragraphs(&rich, text.data, text.len, &lines);
    if (rc == TIU_OK) rc = tiu_buf_append(&rich, k_rich_tail, sizeof k_rich_tail - 1);
    if (rc != TIU_OK) goto done;

    rc = tiu_buf_append(&prob, k_prob_head, sizeof k_prob_head - 1);
    if (rc == TIU_OK) rc = append_escaped(&prob, (const char *)rich.data, rich.len);
    if (rc == TIU_OK) rc = tiu_buf_append(&prob, k_prob_tail, sizeof k_prob_tail - 1);
    if (rc != TIU_OK) goto done;

    now = time(NULL);
    if (localtime_r(&now, &today) == NULL) memset(&today, 0, sizeof today);
    rc = tiu_buf_append(&doc, k_doc_head, sizeof k_doc_head - 1);
    if (rc == TIU_OK) {
        rc = tiu_buf_appendf(&doc, "%d-%d-%d", today.tm_year + 1900,
                             today.tm_mon + 1, today.tm_mday);
    }
    if (rc == TIU_OK) rc = tiu_buf_append(&doc, k_doc_tail, sizeof k_doc_tail - 1);
    if (rc != TIU_OK) goto done;

    rc = tiu_m13_default_header(&hdoc, tiu_tns_new_seed());
    if (rc == TIU_OK) rc = tiu_m13_default_header(&hprob, tiu_tns_new_seed());
    if (rc == TIU_OK) rc = tiu_tns_build_doc_payload(doc.data, doc.len, &hdoc, &pdoc);
    if (rc == TIU_OK) {
        rc = tiu_tns_build_doc_payload(prob.data, prob.len, &hprob, &pprob);
    }
    if (rc != TIU_OK) {
        /* The codec can only name the format; name the entry it refused. */
        char detail[TIU_ERRMSG];
        snprintf(detail, sizeof detail, "%s", tiu_error_str());
        tiu_error_set(TIU_E_FORMAT, "%s: %s", in_path, detail);
        goto done;
    }

    tiu_zip_now(&dos_time, &dos_date);
    memset(items, 0, sizeof items);
    snprintf(items[0].name, sizeof items[0].name, "Document.xml");
    items[0].method = 13;
    items[0].dos_time = dos_time;
    items[0].dos_date = dos_date;
    items[0].crc32 = tiu_crc32(doc.data, doc.len);
    items[0].usize = (uint32_t)doc.len;
    items[0].data = pdoc.data;
    items[0].size = pdoc.len;
    snprintf(items[1].name, sizeof items[1].name, "Problem1.xml");
    items[1].method = 13;
    items[1].dos_time = dos_time;
    items[1].dos_date = dos_date;
    items[1].crc32 = tiu_crc32(prob.data, prob.len);
    items[1].usize = (uint32_t)prob.len;
    items[1].data = pprob.data;
    items[1].size = pprob.len;

    rc = tiu_zip_write(items, 2, (uint16_t)TIU_TNS_VERSION_DEFAULT, &out);
    if (rc != TIU_OK) goto done;
    rc = tiu_check_write(out_path);
    if (rc != TIU_OK) goto done;
    if (!tiu_g.dry_run) rc = tiu_write_atomic(out_path, out.data, out.len);
    if (rc != TIU_OK) goto done;
    if (!tiu_g.dry_run) {
        tiu_progress("wrote %s (%zu lines, %zu bytes)", out_path, lines, out.len);
    }

done:
    tiu_buf_free(&text);
    tiu_buf_free(&rich);
    tiu_buf_free(&prob);
    tiu_buf_free(&doc);
    tiu_buf_free(&pdoc);
    tiu_buf_free(&pprob);
    tiu_buf_free(&out);
    return rc;
}
