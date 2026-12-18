/* ti tns new -- create a .tns document from text, Lua, or Python sources.
 *
 * A .tns is not a text format. Document.xml and Problem1.xml are TIXC token
 * streams inside a ZIP-shaped container:
 *   - text: a TI.Notepad widget whose np:fmtxt holds an XML-escaped r2dtotree
 *     (one 1para per line, one 1word leaf per line, cursor closing the last).
 *   - lua: a TI.ScriptApp widget holding the script in a CDATA section.
 *   - py: a TI.PythonEditor widget naming the primary script, paired with each
 *     .py source stored as a method-8 deflated entry in the container.
 *
 * Document.xml matches the header tns-tool-wasm/convert/plantilla.tns carries
 * (product 28, platform 2, the full settings block, nps 1), with today's date.
 * All XML entries leave through the same method-13 path as "ti tns create".
 */
#include "cli.h"
#include "common/alloc.h"
#include "common/buf.h"
#include "common/err.h"
#include "common/json.h"
#include "common/path.h"
#include "common/str.h"
#include "common/zio.h"
#include "img/imgw.h"
#include "tns/basic.h"
#include "tns/container.h"
#include "tns/decode.h"
#include "tns/sheet.h"
#include "tns/zipw.h"
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

/* Defined in cmd_info.c; the tns group owns no header in this task. */
int tiu_tns_cmd_json_flush(tiu_json *j);

enum tns_new_kind {
    TNS_NEW_AUTO = 0,
    TNS_NEW_TEXT,
    TNS_NEW_LUA,
    TNS_NEW_PY,
    TNS_NEW_BASIC,
    TNS_NEW_IMG,
    TNS_NEW_CSV
};

static void usage(void) {
    fprintf(stderr, "usage: ti tns new INPUT... -o FILE.tns "
                    "[--type text|lua|py|basic|img|csv] [--res [VAR=]IMG ...] [-f]\n");
    fprintf(stderr, "\nCreate a .tns document from text, Lua (.lua), Python (.py), "
                    "TI-Basic (.tib),\n");
    fprintf(stderr, "CSV (.csv), or PNG/TI-BMP images (.png, .bmp). "
                    "With no --type, the extension decides.\n");
}

static bool ends_with_ci(const char *s, const char *tail) {
    size_t n = strlen(s), m = strlen(tail);

    return n >= m && tiu_stricmp(s + n - m, tail) == 0;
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

static int parse_new_kind(const char *s, enum tns_new_kind *out) {
    if (tiu_stricmp(s, "text") == 0) *out = TNS_NEW_TEXT;
    else if (tiu_stricmp(s, "lua") == 0) *out = TNS_NEW_LUA;
    else if (tiu_stricmp(s, "py") == 0 || tiu_stricmp(s, "python") == 0) *out = TNS_NEW_PY;
    else if (tiu_stricmp(s, "basic") == 0 || tiu_stricmp(s, "tib") == 0) *out = TNS_NEW_BASIC;
    else if (tiu_stricmp(s, "img") == 0 || tiu_stricmp(s, "png") == 0 ||
             tiu_stricmp(s, "image") == 0) *out = TNS_NEW_IMG;
    else if (tiu_stricmp(s, "csv") == 0 || tiu_stricmp(s, "sheet") == 0) *out = TNS_NEW_CSV;
    else {
        tiu_error_set(TIU_E_USAGE,
                      "unknown type %s (expected text, lua, py, basic, img, csv)", s);
        return TIU_E_USAGE;
    }
    return TIU_OK;
}

/* 32 uppercase hex digits for sc:guid. Falls back to clock+pid if urandom is
   unavailable in a stripped container. */
static void fill_guid_hex(char out[33]) {
    static const char hex[] = "0123456789ABCDEF";
    static uint32_t seq;
    uint8_t raw[16];
    FILE *f = fopen("/dev/urandom", "rb");
    size_t got = 0;

    if (f != NULL) {
        got = fread(raw, 1, sizeof raw, f);
        fclose(f);
    }
    if (got < sizeof raw) {
        uint64_t seed = (uint64_t)time(NULL) ^ ((uint64_t)getpid() << 16) ^ ++seq;
        for (size_t i = 0; i < sizeof raw; i++) {
            seed = seed * 6364136223846793005ULL + 1442695040888963407ULL;
            raw[i] = (uint8_t)(seed >> 56);
        }
    }
    for (size_t i = 0; i < sizeof raw; i++) {
        out[2 * i] = hex[raw[i] >> 4];
        out[2 * i + 1] = hex[raw[i] & 0x0Fu];
    }
    out[32] = '\0';
}

/* Wrap script source in CDATA, splitting any "]]>" so the section never closes
   early. TIXC passes CDATA verbatim, so NUL bytes are rejected up front. */
static int append_cdata(tiu_buf *b, const uint8_t *s, size_t n) {
    static const char open[] = "<![CDATA[";
    static const char split[] = "]]]]><![CDATA[>";
    static const char close[] = "]]>";
    size_t i, run = 0;
    int rc;

    for (i = 0; i < n; i++) {
        if (s[i] == '\0') {
            tiu_error_set(TIU_E_FORMAT, "source contains a NUL byte");
            return TIU_E_FORMAT;
        }
    }
    rc = tiu_buf_append(b, open, sizeof open - 1);
    if (rc != TIU_OK) return rc;
    for (i = 0; i + 2 < n; i++) {
        if (s[i] == ']' && s[i + 1] == ']' && s[i + 2] == '>') {
            if (i > run) {
                rc = tiu_buf_append(b, s + run, i - run);
                if (rc != TIU_OK) return rc;
            }
            rc = tiu_buf_append(b, split, sizeof split - 1);
            if (rc != TIU_OK) return rc;
            i += 2;
            run = i + 1;
        }
    }
    if (n > run) {
        rc = tiu_buf_append(b, s + run, n - run);
        if (rc != TIU_OK) return rc;
    }
    return tiu_buf_append(b, close, sizeof close - 1);
}

static int build_document_xml(tiu_buf *doc) {
    time_t now = time(NULL);
    struct tm today;
    int rc;

    if (localtime_r(&now, &today) == NULL) memset(&today, 0, sizeof today);
    rc = tiu_buf_append(doc, k_doc_head, sizeof k_doc_head - 1);
    if (rc == TIU_OK) {
        rc = tiu_buf_appendf(doc, "%d-%d-%d", today.tm_year + 1900,
                             today.tm_mon + 1, today.tm_mday);
    }
    if (rc == TIU_OK) rc = tiu_buf_append(doc, k_doc_tail, sizeof k_doc_tail - 1);
    return rc;
}

static int build_text_prob(const char *in_path, tiu_buf *prob, size_t *lines) {
    tiu_buf text, rich;
    int rc;

    tiu_buf_init(&text);
    tiu_buf_init(&rich);
    rc = tiu_buf_read_file(in_path, &text);
    if (rc == TIU_OK) rc = tiu_buf_append(&rich, k_rich_head, sizeof k_rich_head - 1);
    if (rc == TIU_OK) rc = append_paragraphs(&rich, text.data, text.len, lines);
    if (rc == TIU_OK) rc = tiu_buf_append(&rich, k_rich_tail, sizeof k_rich_tail - 1);
    if (rc == TIU_OK) rc = tiu_buf_append(prob, k_prob_head, sizeof k_prob_head - 1);
    if (rc == TIU_OK) rc = append_escaped(prob, (const char *)rich.data, rich.len);
    if (rc == TIU_OK) rc = tiu_buf_append(prob, k_prob_tail, sizeof k_prob_tail - 1);
    tiu_buf_free(&text);
    tiu_buf_free(&rich);
    return rc;
}

typedef struct {
    char        var[128];
    char        entry[256];
    const char *path;
} tns_res_item;

static bool is_lua_ident(const char *s) {
    if (!s || !s[0]) return false;
    for (size_t i = 0; s[i]; i++) {
        unsigned char c = (unsigned char)s[i];
        bool alpha = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_';
        bool digit = (c >= '0' && c <= '9');
        if (i == 0 ? !alpha : (!alpha && !digit)) return false;
    }
    return true;
}

static int parse_res_spec(const char *spec, tns_res_item *out) {
    const char *eq = strchr(spec, '=');

    memset(out, 0, sizeof *out);
    if (eq != NULL) {
        size_t vlen = (size_t)(eq - spec);
        if (vlen == 0 || vlen >= sizeof out->var || eq[1] == '\0') {
            tiu_error_set(TIU_E_USAGE, "bad --res \"%s\": expected [VAR=]IMG", spec);
            return TIU_E_USAGE;
        }
        memcpy(out->var, spec, vlen);
        out->var[vlen] = '\0';
        if (!is_lua_ident(out->var)) {
            tiu_error_set(TIU_E_USAGE, "bad --res variable \"%s\": want Lua identifier",
                          out->var);
            return TIU_E_USAGE;
        }
        out->path = eq + 1;
    } else {
        const char *base = strcmp(spec, "-") == 0 ? "img" : tiu_basename(spec);
        size_t len = 0;

        if (!spec[0]) {
            tiu_error_set(TIU_E_USAGE, "empty --res path");
            return TIU_E_USAGE;
        }
        for (const char *p = base; *p && *p != '.' && len + 1 < sizeof out->var; p++) {
            unsigned char c = (unsigned char)*p;
            bool alpha = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_';
            bool digit = (c >= '0' && c <= '9');
            if (len == 0) out->var[len++] = alpha ? (char)c : '_';
            else out->var[len++] = (alpha || digit) ? (char)c : '_';
        }
        if (len == 0) snprintf(out->var, sizeof out->var, "img");
        else out->var[len] = '\0';
        out->path = spec;
    }
    snprintf(out->entry, sizeof out->entry, "%s.bmp", out->var);
    return TIU_OK;
}

static int append_res_len(tiu_buf *b, size_t n) {
    char tri[3];

    if (n >= 26u * 26u * 26u) {
        tiu_error_set(TIU_E_FORMAT, "resource name too long for _RES descriptor");
        return TIU_E_FORMAT;
    }
    tri[0] = (char)('A' + (n / (26u * 26u)));
    tri[1] = (char)('A' + ((n / 26u) % 26u));
    tri[2] = (char)('A' + (n % 26u));
    return tiu_buf_append(b, tri, 3);
}

static int build_script_app_prob(const char *pbname, const uint8_t *lua_src, size_t lua_len,
                                 const tns_res_item *res, size_t nres, tiu_buf *prob) {
    static const char head_fmt[] =
        "<?xml version=\"1.0\" encoding=\"UTF-8\" ?><prob xmlns=\"urn:TI.Problem\" "
        "ver=\"1.0\" pbname=\"%s\"><sym></sym><card clay=\"0\" h1=\"10000\" "
        "h2=\"10000\" w1=\"10000\" w2=\"10000\"><isDummyCard>0</isDummyCard>"
        "<flag>0</flag><wdgt xmlns:sc=\"urn:TI.ScriptApp\" type=\"TI.ScriptApp\" "
        "ver=\"1.0\"><sc:mFlags>1024</sc:mFlags><sc:value>0</sc:value>"
        "<sc:cry>0</sc:cry><sc:legal>none</sc:legal><sc:schk>false</sc:schk>"
        "<sc:guid>";
    static const char mid_script[] = "<sc:script version=\"512\" id=\"0\">";
    static const char tail[] = "</sc:script></wdgt></card></prob>";
    static const char md_open[] =
        "</sc:img_info><sc:md><sc:mde name=\"_RES\" prop=\"67108864\">AAC";
    static const char md_close[] = "</sc:mde></sc:md>";
    char guid[33];
    int rc;

    fill_guid_hex(guid);
    rc = tiu_buf_appendf(prob, head_fmt, pbname);
    if (rc == TIU_OK) rc = tiu_buf_append(prob, guid, 32);
    if (rc == TIU_OK) rc = tiu_buf_append(prob, "</sc:guid>", 10);
    if (rc == TIU_OK && nres > 0) {
        rc = tiu_buf_append(prob, "<sc:img_info>", 13);
        for (size_t k = 0; rc == TIU_OK && k < nres; k++) {
            rc = tiu_buf_append(prob, "<sc:iname>", 10);
            if (rc == TIU_OK) rc = append_escaped(prob, res[k].entry, strlen(res[k].entry));
            if (rc == TIU_OK) rc = tiu_buf_append(prob, "</sc:iname>", 11);
        }
        if (rc == TIU_OK) rc = tiu_buf_append(prob, md_open, sizeof md_open - 1);
        for (size_t k = 0; rc == TIU_OK && k < nres; k++) {
            rc = append_res_len(prob, strlen(res[k].entry));
            if (rc == TIU_OK) rc = append_escaped(prob, res[k].entry, strlen(res[k].entry));
            if (rc == TIU_OK) rc = append_res_len(prob, strlen(res[k].var));
            if (rc == TIU_OK) rc = append_escaped(prob, res[k].var, strlen(res[k].var));
        }
        if (rc == TIU_OK) rc = tiu_buf_append(prob, md_close, sizeof md_close - 1);
    }
    if (rc == TIU_OK) rc = tiu_buf_append(prob, mid_script, sizeof mid_script - 1);
    if (rc == TIU_OK) rc = append_cdata(prob, lua_src, lua_len);
    if (rc == TIU_OK) rc = tiu_buf_append(prob, tail, sizeof tail - 1);
    return rc;
}

static int build_lua_prob(const char *in_path, const tns_res_item *res, size_t nres,
                          tiu_buf *prob) {
    tiu_buf src;
    int rc;

    tiu_buf_init(&src);
    rc = tiu_buf_read_file(in_path, &src);
    if (rc == TIU_OK) {
        rc = build_script_app_prob("Lua", src.data, src.len, res, nres, prob);
    }
    tiu_buf_free(&src);
    return rc;
}

static int build_img_viewer_lua(const tns_res_item *res, size_t nres, tiu_buf *lua_out) {
    static const char body_single[] =
        "local raw = image.new(_R.IMG.img)\n"
        "local cur = nil\n"
        "local cw, ch = 0, 0\n"
        "function on.paint(gc)\n"
        "  local w, h = platform.window:width(), platform.window:height()\n"
        "  if w <= 0 or h <= 0 then return end\n"
        "  local iw, ih = raw:width(), raw:height()\n"
        "  local s = math.min(w / iw, h / ih)\n"
        "  local tw = math.max(1, math.floor(iw * s + 0.5))\n"
        "  local th = math.max(1, math.floor(ih * s + 0.5))\n"
        "  if not cur or cw ~= tw or ch ~= th then\n"
        "    cur = raw:copy(tw, th)\n"
        "    cw, ch = tw, th\n"
        "  end\n"
        "  gc:setColorRGB(0, 0, 0)\n"
        "  gc:fillRect(0, 0, w, h)\n"
        "  gc:drawImage(cur, math.floor((w - tw) / 2), math.floor((h - th) / 2))\n"
        "end\n";
    static const char body_multi[] =
        "local idx, cur, ci, cw, ch = 1, nil, 0, 0, 0\n"
        "local function step(d)\n"
        "  idx = ((idx - 1 + d) % #srcs) + 1\n"
        "  platform.window:invalidate()\n"
        "end\n"
        "function on.arrowKey(k)\n"
        "  if k == \"left\" or k == \"up\" then step(-1)\n"
        "  elseif k == \"right\" or k == \"down\" then step(1) end\n"
        "end\n"
        "function on.charIn(c)\n"
        "  if c == \"p\" or c == \"b\" then step(-1)\n"
        "  elseif c == \"n\" or c == \" \" then step(1) end\n"
        "end\n"
        "function on.paint(gc)\n"
        "  local w, h = platform.window:width(), platform.window:height()\n"
        "  if w <= 0 or h <= 0 then return end\n"
        "  local raw = image.new(srcs[idx])\n"
        "  local iw, ih = raw:width(), raw:height()\n"
        "  local s = math.min(w / iw, h / ih)\n"
        "  local tw = math.max(1, math.floor(iw * s + 0.5))\n"
        "  local th = math.max(1, math.floor(ih * s + 0.5))\n"
        "  if not cur or ci ~= idx or cw ~= tw or ch ~= th then\n"
        "    cur = raw:copy(tw, th)\n"
        "    ci, cw, ch = idx, tw, th\n"
        "  end\n"
        "  gc:setColorRGB(0, 0, 0)\n"
        "  gc:fillRect(0, 0, w, h)\n"
        "  gc:drawImage(cur, math.floor((w - tw) / 2), math.floor((h - th) / 2))\n"
        "end\n";
    int rc;

    if (nres == 1) {
        return tiu_buf_append(lua_out, body_single, sizeof body_single - 1);
    }
    rc = tiu_buf_append(lua_out, "local srcs = { ", 15);
    for (size_t k = 0; rc == TIU_OK && k < nres; k++) {
        rc = tiu_buf_appendf(lua_out, "%s_R.IMG.%s", k == 0 ? "" : ", ", res[k].var);
    }
    if (rc == TIU_OK) rc = tiu_buf_append(lua_out, " }\n", 3);
    if (rc == TIU_OK) rc = tiu_buf_append(lua_out, body_multi, sizeof body_multi - 1);
    return rc;
}

static int add_img_entries(const tns_res_item *res, size_t nres, uint16_t dos_time,
                           uint16_t dos_date, tiu_zip_item *items, tiu_buf *bufs) {
    for (size_t k = 0; k < nres; k++) {
        tiu_buf bmp;
        int rc;

        for (size_t j = 0; j < k; j++) {
            if (tiu_stricmp(res[j].var, res[k].var) == 0 ||
                tiu_stricmp(res[j].entry, res[k].entry) == 0) {
                tiu_error_set(TIU_E_USAGE, "duplicate image resource \"%s\"", res[k].var);
                return TIU_E_USAGE;
            }
        }
        tiu_buf_init(&bmp);
        rc = tiu_img_read_to_tibmp(res[k].path, &bmp, NULL, NULL);
        if (rc == TIU_OK && bmp.len > 0xFFFFFFFFu) {
            tiu_error_set(TIU_E_FORMAT, "%s is too large for a ZIP entry", res[k].path);
            rc = TIU_E_FORMAT;
        }
        if (rc == TIU_OK) rc = tiu_deflate(bmp.data, bmp.len, 9, &bufs[k]);
        if (rc == TIU_OK) {
            snprintf(items[k].name, sizeof items[k].name, "%s", res[k].entry);
            items[k].method = 8;
            items[k].dos_time = dos_time;
            items[k].dos_date = dos_date;
            items[k].crc32 = tiu_crc32(bmp.data, bmp.len);
            items[k].usize = (uint32_t)bmp.len;
            items[k].data = bufs[k].data;
            items[k].size = bufs[k].len;
        }
        tiu_buf_free(&bmp);
        if (rc != TIU_OK) return rc;
    }
    return TIU_OK;
}

static int build_py_prob(const char *primary_name, tiu_buf *prob) {
    static const char head[] =
        "<?xml version=\"1.0\" encoding=\"UTF-8\" ?><prob xmlns=\"urn:TI.Problem\" "
        "ver=\"1.0\" pbname=\"Python\"><sym></sym><card clay=\"0\" h1=\"10000\" "
        "h2=\"10000\" w1=\"10000\" w2=\"10000\"><isDummyCard>0</isDummyCard>"
        "<flag>0</flag><wdgt xmlns:py=\"urn:TI.PythonEditor\" type=\"TI.PythonEditor\" "
        "ver=\"1.0\"><py:data><py:name>";
    static const char tail[] =
        "</py:name><py:dirf>-10000000</py:dirf></py:data>"
        "<py:mFlags>1024</py:mFlags><py:value>10</py:value></wdgt></card></prob>";
    int rc;

    rc = tiu_buf_append(prob, head, sizeof head - 1);
    if (rc == TIU_OK) rc = append_escaped(prob, primary_name, strlen(primary_name));
    if (rc == TIU_OK) rc = tiu_buf_append(prob, tail, sizeof tail - 1);
    return rc;
}

static int add_py_entries(const char *const *inputs, size_t ninputs, uint16_t dos_time,
                          uint16_t dos_date, tiu_zip_item *items, tiu_buf *bufs,
                          char *primary_name, size_t primary_cap) {
    size_t k;

    for (k = 0; k < ninputs; k++) {
        const char *name = strcmp(inputs[k], "-") == 0 ? "main.py" : tiu_basename(inputs[k]);
        tiu_buf plain;
        int rc;

        if (name[0] == '\0' || strlen(name) > 240) {
            tiu_error_set(TIU_E_USAGE, "%s: python entry name must be 1..240 bytes", inputs[k]);
            return TIU_E_USAGE;
        }
        if (tiu_stricmp(name, "Document.xml") == 0 || tiu_stricmp(name, "Problem1.xml") == 0) {
            tiu_error_set(TIU_E_USAGE, "%s: %s collides with a container XML entry",
                          inputs[k], name);
            return TIU_E_USAGE;
        }
        for (size_t j = 0; j < k; j++) {
            if (tiu_stricmp(items[j].name, name) == 0) {
                tiu_error_set(TIU_E_USAGE, "%s is given twice", name);
                return TIU_E_USAGE;
            }
        }
        if (k == 0) snprintf(primary_name, primary_cap, "%s", name);

        tiu_buf_init(&plain);
        rc = tiu_buf_read_file(inputs[k], &plain);
        if (rc == TIU_OK && plain.len > 0xFFFFFFFFu) {
            tiu_error_set(TIU_E_FORMAT, "%s is too large for a ZIP entry", inputs[k]);
            rc = TIU_E_FORMAT;
        }
        if (rc == TIU_OK) rc = tiu_deflate(plain.data, plain.len, 9, &bufs[k]);
        if (rc == TIU_OK) {
            snprintf(items[k].name, sizeof items[k].name, "%s", name);
            items[k].method = 8;
            items[k].dos_time = dos_time;
            items[k].dos_date = dos_date;
            items[k].crc32 = tiu_crc32(plain.data, plain.len);
            items[k].usize = (uint32_t)plain.len;
            items[k].data = bufs[k].data;
            items[k].size = bufs[k].len;
        }
        tiu_buf_free(&plain);
        if (rc != TIU_OK) return rc;
    }
    return TIU_OK;
}

static void init_xml_item(tiu_zip_item *it, const char *name, uint16_t dos_time,
                          uint16_t dos_date, const tiu_buf *plain, const tiu_buf *payload) {
    snprintf(it->name, sizeof it->name, "%s", name);
    it->method = 13;
    it->dos_time = dos_time;
    it->dos_date = dos_date;
    it->crc32 = tiu_crc32(plain->data, plain->len);
    it->usize = (uint32_t)plain->len;
    it->data = payload->data;
    it->size = payload->len;
}

int tiu_cmd_tns_new(int argc, char **argv) {
    const char **inputs = NULL;
    const char **res_specs = NULL;
    tns_res_item *res = NULL;
    const char *out_path = NULL;
    enum tns_new_kind kind = TNS_NEW_AUTO;
    bool force = false, opts = true;
    tiu_buf prob, doc, pdoc, pprob, out;
    tiu_buf *extra_bufs = NULL;
    tiu_zip_item *items = NULL;
    tiu_m13_header hdoc, hprob;
    uint16_t dos_time = 0, dos_date = 0;
    size_t ninputs = 0, nres = 0, nextra = 0, lines = 0, k;
    int i, rc = TIU_OK;

    tiu_buf_init(&prob);
    tiu_buf_init(&doc);
    tiu_buf_init(&pdoc);
    tiu_buf_init(&pprob);
    tiu_buf_init(&out);

    inputs = tiu_zalloc(((size_t)argc + 1) * sizeof *inputs);
    res_specs = tiu_zalloc(((size_t)argc + 1) * sizeof *res_specs);
    if (inputs == NULL || res_specs == NULL) {
        rc = TIU_E_IO;
        goto done;
    }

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
                    rc = TIU_E_USAGE;
                    goto done;
                }
                out_path = argv[i];
                continue;
            }
            if (!strncmp(a, "--output=", 9)) {
                out_path = a + 9;
                continue;
            }
            if (!strcmp(a, "--type")) {
                if (++i >= argc) {
                    tiu_error_set(TIU_E_USAGE, "--type needs a kind");
                    usage();
                    rc = TIU_E_USAGE;
                    goto done;
                }
                rc = parse_new_kind(argv[i], &kind);
                if (rc != TIU_OK) goto done;
                continue;
            }
            if (!strncmp(a, "--type=", 7)) {
                rc = parse_new_kind(a + 7, &kind);
                if (rc != TIU_OK) goto done;
                continue;
            }
            if (!strcmp(a, "--res")) {
                if (++i >= argc) {
                    tiu_error_set(TIU_E_USAGE, "--res needs [VAR=]IMG");
                    usage();
                    rc = TIU_E_USAGE;
                    goto done;
                }
                res_specs[nres++] = argv[i];
                continue;
            }
            if (!strncmp(a, "--res=", 6)) {
                res_specs[nres++] = a + 6;
                continue;
            }
            tiu_error_set(TIU_E_USAGE, "unknown option %s", a);
            usage();
            rc = TIU_E_USAGE;
            goto done;
        }
        inputs[ninputs++] = a;
    }
    if (ninputs == 0 || !out_path) {
        usage();
        rc = TIU_E_USAGE;
        goto done;
    }
    if (kind == TNS_NEW_AUTO) {
        if (ends_with_ci(inputs[0], ".lua")) kind = TNS_NEW_LUA;
        else if (ends_with_ci(inputs[0], ".py")) kind = TNS_NEW_PY;
        else if (ends_with_ci(inputs[0], ".tib")) kind = TNS_NEW_BASIC;
        else if (ends_with_ci(inputs[0], ".csv")) kind = TNS_NEW_CSV;
        else if (ends_with_ci(inputs[0], ".png") || ends_with_ci(inputs[0], ".bmp")) {
            kind = TNS_NEW_IMG;
        } else {
            kind = TNS_NEW_TEXT;
        }
    }
    if (kind != TNS_NEW_PY && kind != TNS_NEW_IMG && ninputs > 1) {
        tiu_error_set(TIU_E_USAGE, "unexpected argument %s", inputs[1]);
        usage();
        rc = TIU_E_USAGE;
        goto done;
    }
    if (nres > 0 && kind != TNS_NEW_LUA) {
        tiu_error_set(TIU_E_USAGE, "--res is only supported with lua");
        rc = TIU_E_USAGE;
        goto done;
    }
    if (!out_path[0] || !strcmp(out_path, "-")) {
        tiu_error_set(TIU_E_USAGE, "-o needs a file: a document container is binary");
        rc = TIU_E_USAGE;
        goto done;
    }
    rc = guard_destination(out_path, force);
    if (rc != TIU_OK) goto done;

    tiu_zip_now(&dos_time, &dos_date);
    if (kind == TNS_NEW_IMG) {
        nres = ninputs;
        res = tiu_zalloc(nres * sizeof *res);
        if (res == NULL) { rc = TIU_E_IO; goto done; }
        for (k = 0; k < nres; k++) {
            snprintf(res[k].entry, sizeof res[k].entry, "page%zu.bmp", k);
            if (nres == 1) snprintf(res[k].var, sizeof res[k].var, "img");
            else snprintf(res[k].var, sizeof res[k].var, "img%zu", k + 1);
            res[k].path = inputs[k];
        }
    } else if (kind == TNS_NEW_LUA && nres > 0) {
        res = tiu_zalloc(nres * sizeof *res);
        if (res == NULL) { rc = TIU_E_IO; goto done; }
        for (k = 0; k < nres; k++) {
            rc = parse_res_spec(res_specs[k], &res[k]);
            if (rc != TIU_OK) goto done;
        }
    }

    nextra = (kind == TNS_NEW_PY) ? ninputs : nres;
    items = tiu_zalloc((2 + nextra) * sizeof *items);
    if (nextra > 0) extra_bufs = tiu_zalloc(nextra * sizeof *extra_bufs);
    if (items == NULL || (nextra > 0 && extra_bufs == NULL)) {
        rc = TIU_E_IO;
        goto done;
    }

    if (kind == TNS_NEW_TEXT) {
        rc = build_text_prob(inputs[0], &prob, &lines);
    } else if (kind == TNS_NEW_LUA) {
        if (nres > 0) {
            rc = add_img_entries(res, nres, dos_time, dos_date, items + 2, extra_bufs);
        }
        if (rc == TIU_OK) rc = build_lua_prob(inputs[0], res, nres, &prob);
    } else if (kind == TNS_NEW_IMG) {
        tiu_buf lua;
        tiu_buf_init(&lua);
        rc = add_img_entries(res, nres, dos_time, dos_date, items + 2, extra_bufs);
        if (rc == TIU_OK) rc = build_img_viewer_lua(res, nres, &lua);
        if (rc == TIU_OK) {
            rc = build_script_app_prob("Image", lua.data, lua.len, res, nres, &prob);
        }
        tiu_buf_free(&lua);
    } else if (kind == TNS_NEW_BASIC) {
        tiu_buf src;
        tiu_buf_init(&src);
        rc = tiu_buf_read_file(inputs[0], &src);
        if (rc == TIU_OK) rc = tiu_tns_build_basic_prob(inputs[0], src.data, src.len, &prob);
        tiu_buf_free(&src);
    } else if (kind == TNS_NEW_CSV) {
        tiu_buf src;
        tiu_buf_init(&src);
        rc = tiu_buf_read_file(inputs[0], &src);
        if (rc == TIU_OK) rc = tiu_tns_build_sheet_prob(src.data, src.len, &prob);
        tiu_buf_free(&src);
    } else {
        char primary[256];
        primary[0] = '\0';
        rc = add_py_entries(inputs, ninputs, dos_time, dos_date,
                            items + 2, extra_bufs, primary, sizeof primary);
        if (rc == TIU_OK) rc = build_py_prob(primary, &prob);
    }
    if (rc != TIU_OK) goto done;

    rc = build_document_xml(&doc);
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
        tiu_error_set(TIU_E_FORMAT, "%s: %s", inputs[0], detail);
        goto done;
    }

    init_xml_item(&items[0], "Document.xml", dos_time, dos_date, &doc, &pdoc);
    init_xml_item(&items[1], "Problem1.xml", dos_time, dos_date, &prob, &pprob);

    rc = tiu_zip_write(items, 2 + nextra, (uint16_t)TIU_TNS_VERSION_DEFAULT, &out);
    if (rc != TIU_OK) goto done;
    rc = tiu_check_write(out_path);
    if (rc != TIU_OK) goto done;
    if (!tiu_g.dry_run) rc = tiu_write_atomic(out_path, out.data, out.len);
    if (rc != TIU_OK) goto done;
    if (!tiu_g.dry_run) {
        if (kind == TNS_NEW_TEXT) {
            tiu_progress("wrote %s (%zu lines, %zu bytes)", out_path, lines, out.len);
        } else if (kind == TNS_NEW_LUA) {
            tiu_progress("wrote %s (lua, %zu resource(s), %zu bytes)",
                         out_path, nres, out.len);
        } else if (kind == TNS_NEW_IMG) {
            tiu_progress("wrote %s (%zu image(s), %zu bytes)", out_path, nres, out.len);
        } else if (kind == TNS_NEW_BASIC) {
            tiu_progress("wrote %s (basic, %zu bytes)", out_path, out.len);
        } else if (kind == TNS_NEW_CSV) {
            tiu_progress("wrote %s (spreadsheet, %zu bytes)", out_path, out.len);
        } else {
            tiu_progress("wrote %s (%zu python file(s), %zu bytes)",
                         out_path, ninputs, out.len);
        }
    }

done:
    if (extra_bufs != NULL) {
        for (k = 0; k < nextra; k++) tiu_buf_free(&extra_bufs[k]);
    }
    tiu_free(extra_bufs);
    tiu_free(items);
    tiu_free(res);
    tiu_free(res_specs);
    tiu_free(inputs);
    tiu_buf_free(&prob);
    tiu_buf_free(&doc);
    tiu_buf_free(&pdoc);
    tiu_buf_free(&pprob);
    tiu_buf_free(&out);
    return rc;
}

/* ---------------------------------------------------------------- doc new */

/* A document container written from explicit members, not from generated text.
 *
 * Entry order is part of the format, not a preference: Document.xml has to be
 * entry 0 or the calculator does not open the file, the problems follow in
 * numeric order so Problem2 comes before Problem10, and everything else keeps
 * the order it was given in. XML members go through the shared method-13
 * builder, resources through method 8; nothing here assembles a ZIP itself.
 *
 * A source is named by its basename, so "-" can only mean Document.xml: it is
 * the one member a pipe is used for. A name ending in .xml that is neither
 * Document.xml nor a canonical ProblemN.xml is refused rather than packed under
 * a name no reader would take for a member ti knows how to build.
 */

/* Longest entry name that fits a container entry. */
#define TIU_DOC_NEW_NAME 256

typedef struct {
    const char *path;                    /* the file, or "-" for stdin */
    char        name[TIU_DOC_NEW_NAME];  /* entry name, from the basename */
    uint32_t    number;                  /* N of ProblemN.xml */
    uint16_t    method;                  /* 13 for XML members, 8 otherwise */
    bool        document;
    bool        problem;
} doc_src;

/* Case-insensitive ".xml", the rule the container reader uses to decide that an
   entry is XML. */
static bool xml_suffix(const char *name) {
    return ends_with_ci(name, ".xml");
}

/* "Problem" <digits> ".xml", N from 1, no leading zero. */
static bool doc_problem_number(const char *name, uint32_t *out) {
    static const char head[] = "Problem";
    static const char tail[] = ".xml";
    size_t n = sizeof head - 1, i;
    uint64_t v = 0;

    if (strncmp(name, head, n) != 0) return false;
    if (name[n] < '1' || name[n] > '9') return false;
    for (i = n; name[i] >= '0' && name[i] <= '9'; i++) {
        v = v * 10u + (uint64_t)(name[i] - '0');
        if (v > 0xFFFFFFFFu) return false;
    }
    if (strcmp(name + i, tail) != 0) return false;
    *out = (uint32_t)v;
    return true;
}

/* Up to four hex digits, with or without a 0x prefix. The %04X the container
   carries is not a two-value enum, so nothing here validates the number. */
static int doc_new_version(const char *s, uint16_t *out) {
    uint32_t v = 0;
    size_t i = 0;
    int digits = 0;

    if (s[0] == '0' && (s[1] == 'x' || s[1] == 'X')) i = 2;
    for (; s[i] != '\0'; i++) {
        int d;

        if (s[i] >= '0' && s[i] <= '9') d = s[i] - '0';
        else if (s[i] >= 'a' && s[i] <= 'f') d = s[i] - 'a' + 10;
        else if (s[i] >= 'A' && s[i] <= 'F') d = s[i] - 'A' + 10;
        else break;
        if (++digits > 4) break;
        v = v * 16u + (uint32_t)d;
    }
    if (digits == 0 || s[i] != '\0' || v > 0xFFFFu) {
        tiu_error_set(TIU_E_USAGE, "bad version \"%s\": want 1-4 hex digits", s);
        return TIU_E_USAGE;
    }
    *out = (uint16_t)v;
    return TIU_OK;
}

static void doc_new_usage(void) {
    fprintf(stderr, "usage: ti doc new SOURCE... -o FILE [--version HEX] [-f] [-n] [--json]\n");
    fprintf(stderr, "\nSOURCE is a Document.xml, one or more ProblemN.xml, or a resource file.\n");
    fprintf(stderr, "Document.xml is entry 0, the problems follow in numeric order, the rest\n");
    fprintf(stderr, "keep the order given. \"-\" reads Document.xml from stdin.\n");
}

/* The writer renames over the destination, so an existing container is refused
   here unless -f answers, or a real tty says yes. A dry run writes nothing and
   so asks nothing. */
static int doc_new_guard(const char *path, bool force) {
    char answer[8];
    struct stat st;

    if (tiu_g.dry_run || stat(path, &st) != 0) return TIU_OK;
    if (force) {
        fprintf(stderr, "ti: replacing %s\n", path);
        return TIU_OK;
    }
    if (!isatty(STDIN_FILENO)) {
        tiu_error_set(TIU_E_USAGE, "%s exists: pass -f to replace it", path);
        return TIU_E_USAGE;
    }
    fprintf(stderr, "ti: replace %s [y/N] ", path);
    if (fgets(answer, sizeof answer, stdin) == NULL
            || (answer[0] != 'y' && answer[0] != 'Y')) {
        tiu_error_set(TIU_E_USAGE, "aborted");
        return TIU_E_USAGE;
    }
    return TIU_OK;
}

/* What was written, in the shape the other container verbs report: the file,
   the version stamp and one object per entry in entry order. */
static int doc_new_json(const char *path, uint16_t version, const tiu_zip_item *items, size_t n) {
    tiu_json j;
    char ver[5];
    size_t k;

    snprintf(ver, sizeof ver, "%04X", (unsigned)version);
    tiu_json_init(&j);
    tiu_json_obj_open(&j);
    tiu_json_key(&j, "file");
    tiu_json_str(&j, path);
    tiu_json_key(&j, "version");
    tiu_json_str(&j, ver);
    tiu_json_key(&j, "entries");
    tiu_json_arr_open(&j);
    for (k = 0; k < n; k++) {
        char crc[9];

        snprintf(crc, sizeof crc, "%08x", (unsigned)items[k].crc32);
        tiu_json_obj_open(&j);
        tiu_json_key(&j, "name");
        tiu_json_str(&j, items[k].name);
        tiu_json_key(&j, "method");
        tiu_json_uint(&j, items[k].method);
        tiu_json_key(&j, "uncompressed");
        tiu_json_uint(&j, items[k].usize);
        tiu_json_key(&j, "crc32");
        tiu_json_str(&j, crc);
        tiu_json_obj_close(&j);
    }
    tiu_json_arr_close(&j);
    tiu_json_obj_close(&j);
    return tiu_tns_cmd_json_flush(&j);
}

int tiu_cmd_doc_new(int argc, char **argv) {
    const char *out_path = NULL, *version_arg = NULL;
    bool force = false, json = tiu_g.json, opts = true;
    doc_src *src = NULL;
    size_t *order = NULL;
    tiu_zip_item *items = NULL;
    tiu_buf *bufs = NULL;
    tiu_buf out;
    size_t nsrc = 0, doc_index = (size_t)-1, nproblems = 0, k;
    uint16_t version = (uint16_t)TIU_TNS_VERSION_DEFAULT, dos_time = 0, dos_date = 0;
    int i, rc = TIU_OK;

    tiu_buf_init(&out);
    src = tiu_zalloc(((size_t)argc + 1) * sizeof *src);
    order = tiu_zalloc(((size_t)argc + 1) * sizeof *order);
    if (src == NULL || order == NULL) {
        rc = TIU_E_IO;
        goto done;
    }

    for (i = 0; i < argc; i++) {
        const char *a = argv[i];

        if (opts && !strcmp(a, "--")) {
            opts = false;
            continue;
        }
        if (opts && a[0] == '-' && a[1] != '\0') {
            if (!strcmp(a, "-o") || !strcmp(a, "--output")) {
                if (++i >= argc) {
                    tiu_error_set(TIU_E_USAGE, "-o needs a file name");
                    doc_new_usage();
                    rc = TIU_E_USAGE;
                    goto done;
                }
                out_path = argv[i];
                continue;
            }
            if (!strncmp(a, "--output=", 9)) {
                out_path = a + 9;
                continue;
            }
            if (!strcmp(a, "--version") || !strcmp(a, "--doc-version")) {
                if (++i >= argc) {
                    tiu_error_set(TIU_E_USAGE, "%s needs a hex version", a);
                    doc_new_usage();
                    rc = TIU_E_USAGE;
                    goto done;
                }
                version_arg = argv[i];
                continue;
            }
            if (!strncmp(a, "--version=", 10)) {
                version_arg = a + 10;
                continue;
            }
            if (!strncmp(a, "--doc-version=", 14)) {
                version_arg = a + 14;
                continue;
            }
            if (!strcmp(a, "-f") || !strcmp(a, "--force")) {
                force = true;
                continue;
            }
            if (!strcmp(a, "--json")) {
                json = true;
                tiu_g.json = true;
                continue;
            }
            if (!strcmp(a, "-n") || !strcmp(a, "--dry-run")) {
                tiu_g.dry_run = true;
                continue;
            }
            tiu_error_set(TIU_E_USAGE, "unknown option %s", a);
            doc_new_usage();
            rc = TIU_E_USAGE;
            goto done;
        }
        src[nsrc++].path = a;
    }
    if (nsrc == 0 || out_path == NULL) {
        doc_new_usage();
        rc = TIU_E_USAGE;
        goto done;
    }
    if (out_path[0] == '\0' || !strcmp(out_path, "-")) {
        tiu_error_set(TIU_E_USAGE, "-o needs a file: a document container is binary");
        rc = TIU_E_USAGE;
        goto done;
    }
    if (version_arg != NULL) {
        rc = doc_new_version(version_arg, &version);
        if (rc != TIU_OK) goto done;
    }

    for (k = 0; k < nsrc; k++) {
        const char *name = strcmp(src[k].path, "-") == 0 ? "Document.xml"
                                                         : tiu_basename(src[k].path);

        if (name[0] == '\0' || strlen(name) >= sizeof src[k].name) {
            tiu_error_set(TIU_E_USAGE, "%s: no entry name that fits a container", src[k].path);
            rc = TIU_E_USAGE;
            goto done;
        }
        snprintf(src[k].name, sizeof src[k].name, "%s", name);
        if (strcmp(name, "Document.xml") == 0) {
            src[k].document = true;
            src[k].method = 13;
        } else if (doc_problem_number(name, &src[k].number)) {
            src[k].problem = true;
            src[k].method = 13;
        } else if (xml_suffix(name)) {
            tiu_error_set(TIU_E_USAGE, "%s: \"%s\" is neither Document.xml nor ProblemN.xml",
                          src[k].path, name);
            rc = TIU_E_USAGE;
            goto done;
        } else {
            src[k].method = 8;
        }
    }
    for (k = 0; k < nsrc; k++) {
        size_t j;

        for (j = 0; j < k; j++) {
            if (!strcmp(src[j].name, src[k].name)) {
                tiu_error_set(TIU_E_FORMAT, "%s is given twice", src[k].name);
                rc = TIU_E_FORMAT;
                goto done;
            }
        }
        if (src[k].document) doc_index = k;
        if (src[k].problem) nproblems++;
    }
    if (doc_index == (size_t)-1) {
        tiu_error_set(TIU_E_FORMAT, "no Document.xml among the sources");
        rc = TIU_E_FORMAT;
        goto done;
    }
    if (nproblems == 0) {
        tiu_error_set(TIU_E_FORMAT, "no ProblemN.xml among the sources");
        rc = TIU_E_FORMAT;
        goto done;
    }
    rc = doc_new_guard(out_path, force);
    if (rc != TIU_OK) goto done;

    /* Document.xml, then the problems by number, then the rest as given. */
    {
        size_t at = 0;

        order[at++] = doc_index;
        for (k = 0; k < nsrc; k++) {
            size_t pos;

            if (!src[k].problem) continue;
            pos = at;
            while (pos > 1 && src[order[pos - 1]].number > src[k].number) {
                order[pos] = order[pos - 1];
                pos--;
            }
            order[pos] = k;
            at++;
        }
        for (k = 0; k < nsrc; k++) {
            if (!src[k].document && !src[k].problem) order[at++] = k;
        }
    }

    items = tiu_zalloc(nsrc * sizeof *items);
    bufs = tiu_zalloc(nsrc * sizeof *bufs);
    if (items == NULL || bufs == NULL) {
        rc = TIU_E_IO;
        goto done;
    }
    tiu_zip_now(&dos_time, &dos_date);
    for (k = 0; k < nsrc; k++) {
        const doc_src *s = &src[order[k]];
        tiu_zip_item *it = &items[k];
        tiu_buf plain;

        tiu_buf_init(&plain);
        snprintf(it->name, sizeof it->name, "%s", s->name);
        it->method = s->method;
        it->dos_time = dos_time;
        it->dos_date = dos_date;
        rc = tiu_buf_read_file(s->path, &plain);
        if (rc == TIU_OK && plain.len > 0xFFFFFFFFu) {
            tiu_error_set(TIU_E_FORMAT, "%s is too large for a ZIP entry", s->path);
            rc = TIU_E_FORMAT;
        }
        if (rc == TIU_OK) {
            /* crc32 and uncompressed size describe the readable member, the way
               verify reads them back. */
            it->crc32 = tiu_crc32(plain.data, plain.len);
            it->usize = (uint32_t)plain.len;
            if (s->method == 13) {
                tiu_m13_header h;

                rc = tiu_m13_default_header(&h, tiu_tns_new_seed());
                if (rc == TIU_OK) {
                    rc = tiu_tns_build_doc_payload(plain.data, plain.len, &h, &bufs[k]);
                }
            } else {
                rc = tiu_deflate(plain.data, plain.len, 9, &bufs[k]);
            }
        }
        if (rc == TIU_OK) {
            it->data = bufs[k].data;
            it->size = bufs[k].len;
        } else if (rc != TIU_E_IO) {
            /* The codec can only name the format; name the member it refused. */
            char detail[TIU_ERRMSG];

            snprintf(detail, sizeof detail, "%s", tiu_error_str());
            tiu_error_set(rc, "%s: %s", s->path, detail);
        }
        tiu_buf_free(&plain);
        if (rc != TIU_OK) goto done;
    }

    rc = tiu_zip_write(items, nsrc, version, &out);
    if (rc != TIU_OK) goto done;
    rc = tiu_check_write(out_path);
    if (rc != TIU_OK) goto done;
    if (!tiu_g.dry_run) rc = tiu_write_atomic(out_path, out.data, out.len);
    if (rc != TIU_OK) goto done;
    if (json) {
        rc = doc_new_json(out_path, version, items, nsrc);
    } else if (!tiu_g.dry_run) {
        tiu_progress("wrote %zu entries to %s (version %04X)", nsrc, out_path, (unsigned)version);
    }

done:
    if (bufs != NULL) {
        for (k = 0; k < nsrc; k++) tiu_buf_free(&bufs[k]);
    }
    tiu_free(bufs);
    tiu_free(items);
    tiu_free(order);
    tiu_free(src);
    tiu_buf_free(&out);
    return rc;
}
