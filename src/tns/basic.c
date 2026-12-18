/* TI-Basic (.tib) -> Problem1.xml (TI.ProgramEditor + <sym> table).
 *
 * A TI-Basic document carries each program twice inside Problem1.xml: once in
 * <sym><e ...> so the calculator's runtime/evaluator knows the symbol, and once
 * inside a TI.ProgramEditor widget (<pe:laststoredexpr> plus an XML-escaped
 * <r2dtotree> AST). Format facts follow tns-tool-wasm/templates/blank_tns_xml/
 * Problem1.xml and editor_XML/xml_updater.py.
 */
#include "tns/basic.h"
#include "common/alloc.h"
#include "common/err.h"
#include "common/str.h"
#include <stdbool.h>
#include <stdio.h>
#include <string.h>

enum basic_vis {
    VIS_NONE = 0,
    VIS_LIBPUB,
    VIS_LIBPRIV
};

typedef struct {
    const char *p;
    size_t      len;
} basic_line;

static int append_lit(tiu_buf *b, const char *s) {
    return tiu_buf_append(b, s, strlen(s));
}

static int append_xml_escaped(tiu_buf *b, const char *s, size_t n) {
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

static size_t utf8_chars(const char *s, size_t n) {
    size_t i, count = 0;

    for (i = 0; i < n; i++) {
        if (((unsigned char)s[i] & 0xC0u) != 0x80u) count++;
    }
    return count;
}

static bool ci_eq_n(const char *a, size_t alen, const char *b) {
    size_t blen = strlen(b);

    if (alen != blen) return false;
    for (size_t i = 0; i < alen; i++) {
        unsigned char ca = (unsigned char)a[i];
        unsigned char cb = (unsigned char)b[i];
        if (ca >= 'A' && ca <= 'Z') ca = (unsigned char)(ca + ('a' - 'A'));
        if (cb >= 'A' && cb <= 'Z') cb = (unsigned char)(cb + ('a' - 'A'));
        if (ca != cb) return false;
    }
    return true;
}

static const char *skip_ws(const char *s, const char *end) {
    while (s < end && (*s == ' ' || *s == '\t')) s++;
    return s;
}

static const char *trim_end_ws(const char *s, const char *end) {
    while (end > s && (end[-1] == ' ' || end[-1] == '\t')) end--;
    return end;
}

static bool is_ident_start(unsigned char c) {
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_';
}

static bool is_ident_char(unsigned char c) {
    return is_ident_start(c) || (c >= '0' && c <= '9');
}

/* Derive a legal TI-Basic symbol name from the input filename when no Define
   line names one explicitly. */
static void fallback_name(const char *path, char *out, size_t cap) {
    const char *base = (!path || strcmp(path, "-") == 0) ? "program" : tiu_basename(path);
    size_t len = 0;

    for (const char *p = base; *p && *p != '.' && len + 1 < cap; p++) {
        unsigned char c = (unsigned char)*p;
        if (len == 0) {
            out[len++] = is_ident_start(c) ? (char)c : '_';
        } else {
            out[len++] = is_ident_char(c) ? (char)c : '_';
        }
    }
    if (len == 0) snprintf(out, cap, "program");
    else out[len] = '\0';
}

/* Parse "Define [LibPub|LibPriv] name(params)=" if present. Returns true and
   fills name/params/vis when matched. */
static bool parse_define_line(const char *p, size_t len, enum basic_vis *vis,
                              char *name, size_t name_cap,
                              char *params, size_t params_cap) {
    const char *end = trim_end_ws(p, p + len);
    const char *cur = skip_ws(p, end);
    const char *lp, *rp, *nend;

    if ((size_t)(end - cur) < 7 || !ci_eq_n(cur, 6, "define") ||
        (cur[6] != ' ' && cur[6] != '\t')) {
        return false;
    }
    cur = skip_ws(cur + 6, end);

    *vis = VIS_NONE;
    if ((size_t)(end - cur) >= 7 && ci_eq_n(cur, 6, "libpub") &&
        (cur[6] == ' ' || cur[6] == '\t')) {
        *vis = VIS_LIBPUB;
        cur = skip_ws(cur + 6, end);
    } else if ((size_t)(end - cur) >= 8 && ci_eq_n(cur, 7, "libpriv") &&
               (cur[7] == ' ' || cur[7] == '\t')) {
        *vis = VIS_LIBPRIV;
        cur = skip_ws(cur + 7, end);
    }

    lp = memchr(cur, '(', (size_t)(end - cur));
    if (lp == NULL) return false;
    nend = trim_end_ws(cur, lp);
    if (nend == cur || (size_t)(nend - cur) >= name_cap) return false;

    rp = memchr(lp + 1, ')', (size_t)(end - (lp + 1)));
    if (rp == NULL) return false;
    {
        const char *eq = skip_ws(rp + 1, end);
        if (eq >= end || *eq != '=' || skip_ws(eq + 1, end) != end) return false;
    }
    if ((size_t)(rp - (lp + 1)) >= params_cap) return false;

    memcpy(name, cur, (size_t)(nend - cur));
    name[nend - cur] = '\0';
    memcpy(params, lp + 1, (size_t)(rp - (lp + 1)));
    params[rp - (lp + 1)] = '\0';
    return true;
}

/* Trim an optional leading ':' statement marker (with surrounding spaces) for
   keyword detection such as :Prgm or :EndPrgm. */
static void strip_colon_ws(const basic_line *ln, const char **out_p, size_t *out_len) {
    const char *end = trim_end_ws(ln->p, ln->p + ln->len);
    const char *cur = skip_ws(ln->p, end);

    if (cur < end && *cur == ':') cur = skip_ws(cur + 1, end);
    *out_p = cur;
    *out_len = (size_t)(end - cur);
}

/* Split raw bytes into lines on CRLF, CR, or LF; reject NUL bytes. */
static int split_lines(const uint8_t *src, size_t len, basic_line **out, size_t *count) {
    size_t i, cap = 16, n = 0;
    basic_line *lines;

    for (i = 0; i < len; i++) {
        if (src[i] == '\0') {
            tiu_error_set(TIU_E_FORMAT, "ti-basic source contains a NUL byte");
            return TIU_E_FORMAT;
        }
    }
    lines = tiu_zalloc(cap * sizeof *lines);
    if (lines == NULL) return TIU_E_IO;

    i = 0;
    for (;;) {
        size_t start = i;
        while (i < len && src[i] != '\n' && src[i] != '\r') i++;
        if (n == cap) {
            basic_line *grown;
            cap *= 2;
            grown = tiu_realloc(lines, cap * sizeof *lines);
            if (grown == NULL) {
                tiu_free(lines);
                return TIU_E_IO;
            }
            lines = grown;
        }
        lines[n].p = (const char *)src + start;
        lines[n].len = i - start;
        n++;
        if (i >= len) break;
        i += (src[i] == '\r' && i + 1 < len && src[i + 1] == '\n') ? 2u : 1u;
        if (i == len) break; /* trailing newline ends the last statement cleanly */
    }
    *out = lines;
    *count = n;
    return TIU_OK;
}

/* Append Prgm/Func + CR-colon-separated body lines + EndPrgm/EndFunc using
   literal "&#13;" escapes so XML parsers preserve TI's CR line breaks. */
static int append_ti_serialized(tiu_buf *b, bool is_func, const basic_line *body, size_t nbody) {
    const char *kw_open = is_func ? "Func" : "Prgm";
    const char *kw_close = is_func ? "EndFunc" : "EndPrgm";
    int rc = tiu_buf_append(b, kw_open, strlen(kw_open));

    if (rc != TIU_OK) return rc;
    if (nbody == 0) {
        rc = tiu_buf_append(b, "&#13;:", 6);
        if (rc != TIU_OK) return rc;
    } else {
        for (size_t i = 0; i < nbody; i++) {
            const char *p = body[i].p;
            size_t len = body[i].len;
            if (len > 0 && p[0] == ':') {
                p++;
                len--;
            }
            rc = tiu_buf_append(b, "&#13;:", 6);
            if (rc == TIU_OK) rc = append_xml_escaped(b, p, len);
            if (rc != TIU_OK) return rc;
        }
    }
    return tiu_buf_appendf(b, "&#13;:%s", kw_close);
}

static int build_editor_tree(const char *name, const char *params, enum basic_vis vis,
                             bool is_func, const basic_line *body, size_t nbody,
                             tiu_buf *tree) {
    static const char fmt_mgr[] =
        "<r2dtotree version=\"1\"><formatManager tableSize=\"2\" capacity=\"10\">"
        "<formatEntry entryIndex=\"0\" entryID=\"0\" entryRefCnt=\"1\" tc=\"0\" "
        "fc=\"268435199\" fs=\"15\" fst=\"1\" cc=\"0\" fest=\"0\" feun=\"0\" "
        "fesub=\"0\" fesup=\"0\" fn0=\"TI-Nspire\"></formatEntry>"
        "<formatEntry entryIndex=\"1\" entryID=\"1\" entryRefCnt=\"1\" tc=\"254\" "
        "fc=\"268435199\" fs=\"15\" fst=\"0\" cc=\"0\" fest=\"0\" feun=\"0\" "
        "fesub=\"0\" fesup=\"0\" fn0=\"TI-Nspire\"></formatEntry></formatManager>"
        "<node name=\"0el\" id0=\"7\">"
        "<leaf name=\"0text\" hide=\"1\" np=\"1\" id0=\"7\" pp0=\"0\"/>"
        "<node name=\"0mlstatement\"><node name=\"0el\" id0=\"6\">";
    const char *vis_str = vis == VIS_LIBPUB ? "LibPub " :
                          vis == VIS_LIBPRIV ? "LibPriv " : "";
    size_t vis_len = strlen(vis_str);
    size_t name_chars = utf8_chars(name, strlen(name));
    size_t param_chars = utf8_chars(params, strlen(params));
    const char *block = is_func ? "0func" : "0prgm";
    int rc;

    rc = tiu_buf_append(tree, fmt_mgr, sizeof fmt_mgr - 1);
    if (rc == TIU_OK) {
        rc = tiu_buf_appendf(tree,
                             "<leaf name=\"0text\" readonly=\"1\" np=\"2\" id0=\"6\" "
                             "pp0=\"7\" id1=\"0\" pp1=\"%zu\">Define %s",
                             vis_len + name_chars, vis_str);
    }
    if (rc == TIU_OK) rc = append_xml_escaped(tree, name, strlen(name));
    if (rc == TIU_OK) {
        rc = tiu_buf_appendf(tree,
                             "</leaf><leaf name=\"0paren\" id0=\"7\" readonly=\"1\" "
                             "data=\"0\">(</leaf><leaf name=\"0text\" np=\"1\" "
                             "id0=\"7\" pp0=\"%zu\">",
                             param_chars);
    }
    if (rc == TIU_OK) rc = append_xml_escaped(tree, params, strlen(params));
    if (rc == TIU_OK) {
        rc = tiu_buf_appendf(tree,
                             "</leaf><leaf name=\"0paren\" id0=\"7\" readonly=\"1\" "
                             "data=\"2147483648\">)</leaf><leaf name=\"0text\" "
                             "readonly=\"1\" np=\"1\" id0=\"6\" pp0=\"1\">=</leaf>"
                             "</node>\\:<node name=\"0el\" id0=\"6\">"
                             "<leaf name=\"0text\" hide=\"1\" np=\"1\" id0=\"7\" "
                             "pp0=\"0\"/><node name=\"%s\" readonly=\"1\">",
                             block);
    }
    if (rc != TIU_OK) return rc;

    if (nbody == 0) {
        rc = append_lit(tree,
                        "<node name=\"0el\" id0=\"6\"><leaf name=\"0text\" "
                        "np=\"1\" id0=\"6\" pp0=\"0\"><cursor index=\"1\"/></leaf>"
                        "</node>");
        if (rc != TIU_OK) return rc;
    } else {
        for (size_t i = 0; i < nbody; i++) {
            const char *p = body[i].p;
            size_t len = body[i].len;
            if (len > 0 && p[0] == ':') {
                p++;
                len--;
            }
            rc = tiu_buf_appendf(tree,
                                 "<node name=\"0el\" id0=\"6\"><leaf name=\"0text\" "
                                 "np=\"1\" id0=\"6\" pp0=\"%zu\">",
                                 utf8_chars(p, len));
            if (rc == TIU_OK && i == 0) {
                rc = append_lit(tree, "<cursor index=\"1\"/>");
            }
            if (rc == TIU_OK) rc = append_xml_escaped(tree, p, len);
            if (rc == TIU_OK) rc = append_lit(tree, "</leaf></node>");
            if (rc != TIU_OK) return rc;
        }
    }

    return append_lit(tree,
                      "</node><leaf name=\"0text\" hide=\"1\" np=\"1\" id0=\"7\" "
                      "pp0=\"0\"/></node></node><leaf name=\"0text\" hide=\"1\" "
                      "np=\"1\" id0=\"7\" pp0=\"0\"/></node></r2dtotree>");
}

int tiu_tns_build_basic_prob(const char *source_path, const uint8_t *src, size_t len,
                             tiu_buf *prob_out) {
    basic_line *lines = NULL;
    size_t nlines = 0, start = 0, end = 0;
    enum basic_vis vis = VIS_NONE;
    char name[128], params[256];
    bool is_func = false;
    const char *kw;
    size_t kw_len;
    tiu_buf tree;
    int rc;

    name[0] = '\0';
    params[0] = '\0';
    tiu_buf_init(&tree);

    rc = split_lines(src, len, &lines, &nlines);
    if (rc != TIU_OK) goto done;

    if (nlines > 0 && parse_define_line(lines[0].p, lines[0].len, &vis,
                                        name, sizeof name, params, sizeof params)) {
        start = 1;
    } else {
        fallback_name(source_path, name, sizeof name);
    }

    end = nlines;
    if (start < end) {
        strip_colon_ws(&lines[start], &kw, &kw_len);
        if (ci_eq_n(kw, kw_len, "func")) {
            is_func = true;
            start++;
        } else if (ci_eq_n(kw, kw_len, "prgm")) {
            start++;
        }
    }
    if (start < end) {
        strip_colon_ws(&lines[end - 1], &kw, &kw_len);
        if ((is_func && ci_eq_n(kw, kw_len, "endfunc")) ||
            (!is_func && ci_eq_n(kw, kw_len, "endprgm"))) {
            end--;
        }
    }

    {
        const basic_line *body = lines + start;
        size_t nbody = end - start;
        const char *sym_t = is_func ? "6" : "7";
        const char *sym_f = vis == VIS_LIBPUB ? "65536" :
                            vis == VIS_LIBPRIV ? "196608" : "0";
        const char *vis_str = vis == VIS_LIBPUB ? "LibPub " :
                              vis == VIS_LIBPRIV ? "LibPriv " : "";
        const char *type_str = is_func ? "Func" : "Prgm";

        rc = build_editor_tree(name, params, vis, is_func, body, nbody, &tree);
        if (rc != TIU_OK) goto done;

        rc = tiu_buf_appendf(prob_out,
                             "<?xml version=\"1.0\" encoding=\"UTF-8\" ?>"
                             "<prob xmlns=\"urn:TI.Problem\" ver=\"1.0\" pbname=\"Basic\">"
                             "<sym><e t=\"%s\" f=\"%s\" c=\"0\"><n>",
                             sym_t, sym_f);
        if (rc == TIU_OK) rc = append_xml_escaped(prob_out, name, strlen(name));
        if (rc == TIU_OK) rc = append_lit(prob_out, "</n><p>");
        if (rc == TIU_OK) rc = append_xml_escaped(prob_out, params, strlen(params));
        if (rc == TIU_OK) rc = append_lit(prob_out, "</p><v>");
        if (rc == TIU_OK) rc = append_ti_serialized(prob_out, is_func, body, nbody);
        if (rc == TIU_OK) {
            rc = tiu_buf_appendf(prob_out,
                                 "</v></e></sym><card clay=\"0\" h1=\"10000\" h2=\"10000\" "
                                 "w1=\"10000\" w2=\"10000\"><isDummyCard>0</isDummyCard>"
                                 "<flag>0</flag><wdgt xmlns:pe=\"urn:TI.ProgramEditor\" "
                                 "type=\"TI.ProgramEditor\" ver=\"1.0\"><pe:data>"
                                 "<pe:dirty>1</pe:dirty><pe:visibility>%s</pe:visibility>"
                                 "<pe:name>",
                                 vis_str);
        }
        if (rc == TIU_OK) rc = append_xml_escaped(prob_out, name, strlen(name));
        if (rc == TIU_OK) {
            rc = tiu_buf_appendf(prob_out,
                                 "</pe:name><pe:type>%s</pe:type><pe:laststoredexpr>"
                                 "Define %s",
                                 type_str, vis_str);
        }
        if (rc == TIU_OK) rc = append_xml_escaped(prob_out, name, strlen(name));
        if (rc == TIU_OK) rc = append_lit(prob_out, "(");
        if (rc == TIU_OK) rc = append_xml_escaped(prob_out, params, strlen(params));
        if (rc == TIU_OK) rc = append_lit(prob_out, ")=\n");
        if (rc == TIU_OK) rc = append_ti_serialized(prob_out, is_func, body, nbody);
        if (rc == TIU_OK) rc = append_lit(prob_out, "</pe:laststoredexpr><pe:editor>");
        if (rc == TIU_OK) rc = append_xml_escaped(prob_out, (const char *)tree.data, tree.len);
        if (rc == TIU_OK) {
            rc = append_lit(prob_out,
                            "</pe:editor></pe:data><pe:mFlags>1024</pe:mFlags>"
                            "<pe:value>6</pe:value></wdgt></card></prob>");
        }
    }

done:
    tiu_free(lines);
    tiu_buf_free(&tree);
    return rc;
}
