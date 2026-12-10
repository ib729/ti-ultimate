#include "common/json.h"
#include "common/err.h"
#include <stdio.h>
#include <string.h>

bool tiu_pretty_json(void) { return true; }

void tiu_json_init(tiu_json *j) {
    memset(j, 0, sizeof *j);
    tiu_buf_init(&j->b);
    j->depth = 0;
}

void tiu_json_free(tiu_json *j) { tiu_buf_free(&j->b); }

static void indent(tiu_json *j) {
    int i;
    if (tiu_pretty_json()) {
        tiu_buf_put8(&j->b, '\n');
        for (i = 0; i < j->depth; i++) tiu_buf_append(&j->b, "  ", 2);
    }
}

static void sep(tiu_json *j) {
    if (j->key) { j->key = false; return; }
    if (j->depth <= 0) return;
    if (!j->empty[j->depth - 1]) tiu_buf_put8(&j->b, ',');
    j->empty[j->depth - 1] = false;
    indent(j);
}

bool tiu_json_failed(const tiu_json *j) { return j->failed; }

static bool room(tiu_json *j) {
    if (j->depth + 1 >= TIU_JSON_DEPTH) {
        j->failed = true;
        tiu_error_set(TIU_E_FORMAT, "json: nesting deeper than %d", TIU_JSON_DEPTH - 1);
        return false;
    }
    return true;
}

void tiu_json_obj_open(tiu_json *j) {
    if (!room(j)) return;
    sep(j);
    tiu_buf_put8(&j->b, '{');
    if (j->depth < TIU_JSON_DEPTH) { j->empty[j->depth] = true; }
    j->depth++;
}

void tiu_json_obj_close(tiu_json *j) {
    if (!j->failed && j->depth > 0) j->depth--;
    if (j->depth >= 0 && j->depth < TIU_JSON_DEPTH && !j->empty[j->depth]) indent(j);
    tiu_buf_put8(&j->b, '}');
}

void tiu_json_arr_open(tiu_json *j) {
    if (!room(j)) return;
    sep(j);
    tiu_buf_put8(&j->b, '[');
    if (j->depth < TIU_JSON_DEPTH) { j->empty[j->depth] = true; }
    j->depth++;
}

void tiu_json_arr_close(tiu_json *j) {
    if (!j->failed && j->depth > 0) j->depth--;
    if (j->depth >= 0 && j->depth < TIU_JSON_DEPTH && !j->empty[j->depth]) indent(j);
    tiu_buf_put8(&j->b, ']');
}

void tiu_json_key(tiu_json *j, const char *k) {
    sep(j);
    tiu_buf_put8(&j->b, '"');
    for (; *k; k++) {
        unsigned char c = (unsigned char)*k;
        if (c == '"' || c == '\\') { tiu_buf_put8(&j->b, '\\'); tiu_buf_put8(&j->b, c); }
        else if (c < 0x20) {
            char esc[8];
            snprintf(esc, sizeof esc, "\\u%04x", c);
            tiu_buf_append(&j->b, esc, 6);
        } else tiu_buf_put8(&j->b, c);
    }
    tiu_buf_append(&j->b, "\": ", 3);
    j->key = true;
}

void tiu_json_str(tiu_json *j, const char *v) {
    sep(j);
    if (!v) { tiu_buf_append(&j->b, "null", 4); return; }
    tiu_buf_put8(&j->b, '"');
    for (; *v; v++) {
        unsigned char c = (unsigned char)*v;
        if (c == '"' || c == '\\') { tiu_buf_put8(&j->b, '\\'); tiu_buf_put8(&j->b, c); }
        else if (c < 0x20) {
            char esc[8];
            snprintf(esc, sizeof esc, "\\u%04x", c);
            tiu_buf_append(&j->b, esc, 6);
        } else tiu_buf_put8(&j->b, c);
    }
    tiu_buf_put8(&j->b, '"');
}

void tiu_json_uint(tiu_json *j, uint64_t v) {
    char t[32];
    sep(j);
    snprintf(t, sizeof t, "%llu", (unsigned long long)v);
    tiu_buf_append(&j->b, t, strlen(t));
}

void tiu_json_int(tiu_json *j, int64_t v) {
    char t[32];
    sep(j);
    snprintf(t, sizeof t, "%lld", (long long)v);
    tiu_buf_append(&j->b, t, strlen(t));
}

void tiu_json_bool(tiu_json *j, bool v) {
    sep(j);
    if (v) tiu_buf_append(&j->b, "true", 4);
    else tiu_buf_append(&j->b, "false", 5);
}

void tiu_json_raw(tiu_json *j, const char *js) {
    sep(j);
    tiu_buf_append(&j->b, js, strlen(js));
}

const char *tiu_json_text(tiu_json *j) {
    if (j->failed || !j->b.data) return "";
    tiu_buf_put8(&j->b, '\0');
    return j->b.data ? (const char *)j->b.data : "";
}
