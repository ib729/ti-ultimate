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

/* Every append goes through here: the first failure marks the document dead
   and later appends become no-ops, so a half-built document is never handed
   back as if it were complete. */
static void json_add(tiu_json *j, const void *p, size_t n) {
    if (j->failed) return;
    if (tiu_buf_append(&j->b, p, n) != TIU_OK) {
        j->failed = true;
        if (tiu_err.msg[0] == '\0') tiu_error_set(TIU_E_IO, "json: out of memory");
    }
}

static void indent(tiu_json *j) {
    int i;
    if (tiu_pretty_json()) {
        json_add(j, "\n", 1);
        for (i = 0; i < j->depth; i++) json_add(j, "  ", 2);
    }
}

static void sep(tiu_json *j) {
    if (j->key) { j->key = false; return; }
    if (j->depth <= 0) return;
    if (!j->empty[j->depth - 1]) json_add(j, ",", 1);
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
    json_add(j, "{", 1);
    if (j->depth < TIU_JSON_DEPTH) { j->empty[j->depth] = true; }
    j->depth++;
}

void tiu_json_obj_close(tiu_json *j) {
    if (j->failed) return;
    if (j->depth > 0) j->depth--;
    if (j->depth >= 0 && j->depth < TIU_JSON_DEPTH && !j->empty[j->depth]) indent(j);
    json_add(j, "}", 1);
}

void tiu_json_arr_open(tiu_json *j) {
    if (!room(j)) return;
    sep(j);
    json_add(j, "[", 1);
    if (j->depth < TIU_JSON_DEPTH) { j->empty[j->depth] = true; }
    j->depth++;
}

void tiu_json_arr_close(tiu_json *j) {
    if (j->failed) return;
    if (j->depth > 0) j->depth--;
    if (j->depth >= 0 && j->depth < TIU_JSON_DEPTH && !j->empty[j->depth]) indent(j);
    json_add(j, "]", 1);
}

void tiu_json_key(tiu_json *j, const char *k) {
    if (j->failed) return;
    if (!k) {
        j->failed = true;
        tiu_error_set(TIU_E_USAGE, "json: null key");
        return;
    }
    sep(j);
    json_add(j, "\"", 1);
    for (; *k; k++) {
        unsigned char c = (unsigned char)*k;
        if (c == '\"' || c == '\\') { json_add(j, "\\", 1); json_add(j, &c, 1); }
        else if (c < 0x20) {
            char esc[8];
            snprintf(esc, sizeof esc, "\\u%04x", c);
            json_add(j, esc, 6);
        } else json_add(j, &c, 1);
    }
    json_add(j, "\": ", 3);
    j->key = true;
}

void tiu_json_str(tiu_json *j, const char *v) {
    if (j->failed) return;
    sep(j);
    if (!v) { json_add(j, "null", 4); return; }
    json_add(j, "\"", 1);
    for (; *v; v++) {
        unsigned char c = (unsigned char)*v;
        if (c == '\"' || c == '\\') { json_add(j, "\\", 1); json_add(j, &c, 1); }
        else if (c < 0x20) {
            char esc[8];
            snprintf(esc, sizeof esc, "\\u%04x", c);
            json_add(j, esc, 6);
        } else json_add(j, &c, 1);
    }
    json_add(j, "\"", 1);
}

void tiu_json_uint(tiu_json *j, uint64_t v) {
    char t[32];
    if (j->failed) return;
    sep(j);
    snprintf(t, sizeof t, "%llu", (unsigned long long)v);
    json_add(j, t, strlen(t));
}

void tiu_json_int(tiu_json *j, int64_t v) {
    char t[32];
    if (j->failed) return;
    sep(j);
    snprintf(t, sizeof t, "%lld", (long long)v);
    json_add(j, t, strlen(t));
}

void tiu_json_bool(tiu_json *j, bool v) {
    if (j->failed) return;
    sep(j);
    if (v) json_add(j, "true", 4);
    else json_add(j, "false", 5);
}

void tiu_json_raw(tiu_json *j, const char *js) {
    if (j->failed) return;
    if (!js) {
        j->failed = true;
        tiu_error_set(TIU_E_USAGE, "json: null raw value");
        return;
    }
    sep(j);
    json_add(j, js, strlen(js));
}

const char *tiu_json_text(tiu_json *j) {
    if (j->failed || !j->b.data) return "";
    if (tiu_buf_put8(&j->b, '\0') != TIU_OK) {
        j->failed = true;
        if (tiu_err.msg[0] == '\0') tiu_error_set(TIU_E_IO, "json: out of memory");
        return "";
    }
    return j->b.data ? (const char *)j->b.data : "";
}
