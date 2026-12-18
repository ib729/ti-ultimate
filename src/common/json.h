#ifndef TI_COMMON_JSON_H
#define TI_COMMON_JSON_H
#include "common/buf.h"
#include <stdbool.h>
#include <stdint.h>
#define TI_JSON_DEPTH 32
typedef struct {
    ti_buf b;
    int depth;
    bool empty[TI_JSON_DEPTH];
    bool key;
    bool failed;
} ti_json;
void ti_json_init(ti_json *j);
void ti_json_free(ti_json *j);
void ti_json_obj_open(ti_json *j);
void ti_json_obj_close(ti_json *j);
void ti_json_arr_open(ti_json *j);
void ti_json_arr_close(ti_json *j);
void ti_json_key(ti_json *j, const char *k);
void ti_json_str(ti_json *j, const char *v);
void ti_json_uint(ti_json *j, uint64_t v);
void ti_json_int(ti_json *j, int64_t v);
void ti_json_bool(ti_json *j, bool v);
void ti_json_raw(ti_json *j, const char *js);
const char *ti_json_text(ti_json *j);
bool ti_json_failed(const ti_json *j);
#endif
