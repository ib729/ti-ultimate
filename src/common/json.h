#ifndef TIU_COMMON_JSON_H
#define TIU_COMMON_JSON_H
#include "common/buf.h"
#include <stdbool.h>
#include <stdint.h>
#define TIU_JSON_DEPTH 32
typedef struct {
    tiu_buf b;
    int depth;
    bool empty[TIU_JSON_DEPTH];
    bool key;
    bool failed;
} tiu_json;
void tiu_json_init(tiu_json *j);
void tiu_json_free(tiu_json *j);
void tiu_json_obj_open(tiu_json *j);
void tiu_json_obj_close(tiu_json *j);
void tiu_json_arr_open(tiu_json *j);
void tiu_json_arr_close(tiu_json *j);
void tiu_json_key(tiu_json *j, const char *k);
void tiu_json_str(tiu_json *j, const char *v);
void tiu_json_uint(tiu_json *j, uint64_t v);
void tiu_json_int(tiu_json *j, int64_t v);
void tiu_json_bool(tiu_json *j, bool v);
void tiu_json_raw(tiu_json *j, const char *js);
const char *tiu_json_text(tiu_json *j);
bool tiu_json_failed(const tiu_json *j);
#endif
