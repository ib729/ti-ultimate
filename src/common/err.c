#include "common/err.h"
#include <stdarg.h>
#include <stdio.h>
#include <string.h>

tiu_error tiu_err = { TIU_OK, { 0 } };

void tiu_error_clear(void) {
    tiu_err.code = TIU_OK;
    tiu_err.msg[0] = '\0';
}

void tiu_error_set(int code, const char *fmt, ...) {
    va_list ap;
    tiu_err.code = code;
    va_start(ap, fmt);
    vsnprintf(tiu_err.msg, sizeof tiu_err.msg, fmt, ap);
    va_end(ap);
}

const char *tiu_error_str(void) {
    return tiu_err.msg;
}
