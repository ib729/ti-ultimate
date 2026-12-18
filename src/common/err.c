#include "common/err.h"
#include <stdarg.h>
#include <stdio.h>
#include <string.h>

ti_error ti_err = { TI_OK, { 0 } };

void ti_error_clear(void) {
    ti_err.code = TI_OK;
    ti_err.msg[0] = '\0';
}

void ti_error_set(int code, const char *fmt, ...) {
    va_list ap;
    ti_err.code = code;
    va_start(ap, fmt);
    vsnprintf(ti_err.msg, sizeof ti_err.msg, fmt, ap);
    va_end(ap);
}

const char *ti_error_str(void) {
    return ti_err.msg;
}
