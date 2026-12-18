#ifndef TI_COMMON_ERR_H
#define TI_COMMON_ERR_H
#include "cli.h"
#define TI_ERRMSG 512
typedef struct { int code; char msg[TI_ERRMSG]; } ti_error;
extern ti_error ti_err;
void ti_error_clear(void);
void ti_error_set(int code, const char *fmt, ...);
const char *ti_error_str(void);
#endif
