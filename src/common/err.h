#ifndef TIU_COMMON_ERR_H
#define TIU_COMMON_ERR_H
#include "cli.h"
#define TIU_ERRMSG 512
typedef struct { int code; char msg[TIU_ERRMSG]; } tiu_error;
extern tiu_error tiu_err;
void tiu_error_clear(void);
void tiu_error_set(int code, const char *fmt, ...);
const char *tiu_error_str(void);
#endif
