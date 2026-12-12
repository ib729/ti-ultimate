#ifndef TIU_CLI_H
#define TIU_CLI_H

#include <stdbool.h>
#include <stddef.h>

/* Exit codes. Fixed by AGENTS.md; never add a fifth. */
enum {
    TIU_OK = 0,
    TIU_E_USAGE = 1,
    TIU_E_IO = 2,
    TIU_E_FORMAT = 3,
    TIU_E_DEVICE = 4
};

typedef int (*tiu_fn)(int argc, char **argv);

typedef struct {
    const char *group;
    const char *verb;
    const char *args;
    const char *summary;
    tiu_fn fn;
    bool has_json; /* the verb can emit a JSON document on stdout */
} tiu_cmd;

typedef struct {
    bool json;
    bool color;
    bool dry_run;
    int  verbose; /* -1 quiet, 0 normal, 1 verbose */
} tiu_globals;

extern tiu_globals tiu_g;

/* Helpers every command may use. */
int  tiu_usage_unknown(const tiu_cmd *c);
bool tiu_want_help(int argc, char **argv);
void tiu_progress(const char *fmt, ...);

/* Report a dry run on stderr and return TIU_OK; the caller skips the write
   itself under -n. Refuse to modify a container in place without -f or a tty.
   Returns TIU_OK when the caller may proceed. */
int tiu_check_write(const char *path);
bool tiu_pretty_json(void);

#endif
