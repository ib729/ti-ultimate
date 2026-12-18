#ifndef TI_CLI_H
#define TI_CLI_H

#include <stdbool.h>
#include <stddef.h>

/* Exit codes. Fixed by AGENTS.md; never add a fifth. */
enum {
    TI_OK = 0,
    TI_E_USAGE = 1,
    TI_E_IO = 2,
    TI_E_FORMAT = 3,
    TI_E_DEVICE = 4
};

typedef int (*ti_fn)(int argc, char **argv);

typedef struct {
    const char *group;
    const char *verb;
    const char *args;
    const char *summary;
    ti_fn fn;
    bool has_json; /* the verb can emit a JSON document on stdout */
} ti_cmd;

typedef struct {
    bool json;
    bool color;
    bool dry_run;
    int  verbose; /* -1 quiet, 0 normal, 1 verbose */
} ti_globals;

extern ti_globals ti_g;

/* Helpers every command may use. */
int  ti_usage_unknown(const ti_cmd *c);
bool ti_want_help(int argc, char **argv);
void ti_progress(const char *fmt, ...);

/* Report a dry run on stderr and return TI_OK; the caller skips the write
   itself under -n. Refuse to modify a container in place without -f or a tty.
   Returns TI_OK when the caller may proceed. */
int ti_check_write(const char *path);
bool ti_pretty_json(void);

#endif
