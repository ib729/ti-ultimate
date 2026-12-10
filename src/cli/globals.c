#include "cli.h"
#include <stdarg.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

/* Process-wide option state and the helpers every command shares. Kept out of
   main.c so tests can link the command code without dragging in main(). */

tiu_globals tiu_g = { false, true, false, 0 };

void tiu_progress(const char *fmt, ...) {
    va_list ap;
    if (tiu_g.verbose < 0) return;
    va_start(ap, fmt);
    vfprintf(stderr, fmt, ap);
    va_end(ap);
    fputc('\n', stderr);
}

bool tiu_want_help(int argc, char **argv) {
    /* Only --help, and only before a literal --: "-h" in a command's arguments
       may be a filename, and after -- nothing is an option. */
    int i;
    for (i = 0; i < argc; i++) {
        if (!strcmp(argv[i], "--")) return false;
        if (!strcmp(argv[i], "--help")) return true;
    }
    return false;
}

int tiu_usage_unknown(const tiu_cmd *c) {
    fprintf(stderr, "tiu: unexpected argument or option\n");
    fprintf(stderr, "usage: tiu %s %s %s\n", c->group, c->verb, c->args ? c->args : "");
    return TIU_E_USAGE;
}

int tiu_check_write(const char *path) {
    if (tiu_g.dry_run) {
        if (path && *path) fprintf(stderr, "tiu: would rewrite %s (-n, nothing done)\n", path);
        else fprintf(stderr, "tiu: would write output (-n, nothing done)\n");
        return TIU_E_USAGE;
    }
    return TIU_OK;
}
