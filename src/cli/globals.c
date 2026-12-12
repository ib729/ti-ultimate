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
    /* -h and --help, and only before a literal --: after -- nothing is an
       option, so a file called "-h" is still reachable as ti ... -- -h. */
    int i;
    for (i = 0; i < argc; i++) {
        if (!strcmp(argv[i], "--")) return false;
        if (!strcmp(argv[i], "-h") || !strcmp(argv[i], "--help")) return true;
    }
    return false;
}

int tiu_usage_unknown(const tiu_cmd *c) {
    fprintf(stderr, "ti: unexpected argument or option\n");
    fprintf(stderr, "usage: ti %s %s %s\n", c->group, c->verb, c->args ? c->args : "");
    return TIU_E_USAGE;
}

int tiu_check_write(const char *path) {
    /* A dry run is a successful run that changed nothing: say what would have
       been touched, then let the caller skip the write itself. */
    if (tiu_g.dry_run) {
        if (path && *path) fprintf(stderr, "ti: would rewrite %s (-n, nothing done)\n", path);
        else fprintf(stderr, "ti: would write output (-n, nothing done)\n");
    }
    return TIU_OK;
}
