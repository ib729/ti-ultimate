#include "cli.h"
#include "common/err.h"
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define TIU_VERSION "0.1.0"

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
    int i;
    for (i = 0; i < argc; i++) {
        if (!strcmp(argv[i], "-h") || !strcmp(argv[i], "--help")) return true;
    }
    return false;
}

int tiu_usage_unknown(const tiu_cmd *c) {
    fprintf(stderr, "tiu: unexpected argument or option\n");
    fprintf(stderr, "usage: tiu %s %s %s\n", c->group, c->verb, c->args ? c->args : "");
    return TIU_E_USAGE;
}

static int cmd_todo(int argc, char **argv) {
    (void)argc; (void)argv;
    fprintf(stderr, "tiu: not implemented yet\n");
    return TIU_E_USAGE;
}

static const tiu_cmd k_cmds[] = {
    { "tns", "list",    "FILE",              "list container entries",              cmd_todo },
    { "tns", "info",    "FILE",              "show container metadata",             cmd_todo },
    { "tns", "extract", "FILE [-C DIR]",     "extract entries to a directory",      cmd_todo },
    { "tns", "create",  "DIR -o FILE",       "build a container from a directory",  cmd_todo },
    { "tns", "append",  "FILE ENTRY...",     "append files to a container",         cmd_todo },
    { "tns", "delete",  "FILE ENTRY...",     "remove entries from a container",     cmd_todo },
    { "tns", "get",     "FILE ENTRY -o FILE","write one entry to stdout or a file", cmd_todo },
    { "tns", "verify",  "FILE",              "check structure and checksums",       cmd_todo },
    { "tns", "repack",  "FILE -o FILE",      "rewrite a container without change",  cmd_todo },
    { "doc", "decode",  "FILE -o FILE",      "expand compressed document XML",      cmd_todo },
    { "doc", "encode",  "FILE -o FILE",      "compress plain document XML",         cmd_todo },
    { "doc", "show",    "FILE",              "print the document tree",             cmd_todo },
    { "doc", "pages",   "FILE",              "list pages and widgets",              cmd_todo },
    { "doc", "settings","FILE",              "read or write document settings",     cmd_todo },
    { "doc", "new",     "SOURCE... -o FILE", "build a document from sources",       cmd_todo },
    { "img", "list",    "FILE",              "list image resources",                cmd_todo },
    { "img", "info",    "ENTRY",             "describe one image resource",         cmd_todo },
    { "img", "extract", "FILE -o DIR",       "write image resources as PNG or BMP", cmd_todo },
    { "img", "add",     "FILE --name N PNG", "add an image resource",               cmd_todo },
    { "img", "rm",      "FILE --name N",     "remove an image resource",            cmd_todo },
    { "img", "convert", "IN -o OUT",         "convert between image encodings",     cmd_todo },
    { "ndless", "pack",    "ELF -o FILE",    "wrap a native binary as a program",   cmd_todo },
    { "ndless", "info",    "FILE",           "describe a native program",           cmd_todo },
    { "ndless", "extract", "FILE -o FILE",   "unwrap a native program",             cmd_todo },
    { "dev", "list",    "",                  "list connected calculators",          cmd_todo },
    { "dev", "info",    "",                  "print the device descriptor",         cmd_todo },
    { "dev", "ls",      "[PATH]",            "list a device directory",             cmd_todo },
    { "dev", "get",     "PATH [-o FILE]",    "copy a file from the device",         cmd_todo },
    { "dev", "put",     "FILE [-o PATH]",    "copy a file to the device",           cmd_todo },
    { "dev", "rm",      "PATH...",           "delete device files",                 cmd_todo },
    { "dev", "mv",      "SRC DST",           "move or rename on the device",        cmd_todo },
    { "dev", "mkdir",   "PATH",              "create a device directory",           cmd_todo },
    { "dev", "df",      "",                  "show device storage usage",           cmd_todo },
    { "dev", "shot",    "[-o FILE]",         "capture the device screen",           cmd_todo },
    { "dev", "key",     "KEY...",            "inject keypad input",                 cmd_todo },
    { "dev", "ping",    "",                  "check that the link is alive",        cmd_todo },
    { "dev", "sendos",  "FILE",              "send an OS bundle to the device",     cmd_todo },
    { "flash", "info",  "IMAGE",             "describe a flash image",              cmd_todo },
    { "flash", "create","-o IMAGE",          "assemble a flash image",              cmd_todo },
};

static size_t cmd_count(void) { return sizeof k_cmds / sizeof k_cmds[0]; }

static void usage_all(FILE *f) {
    size_t i;
    const char *last = "";
    fprintf(f, "usage: tiu [global options] <group> <verb> [options]\n\n");
    fprintf(f, "groups:\n");
    for (i = 0; i < cmd_count(); i++) {
        size_t j;
        int first = 1;
        if (!strcmp(k_cmds[i].group, last)) continue;
        last = k_cmds[i].group;
        fprintf(f, "  %-8s", last);
        for (j = 0; j < cmd_count(); j++) {
            if (strcmp(k_cmds[j].group, last)) continue;
            fprintf(f, "%s%s", first ? " " : ", ", k_cmds[j].verb);
            first = 0;
        }
        fputc('\n', f);
    }
    fprintf(f, "\nglobal options:\n");
    fprintf(f, "  -h, --help      show help\n");
    fprintf(f, "  -V, --version   show version\n");
    fprintf(f, "  --json          machine-readable output on stdout\n");
    fprintf(f, "  --no-color      disable colour\n");
    fprintf(f, "  -q, --quiet     suppress progress\n");
    fprintf(f, "  -v, --verbose   more diagnostics\n");
    fprintf(f, "  -n, --dry-run   report what would change\n");
}

static void usage_group(FILE *f, const char *group) {
    size_t i;
    fprintf(f, "usage: tiu %s <verb> [options]\n\n", group);
    for (i = 0; i < cmd_count(); i++) {
        if (strcmp(k_cmds[i].group, group)) continue;
        fprintf(f, "  %-10s %-24s %s\n", k_cmds[i].verb,
                k_cmds[i].args ? k_cmds[i].args : "", k_cmds[i].summary);
    }
}

static void usage_cmd(FILE *f, const tiu_cmd *c) {
    fprintf(f, "usage: tiu %s %s %s\n\n%s\n", c->group, c->verb,
            c->args ? c->args : "", c->summary);
}

static const tiu_cmd *find_cmd(const char *group, const char *verb) {
    size_t i;
    for (i = 0; i < cmd_count(); i++) {
        if (!strcmp(k_cmds[i].group, group) && !strcmp(k_cmds[i].verb, verb)) return &k_cmds[i];
    }
    return NULL;
}

int main(int argc, char **argv) {
    char **rest;
    int nrest = 0, i, rc;
    const tiu_cmd *cmd;

    rest = malloc(sizeof(char *) * (size_t)(argc + 1));
    if (!rest) { fprintf(stderr, "tiu: out of memory\n"); return TIU_E_IO; }
    rest[nrest++] = argv[0];
    for (i = 1; i < argc; i++) {
        const char *a = argv[i];
        if (!strcmp(a, "--json")) tiu_g.json = true;
        else if (!strcmp(a, "--no-color")) tiu_g.color = false;
        else if (!strcmp(a, "-q") || !strcmp(a, "--quiet")) tiu_g.verbose = -1;
        else if (!strcmp(a, "-v") || !strcmp(a, "--verbose")) tiu_g.verbose = 1;
        else if (!strcmp(a, "-n") || !strcmp(a, "--dry-run")) tiu_g.dry_run = true;
        else if (!strcmp(a, "-V") || !strcmp(a, "--version")) {
            printf("tiu %s\n", TIU_VERSION);
            free(rest);
            return TIU_OK;
        } else if (!strcmp(a, "-h") || !strcmp(a, "--help")) {
            usage_all(stdout);
            free(rest);
            return TIU_OK;
        } else rest[nrest++] = argv[i];
    }

    if (nrest < 2) {
        usage_all(stderr);
        free(rest);
        return TIU_E_USAGE;
    }

    if (nrest == 2) {
        usage_group(stderr, rest[1]);
        free(rest);
        return TIU_E_USAGE;
    }

    cmd = find_cmd(rest[1], rest[2]);
    if (!cmd) {
        fprintf(stderr, "tiu: unknown command: %s %s\n", rest[1], rest[2]);
        usage_group(stderr, rest[1]);
        free(rest);
        return TIU_E_USAGE;
    }
    if (tiu_want_help(argc, argv)) {
        usage_cmd(stdout, cmd);
        free(rest);
        return TIU_OK;
    }

    tiu_error_clear();
    rc = cmd->fn(nrest - 3, rest + 3);
    if (rc != TIU_OK && tiu_err.msg[0]) fprintf(stderr, "tiu: %s\n", tiu_err.msg);
    free(rest);
    return rc;
}
