#include "cli.h"
#include "common/err.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define TIU_VERSION "0.1.0"

static int cmd_todo(int argc, char **argv) {
    (void)argc; (void)argv;
    fprintf(stderr, "tiu: not implemented yet\n");
    return TIU_E_USAGE;
}

/* Implemented in the tns and dev translation units. */
extern int tiu_cmd_tns_info(int, char **);
extern int tiu_cmd_tns_list(int, char **);
extern int tiu_cmd_tns_verify(int, char **);
extern int tiu_cmd_tns_get(int, char **);
extern int tiu_cmd_tns_extract(int, char **);
extern int tiu_cmd_tns_create(int, char **);
extern int tiu_cmd_tns_append(int, char **);
extern int tiu_cmd_tns_delete(int, char **);
extern int tiu_cmd_tns_repack(int, char **);
extern int tiu_cmd_dev_list(int, char **);
extern int tiu_cmd_dev_info(int, char **);
extern int tiu_cmd_dev_ls(int, char **);
extern int tiu_cmd_dev_get(int, char **);
extern int tiu_cmd_dev_put(int, char **);
extern int tiu_cmd_dev_rm(int, char **);
extern int tiu_cmd_dev_mv(int, char **);
extern int tiu_cmd_dev_mkdir(int, char **);
extern int tiu_cmd_dev_df(int, char **);
extern int tiu_cmd_dev_ping(int, char **);

static const tiu_cmd k_cmds[] = {
    { "tns", "list",    "FILE",              "list container entries",              tiu_cmd_tns_list },
    { "tns", "info",    "FILE",              "show container metadata",             tiu_cmd_tns_info },
    { "tns", "extract", "FILE [-C DIR]",     "extract entries to a directory",      tiu_cmd_tns_extract },
    { "tns", "create",  "DIR -o FILE",       "build a container from a directory",  tiu_cmd_tns_create },
    { "tns", "append",  "FILE ENTRY...",     "append files to a container",         tiu_cmd_tns_append },
    { "tns", "delete",  "FILE ENTRY...",     "remove entries from a container",     tiu_cmd_tns_delete },
    { "tns", "get",     "FILE ENTRY -o FILE","write one entry to stdout or a file", tiu_cmd_tns_get },
    { "tns", "verify",  "FILE",              "check structure and checksums",       tiu_cmd_tns_verify },
    { "tns", "repack",  "FILE -o FILE",      "rewrite a container without change",  tiu_cmd_tns_repack },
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
    { "dev", "list",    "",                  "list connected calculators",          tiu_cmd_dev_list },
    { "dev", "info",    "",                  "print the device descriptor",         tiu_cmd_dev_info },
    { "dev", "ls",      "[PATH]",            "list a device directory",             tiu_cmd_dev_ls },
    { "dev", "get",     "PATH [-o FILE]",    "copy a file from the device",         tiu_cmd_dev_get },
    { "dev", "put",     "FILE [-o PATH]",    "copy a file to the device",           tiu_cmd_dev_put },
    { "dev", "rm",      "PATH...",           "delete device files",                 tiu_cmd_dev_rm },
    { "dev", "mv",      "SRC DST",           "move or rename on the device",        tiu_cmd_dev_mv },
    { "dev", "mkdir",   "PATH",              "create a device directory",           tiu_cmd_dev_mkdir },
    { "dev", "df",      "",                  "show device storage usage",           tiu_cmd_dev_df },
    { "dev", "shot",    "[-o FILE]",         "capture the device screen",           cmd_todo },
    { "dev", "key",     "KEY...",            "inject keypad input",                 cmd_todo },
    { "dev", "ping",    "",                  "check that the link is alive",        tiu_cmd_dev_ping },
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
    /* Global options are only recognised before the group name, like git. Once
       the group appears, everything after it belongs to the command, so a
       command-local --version is not eaten by the tool's own --version. */
    for (i = 1; i < argc; i++) {
        const char *a = argv[i];
        if (!strcmp(a, "--")) { i++; break; }
        if (!strcmp(a, "-h") || !strcmp(a, "--help")) {
            usage_all(stdout);
            free(rest);
            return TIU_OK;
        }
        if (!strcmp(a, "-V") || !strcmp(a, "--version")) {
            printf("tiu %s\n", TIU_VERSION);
            free(rest);
            return TIU_OK;
        }
        if (strcmp(a, "--json") && strcmp(a, "--no-color") && strcmp(a, "-q")
            && strcmp(a, "--quiet") && strcmp(a, "-v") && strcmp(a, "--verbose")
            && strcmp(a, "-n") && strcmp(a, "--dry-run")) {
            break;
        }
        if (!strcmp(a, "--json")) tiu_g.json = true;
        else if (!strcmp(a, "--no-color")) tiu_g.color = false;
        else if (!strcmp(a, "-q") || !strcmp(a, "--quiet")) tiu_g.verbose = -1;
        else if (!strcmp(a, "-v") || !strcmp(a, "--verbose")) tiu_g.verbose = 1;
        else if (!strcmp(a, "-n") || !strcmp(a, "--dry-run")) tiu_g.dry_run = true;
    }
    for (; i < argc; i++) rest[nrest++] = argv[i];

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
    if (nrest == 3 && (!strcmp(rest[2], "-h") || !strcmp(rest[2], "--help"))) {
        usage_group(stdout, rest[1]);
        free(rest);
        return TIU_OK;
    }

    cmd = find_cmd(rest[1], rest[2]);
    if (!cmd) {
        fprintf(stderr, "tiu: unknown command: %s %s\n", rest[1], rest[2]);
        usage_group(stderr, rest[1]);
        free(rest);
        return TIU_E_USAGE;
    }
    if (tiu_want_help(nrest - 3, rest + 3)) {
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
