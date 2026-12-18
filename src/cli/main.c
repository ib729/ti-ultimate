#include "cli.h"
#include "cli/commands.h"
#include "common/alloc.h"
#include "common/err.h"
#include <stdio.h>
#include <string.h>

#define TI_VERSION "0.1.0"

static int cmd_todo(int argc, char **argv) {
    (void)argc; (void)argv;
    fprintf(stderr, "ti: not implemented yet\n");
    return TI_E_USAGE;
}

static const ti_cmd k_cmds[] = {
    { "tns", "list",    "FILE",              "list container entries",              ti_cmd_tns_list,    true },
    { "tns", "ls",      "FILE",              "list container entries",              ti_cmd_tns_list,    true },
    { "tns", "info",    "FILE",              "show container metadata",             ti_cmd_tns_info,    true },
    { "tns", "extract", "FILE [-C DIR]",     "extract entries to a directory",      ti_cmd_tns_extract, false },
    { "tns", "create",  "DIR -o FILE",       "build a container from a directory",  ti_cmd_tns_create,  false },
    { "tns", "append",  "FILE ENTRY...",     "append files to a container",         ti_cmd_tns_append,  false },
    { "tns", "delete",  "FILE ENTRY...",     "remove entries from a container",     ti_cmd_tns_delete,  false },
    { "tns", "get",     "FILE ENTRY -o FILE","write one entry to stdout or a file", ti_cmd_tns_get,     true },
    { "tns", "verify",  "FILE",              "check structure and checksums",       ti_cmd_tns_verify,  true },
    { "tns", "repack",  "FILE -o FILE",      "rewrite a container without change",  ti_cmd_tns_repack,  false },
    { "tns", "new",     "INPUT... -o FILE",  "write a document from source",        ti_cmd_tns_new,     false },
    { "doc", "decode",  "FILE -o FILE",      "expand compressed document XML",      ti_cmd_doc_decode,  true },
    { "doc", "encode",  "FILE -o FILE",      "compress plain document XML",         ti_cmd_doc_encode,  true },
    { "doc", "show",    "FILE",              "print the document tree",             ti_cmd_doc_show,    false },
    { "doc", "pages",   "FILE",              "list pages and widgets",              ti_cmd_doc_pages,   true },
    { "doc", "settings","FILE [-f] [--set KEY VALUE ...]",                          "read or write document settings", ti_cmd_doc_settings, false },
    { "doc", "new",     "SOURCE... -o FILE", "build a document from sources",       ti_cmd_doc_new,     true },
    { "img", "list",    "FILE",              "list image resources",                ti_cmd_img_list,    true },
    { "img", "info",    "ENTRY",             "describe one image resource",         ti_cmd_img_info,    true },
    { "img", "extract", "FILE -o DIR",       "write image resources as PNG or BMP", ti_cmd_img_extract, true },
    { "img", "add",     "FILE --name N PNG", "add an image resource",               ti_cmd_img_add,     false },
    { "img", "rm",      "FILE --name N",     "remove an image resource",            ti_cmd_img_rm,      false },
    { "img", "convert", "IN -o OUT",         "convert between image encodings",     ti_cmd_img_convert, true },
    { "ndless", "create",  "ZEHN --stub FILE -o OUT", "wrap a native binary as a program", ti_cmd_ndless_create, true },
    { "ndless", "info",    "FILE",           "describe a native program",           ti_cmd_ndless_info, true },
    { "ndless", "extract", "FILE -o ZEHN",   "unwrap a native program",             ti_cmd_ndless_extract, true },
    { "dev", "list",    "",                  "list connected calculators",          ti_cmd_dev_list,    true },
    { "dev", "info",    "",                  "print the device descriptor",         ti_cmd_dev_info,    true },
    { "dev", "ls",      "[PATH]",            "list a device directory",             ti_cmd_dev_ls,      true },
    { "dev", "get",     "PATH [-o FILE] [-f]","copy a file from the device",         ti_cmd_dev_get,     true },
    { "dev", "put",     "FILE [-o PATH]",    "copy a file to the device",           ti_cmd_dev_put,     true },
    { "dev", "rm",      "PATH...",           "delete device files",                 ti_cmd_dev_rm,      true },
    { "dev", "mv",      "SRC DST",           "move or rename on the device",        ti_cmd_dev_mv,      true },
    { "dev", "mkdir",   "PATH",              "create a device directory",           ti_cmd_dev_mkdir,   true },
    { "dev", "df",      "",                  "show device storage usage",           ti_cmd_dev_df,      true },
    { "dev", "shot",    "[-o FILE]",         "capture the device screen",           ti_cmd_dev_shot,    true },
    { "dev", "key",     "KEY...",            "inject keypad input",                 ti_cmd_dev_key,     true },
    { "dev", "ping",    "",                  "check that the link is alive",        ti_cmd_dev_ping,    true },
    { "dev", "sendos",  "FILE",              "send an OS bundle to the device",     ti_cmd_dev_sendos,  true },
    { "flash", "info",  "IMAGE",             "describe a flash image",              ti_cmd_flash_info,  true },
    { "flash", "create","--model MODEL -o IMAGE", "assemble a flash image",         ti_cmd_flash_create, true },
};

static size_t cmd_count(void) { return sizeof k_cmds / sizeof k_cmds[0]; }

static void usage_all(FILE *f) {
    size_t i;
    const char *last = "";
    fprintf(f, "usage: ti [global options] <group> <verb> [options]\n\n");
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
    fprintf(f, "\nglobal options must come before the group: ti -q dev ls\n");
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
    fprintf(f, "usage: ti %s <verb> [options]\n\n", group);
    for (i = 0; i < cmd_count(); i++) {
        if (strcmp(k_cmds[i].group, group)) continue;
        fprintf(f, "  %-10s %-24s %s%s\n", k_cmds[i].verb,
                k_cmds[i].args ? k_cmds[i].args : "", k_cmds[i].summary,
                k_cmds[i].fn == cmd_todo ? " (not implemented)" : "");
    }
}

static void usage_cmd(FILE *f, const ti_cmd *c) {
    fprintf(f, "usage: ti %s %s %s\n\n%s\n", c->group, c->verb,
            c->args ? c->args : "", c->summary);
    /* A listed verb with a real argument shape reads as working.  Say so here,
       before the flags are read, rather than only after the work is attempted. */
    if (c->fn == cmd_todo) fprintf(f, "\nthis command is not implemented yet.\n");
}

static const ti_cmd *find_cmd(const char *group, const char *verb) {
    size_t i;
    for (i = 0; i < cmd_count(); i++) {
        if (!strcmp(k_cmds[i].group, group) && !strcmp(k_cmds[i].verb, verb)) return &k_cmds[i];
    }
    return NULL;
}

static bool group_exists(const char *group) {
    size_t i;
    for (i = 0; i < cmd_count(); i++) {
        if (!strcmp(k_cmds[i].group, group)) return true;
    }
    return false;
}

int main(int argc, char **argv) {
    char **rest;
    int nrest = 0, i, rc;
    const ti_cmd *cmd;

    rest = ti_alloc(sizeof(char *) * (size_t)(argc + 1));
    if (!rest) { fprintf(stderr, "ti: out of memory\n"); return TI_E_IO; }
    rest[nrest++] = argv[0];
    /* Global options are only recognised before the group name, like git. Once
       the group appears, everything after it belongs to the command, so a
       command-local --version is not eaten by the tool's own --version. */
    for (i = 1; i < argc; i++) {
        const char *a = argv[i];
        if (!strcmp(a, "--")) { i++; break; }
        if (!strcmp(a, "-h") || !strcmp(a, "--help")) {
            usage_all(stdout);
            ti_free(rest);
            return TI_OK;
        }
        if (!strcmp(a, "-V") || !strcmp(a, "--version")) {
            printf("ti %s\n", TI_VERSION);
            ti_free(rest);
            return TI_OK;
        }
        /* Combined shorts, git style: -qn is -q -n. A lone - is stdin. */
        if (a[0] == '-' && a[1] != '-' && a[1] != '\0') {
            const char *p;
            for (p = a + 1; *p; p++) {
                if (*p == 'q') ti_g.verbose = -1;
                else if (*p == 'v') ti_g.verbose = 1;
                else if (*p == 'n') ti_g.dry_run = true;
                else if (*p == 'h') { usage_all(stdout); ti_free(rest); return TI_OK; }
                else if (*p == 'V') { printf("ti %s\n", TI_VERSION); ti_free(rest); return TI_OK; }
                else {
                    fprintf(stderr, "ti: unknown global option: -%c\n", *p);
                    ti_free(rest);
                    return TI_E_USAGE;
                }
            }
            continue;
        }
        if (strcmp(a, "--json") && strcmp(a, "--no-color") && strcmp(a, "-q")
            && strcmp(a, "--quiet") && strcmp(a, "-v") && strcmp(a, "--verbose")
            && strcmp(a, "-n") && strcmp(a, "--dry-run")) {
            break;
        }
        if (!strcmp(a, "--json")) ti_g.json = true;
        else if (!strcmp(a, "--no-color")) ti_g.color = false;
        else if (!strcmp(a, "-q") || !strcmp(a, "--quiet")) ti_g.verbose = -1;
        else if (!strcmp(a, "-v") || !strcmp(a, "--verbose")) ti_g.verbose = 1;
        else if (!strcmp(a, "-n") || !strcmp(a, "--dry-run")) ti_g.dry_run = true;
    }
    for (; i < argc; i++) rest[nrest++] = argv[i];

    if (nrest < 2) {
        usage_all(stderr);
        ti_free(rest);
        return TI_E_USAGE;
    }
    /* Say a group is unknown instead of printing an empty page for it, and
       keep --help from turning a typo into a success. */
    if (!group_exists(rest[1])) {
        fprintf(stderr, "ti: unknown command or group: %s\n", rest[1]);
        usage_all(stderr);
        ti_free(rest);
        return TI_E_USAGE;
    }

    if (nrest == 2) {
        usage_group(stderr, rest[1]);
        ti_free(rest);
        return TI_E_USAGE;
    }
    if (nrest == 3 && (!strcmp(rest[2], "-h") || !strcmp(rest[2], "--help"))) {
        usage_group(stdout, rest[1]);
        ti_free(rest);
        return TI_OK;
    }

    cmd = find_cmd(rest[1], rest[2]);
    if (!cmd) {
        fprintf(stderr, "ti: unknown command: %s %s\n", rest[1], rest[2]);
        usage_group(stderr, rest[1]);
        ti_free(rest);
        return TI_E_USAGE;
    }
    if (ti_want_help(nrest - 3, rest + 3)) {
        usage_cmd(stdout, cmd);
        ti_free(rest);
        return TI_OK;
    }
    /* --json promises one JSON document on stdout. A verb that cannot keep
       that promise must refuse, not print prose. */
    if (ti_g.json && !cmd->has_json) {
        fprintf(stderr, "ti: %s %s does not support --json\n", cmd->group, cmd->verb);
        ti_free(rest);
        return TI_E_USAGE;
    }

    ti_error_clear();
    rc = cmd->fn(nrest - 3, rest + 3);
    if (rc != TI_OK && ti_err.msg[0]) fprintf(stderr, "ti: %s\n", ti_err.msg);
    ti_free(rest);
    return rc;
}
