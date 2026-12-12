/* ti doc encode -- plain XML into a raw TIXC0100 token stream.
 *
 * A thin front end over tiu_tixc_encode (src/tixc/tixc.h): one input file, one
 * required output, nothing else. The stream carries the input document byte
 * for byte, so decode(encode(x)) == x; nothing is pretty-printed, re-ordered
 * or otherwise normalised behind the user's back.
 *
 * The codec takes a subset of XML, not XML at large, and this verb refuses
 * rather than rewrites: the input must open with a literal
 * <?xml version="..." encoding="UTF-8" ?> declaration, hold one root element,
 * quote its attributes with double quotes, and carry no comments, DOCTYPE or
 * processing instructions, which the token stream has no encoding for. CDATA
 * sections and a leading UTF-8 BOM (which is dropped) are accepted. Anything
 * else is a format error naming the file.
 *
 * The destination is only touched after a successful encode, and then through
 * a sibling temp file that is renamed into place, so a failure never leaves
 * half a stream behind. An existing destination is refused without -f; -n
 * reports the write it would have done and exits without writing.
 */
#include "cli.h"
#include "common/buf.h"
#include "common/err.h"
#include "common/json.h"
#include "common/str.h"
#include "tixc/tixc.h"
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>

static void usage(void) {
    fprintf(stderr, "usage: ti doc encode FILE -o FILE [-f]\n");
    fprintf(stderr, "\nFILE is plain document XML; '-' reads stdin or writes stdout.\n");
    fprintf(stderr, "The XML must open with <?xml version=\"...\" encoding=\"UTF-8\" ?> and use\n");
    fprintf(stderr, "only what the TIXC stream carries: one root, double-quoted attributes,\n");
    fprintf(stderr, "CDATA. Comments, DOCTYPE and processing instructions have no encoding.\n");
}

/* The writer renames over an existing file, so a destination that must survive
   has to be refused here, before any bytes move. */
static int guard_destination(const char *out_path, bool force) {
    struct stat st;

    if (!strcmp(out_path, "-")) return TIU_OK;
    if (tiu_g.dry_run) return TIU_OK;      /* tiu_check_write reports this run */
    if (stat(out_path, &st) != 0) return TIU_OK;
    if (!force) {
        tiu_error_set(TIU_E_USAGE, "%s exists: pass -f to replace it", out_path);
        return TIU_E_USAGE;
    }
    /* A forced replacement destroys a file: say which, while it is still there. */
    fprintf(stderr, "ti: replacing %s\n", out_path);
    return TIU_OK;
}

/* One JSON document, after the data is safely on disk; the named-output guard
   has already made sure stdout carries no payload bytes. */
static int emit_json(const char *in_path, const char *out_path, size_t out_bytes) {
    tiu_json j;
    int rc = TIU_OK;

    tiu_json_init(&j);
    tiu_json_obj_open(&j);
    tiu_json_key(&j, "path");
    tiu_json_str(&j, in_path);
    tiu_json_key(&j, "output");
    tiu_json_str(&j, out_path);
    tiu_json_key(&j, "bytes");
    tiu_json_uint(&j, out_bytes);
    tiu_json_obj_close(&j);
    if (printf("%s\n", tiu_json_text(&j)) < 0) {
        tiu_error_set(TIU_E_IO, "write error on stdout");
        rc = TIU_E_IO;
    }
    tiu_json_free(&j);
    return rc;
}

int tiu_cmd_doc_encode(int argc, char **argv) {
    const char *in_path = NULL, *out_path = NULL;
    bool json = tiu_g.json, force = false, opts = true;
    tiu_buf in, out;
    char size[24];
    int i, rc, npos = 0;

    for (i = 0; i < argc; i++) {
        const char *a = argv[i];
        if (opts && !strcmp(a, "--")) {
            opts = false;
            continue;
        }
        if (opts && a[0] == '-' && a[1] != '\0') {
            if (!strcmp(a, "--json")) {
                json = true;
                tiu_g.json = true;
                continue;
            }
            if (!strcmp(a, "-f") || !strcmp(a, "--force")) {
                force = true;
                continue;
            }
            if (!strcmp(a, "-o") || !strcmp(a, "--output")) {
                if (++i >= argc) {
                    tiu_error_set(TIU_E_USAGE, "-o needs a file name");
                    usage();
                    return TIU_E_USAGE;
                }
                out_path = argv[i];
                continue;
            }
            if (!strncmp(a, "--output=", 9)) {
                out_path = a + 9;
                continue;
            }
            tiu_error_set(TIU_E_USAGE, "unknown option %s", a);
            usage();
            return TIU_E_USAGE;
        }
        if (npos++) {
            tiu_error_set(TIU_E_USAGE, "unexpected argument %s", a);
            usage();
            return TIU_E_USAGE;
        }
        in_path = a;
    }
    if (!in_path || !out_path) {
        usage();
        return TIU_E_USAGE;
    }
    if (!out_path[0]) {
        tiu_error_set(TIU_E_USAGE, "empty output path");
        return TIU_E_USAGE;
    }
    if (json && !strcmp(out_path, "-")) {
        tiu_error_set(TIU_E_USAGE,
                      "--json needs -o FILE: the stream cannot share stdout with the report");
        return TIU_E_USAGE;
    }
    rc = guard_destination(out_path, force);
    if (rc != TIU_OK) return rc;

    tiu_buf_init(&in);
    tiu_buf_init(&out);
    rc = tiu_buf_read_file(in_path, &in);
    if (rc != TIU_OK) goto out;
    if (in.len == 0) {
        tiu_error_set(TIU_E_FORMAT, "%s: empty; the input must be an XML document",
                      strcmp(in_path, "-") ? in_path : "stdin");
        rc = TIU_E_FORMAT;
        goto out;
    }
    rc = tiu_tixc_encode(in.data, in.len, &out);
    if (rc != TIU_OK) {
        /* Name the file in the diagnosis; the codec can only name the format. */
        if (strcmp(in_path, "-") != 0) {
            char detail[TIU_ERRMSG];
            snprintf(detail, sizeof detail, "%s", tiu_error_str());
            tiu_error_set(TIU_E_FORMAT, "%s: %s", in_path, detail);
        }
        goto out;
    }

    rc = tiu_check_write(out_path);
    if (rc != TIU_OK) goto out;
    if (!tiu_g.dry_run) rc = tiu_io_write(out_path, out.data, out.len);
    if (rc != TIU_OK) goto out;

    tiu_fmt_size(size, sizeof size, out.len);
    if (!tiu_g.dry_run) {
        tiu_progress("encoded %s -> %s (%s)", in_path,
                     strcmp(out_path, "-") ? out_path : "stdout", size);
    }
    if (json) rc = emit_json(in_path, out_path, out.len);

out:
    tiu_buf_free(&in);
    tiu_buf_free(&out);
    return rc;
}
