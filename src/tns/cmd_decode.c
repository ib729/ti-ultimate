/* ti doc decode -- a raw TIXC0100 token stream back to plain XML.
 *
 * A thin front end over tiu_tixc_decode (src/tixc/tixc.h): one input file, one
 * required output, nothing else. The output is the exact document the stream
 * carries, in the codec's own declaration form: no pretty-printing, no
 * re-ordering, no normalisation, so decode(encode(x)) == x for every document
 * the codec accepts.
 *
 * This is a codec, not a container tool. A .tns document is a ZIP whose XML
 * entries ride inside a method-13 envelope; the entry body the envelope
 * decodes to is the token stream, not the envelope itself. Pointing this verb
 * at a container is a format error -- extract the entry with ti tns get first.
 *
 * The destination is only touched after a successful decode, and then through
 * a sibling temp file that is renamed into place, so a failure never leaves
 * half an XML file behind. An existing destination is refused without -f; -n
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
    fprintf(stderr, "usage: ti doc decode FILE -o FILE [-f]\n");
    fprintf(stderr, "\nFILE is a raw TIXC0100 token stream; '-' reads stdin or writes stdout.\n");
    fprintf(stderr, "The output is plain XML exactly as the stream carries it.\n");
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
    /* A forced replacement destroys a file: say which, before anything moves. */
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

int tiu_cmd_doc_decode(int argc, char **argv) {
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
                      "--json needs -o FILE: the XML cannot share stdout with the report");
        return TIU_E_USAGE;
    }
    rc = guard_destination(out_path, force);
    if (rc != TIU_OK) return rc;

    tiu_buf_init(&in);
    tiu_buf_init(&out);
    rc = tiu_buf_read_file(in_path, &in);
    if (rc != TIU_OK) goto out;
    if (in.len == 0) {
        tiu_error_set(TIU_E_FORMAT, "%s: empty; a TIXC token stream starts with \"TIXC0100-\"",
                      strcmp(in_path, "-") ? in_path : "stdin");
        rc = TIU_E_FORMAT;
        goto out;
    }
    rc = tiu_tixc_decode(in.data, in.len, &out);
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
        tiu_progress("decoded %s -> %s (%s)", in_path,
                     strcmp(out_path, "-") ? out_path : "stdout", size);
    }
    if (json) rc = emit_json(in_path, out_path, out.len);

out:
    tiu_buf_free(&in);
    tiu_buf_free(&out);
    return rc;
}
