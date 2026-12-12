/* ti ndless -- describe, unwrap and wrap a Zehn v1 native program.
 *
 *   ti ndless info    FILE [--json]
 *   ti ndless extract FILE -o ZEHN [-f] [-n] [--json]
 *   ti ndless create  ZEHN --stub FILE -o OUT [-f] [-n] [--json]
 *
 * The container facts live in src/ndless/zehn.c; this file only turns them into
 * verbs, and keeps the promises AGENTS.md section 7 makes: one --json document
 * on stdout and nothing else, an existing destination refused unless -f or a
 * real tty says yes, -n writing nothing, and every write going through a
 * sibling temp file that is renamed into place.
 *
 * extract keeps the bytes the header declares (stored_bytes from the Zehn
 * offset), not everything that follows them, so extract then create reproduces
 * the program it started from. create is the inverse and takes the loader stub
 * from the caller: the real one belongs to the Ndless SDK and is not this
 * tool's to ship. The concatenation is re-read before it is written, because a
 * stub that already carries an aligned (magic, version) pair would make the
 * loader find that program instead of the Zehn appended after it.
 */
#include "cli.h"
#include "common/buf.h"
#include "common/endian.h"
#include "common/err.h"
#include "common/json.h"
#include "common/path.h"
#include "ndless/zehn.h"
#include <stdbool.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

/* Room for one escaped metadata string: long enough for a name, a byline and a
 * licence notice, and bounded so a hostile extra_size cannot drive a printf. */
#define NDLESS_ESC 256u

static const char k_hex[] = "0123456789abcdef";

/* "-" means stdin; say so instead of printing a dash at a user. */
static const char *shown(const char *path) {
    return strcmp(path, "-") == 0 ? "stdin" : path;
}

static void usage_info(void) {
    fprintf(stderr, "usage: ti ndless info FILE [--json]\n");
    fprintf(stderr, "\nFILE is a bare Zehn, a PRG-wrapped Zehn, or a legacy PRG;\n");
    fprintf(stderr, "'-' reads stdin.\n");
}

static void usage_extract(void) {
    fprintf(stderr, "usage: ti ndless extract FILE -o ZEHN [-f] [-n] [--json]\n");
    fprintf(stderr, "\nWrites the Zehn image a wrapped program carries;\n");
    fprintf(stderr, "'-o -' writes it to stdout.\n");
}

static void usage_create(void) {
    fprintf(stderr, "usage: ti ndless create ZEHN --stub FILE -o OUT [-f] [-n] [--json]\n");
    fprintf(stderr, "\nConcatenates a PRG loader stub and a bare Zehn. The stub is yours:\n");
    fprintf(stderr, "it must start with \"PRG\\0\", be a multiple of four bytes, fit the %u-byte\n",
            (unsigned)TIU_NDLESS_ZEHN_OFFSET_MAX);
    fprintf(stderr, "window the loader scans, and carry no Zehn header of its own.\n");
}

/* Metadata is bytes from the file, so it is printed, never trusted to be text:
 * printable ASCII stays, a quote or a backslash is doubled so the same string
 * is still a string inside JSON, and everything else becomes \xHH. A run that
 * does not fit ends in "...". */
static void escape_str(char *dst, size_t cap, const tiu_ndless_str *s) {
    size_t i, o = 0;

    if (cap == 0) return;
    dst[0] = '\0';
    if (s->ptr == NULL || cap < 5) return;
    for (i = 0; i < s->len; i++) {
        unsigned char c = (unsigned char)s->ptr[i];
        char piece[4];
        size_t n;

        if (c >= 0x20 && c < 0x7F && c != '\\' && c != '"') {
            piece[0] = (char)c;
            n = 1;
        } else if (c == '\\' || c == '"') {
            piece[0] = '\\';
            piece[1] = (char)c;
            n = 2;
        } else {
            piece[0] = '\\';
            piece[1] = 'x';
            piece[2] = k_hex[c >> 4];
            piece[3] = k_hex[c & 0x0Fu];
            n = 4;
        }
        if (o + n + 4 > cap) {
            memcpy(dst + o, "...", 3);
            o += 3;
            break;
        }
        memcpy(dst + o, piece, n);
        o += n;
    }
    dst[o] = '\0';
}

/* The escaped string, or null for one the image does not carry: JSON has a
 * spelling for "no such flag", and an empty string is not it. */
static const char *escaped_or_null(char *dst, size_t cap, const tiu_ndless_str *s) {
    if (s->ptr == NULL) return NULL;
    escape_str(dst, cap, s);
    return dst;
}

/* A replaced file is destroyed, so it takes -f or a yes on a real tty. A dry
 * run writes nothing and asks nothing; stdout has nothing to replace. */
static int guard_output(const char *out_path, bool force) {
    char answer[8];
    struct stat st;

    if (!strcmp(out_path, "-")) return TIU_OK;
    if (tiu_g.dry_run) return TIU_OK;      /* tiu_check_write reports this run */
    if (stat(out_path, &st) != 0) return TIU_OK;
    if (force) {
        fprintf(stderr, "ti: replacing %s\n", out_path);
        return TIU_OK;
    }
    if (!isatty(STDIN_FILENO)) {
        tiu_error_set(TIU_E_USAGE, "%s exists: pass -f to replace it", out_path);
        return TIU_E_USAGE;
    }
    fprintf(stderr, "ti: replace %s [y/N] ", out_path);
    fflush(stderr);
    if (fgets(answer, sizeof answer, stdin) == NULL ||
        (answer[0] != 'y' && answer[0] != 'Y')) {
        tiu_error_set(TIU_E_USAGE, "aborted");
        return TIU_E_USAGE;
    }
    return TIU_OK;
}

/* The parser can only name the format; name the file it refused. */
static int describe(const char *path, const tiu_buf *file, tiu_ndless_image *img) {
    char detail[TIU_ERRMSG];
    int rc = tiu_ndless_parse(file->data, file->len, img);

    if (rc == TIU_OK) return TIU_OK;
    snprintf(detail, sizeof detail, "%s", tiu_error_str());
    tiu_error_set(rc, "%s: %s", shown(path), detail);
    return rc;
}

/* Handing create an ELF is the mistake worth its own sentence: the SDK hands
 * those out, and "not a Zehn or PRG container" does not say what to do next. */
static int refuse_elf(const char *path, const tiu_buf *file) {
    static const char magic[4] = { '\x7f', 'E', 'L', 'F' };

    if (file->len < sizeof magic || memcmp(file->data, magic, sizeof magic) != 0) return TIU_OK;
    tiu_error_set(TIU_E_FORMAT, "%s: this is an ELF, not a Zehn image: create wraps the Zehn a "
                  "loader runs, so build that image with the Ndless SDK first", shown(path));
    return TIU_E_FORMAT;
}

/* Where the loader looks is decided by the stub, so every rule is checked here,
 * before a byte is appended: a stub that is not a PRG, too short to hold its
 * signature and one word, unaligned, past the scan window, or already carrying
 * an aligned (Zehn, version 1) pair would make the wrap resolve to something
 * other than the image the caller handed over. */
static int check_stub(const char *path, const tiu_buf *stub) {
    static const char magic[4] = { 'Z', 'e', 'h', 'n' };
    size_t off;

    if (stub->len <= 4) {
        tiu_error_set(TIU_E_FORMAT, "%s: a %zu-byte stub is too short: it needs a PRG signature "
                      "and at least one word behind it", shown(path), stub->len);
        return TIU_E_FORMAT;
    }
    if (stub->data[0] != 'P' || stub->data[1] != 'R' || stub->data[2] != 'G' ||
        stub->data[3] != '\0') {
        tiu_error_set(TIU_E_FORMAT, "%s: a loader stub starts with \"PRG\\0\"", shown(path));
        return TIU_E_FORMAT;
    }
    if (stub->len % 4 != 0) {
        tiu_error_set(TIU_E_FORMAT, "%s: %zu bytes is not a multiple of four, so the Zehn would "
                      "start unaligned and the loader would never see it", shown(path), stub->len);
        return TIU_E_FORMAT;
    }
    if (stub->len > TIU_NDLESS_ZEHN_OFFSET_MAX) {
        tiu_error_set(TIU_E_FORMAT, "%s: %zu bytes is past the %u-byte window the loader scans",
                      shown(path), stub->len, (unsigned)TIU_NDLESS_ZEHN_OFFSET_MAX);
        return TIU_E_FORMAT;
    }
    for (off = 4; off + 8 <= stub->len; off += 4) {
        if (memcmp(stub->data + off, magic, sizeof magic) == 0 &&
            tiu_rd32le(stub->data + off + 4) == 1u) {
            tiu_error_set(TIU_E_FORMAT, "%s: the stub already carries a Zehn header at offset %zu, "
                          "so the wrap would be read as that program", shown(path), off);
            return TIU_E_FORMAT;
        }
    }
    return TIU_OK;
}

/* One document and one newline: --json promises stdout carries nothing else. */
static int flush_json(tiu_json *j) {
    int rc = TIU_OK;

    if (printf("%s\n", tiu_json_text(j)) < 0) {
        tiu_error_set(TIU_E_IO, "write error on stdout");
        rc = TIU_E_IO;
    }
    tiu_json_free(j);
    return rc;
}

/* ---------------------------------------------------------------- info */

static void print_string(const char *label, const tiu_ndless_str *s, char *esc, size_t cap) {
    if (s->ptr == NULL) return;   /* no flag, no line: nothing is invented */
    escape_str(esc, cap, s);
    printf("%-10s %s\n", label, esc);
}

static void print_info(const char *path, const tiu_ndless_image *img) {
    char esc[NDLESS_ESC];

    printf("%-10s %s\n", "file", shown(path));
    printf("%-10s %s\n", "kind", tiu_ndless_kind_name(img->kind));
    printf("%-10s %zu bytes\n", "size", img->size_bytes);
    if (img->kind == TIU_NDLESS_LEGACY_PRG) {
        printf("%-10s none: a pre-Zehn program carries no header\n", "zehn");
        return;
    }
    printf("%-10s %zu\n", "zehn", img->zehn_offset);
    printf("%-10s %u bytes\n", "stored", (unsigned)img->stored_bytes);
    printf("%-10s %u bytes\n", "alloc", (unsigned)img->alloc_bytes);
    printf("%-10s %u\n", "entry", (unsigned)img->entry_offset);
    printf("%-10s %u\n", "relocs", (unsigned)img->reloc_count);
    printf("%-10s %u\n", "flags", (unsigned)img->flag_count);
    printf("%-10s %s\n", "compressed", img->compressed ? "yes" : "no");
    print_string("name", &img->name, esc, sizeof esc);
    print_string("author", &img->author, esc, sizeof esc);
    print_string("notice", &img->notice, esc, sizeof esc);
}

static int json_info(const char *path, const tiu_ndless_image *img) {
    tiu_json j;
    char esc[NDLESS_ESC];

    tiu_json_init(&j);
    tiu_json_obj_open(&j);
    tiu_json_key(&j, "file");
    tiu_json_str(&j, shown(path));
    tiu_json_key(&j, "kind");
    tiu_json_str(&j, tiu_ndless_kind_name(img->kind));
    tiu_json_key(&j, "size_bytes");
    tiu_json_uint(&j, img->size_bytes);
    if (img->kind != TIU_NDLESS_LEGACY_PRG) {
        tiu_json_key(&j, "zehn_offset");
        tiu_json_uint(&j, img->zehn_offset);
        tiu_json_key(&j, "stored_bytes");
        tiu_json_uint(&j, img->stored_bytes);
        tiu_json_key(&j, "alloc_bytes");
        tiu_json_uint(&j, img->alloc_bytes);
        tiu_json_key(&j, "entry_offset");
        tiu_json_uint(&j, img->entry_offset);
        tiu_json_key(&j, "reloc_count");
        tiu_json_uint(&j, img->reloc_count);
        tiu_json_key(&j, "flag_count");
        tiu_json_uint(&j, img->flag_count);
        tiu_json_key(&j, "extra_bytes");
        tiu_json_uint(&j, img->extra_bytes);
        tiu_json_key(&j, "exec_offset");
        tiu_json_uint(&j, img->exec_offset);
        tiu_json_key(&j, "exec_bytes");
        tiu_json_uint(&j, img->exec_bytes);
        tiu_json_key(&j, "compressed");
        tiu_json_bool(&j, img->compressed);
        tiu_json_key(&j, "name");
        tiu_json_str(&j, escaped_or_null(esc, sizeof esc, &img->name));
        tiu_json_key(&j, "author");
        tiu_json_str(&j, escaped_or_null(esc, sizeof esc, &img->author));
        tiu_json_key(&j, "notice");
        tiu_json_str(&j, escaped_or_null(esc, sizeof esc, &img->notice));
    }
    tiu_json_obj_close(&j);
    return flush_json(&j);
}

int tiu_cmd_ndless_info(int argc, char **argv) {
    const char *in_path = NULL;
    bool json = tiu_g.json, opts = true;
    tiu_buf file;
    tiu_ndless_image img;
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
            tiu_error_set(TIU_E_USAGE, "unknown option %s", a);
            usage_info();
            return TIU_E_USAGE;
        }
        if (npos++) {
            tiu_error_set(TIU_E_USAGE, "unexpected argument %s", a);
            usage_info();
            return TIU_E_USAGE;
        }
        in_path = a;
    }
    if (in_path == NULL) {
        usage_info();
        return TIU_E_USAGE;
    }

    tiu_buf_init(&file);
    rc = tiu_buf_read_file(in_path, &file);
    if (rc != TIU_OK) goto done;
    rc = describe(in_path, &file, &img);
    if (rc != TIU_OK) goto done;
    if (json) rc = json_info(in_path, &img);
    else print_info(in_path, &img);

done:
    tiu_buf_free(&file);
    return rc;
}

/* ------------------------------------------------------------- extract */

static int json_extract(const char *in_path, const char *out_path,
                        const tiu_ndless_image *img) {
    tiu_json j;

    tiu_json_init(&j);
    tiu_json_obj_open(&j);
    tiu_json_key(&j, "file");
    tiu_json_str(&j, shown(in_path));
    tiu_json_key(&j, "kind");
    tiu_json_str(&j, tiu_ndless_kind_name(img->kind));
    tiu_json_key(&j, "zehn_offset");
    tiu_json_uint(&j, img->zehn_offset);
    tiu_json_key(&j, "output");
    tiu_json_str(&j, out_path);
    tiu_json_key(&j, "bytes");
    tiu_json_uint(&j, img->stored_bytes);
    tiu_json_key(&j, "dry_run");
    tiu_json_bool(&j, tiu_g.dry_run);
    tiu_json_obj_close(&j);
    return flush_json(&j);
}

int tiu_cmd_ndless_extract(int argc, char **argv) {
    const char *in_path = NULL, *out_path = NULL;
    bool force = false, json = tiu_g.json, opts = true;
    tiu_buf file;
    tiu_ndless_image img;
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
            if (!strcmp(a, "-n") || !strcmp(a, "--dry-run")) {
                tiu_g.dry_run = true;
                continue;
            }
            if (!strcmp(a, "-o") || !strcmp(a, "--output")) {
                if (++i >= argc) {
                    tiu_error_set(TIU_E_USAGE, "-o needs a file name");
                    usage_extract();
                    return TIU_E_USAGE;
                }
                if (out_path != NULL) {
                    tiu_error_set(TIU_E_USAGE, "output given twice");
                    usage_extract();
                    return TIU_E_USAGE;
                }
                out_path = argv[i];
                continue;
            }
            if (!strncmp(a, "--output=", 9)) {
                if (out_path != NULL) {
                    tiu_error_set(TIU_E_USAGE, "output given twice");
                    usage_extract();
                    return TIU_E_USAGE;
                }
                out_path = a + 9;
                continue;
            }
            tiu_error_set(TIU_E_USAGE, "unknown option %s", a);
            usage_extract();
            return TIU_E_USAGE;
        }
        if (npos++) {
            tiu_error_set(TIU_E_USAGE, "unexpected argument %s", a);
            usage_extract();
            return TIU_E_USAGE;
        }
        in_path = a;
    }
    if (in_path == NULL || out_path == NULL) {
        usage_extract();
        return TIU_E_USAGE;
    }
    if (out_path[0] == '\0') {
        tiu_error_set(TIU_E_USAGE, "empty output path");
        return TIU_E_USAGE;
    }
    if (json && !strcmp(out_path, "-")) {
        tiu_error_set(TIU_E_USAGE,
                      "--json needs -o ZEHN: the image cannot share stdout with the report");
        return TIU_E_USAGE;
    }

    tiu_buf_init(&file);
    rc = tiu_buf_read_file(in_path, &file);
    if (rc != TIU_OK) goto done;
    rc = describe(in_path, &file, &img);
    if (rc != TIU_OK) goto done;
    if (img.kind != TIU_NDLESS_PRG_ZEHN) {
        tiu_error_set(TIU_E_FORMAT, "%s: %s: only a prg-zehn program has a Zehn to unwrap",
                      shown(in_path), tiu_ndless_kind_name(img.kind));
        rc = TIU_E_FORMAT;
        goto done;
    }

    /* Everything that could be refused is settled; only now ask about
       replacing what is already there. */
    rc = guard_output(out_path, force);
    if (rc != TIU_OK) goto done;
    rc = tiu_check_write(out_path);
    if (rc == TIU_OK && !tiu_g.dry_run) {
        rc = tiu_write_atomic(out_path, file.data + img.zehn_offset, img.stored_bytes);
    }
    if (rc != TIU_OK) goto done;
    if (json) {
        rc = json_extract(in_path, out_path, &img);
    } else if (!tiu_g.dry_run) {
        tiu_progress("extracted %u bytes from %s to %s", (unsigned)img.stored_bytes,
                     shown(in_path), strcmp(out_path, "-") ? out_path : "stdout");
    }

done:
    tiu_buf_free(&file);
    return rc;
}

/* -------------------------------------------------------------- create */

static int json_create(const char *in_path, const char *stub_path, const char *out_path,
                       size_t stub_bytes, size_t zehn_bytes) {
    tiu_json j;

    tiu_json_init(&j);
    tiu_json_obj_open(&j);
    tiu_json_key(&j, "file");
    tiu_json_str(&j, shown(in_path));
    tiu_json_key(&j, "stub");
    tiu_json_str(&j, shown(stub_path));
    tiu_json_key(&j, "output");
    tiu_json_str(&j, out_path);
    tiu_json_key(&j, "stub_bytes");
    tiu_json_uint(&j, stub_bytes);
    tiu_json_key(&j, "zehn_bytes");
    tiu_json_uint(&j, zehn_bytes);
    tiu_json_key(&j, "bytes");
    tiu_json_uint(&j, stub_bytes + zehn_bytes);
    tiu_json_key(&j, "zehn_offset");
    tiu_json_uint(&j, stub_bytes);
    tiu_json_key(&j, "dry_run");
    tiu_json_bool(&j, tiu_g.dry_run);
    tiu_json_obj_close(&j);
    return flush_json(&j);
}

int tiu_cmd_ndless_create(int argc, char **argv) {
    const char *in_path = NULL, *stub_path = NULL, *out_path = NULL;
    bool force = false, json = tiu_g.json, opts = true;
    tiu_buf zehn, stub, wrapped;
    tiu_ndless_image img, found;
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
            if (!strcmp(a, "-n") || !strcmp(a, "--dry-run")) {
                tiu_g.dry_run = true;
                continue;
            }
            if (!strcmp(a, "-o") || !strcmp(a, "--output")) {
                if (++i >= argc) {
                    tiu_error_set(TIU_E_USAGE, "-o needs a file name");
                    usage_create();
                    return TIU_E_USAGE;
                }
                if (out_path != NULL) {
                    tiu_error_set(TIU_E_USAGE, "output given twice");
                    usage_create();
                    return TIU_E_USAGE;
                }
                out_path = argv[i];
                continue;
            }
            if (!strncmp(a, "--output=", 9)) {
                if (out_path != NULL) {
                    tiu_error_set(TIU_E_USAGE, "output given twice");
                    usage_create();
                    return TIU_E_USAGE;
                }
                out_path = a + 9;
                continue;
            }
            if (!strcmp(a, "--stub")) {
                if (++i >= argc) {
                    tiu_error_set(TIU_E_USAGE, "--stub needs a file name");
                    usage_create();
                    return TIU_E_USAGE;
                }
                if (stub_path != NULL) {
                    tiu_error_set(TIU_E_USAGE, "stub given twice");
                    usage_create();
                    return TIU_E_USAGE;
                }
                stub_path = argv[i];
                continue;
            }
            if (!strncmp(a, "--stub=", 7)) {
                if (stub_path != NULL) {
                    tiu_error_set(TIU_E_USAGE, "stub given twice");
                    usage_create();
                    return TIU_E_USAGE;
                }
                stub_path = a + 7;
                continue;
            }
            tiu_error_set(TIU_E_USAGE, "unknown option %s", a);
            usage_create();
            return TIU_E_USAGE;
        }
        if (npos++) {
            tiu_error_set(TIU_E_USAGE, "unexpected argument %s", a);
            usage_create();
            return TIU_E_USAGE;
        }
        in_path = a;
    }
    if (in_path == NULL || stub_path == NULL || out_path == NULL) {
        if (stub_path == NULL) tiu_error_set(TIU_E_USAGE, "--stub FILE is required");
        usage_create();
        return TIU_E_USAGE;
    }
    if (out_path[0] == '\0') {
        tiu_error_set(TIU_E_USAGE, "empty output path");
        return TIU_E_USAGE;
    }
    if (json && !strcmp(out_path, "-")) {
        tiu_error_set(TIU_E_USAGE,
                      "--json needs -o OUT: the image cannot share stdout with the report");
        return TIU_E_USAGE;
    }

    tiu_buf_init(&zehn);
    tiu_buf_init(&stub);
    tiu_buf_init(&wrapped);
    rc = tiu_buf_read_file(in_path, &zehn);
    if (rc != TIU_OK) goto done;
    rc = refuse_elf(in_path, &zehn);
    if (rc != TIU_OK) goto done;
    rc = describe(in_path, &zehn, &img);
    if (rc != TIU_OK) goto done;
    if (img.kind != TIU_NDLESS_ZEHN) {
        tiu_error_set(TIU_E_FORMAT, "%s: %s: create wraps a bare Zehn, the image extract writes, "
                      "not a whole program", shown(in_path), tiu_ndless_kind_name(img.kind));
        rc = TIU_E_FORMAT;
        goto done;
    }

    rc = tiu_buf_read_file(stub_path, &stub);
    if (rc != TIU_OK) goto done;
    rc = check_stub(stub_path, &stub);
    if (rc != TIU_OK) goto done;

    /* The pair the loader will find has to be the one appended here, so the
       result is read back rather than assumed to be stub + zehn. */
    rc = tiu_buf_append(&wrapped, stub.data, stub.len);
    if (rc == TIU_OK) rc = tiu_buf_append(&wrapped, zehn.data, zehn.len);
    if (rc != TIU_OK) goto done;
    rc = tiu_ndless_parse(wrapped.data, wrapped.len, &found);
    if (rc != TIU_OK) goto done;
    if (found.kind != TIU_NDLESS_PRG_ZEHN || found.zehn_offset != stub.len) {
        tiu_error_set(TIU_E_FORMAT, "the wrap reads back as %s at offset %zu, not a Zehn at "
                      "offset %zu: refusing to write it", tiu_ndless_kind_name(found.kind),
                      found.zehn_offset, stub.len);
        rc = TIU_E_FORMAT;
        goto done;
    }

    rc = guard_output(out_path, force);
    if (rc != TIU_OK) goto done;
    rc = tiu_check_write(out_path);
    if (rc == TIU_OK && !tiu_g.dry_run) {
        rc = tiu_write_atomic(out_path, wrapped.data, wrapped.len);
    }
    if (rc != TIU_OK) goto done;
    if (json) {
        rc = json_create(in_path, stub_path, out_path, stub.len, zehn.len);
    } else if (!tiu_g.dry_run) {
        tiu_progress("wrote %s: %zu-byte stub + %zu-byte Zehn at offset %zu",
                     strcmp(out_path, "-") ? out_path : "stdout", stub.len, zehn.len, stub.len);
    }

done:
    tiu_buf_free(&wrapped);
    tiu_buf_free(&stub);
    tiu_buf_free(&zehn);
    return rc;
}
