/* Remote filesystem: service 0x4060 of the classic TI-Nspire link.
 *
 * Every request is command bytes followed by path fields.  A path field is a
 * NUL-terminated string zero-padded so that the field, terminator included, is
 * at least 9 bytes; the device rejects shorter ones.  Paths arrive here already
 * absolute and slash separated, so they are passed through untouched.
 *
 * Replies are either the two-byte result (0xFF00 success, 0xFF <code> failure)
 * or a fixed record for the command.  Files travel whole: there is no range
 * read, no append and no partial write, and a write that fails never leaves a
 * usable file behind.
 *
 * The date field is seconds since the calculator was last reset, not epoch
 * seconds.  It is carried through untouched and must never be formatted as a
 * calendar date: compare it only with other dates from the same device.
 */
#include "dev/fs.h"
#include "common/alloc.h"
#include "common/endian.h"
#include "common/err.h"
#include "common/str.h"
#include "dev/link.h"
#include <stdio.h>
#include <string.h>

#define TIU_FM_SID       0x4060
#define TIU_FM_NAME_MIN  9       /* padded wire width of a path field */
#define TIU_FM_CONTENTS  253     /* file bytes per packet: 254 minus the 0x05 code */
#define TIU_FM_ENTRIES   65536   /* stop a device that never ends its listing */
#define TIU_FM_FILE_MAX  (64u * 1024u * 1024u)

/* Command bytes. */
#define TIU_FM_PUT       0x03
#define TIU_FM_READY     0x04
#define TIU_FM_DATA      0x05
#define TIU_FM_GET       0x07
/* The open-for-read reply starts with the same 0x03 code, then 0x01. */
#define TIU_FM_OPEN      0x03
#define TIU_FM_DELETE    0x09
#define TIU_FM_MKDIR     0x0A
#define TIU_FM_RMDIR     0x0B
#define TIU_FM_COPY      0x0C
#define TIU_FM_LIST      0x0D
#define TIU_FM_LIST_NEXT 0x0E
#define TIU_FM_LIST_END  0x0F
#define TIU_FM_ENTRY     0x10
#define TIU_FM_ATTR      0x20
#define TIU_FM_MOVE      0x21
#define TIU_FM_STATUS    0xFF

/* Operation sub-byte: file operations send 0x01, folder operations 0x03. */
#define TIU_FM_OP_FILE 0x01
#define TIU_FM_OP_DIR  0x03

/* Result bytes. */
#define TIU_FM_E_NO_MORE 0x11

/* Error messages carry the path: a CLI user needs to know which file failed.
   Truncation by snprintf is acceptable here, the alternative is nothing. */
static const char *fm_label(char *buf, size_t cap, const char *what, const char *path) {
    snprintf(buf, cap, "%s %s", what, path);
    return buf;
}

static const char *fm_code_text(uint8_t code) {
    switch (code) {
    case 0x09: return "the parent folder does not exist";
    case 0x0A: return "no such directory";
    case 0x0F: return "invalid directory name";
    case 0x10: return "not listing a directory";
    case 0x11: return "no more entries";
    case 0x14: return "invalid file name";
    case 0x15: return "the name needs a .tns extension";
    default:   return "the device refused the request";
    }
}

/* Appends a path field: the string, its terminator, then zero padding up to the
   minimum width. */
static int put_path(tiu_buf *b, const char *path) {
    size_t n = strlen(path) + 1;
    int rc = tiu_buf_append(b, path, n);
    while (!rc && n < TIU_FM_NAME_MIN) {
        rc = tiu_buf_put8(b, 0);
        n++;
    }
    return rc;
}

static int put_cmd(tiu_buf *b, uint8_t cmd, uint8_t op) {
    int rc = tiu_buf_put8(b, cmd);
    if (!rc && op) rc = tiu_buf_put8(b, op);
    return rc;
}

/* Request with one path, closed by the trailing NUL the protocol layout shows. */
static int req_path(tiu_buf *req, uint8_t cmd, uint8_t op, const char *path) {
    int rc = put_cmd(req, cmd, op);
    if (!rc) rc = put_path(req, path);
    if (!rc) rc = tiu_buf_put8(req, 0);
    return rc;
}

/* Request with two paths, used by copy and move. */
static int req_pair(tiu_buf *req, uint8_t cmd, const char *src, const char *dst) {
    int rc = put_cmd(req, cmd, TIU_FM_OP_FILE);
    if (!rc) rc = put_path(req, src);
    if (!rc) rc = put_path(req, dst);
    if (!rc) rc = tiu_buf_put8(req, 0);
    return rc;
}

/* One request is one packet: a path too long to fit is the caller's mistake,
   and splitting a message would corrupt it. */
static int fm_call(tiu_session *s, tiu_buf *req, tiu_buf *rep) {
    if (req->len > TIU_LINK_MAX_SMALL) {
        tiu_error_set(TIU_E_USAGE, "device path is too long (%zu bytes on the wire)", req->len);
        return TIU_E_USAGE;
    }
    return tiu_session_call(s, TIU_FM_SID, req->data, req->len, rep);
}

/* The universal reply: 0xFF00 is success, 0xFF <code> is a device refusal. */
static int fm_status(const tiu_buf *rep, const char *what) {
    uint8_t code;

    if (rep->len < 2 || rep->data[0] != TIU_FM_STATUS) {
        tiu_error_set(TIU_E_FORMAT, "%s: unexpected reply from the device", what);
        return TIU_E_FORMAT;
    }
    code = rep->data[1];
    if (code == 0) return TIU_OK;
    tiu_error_set(TIU_E_DEVICE, "%s: %s (0x%02X)", what, fm_code_text(code), code);
    return TIU_E_DEVICE;
}

/* Directory entry, as one 0x0E reply carries it:
 *   10 00 <len> <name, NUL terminated> <size 4> <date 4> <is dir 1> 00
 * <len> is the payload length minus three, so the ten-byte trailer is located
 * from the end and the name field is as wide as the firmware made it.  Parsing
 * it that way tolerates any padding, unlike assuming nine bytes. */
static int parse_entry(const uint8_t *p, size_t n, tiu_dev_entry *e) {
    size_t total, field, i;

    if (n < 4 || p[0] != TIU_FM_ENTRY) {
        tiu_error_set(TIU_E_FORMAT, "directory entry: unexpected record type");
        return TIU_E_FORMAT;
    }
    total = (size_t)p[2] + 3;
    if (total < 14 || total > n) {
        tiu_error_set(TIU_E_FORMAT, "directory entry: record claims %zu of %zu bytes", total, n);
        return TIU_E_FORMAT;
    }
    if (p[total - 1] != 0 || p[total - 2] > 1) {
        tiu_error_set(TIU_E_FORMAT, "directory entry: malformed trailer");
        return TIU_E_FORMAT;
    }
    field = total - 13;
    for (i = 0; i < field && p[3 + i] != 0; i++) {
    }
    if (i == field) {
        tiu_error_set(TIU_E_FORMAT, "directory entry: name is not terminated");
        return TIU_E_FORMAT;
    }
    if (i + 1 > sizeof e->name) {
        tiu_error_set(TIU_E_FORMAT, "directory entry: name of %zu bytes is too long", i);
        return TIU_E_FORMAT;
    }
    memcpy(e->name, p + 3, i);
    e->name[i] = '\0';
    e->size = tiu_rd32be(p + total - 10);
    e->date = tiu_rd32be(p + total - 6);
    e->is_dir = p[total - 2] != 0;
    return TIU_OK;
}

static const uint8_t *rep_body(const tiu_buf *rep, size_t need, const char *what) {
    if (rep->len < need) {
        tiu_error_set(TIU_E_FORMAT, "%s: reply of %zu bytes, expected %zu", what, rep->len, need);
        return NULL;
    }
    return rep->data;
}

int tiu_fs_list(tiu_session *s, const char *path, tiu_dev_list *out) {
    tiu_buf req, rep;
    tiu_dev_entry *v = NULL;
    size_t n = 0, cap = 0;
    char label[TIU_ERRMSG];
    int rc;

    if (!s || !path || !path[0] || !out) return TIU_E_USAGE;
    out->v = NULL;
    out->n = 0;
    tiu_buf_init(&req);
    tiu_buf_init(&rep);
    fm_label(label, sizeof label, "list", path);

    rc = req_path(&req, TIU_FM_LIST, 0, path);
    if (!rc) rc = fm_call(s, &req, &rep);
    if (!rc) rc = fm_status(&rep, label);

    while (!rc) {
        tiu_buf_reset(&req);
        tiu_buf_reset(&rep);
        rc = tiu_buf_put8(&req, TIU_FM_LIST_NEXT);
        if (!rc) rc = fm_call(s, &req, &rep);
        if (rc) break;
        if (!rep_body(&rep, 1, label)) {
            rc = TIU_E_FORMAT;
            break;
        }
        if (rep.data[0] == TIU_FM_STATUS) {
            if (rep.len < 2) {
                tiu_error_set(TIU_E_FORMAT, "%s: truncated result", label);
                rc = TIU_E_FORMAT;
            } else if (rep.data[1] == TIU_FM_E_NO_MORE) {
                break;                                    /* end of listing */
            } else {
                rc = fm_status(&rep, label);
            }
            break;
        }
        if (n == cap) {
            size_t want = cap ? cap * 2 : 16;
            tiu_dev_entry *grown;
            if (want > TIU_FM_ENTRIES) {
                tiu_error_set(TIU_E_DEVICE, "%s: listing is longer than %d entries",
                              label, TIU_FM_ENTRIES);
                rc = TIU_E_DEVICE;
                break;
            }
            grown = tiu_realloc(v, want * sizeof *v);
            if (!grown) {
                rc = TIU_E_IO;
                break;
            }
            v = grown;
            cap = want;
        }
        rc = parse_entry(rep.data, rep.len, &v[n]);
        if (!rc) n++;
    }

    /* Always end the listing so the device is not left in listing state, but
       never let that courtesy replace the error we are about to report. */
    {
        tiu_error keep = tiu_err;
        tiu_buf_reset(&req);
        tiu_buf_reset(&rep);
        if (tiu_buf_put8(&req, TIU_FM_LIST_END) == TIU_OK) (void)fm_call(s, &req, &rep);
        tiu_err = keep;
    }

    if (rc == TIU_OK) {
        out->v = v;
        out->n = n;
    } else {
        tiu_free(v);
    }
    tiu_buf_free(&req);
    tiu_buf_free(&rep);
    return rc;
}

void tiu_dev_list_free(tiu_dev_list *l) {
    if (!l) return;
    tiu_free(l->v);
    l->v = NULL;
    l->n = 0;
}

int tiu_fs_attr(tiu_session *s, const char *path, tiu_dev_entry *out) {
    tiu_buf req, rep;
    char label[TIU_ERRMSG];
    int rc;

    if (!s || !path || !path[0] || !out) return TIU_E_USAGE;
    memset(out, 0, sizeof *out);
    tiu_buf_init(&req);
    tiu_buf_init(&rep);
    fm_label(label, sizeof label, "attributes", path);
    rc = req_path(&req, TIU_FM_ATTR, TIU_FM_OP_FILE, path);
    if (!rc) rc = fm_call(s, &req, &rep);
    if (!rc) {
        const uint8_t *p;
        if (rep.len >= 2 && rep.data[0] == TIU_FM_STATUS) {
            rc = fm_status(&rep, label);
        } else if ((p = rep_body(&rep, 10, label)) == NULL) {
            rc = TIU_E_FORMAT;
        } else if (p[0] != TIU_FM_ATTR) {
            tiu_error_set(TIU_E_FORMAT, "%s: unexpected record type 0x%02X", label, p[0]);
            rc = TIU_E_FORMAT;
        } else {
            out->size = tiu_rd32be(p + 1);
            out->date = tiu_rd32be(p + 5);
            out->is_dir = p[9] != 0;
            snprintf(out->name, sizeof out->name, "%s", tiu_basename(path));
        }
    }
    tiu_buf_free(&req);
    tiu_buf_free(&rep);
    return rc;
}

/* A read either delivers the whole file or nothing: the length of the caller's
   buffer is put back on failure so a partial file cannot escape. */
int tiu_fs_get(tiu_session *s, const char *path, tiu_buf *out) {
    tiu_buf req, rep;
    size_t start;
    uint32_t left;
    unsigned stalls = 0;
    char label[TIU_ERRMSG];
    int rc;

    if (!s || !path || !path[0] || !out) return TIU_E_USAGE;
    start = out->len;
    tiu_buf_init(&req);
    tiu_buf_init(&rep);
    fm_label(label, sizeof label, "read", path);

    rc = req_path(&req, TIU_FM_GET, TIU_FM_OP_FILE, path);
    if (!rc) rc = fm_call(s, &req, &rep);
    if (!rc && rep.len >= 2 && rep.data[0] == TIU_FM_STATUS) rc = fm_status(&rep, label);
    if (rc) goto done;
    /* Open reply: 03 01, nine zero bytes, then the whole file length. */
    if (rep.len < 15 || rep.data[0] != TIU_FM_OPEN || rep.data[1] != TIU_FM_OP_FILE) {
        tiu_error_set(TIU_E_FORMAT, "%s: unexpected open reply", label);
        rc = TIU_E_FORMAT;
        goto done;
    }
    left = tiu_rd32be(rep.data + 11);
    if (left > TIU_FM_FILE_MAX) {
        tiu_error_set(TIU_E_FORMAT, "%s: device claims a %lu byte file", label,
                      (unsigned long)left);
        rc = TIU_E_FORMAT;
        goto done;
    }

    /* 0x04 lets the calculator start pushing; each reply is one 0x05 packet. */
    tiu_buf_reset(&req);
    rc = tiu_buf_put8(&req, TIU_FM_READY);
    if (!rc) rc = tiu_session_call(s, TIU_FM_SID, req.data, req.len, NULL);
    while (!rc && left) {
        size_t take;
        tiu_buf_reset(&rep);
        rc = tiu_session_call(s, TIU_FM_SID, NULL, 0, &rep);
        if (rc) break;
        if (rep.len < 1 || rep.data[0] != TIU_FM_DATA) {
            tiu_error_set(TIU_E_FORMAT, "%s: unexpected contents packet", label);
            rc = TIU_E_FORMAT;
            break;
        }
        take = rep.len - 1;
        /* A device that answers with an empty contents packet would spin here
           forever, ACKing and re-requesting until the process is killed, and it
           dies without the terminal status byte, which wedges the link. Zero
           progress is a protocol error. Two in a row is a broken peer, not a
           hiccup. */
        if (take == 0) {
            if (++stalls > 2) {
                tiu_error_set(TIU_E_FORMAT, "%s: device keeps sending empty contents packets "
                                            "with %u bytes outstanding", label, (unsigned)left);
                rc = TIU_E_FORMAT;
                break;
            }
        } else {
            stalls = 0;
        }
        if (take > left) {
            tiu_error_set(TIU_E_FORMAT, "%s: device sent more than the announced length", label);
            rc = TIU_E_FORMAT;
            break;
        }
        rc = tiu_buf_append(out, rep.data + 1, take);
        left -= (uint32_t)take;
    }
    if (rc) goto done;

    /* Close the transfer: the host answers with the success result. */
    tiu_buf_reset(&req);
    rc = tiu_buf_put8(&req, TIU_FM_STATUS);
    if (!rc) rc = tiu_buf_put8(&req, 0);
    if (!rc) rc = tiu_session_call(s, TIU_FM_SID, req.data, req.len, NULL);
done:
    if (rc) out->len = start;
    tiu_buf_free(&req);
    tiu_buf_free(&rep);
    return rc;
}

int tiu_fs_put(tiu_session *s, const char *path, const void *data, size_t n) {
    tiu_buf req, rep;
    const uint8_t *p = data;
    size_t off = 0;
    char label[TIU_ERRMSG];
    int rc;

    if (!s || !path || !path[0] || (n && !data)) return TIU_E_USAGE;
    if (n > TIU_FM_FILE_MAX) {
        tiu_error_set(TIU_E_USAGE, "refusing a %zu byte write, the limit is %u bytes",
                      n, (unsigned)TIU_FM_FILE_MAX);
        return TIU_E_USAGE;
    }
    tiu_buf_init(&req);
    tiu_buf_init(&rep);
    fm_label(label, sizeof label, "write", path);

    rc = put_cmd(&req, TIU_FM_PUT, TIU_FM_OP_FILE);
    if (!rc) rc = put_path(&req, path);
    if (rc) goto done;
    /* The whole length follows the path; there is no trailing NUL here because
       the length bytes come next. */
    {
        uint8_t size[4];
        tiu_wr32be(size, (uint32_t)n);
        rc = tiu_buf_append(&req, size, sizeof size);
    }
    if (!rc) rc = fm_call(s, &req, &rep);
    if (!rc) {
        if (rep.len >= 2 && rep.data[0] == TIU_FM_STATUS) {
            rc = fm_status(&rep, label);
            goto done;
        }
        if (rep.len < 1 || rep.data[0] != TIU_FM_READY) {
            tiu_error_set(TIU_E_FORMAT, "%s: the device did not accept the transfer", label);
            rc = TIU_E_FORMAT;
            goto done;
        }
    }
    /* A zero-length file sends no contents, but the device still answers with a
       result. Skipping that read leaves the status byte queued, and the next
       command reads it as its own reply - which is how a refused delete gets
       reported as success. Read it unconditionally. */
    while (!rc && off < n) {
        uint8_t chunk[1 + TIU_FM_CONTENTS];
        size_t take = n - off < TIU_FM_CONTENTS ? n - off : TIU_FM_CONTENTS;
        chunk[0] = TIU_FM_DATA;
        memcpy(chunk + 1, p + off, take);
        rc = tiu_session_call(s, TIU_FM_SID, chunk, take + 1, NULL);
        off += take;
    }
    if (rc) goto done;

    /* One result after the last chunk. */
    tiu_buf_reset(&rep);
    rc = tiu_session_call(s, TIU_FM_SID, NULL, 0, &rep);
    if (!rc) rc = fm_status(&rep, label);
done:
    tiu_buf_free(&req);
    tiu_buf_free(&rep);
    return rc;
}

/* Commands whose whole reply is the result. */
static int fm_one_path(tiu_session *s, uint8_t cmd, uint8_t op, const char *path,
                       const char *what) {
    tiu_buf req, rep;
    char label[TIU_ERRMSG];
    int rc;

    if (!s || !path || !path[0]) return TIU_E_USAGE;
    tiu_buf_init(&req);
    tiu_buf_init(&rep);
    fm_label(label, sizeof label, what, path);
    rc = req_path(&req, cmd, op, path);
    if (!rc) rc = fm_call(s, &req, &rep);
    if (!rc) rc = fm_status(&rep, label);
    tiu_buf_free(&req);
    tiu_buf_free(&rep);
    return rc;
}

static int fm_two_paths(tiu_session *s, uint8_t cmd, const char *src, const char *dst,
                        const char *what) {
    tiu_buf req, rep;
    char label[2 * TIU_ERRMSG];
    int rc;

    if (!s || !src || !src[0] || !dst || !dst[0]) return TIU_E_USAGE;
    tiu_buf_init(&req);
    tiu_buf_init(&rep);
    snprintf(label, sizeof label, "%s %s to %s", what, src, dst);
    rc = req_pair(&req, cmd, src, dst);
    if (!rc) rc = fm_call(s, &req, &rep);
    if (!rc) rc = fm_status(&rep, label);
    tiu_buf_free(&req);
    tiu_buf_free(&rep);
    return rc;
}

int tiu_fs_delete(tiu_session *s, const char *path) {
    return fm_one_path(s, TIU_FM_DELETE, TIU_FM_OP_FILE, path, "delete");
}

int tiu_fs_mkdir(tiu_session *s, const char *path) {
    return fm_one_path(s, TIU_FM_MKDIR, TIU_FM_OP_DIR, path, "create folder");
}

int tiu_fs_rmdir(tiu_session *s, const char *path) {
    return fm_one_path(s, TIU_FM_RMDIR, TIU_FM_OP_DIR, path, "delete folder");
}

/* A move on this device is a rename: both paths must name files. */
int tiu_fs_move(tiu_session *s, const char *src, const char *dst) {
    return fm_two_paths(s, TIU_FM_MOVE, src, dst, "move");
}

/* Copying a folder is not one operation; the caller lists and copies each file
   itself.  This copies files only. */
int tiu_fs_copy(tiu_session *s, const char *src, const char *dst) {
    return fm_two_paths(s, TIU_FM_COPY, src, dst, "copy");
}
