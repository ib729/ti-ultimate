/* OS transfer: service 0x4080 of the classic TI-Nspire link.
 *
 * The whole raw bundle (.tno, .tnc, .tco, .tcc, .tco2, .tcc2, .tct2) crosses
 * the wire unchanged, ASCII preamble included; the calculator parses and
 * validates it, not the host.  The exchange is a start, a header verdict
 * loop, the rest of the bytes, then progress until the write reports done
 * (Hackspire USB protocol, "OS installation", .scan/hackspire-docs.md.md 5.11;
 * both classic hosts in the tree agree on the shape):
 *
 *   host:  03 + 4-byte big-endian bundle length
 *   calc:  04                                   (or a refusal, see below)
 *   host:  05 + up to 253 image bytes           (a classic link's 254-byte
 *                                               packet minus the opcode byte; a
 *                                               CX II carries 1439 in a 1440-byte
 *                                               big-data Link frame)
 *   calc:  04 (more header, please) or FF 00 (header validated) - a verdict
 *          after every packet until FF 00; the loop is Firebird's
 *          usblink.c RECVING_FF_00 dance
 *   host:  05 + the rest, verdicts read no more
 *   calc:  06 <pct> progress reports, unasked, 0..0x65 - 0x65 is 101%, the
 *          documented maximum, so a 100% report is not the end
 *   calc:  FF 04 means the write aborted; FF 00 is not a completion either
 *
 * A CX II tunnels those frames and is looser about their order: a verdict for a
 * packet can arrive before the Stream ack of the packet itself, and it keeps
 * saying FF 00 (continue) or FF xx (refuse) while the image goes in, so on that
 * wire every packet takes whatever the calculator has said already.  Its flash
 * erase also starts only after the last packet, where a run of empty reads means
 * "still writing", not "gone".
 *
 * Refusals are FF xx (xx != 0) with a status byte, or 02 00 00 00 00 00 for
 * "this is not an OS I can install".  They stop the transfer: no packet goes
 * out after one, and nothing is retried.
 *
 * Deliberate limits kept inside the file this task owns:
 *   - the packet size follows the bundle family the calculator itself names
 *     (device-info command 03), never a product id guessed on the host.
 *   - a dry run does local preflight only and opens no transport; consent is
 *     taken before the calculator is touched at all.
 * Sending the OS is not installing it: success means the bundle is across the
 * cable, and the receipt never says "installed".
 */
#include "cli.h"
#include "common/buf.h"
#include "common/endian.h"
#include "common/err.h"
#include "common/json.h"
#include "common/str.h"
#include "dev/link.h"
#include "dev/session.h"
#include <errno.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define TI_OS_SID      0x4080
#define TI_INFO_SID    0x4020
#define TI_INFO_EXT    0x03        /* device-info command: filename extensions */
#define TI_OS_SIZE_MAX ((uint64_t)64 * 1024 * 1024) /* no TI OS is near this; a
                                                        mistyped path would be */
#define TI_OS_PROGRESS_MAX 1024    /* updates read before calling the write stuck */
#define TI_OS_IDLE_POLLS   4       /* empty reads tolerated while a verdict is due */
#define TI_OS_QUIET_POLLS  12      /* empty reads tolerated while the image is
                                       written: each one is a transport read, and
                                       a quiet one costs the transport's timeout,
                                       so this is minutes of patience */
#define TI_EXT_CAP     16          /* a suffix is short; longer is not one */
#define TI_BATT_MIN    25          /* TI's charge minimum before an OS update */

/* The bundle suffixes TI ships, by family, each with the largest Link payload
   that family's wire carries: 254 bytes on a classic link, and the 1440 bytes of
   a big-data frame inside a CX II NavNet Stream.  A packet is one opcode byte
   plus image bytes, so the chunk is one less than that.  A suffix outside this
   set is not a bundle this tool sends, whatever the calculator would say about
   it. */
typedef struct {
    const char *suffix;
    size_t      link_max;
} os_family;

static const os_family os_families[] = {
    { ".tno",  TI_LINK_MAX_SMALL },   /* Clickpad/Touchpad */
    { ".tnc",  TI_LINK_MAX_SMALL },
    { ".tco",  TI_LINK_MAX_SMALL },   /* first CX generation */
    { ".tcc",  TI_LINK_MAX_SMALL },
    { ".tco2", TI_LINK_MAX_BIG },     /* CX II */
    { ".tcc2", TI_LINK_MAX_BIG },
    { ".tct2", TI_LINK_MAX_BIG }
};

typedef struct {
    const char *path;
    const char *suffix;   /* the bundle's own extension, with the dot */
    size_t      data_max; /* image bytes per packet: the wire's payload less the
                             opcode byte */
    bool        cx2;      /* the family whose wire carries 1440-byte Link frames */
    bool        force;
} os_args;

static int bad(const char *fmt, ...) {
    va_list ap;
    fputs("ti: ", stderr);
    va_start(ap, fmt);
    vfprintf(stderr, fmt, ap);
    va_end(ap);
    fputs("\nusage: ti dev sendos FILE [-f]\n", stderr);
    return TI_E_USAGE;
}

static int dev_open(ti_session **out) {
    char detail[TI_ERRMSG];
    int rc = ti_session_open(out);
    if (rc == TI_OK) return TI_OK;
    snprintf(detail, sizeof detail, "%s", ti_err.msg[0] ? ti_err.msg : "no device");
    ti_error_set(TI_E_DEVICE, "no calculator on the usb transport: %s", detail);
    return TI_E_DEVICE;
}

/* Keeps the link layer's own words when it has any. */
static void copy_detail(char *dst, size_t cap, const char *fallback) {
    snprintf(dst, cap, "%s", ti_err.msg[0] ? ti_err.msg : fallback);
}

static bool read_yes(void) {
    char line[16];
    if (!fgets(line, sizeof line, stdin)) return false;
    return line[0] == 'y' || line[0] == 'Y';
}

/* The family a suffix names, or NULL when it is not one TI ships. */
static const os_family *os_family_of(const char *suffix) {
    size_t i;

    for (i = 0; i < sizeof os_families / sizeof os_families[0]; i++) {
        if (ti_stricmp(suffix, os_families[i].suffix) == 0) return &os_families[i];
    }
    return NULL;
}

/* The bundle's extension is its identity: no extension, or one outside the
   shipped set, is refused before anything is opened, let alone sent. */
static int os_suffix_of(const char *path, const os_family **out) {
    const char *base = ti_basename(path);
    const char *dot = strrchr(base, '.');
    const os_family *family;

    if (!dot || !dot[1]) {
        return bad("%s has no file extension; an OS bundle is named by its kind "
                   "(.tno, .tnc, .tco, .tcc, .tco2, .tcc2, .tct2)", path);
    }
    family = os_family_of(dot);
    if (!family) {
        return bad("%s is not a TI OS bundle this tool sends "
                   "(want .tno, .tnc, .tco, .tcc, .tco2, .tcc2 or .tct2)", path);
    }
    *out = family;
    return TI_OK;
}

static int os_parse(int argc, char **argv, os_args *a) {
    int i, npos = 0, only_pos = 0;

    memset(a, 0, sizeof *a);
    for (i = 0; i < argc; i++) {
        const char *t = argv[i];
        if (!only_pos && !strcmp(t, "--")) { only_pos = 1; continue; }
        if (!only_pos && (!strcmp(t, "-f") || !strcmp(t, "--force"))) {
            a->force = true;
            continue;
        }
        if (!only_pos && t[0] == '-' && t[1] == '-') return bad("unknown option: %s", t);
        if (!only_pos && t[0] == '-' && t[1]) {
            const char *p;
            for (p = t + 1; *p; p++) {
                if (*p == 'f') continue;
                return bad("unknown option: -%c", *p);
            }
            a->force = true;    /* -f, or -ff, or -f grouped with nothing else */
            continue;
        }
        if (strcmp(t, "-") == 0)
            return bad("an OS bundle needs a named file so its suffix can be checked");
        if (npos > 0) return bad("unexpected argument: %s", t);
        a->path = t;
        npos++;
    }
    if (!a->path) return bad("missing OS bundle to send");
    if (!a->path[0]) return bad("empty bundle path");
    return TI_OK;
}

/* Reads the whole bundle, sized from the directory entry first so a special
   file cannot make the host read forever, and checked against the read so a
   bundle that changed under us is not half-sent. */
static int os_read_bundle(const os_args *a, ti_buf *img) {
    struct stat st;
    FILE *f;
    size_t want, got;

    if (stat(a->path, &st) != 0) {
        ti_error_set(TI_E_IO, "cannot read %s: %s", a->path, strerror(errno));
        return TI_E_IO;
    }
    if (S_ISDIR(st.st_mode)) {
        ti_error_set(TI_E_IO, "%s is a directory", a->path);
        return TI_E_IO;
    }
    if (!S_ISREG(st.st_mode)) {
        ti_error_set(TI_E_IO, "%s is not a regular file", a->path);
        return TI_E_IO;
    }
    if (st.st_size <= 0) {
        ti_error_set(TI_E_IO, "%s is empty", a->path);
        return TI_E_IO;
    }
    if ((uint64_t)st.st_size > TI_OS_SIZE_MAX) {
        ti_error_set(TI_E_IO, "%s is over %llu MiB; that is no TI OS bundle",
                      a->path, (unsigned long long)(TI_OS_SIZE_MAX >> 20));
        return TI_E_IO;
    }
    want = (size_t)st.st_size;
    if (ti_buf_reserve(img, want + 1) != TI_OK) return TI_E_IO;
    f = fopen(a->path, "rb");
    if (!f) {
        ti_error_set(TI_E_IO, "cannot read %s: %s", a->path, strerror(errno));
        return TI_E_IO;
    }
    got = fread(img->data, 1, want + 1, f);
    if (ferror(f)) {
        ti_error_set(TI_E_IO, "read error on %s", a->path);
        fclose(f);
        return TI_E_IO;
    }
    fclose(f);
    if (got != want) {
        ti_error_set(TI_E_IO, "%s changed while it was being read (%zu of %zu bytes)",
                      a->path, got, want);
        return TI_E_IO;
    }
    img->len = want;
    return TI_OK;
}

/* FF xx is the calculator refusing with a status byte; 02 ... is its "not an
   OS I can install".  Both are terminal, and the stage names where. */
static int os_refusal(const ti_buf *rep, const char *stage) {
    if (rep->len >= 1 && rep->data[0] == 0xFF) {
        ti_error_set(TI_E_DEVICE, "%s: the calculator refused the update (status 0x%02X)",
                      stage, rep->len >= 2 ? rep->data[1] : 0);
    } else if (rep->len >= 1 && rep->data[0] == 0x02) {
        ti_error_set(TI_E_DEVICE, "%s: the calculator rejected this OS image", stage);
    } else {
        ti_error_set(TI_E_DEVICE, "%s: %zu-byte reply, wanted a status", stage, rep->len);
    }
    return TI_E_DEVICE;
}

/* 04 asks for more header; FF 00 validates it.  Both are exactly those bytes;
   the two-byte 04 00 reading one reference tests is not taken without a trace
   showing it (.scan/plan-dev-sendos.md). */
static int os_verdict(const ti_buf *rep, bool *accepted) {
    if (rep->len == 1 && rep->data[0] == 0x04) { *accepted = false; return TI_OK; }
    if (rep->len == 2 && rep->data[0] == 0xFF && rep->data[1] == 0x00) {
        *accepted = true;
        return TI_OK;
    }
    if (rep->len >= 1 && (rep->data[0] == 0xFF || rep->data[0] == 0x02))
        return os_refusal(rep, "the OS header");
    ti_error_set(TI_E_DEVICE, "the OS header: %zu-byte reply, wanted FF 00 or 04", rep->len);
    return TI_E_DEVICE;
}

/* One reply from the OS service, past a run of empty reads.  The calculator owns
   the pace: a verdict can trail the packet that earned it, so an empty read means
   "not yet", not "the link is gone".  The run is bounded, because a calculator
   that has stopped talking has to end the wait instead of hanging the host. */
static int os_wait_reply(ti_session *s, ti_buf *rep, const char *stage) {
    int quiet;

    for (quiet = 0; quiet <= TI_OS_IDLE_POLLS; quiet++) {
        int rc;

        ti_buf_reset(rep);
        rc = ti_session_call(s, TI_OS_SID, NULL, 0, rep);
        if (rc != TI_OK) {
            char detail[TI_ERRMSG];
            copy_detail(detail, sizeof detail, "no reply");
            ti_error_set(TI_E_DEVICE, "%s: %s", stage, detail);
            return TI_E_DEVICE;
        }
        if (rep->len > 0) return TI_OK;
    }
    ti_error_set(TI_E_DEVICE, "%s: the calculator said nothing for %d reads",
                  stage, TI_OS_IDLE_POLLS + 1);
    return TI_E_DEVICE;
}

static int os_send_begin(ti_session *s, const ti_buf *img) {
    uint8_t begin[5];
    ti_buf rep;
    int rc;

    ti_buf_init(&rep);
    begin[0] = 0x03;
    ti_wr32be(begin + 1, (uint32_t)img->len);
    /* Sent without waiting: on a CX II the answer is queued behind the Stream ack
       of this very packet, so the reply is read on its own, where a quiet wire is
       patience rather than a failure. */
    rc = ti_session_call(s, TI_OS_SID, begin, sizeof begin, NULL);
    if (rc == TI_OK) rc = os_wait_reply(s, &rep, "the OS update request");
    if (rc == TI_OK && !(rep.len == 1 && rep.data[0] == 0x04))
        rc = os_refusal(&rep, "the OS update request");
    ti_buf_free(&rep);
    return rc;
}

/* One data packet: the 0x05 opcode and up to data_max image bytes.  On a CX II a
   reply the calculator has already sent is taken on the way out, which costs
   nothing; on a classic link the caller passes no buffer and nothing is read. */
static int os_send_chunk(ti_session *s, const uint8_t *p, size_t n, size_t data_max,
                         ti_buf *rep) {
    uint8_t pkt[TI_LINK_MAX_BIG];      /* opcode + 1439 image bytes at most */
    int rc;

    if (n == 0 || n > data_max || n + 1 > sizeof pkt) {
        ti_error_set(TI_E_USAGE, "os: %zu bytes is not a packet-sized chunk", n);
        return TI_E_USAGE;
    }
    pkt[0] = 0x05;
    memcpy(pkt + 1, p, n);
    rc = ti_session_call(s, TI_OS_SID, pkt, n + 1, rep);
    if (rc != TI_OK) {
        char detail[TI_ERRMSG];
        copy_detail(detail, sizeof detail, "the calculator stopped answering");
        ti_error_set(rc, "the OS transfer: %s", detail);
    }
    return rc;
}

/* What a CX II says about a data packet it has already seen: FF 00 means keep
   going (it is not completion), FF xx is a refusal, 06 <percent> is progress.  An
   empty buffer means it has not answered that packet yet, which is the normal
   case on a link that only speaks after the last one. */
static int os_chunk_reply(const ti_buf *rep, int *last) {
    int pct;

    if (rep->len == 0) return TI_OK;
    if (rep->data[0] == 0x06) {
        if (rep->len != 2) {
            ti_error_set(TI_E_DEVICE,
                          "the OS data: %zu-byte progress reply, wanted 06 <percent>", rep->len);
            return TI_E_DEVICE;
        }
        pct = rep->data[1];
        if (pct != *last) ti_progress("the calculator is writing the OS: %d%%", pct);
        *last = pct;
        return TI_OK;
    }
    if (rep->len == 2 && rep->data[0] == 0xFF && rep->data[1] == 0x00) return TI_OK;
    if (rep->data[0] == 0xFF || rep->data[0] == 0x02)
        return os_refusal(rep, "the OS data");
    ti_error_set(TI_E_DEVICE, "the OS data: %zu-byte reply, wanted FF 00 or 06 <percent>",
                  rep->len);
    return TI_E_DEVICE;
}

/* After the last byte the calculator owns the wire: progress reports arrive
   unasked, so each poll is a bare receive.  The write is done at 0x65, the
   documented 101% maximum; anything lower means keep reading.  An empty read is
   the flash erase taking its time, and a bounded run of them is what keeps a slow
   erase from failing the transfer while a dead calculator still ends it. */
static int os_finish(ti_session *s, int *last) {
    ti_buf rep;
    int quiet = 0, reads, rc = TI_OK;

    ti_buf_init(&rep);
    for (reads = 0; reads < TI_OS_PROGRESS_MAX; reads++) {
        ti_buf_reset(&rep);
        rc = ti_session_call(s, TI_OS_SID, NULL, 0, &rep);
        if (rc != TI_OK) {
            char detail[TI_ERRMSG];
            copy_detail(detail, sizeof detail, "no reply");
            ti_error_set(TI_E_DEVICE, "the OS write: %s", detail);
            rc = TI_E_DEVICE;
            goto out;
        }
        if (rep.len == 0) {
            if (++quiet > TI_OS_QUIET_POLLS) {
                ti_error_set(TI_E_DEVICE,
                              "the OS write: the calculator said nothing for %d reads after "
                              "the last packet", quiet);
                rc = TI_E_DEVICE;
                goto out;
            }
            continue;
        }
        quiet = 0;
        if (rep.len == 2 && rep.data[0] == 0x06) {
            int pct = rep.data[1];
            if (pct != *last) ti_progress("the calculator is writing the OS: %d%%", pct);
            *last = pct;
            if (pct >= 0x65) goto out;
            continue;
        }
        if (rep.len >= 1 && rep.data[0] == 0xFF) {
            if (rep.len == 2 && rep.data[1] == 0x00)
                ti_error_set(TI_E_DEVICE,
                              "the OS write: the calculator signalled FF 00, which is "
                              "not a completion");
            else
                ti_error_set(TI_E_DEVICE,
                              "the OS write: the calculator aborted at %d%% (status 0x%02X)",
                              *last < 0 ? 0 : *last, rep.len >= 2 ? rep.data[1] : 0);
            rc = TI_E_DEVICE;
            goto out;
        }
        ti_error_set(TI_E_DEVICE, "the OS write: %zu-byte progress reply, wanted 06 <percent>",
                      rep.len);
        rc = TI_E_DEVICE;
        goto out;
    }
    ti_error_set(TI_E_DEVICE, "the OS write: %d progress updates and still no end",
                  TI_OS_PROGRESS_MAX);
    rc = TI_E_DEVICE;
out:
    ti_buf_free(&rep);
    return rc;
}

/* Start, header verdict loop, the rest, progress.  A refusal or a bad reply
   stops the transfer mid-flight; nothing goes out after it and nothing is
   retried, because a half-flashed OS is not a state to second-guess. */
static int os_transfer(ti_session *s, const ti_buf *img, const os_args *a) {
    size_t off = 0;
    bool accepted = false;
    ti_buf rep;
    int last = -1, rc;

    ti_buf_init(&rep);
    rc = os_send_begin(s, img);
    if (rc != TI_OK) goto out;

    for (;;) {
        size_t n = img->len - off;
        if (n > a->data_max) n = a->data_max;
        if (n == 0) {
            ti_error_set(TI_E_DEVICE,
                          "the calculator asked for more of the OS image, but the bundle "
                          "ended before it validated the header");
            rc = TI_E_DEVICE;
            goto out;
        }
        rc = os_send_chunk(s, img->data + off, n, a->data_max, NULL);
        if (rc != TI_OK) goto out;
        off += n;
        rc = os_wait_reply(s, &rep, "the OS header");
        if (rc != TI_OK) goto out;
        rc = os_verdict(&rep, &accepted);
        if (rc != TI_OK) goto out;
        if (accepted) break;
    }

    /* From here the calculator just consumes bytes; asking after each packet
       would only slow a 253-byte-at-a-time transfer down further.  A CX II does
       keep talking - FF 00 to continue, FF xx to refuse, 06 percent - so there
       each packet takes whatever reply has already arrived; one that is late is
       read after the last packet, where the transfer has to wait anyway. */
    while (off < img->len) {
        size_t n = img->len - off;
        if (n > a->data_max) n = a->data_max;
        ti_buf_reset(&rep);
        rc = os_send_chunk(s, img->data + off, n, a->data_max, a->cx2 ? &rep : NULL);
        if (rc != TI_OK) goto out;
        off += n;
        if (!a->cx2) continue;
        rc = os_chunk_reply(&rep, &last);
        if (rc != TI_OK) goto out;
    }
    rc = os_finish(s, &last);

out:
    ti_buf_free(&rep);
    return rc;
}

/* device-info command 03: 03, then the calculator's document and OS filename
   extensions as two bounded NUL-terminated strings.  Only the OS one matters
   here. */
static int os_extension_query(ti_session *s, char *os_ext, size_t cap) {
    static const uint8_t ask = TI_INFO_EXT;
    ti_buf rep;
    const uint8_t *p, *end;
    size_t n;

    ti_buf_init(&rep);
    {
        int rc = ti_session_call(s, TI_INFO_SID, &ask, sizeof ask, &rep);
        if (rc != TI_OK) {
            char detail[TI_ERRMSG];
            copy_detail(detail, sizeof detail, "no reply");
            ti_error_set(TI_E_DEVICE, "cannot read the device's OS-file extension: %s", detail);
            ti_buf_free(&rep);
            return TI_E_DEVICE;
        }
    }
    if (rep.len == 0 || rep.len > 64 || rep.data[0] != TI_INFO_EXT) goto malformed;
    p = rep.data + 1;
    end = memchr(p, 0, rep.len - 1);              /* end of the document suffix */
    if (!end || end == p) goto malformed;
    p = end + 1;
    if ((size_t)(p - rep.data) >= rep.len) goto malformed;
    end = memchr(p, 0, rep.len - (size_t)(p - rep.data));   /* end of the OS suffix */
    if (!end || end == p) goto malformed;
    n = (size_t)(end - p);
    if (n + 1 > cap) goto malformed;
    memcpy(os_ext, p, n);
    os_ext[n] = '\0';
    ti_buf_free(&rep);
    return TI_OK;

malformed:
    ti_error_set(TI_E_DEVICE, "the device-info reply about OS-file extensions is malformed");
    ti_buf_free(&rep);
    return TI_E_DEVICE;
}

/* The calculator must be running its OS, charged enough for a flash write,
   and asking for the same bundle family the file carries.  A refusal here is
   a clear message, never a guessed transfer. */
static int os_preflight(ti_session *s, const os_args *a) {
    ti_dev_info info;
    char os_ext[TI_EXT_CAP];
    int rc;

    memset(&info, 0, sizeof info);
    rc = ti_session_info(s, &info);
    if (rc != TI_OK) {
        char detail[TI_ERRMSG];
        copy_detail(detail, sizeof detail, "no descriptor");
        ti_error_set(TI_E_DEVICE, "cannot read the device descriptor: %s", detail);
        return TI_E_DEVICE;
    }
    if (info.run_level != 2) {
        ti_error_set(TI_E_DEVICE,
                      "the calculator is at run level %u, not the normal OS; "
                      "an OS update runs from the home screen", (unsigned)info.run_level);
        return TI_E_DEVICE;
    }
    if (info.battery >= 1 && info.battery <= 100 && info.battery < TI_BATT_MIN) {
        ti_error_set(TI_E_DEVICE,
                      "the calculator's battery is at %u%%; TI asks for at least %d%% "
                      "before an OS update", (unsigned)info.battery, TI_BATT_MIN);
        return TI_E_DEVICE;
    }
    if (info.battery == 0xF1) {   /* the explicit "low" code, not a percentage */
        ti_error_set(TI_E_DEVICE,
                      "the calculator reports a low battery; charge it before an OS update");
        return TI_E_DEVICE;
    }

    rc = os_extension_query(s, os_ext, sizeof os_ext);
    if (rc != TI_OK) return rc;
    /* Command 03 is the only protocol-level statement of which OS file the
       attached calculator takes, so it decides the wire too: the family the
       bundle's suffix names has to be the family the device names, on a classic
       link and on a CX II alike, and it is that family whose packet size the
       transfer above used. */
    if (ti_stricmp(os_ext, a->suffix) != 0) {
        ti_error_set(TI_E_DEVICE,
                      "the calculator takes %s bundles, not %s", os_ext, a->suffix);
        return TI_E_DEVICE;
    }
    return TI_OK;
}

int ti_cmd_dev_sendos(int argc, char **argv) {
    os_args a;
    ti_session *s = NULL;
    ti_buf img;
    ti_json j;
    const os_family *family = NULL;
    char size[32], detail[TI_ERRMSG];
    uint64_t sent_bytes = 0;
    int rc;

    ti_buf_init(&img);
    rc = os_parse(argc, argv, &a);
    if (rc != TI_OK) return rc;
    rc = os_suffix_of(a.path, &family);
    if (rc != TI_OK) return rc;
    a.suffix = family->suffix;
    a.data_max = family->link_max - 1;
    a.cx2 = family->link_max > (size_t)TI_LINK_MAX_SMALL;

    /* Local preflight, including the read: a dry run must be able to say the
       bundle would have gone across whole. */
    rc = os_read_bundle(&a, &img);
    if (rc != TI_OK) {
        ti_buf_free(&img);
        return rc;
    }
    ti_fmt_size(size, sizeof size, img.len);
    sent_bytes = img.len;

    if (ti_g.dry_run) {
        fprintf(stderr, "ti: would send %s (%s) to the calculator and write its OS\n",
                a.path, size);
        if (ti_g.json) {
            ti_json_init(&j);
            ti_json_obj_open(&j);
            ti_json_key(&j, "status");
            ti_json_str(&j, "dry_run");
            ti_json_key(&j, "file");
            ti_json_str(&j, a.path);
            ti_json_key(&j, "bytes");
            ti_json_uint(&j, sent_bytes);
            ti_json_key(&j, "dry_run");
            ti_json_bool(&j, true);
            ti_json_obj_close(&j);
            printf("%s\n", ti_json_text(&j));
            ti_json_free(&j);
        }
        ti_buf_free(&img);
        return TI_OK;
    }

    /* Replacing a calculator's OS is as destructive as this tool gets, so
       consent comes before the calculator is touched at all. */
    if (!a.force) {
        if (!isatty(STDIN_FILENO)) {
            ti_buf_free(&img);
            return bad("%s would replace the connected calculator's OS: pass -f to send it",
                       a.path);
        }
        fprintf(stderr, "ti: about to send %s (%s) and write the calculator's OS: "
                        "continue? [y/N] ", a.path, size);
        fflush(stderr);
        if (!read_yes()) {
            fprintf(stderr, "ti: left the calculator alone\n");
            ti_buf_free(&img);
            return TI_OK;
        }
    } else {
        fprintf(stderr, "ti: sending %s (%s); the calculator's OS will be replaced\n",
                a.path, size);
    }

    rc = dev_open(&s);
    if (rc != TI_OK) {
        ti_buf_free(&img);
        return rc;
    }
    rc = os_preflight(s, &a);
    if (rc == TI_OK) rc = os_transfer(s, &img, &a);
    /* The close is best-effort and wipes the error message when its own
       disconnect fails, so the transfer's words are kept out first. */
    if (rc != TI_OK) copy_detail(detail, sizeof detail, "the transfer failed");
    ti_session_close(s);
    s = NULL;
    if (rc != TI_OK) {
        ti_buf_free(&img);
        ti_error_set(TI_E_DEVICE, "%s", detail);
        return TI_E_DEVICE;
    }
    ti_buf_free(&img);

    fprintf(stderr, "ti: the OS is sent; keep the cable connected and confirm on the "
                    "handheld if it asks\n");
    if (ti_g.json) {
        ti_json_init(&j);
        ti_json_obj_open(&j);
        ti_json_key(&j, "status");
        ti_json_str(&j, "sent");
        ti_json_key(&j, "file");
        ti_json_str(&j, a.path);
        ti_json_key(&j, "bytes");
        ti_json_uint(&j, sent_bytes);
        ti_json_key(&j, "dry_run");
        ti_json_bool(&j, false);
        ti_json_obj_close(&j);
        printf("%s\n", ti_json_text(&j));
        ti_json_free(&j);
    } else {
        printf("sent %s (%s)\n", a.path, size);
    }
    return TI_OK;
}
