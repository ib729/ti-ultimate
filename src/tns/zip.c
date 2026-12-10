/* .tns container reader.
 *
 * A document .tns is a ZIP with two substitutions, both little-endian and
 * both otherwise spec-compliant:
 *
 *   first local header   "*TIMLP" + four ASCII hex digits (10 bytes), then
 *                        the usual 26-byte local header body
 *   later local headers  "PK\003\004" (4 bytes), then the same 26-byte body
 *   central record       "PK\001\002" (4 bytes), then 42 bytes, name, extra,
 *                        comment
 *   trailer              "TIPD" (4 bytes), then the usual 18-byte
 *                        end-of-central-directory body
 *
 * Because the tag is six bytes longer than a standard signature, every field
 * of the first header sits six bytes later than the ZIP spec says and every
 * absolute offset a TI writer leaves behind is six bytes away from what a
 * stock writer would compute. The tag is read from the bytes rather than
 * assumed, the first body is read at the tag's own base, and offsets that were
 * computed against the 30-byte layout are recovered by trying both readings
 * and keeping the one whose payloads land in the file and tile it down to the
 * central directory.
 *
 * Compression method 0x0D is TI's encrypted-and-stored envelope. The container
 * layer carries it untouched and must not reject it.
 */
#include "tns/zip.h"
#include "common/alloc.h"
#include "common/endian.h"
#include "common/err.h"
#include <string.h>

#define TAG_PREFIX    6u    /* "*TIMLP" */
#define TAG_LEN       10u   /* "*TIMLP" + four hex digits */
#define LOCAL_FIXED   26u   /* local header body, identical in both flavours */
#define CENTRAL_FIXED 46u   /* central record before its three strings */
#define EOCD_LEN      22u   /* signature included */
#define SHIFT         6u    /* tag length minus standard signature length */

static const uint8_t SIG_LOCAL[4]    = { 'P', 'K', 0x03, 0x04 };
static const uint8_t SIG_CENTRAL[4]  = { 'P', 'K', 0x01, 0x02 };
static const uint8_t SIG_EOCD_ZIP[4] = { 'P', 'K', 0x05, 0x06 };
static const uint8_t SIG_EOCD_TNS[4] = { 'T', 'I', 'P', 'D' };
static const uint8_t TAG_TIMLP[6]    = { '*', 'T', 'I', 'M', 'L', 'P' };

/* Which base the 26-byte body was read from. */
enum { BODY_STANDARD = 0, BODY_TAGGED = 1 };

typedef struct {
    unsigned kind;
    uint16_t version_needed, flags, method, dos_time, dos_date;
    uint32_t crc32, csize, usize;
    uint16_t namelen, extralen;
    size_t   name_off;
    size_t   data_off;
} local_view;

typedef struct {
    uint16_t version_needed, flags, method, dos_time, dos_date;
    uint32_t crc32, csize, usize, local_off;
    uint16_t namelen;
    size_t   name_off;
} central_view;

typedef struct {
    size_t     hdr_off;
    local_view view;
} resolved;

static bool at(const uint8_t *d, size_t size, size_t off, const uint8_t *sig, size_t n) {
    return off <= size && n <= size - off && memcmp(d + off, sig, n) == 0;
}

static bool hex_digit(uint8_t c, uint16_t *nibble) {
    if (c >= '0' && c <= '9') { *nibble = (uint16_t)(c - '0'); return true; }
    if (c >= 'A' && c <= 'F') { *nibble = (uint16_t)(c - 'A' + 10); return true; }
    if (c >= 'a' && c <= 'f') { *nibble = (uint16_t)(c - 'a' + 10); return true; }
    return false;
}

/* "*TIMLP" + four ASCII hex digits -> 0x0900 for "*TIMLP0900". The digits are
   a reporting field, never a whitelist, so every value parses. */
static bool read_tag(const uint8_t *d, size_t size, size_t off, uint16_t *version) {
    uint16_t value = 0, nibble;
    size_t i;

    if (!at(d, size, off, TAG_TIMLP, TAG_PREFIX) || size - off < TAG_LEN) return false;
    for (i = 0; i < 4; i++) {
        if (!hex_digit(d[off + TAG_PREFIX + i], &nibble)) return false;
        value = (uint16_t)((value << 4) | nibble);
    }
    if (version) *version = value;
    return true;
}

/* Read the 26-byte body that follows the signature ending at base. Every field
   is read explicitly: nothing about a struct's layout is on the wire. */
static bool read_body(const uint8_t *d, size_t size, size_t base, unsigned kind, local_view *v) {
    uint64_t strings;

    if (base > size || size - base < LOCAL_FIXED) return false;
    v->kind           = kind;
    v->version_needed = tiu_rd16le(d + base + 0);
    v->flags          = tiu_rd16le(d + base + 2);
    v->method         = tiu_rd16le(d + base + 4);
    v->dos_time       = tiu_rd16le(d + base + 6);
    v->dos_date       = tiu_rd16le(d + base + 8);
    v->crc32          = tiu_rd32le(d + base + 10);
    v->csize          = tiu_rd32le(d + base + 14);
    v->usize          = tiu_rd32le(d + base + 18);
    v->namelen        = tiu_rd16le(d + base + 22);
    v->extralen       = tiu_rd16le(d + base + 24);
    v->name_off       = base + LOCAL_FIXED;
    strings = (uint64_t)v->namelen + (uint64_t)v->extralen;
    if (strings > (uint64_t)(size - v->name_off)) return false;
    v->data_off = (size_t)((uint64_t)v->name_off + strings);
    return true;
}

/* Every reading of the bytes at off. A "*TIMLP####" tag allows two: the one
   the tag implies (body at +10) and the one a stock ZIP parser would take
   (body at +4). A standard signature allows one. */
static size_t local_views(const uint8_t *d, size_t size, size_t off, local_view out[2]) {
    size_t n = 0;

    if (read_tag(d, size, off, NULL)) {
        if (read_body(d, size, off + TAG_LEN, BODY_TAGGED, &out[0])) n = 1;
        if (read_body(d, size, off + 4, BODY_STANDARD, &out[n])) n++;
        return n;
    }
    if (at(d, size, off, SIG_LOCAL, 4) && read_body(d, size, off + 4, BODY_STANDARD, &out[0])) {
        return 1;
    }
    return 0;
}

/* Locate the local header a central record points at. The stored offset is
   trusted first, then its +-6 neighbours, because a writer that counted the
   tag as a standard signature stores offsets six bytes away from the truth.
   Readings are ranked on what the two records agree about. */
static bool resolve_record(const uint8_t *d, size_t size, const central_view *c,
                           resolved out[2], size_t *nout) {
    static const int tweak[3] = { 0, -(int)SHIFT, (int)SHIFT };
    resolved cand[6];
    int score[6];
    size_t n = 0, k, v, i, j, best;

    for (k = 0; k < 3; k++) {
        int64_t target = (int64_t)c->local_off + tweak[k];
        local_view views[2];
        size_t nviews, off;

        if (target < 0 || (uint64_t)target >= (uint64_t)size) continue;
        off = (size_t)target;
        nviews = local_views(d, size, off, views);
        for (v = 0; v < nviews; v++) {
            int s = 0;

            if (k == 0) s += 4;                          /* offset as stored */
            if (views[v].kind == BODY_TAGGED) s += 1;    /* reading the bytes imply */
            if (views[v].csize == c->csize && views[v].usize == c->usize) s += 4;
            if (views[v].method == c->method) s += 2;
            if (views[v].namelen == c->namelen
                    && memcmp(d + views[v].name_off, d + c->name_off, c->namelen) == 0) {
                s += 8;
            }
            if ((uint64_t)views[v].data_off + views[v].csize <= (uint64_t)size) s += 2;
            cand[n].hdr_off = off;
            cand[n].view = views[v];
            score[n] = s;
            n++;
        }
    }
    if (n == 0) return false;

    /* Keep the two best, best first. Ties stay in discovery order, which puts
       the stored offset and the tagged reading ahead. */
    for (i = 0; i < n && i < 2; i++) {
        best = i;
        for (j = i + 1; j < n; j++) {
            if (score[j] > score[best]) best = j;
        }
        if (best != i) {
            resolved tr = cand[i];
            int ts = score[i];

            cand[i] = cand[best];
            score[i] = score[best];
            cand[best] = tr;
            score[best] = ts;
        }
    }
    out[0] = cand[0];
    *nout = 1;
    if (n > 1) {
        out[1] = cand[1];
        *nout = 2;
    }
    return true;
}

/* Payloads tile the file: each one ends exactly where the next local header or
   the central directory begins. A reading of the first header that is six
   bytes out scores badly here. */
static int chain_score(const resolved *res, size_t count, size_t cd_start) {
    int score = 0;
    size_t i;

    for (i = 0; i < count; i++) {
        uint64_t end = (uint64_t)res[i].view.data_off + res[i].view.csize;
        uint64_t next = (i + 1 < count) ? (uint64_t)res[i + 1].hdr_off : (uint64_t)cd_start;

        if (end == next) score += 4;
        else if (end < next) score += 1;
    }
    return score;
}

/* Walk the central directory from cd_start up to cd_end. want is the record
   count the trailer declares; 0 means "walk until the records stop". Anything
   that does not end inside the directory is rejected so the next candidate can
   be tried. */
static int read_central(const uint8_t *d, size_t size, size_t cd_start, size_t cd_end,
                        size_t want, central_view **out, size_t *count) {
    central_view *v = NULL;
    size_t pos = cd_start, n = 0, cap = 0, limit;
    int rc = TIU_E_FORMAT;

    *out = NULL;
    *count = 0;
    if (cd_start > cd_end || cd_end > size) return TIU_E_FORMAT;
    if (!at(d, size, cd_start, SIG_CENTRAL, 4)) return TIU_E_FORMAT;
    limit = (cd_end - cd_start) / CENTRAL_FIXED;

    while (want == 0 || n < want) {
        uint16_t namelen, extralen, commentlen;
        uint64_t reclen;

        if (cd_end - pos < CENTRAL_FIXED) break;
        if (!at(d, size, pos, SIG_CENTRAL, 4)) break;
        namelen    = tiu_rd16le(d + pos + 28);
        extralen   = tiu_rd16le(d + pos + 30);
        commentlen = tiu_rd16le(d + pos + 32);
        reclen = (uint64_t)CENTRAL_FIXED + (uint64_t)namelen + (uint64_t)extralen
                 + (uint64_t)commentlen;
        if (reclen > (uint64_t)(cd_end - pos)) goto done;
        if (n == cap) {
            size_t next = cap ? cap * 2 : 8;
            central_view *grown;

            if (next > limit) next = limit;
            if (next <= cap) goto done;              /* no room left: short chain */
            grown = tiu_realloc(v, next * sizeof *grown);
            if (!grown) {
                rc = TIU_E_IO;
                goto done;
            }
            v = grown;
            cap = next;
        }
        v[n].version_needed = tiu_rd16le(d + pos + 6);
        v[n].flags          = tiu_rd16le(d + pos + 8);
        v[n].method         = tiu_rd16le(d + pos + 10);
        v[n].dos_time       = tiu_rd16le(d + pos + 12);
        v[n].dos_date       = tiu_rd16le(d + pos + 14);
        v[n].crc32          = tiu_rd32le(d + pos + 16);
        v[n].csize          = tiu_rd32le(d + pos + 20);
        v[n].usize          = tiu_rd32le(d + pos + 24);
        v[n].namelen        = namelen;
        v[n].local_off      = tiu_rd32le(d + pos + 42);
        v[n].name_off       = pos + CENTRAL_FIXED;
        n++;
        pos += (size_t)reclen;
    }

    if ((want != 0 && n != want) || n == 0) goto done;
    *out = v;
    *count = n;
    return TIU_OK;

done:
    tiu_free(v);
    return rc;
}

/* Try one trailer candidate at eocd_off. Returns TIU_E_FORMAT when this is not
   a usable trailer, so the caller can look further down the file. */
static int try_trailer(const uint8_t *d, size_t size, size_t eocd_off, central_view **recs,
                       size_t *count, size_t *cd_start_out) {
    size_t cd_size = tiu_rd32le(d + eocd_off + 12);
    size_t cd_off  = tiu_rd32le(d + eocd_off + 16);
    size_t comment = tiu_rd16le(d + eocd_off + 20);
    size_t want    = tiu_rd16le(d + eocd_off + 10);
    size_t cand[4];
    size_t ncand = 0, i;
    int rc;

    if (comment > size - eocd_off - EOCD_LEN) return TIU_E_FORMAT;
    /* In TI geometry the directory ends exactly where the trailer starts, so
       the declared size points at it without trusting the declared offset. */
    if (cd_size <= eocd_off) cand[ncand++] = eocd_off - cd_size;
    if (cd_off <= eocd_off) cand[ncand++] = cd_off;
    if (cd_off >= SHIFT && cd_off - SHIFT <= eocd_off) cand[ncand++] = cd_off - SHIFT;
    if (cd_off <= eocd_off && eocd_off - cd_off >= SHIFT) cand[ncand++] = cd_off + SHIFT;

    for (i = 0; i < ncand; i++) {
        rc = read_central(d, size, cand[i], eocd_off, want, recs, count);
        if (rc == TIU_OK) {
            *cd_start_out = cand[i];
            return TIU_OK;
        }
        if (rc != TIU_E_FORMAT) return rc;
    }
    /* Last resort: a directory signature anywhere before the trailer. */
    for (i = 0; i + CENTRAL_FIXED <= eocd_off; i++) {
        if (!at(d, size, i, SIG_CENTRAL, 4)) continue;
        rc = read_central(d, size, i, eocd_off, want, recs, count);
        if (rc == TIU_OK) {
            *cd_start_out = i;
            return TIU_OK;
        }
        if (rc != TIU_E_FORMAT) return rc;
    }
    return TIU_E_FORMAT;
}

/* One entry's fields. The central record wins; the local header fills in what
   a writer left blank, because real containers carry zeros there. */
static int fill_entry(const uint8_t *d, size_t size, size_t cd_start, const central_view *c,
                      const local_view *l, tiu_zip_entry *e, size_t index) {
    uint64_t end;

    if (c->namelen == 0) {
        tiu_error_set(TIU_E_FORMAT, "zip: entry %zu has an empty name", index);
        return TIU_E_FORMAT;
    }
    if (c->namelen >= TIU_ZIP_NAME) {
        tiu_error_set(TIU_E_FORMAT, "zip: entry %zu has a %u-byte name, the limit is %u",
                      index, (unsigned)c->namelen, (unsigned)(TIU_ZIP_NAME - 1));
        return TIU_E_FORMAT;
    }
    if (memchr(d + c->name_off, '\0', c->namelen) != NULL) {
        tiu_error_set(TIU_E_FORMAT, "zip: entry %zu has a NUL in its name", index);
        return TIU_E_FORMAT;
    }
    memcpy(e->name, d + c->name_off, c->namelen);
    e->name[c->namelen] = '\0';

    e->method         = c->method ? c->method : l->method;
    e->flags          = c->flags ? c->flags : l->flags;
    e->version_needed = c->version_needed ? c->version_needed : l->version_needed;
    e->dos_time       = c->dos_time ? c->dos_time : l->dos_time;
    e->dos_date       = c->dos_date ? c->dos_date : l->dos_date;
    e->crc32          = c->crc32 ? c->crc32 : l->crc32;
    e->csize          = c->csize ? c->csize : l->csize;
    e->usize          = c->usize ? c->usize : l->usize;
    e->data_off       = l->data_off;

    end = (uint64_t)e->data_off + (uint64_t)e->csize;
    if (end > (uint64_t)size || end > (uint64_t)cd_start) {
        tiu_error_set(TIU_E_FORMAT, "zip: entry \"%s\" declares %lu bytes at offset %llu, "
                      "outside the %zu bytes before the directory", e->name,
                      (unsigned long)e->csize, (unsigned long long)e->data_off, cd_start);
        return TIU_E_FORMAT;
    }
    return TIU_OK;
}

int tiu_zip_open(const void *data, size_t size, tiu_zip *z) {
    const uint8_t *d = (const uint8_t *)data;
    central_view *recs = NULL;
    resolved *res = NULL;
    resolved first[2];
    size_t count = 0, cd_start = 0, first_n = 0, pos, i, trailer = 0;
    bool found = false, saw_trailer = false;
    int rc = TIU_E_FORMAT;

    if (!z) {
        tiu_error_set(TIU_E_USAGE, "zip: no container to open into");
        return TIU_E_USAGE;
    }
    memset(z, 0, sizeof *z);
    if (!d) {
        tiu_error_set(TIU_E_USAGE, "zip: no container bytes");
        return TIU_E_USAGE;
    }
    z->data = d;
    z->size = size;
    if (size == 0) {
        tiu_error_set(TIU_E_FORMAT, "not a .tns container: the file is empty");
        goto fail;
    }
    if (size < EOCD_LEN) {
        tiu_error_set(TIU_E_FORMAT, "not a .tns container: %zu bytes cannot hold a directory",
                      size);
        goto fail;
    }

    /* A trailer signature can also occur inside payloads or an archive
       comment, so try them from the end and keep the first that yields a
       directory that parses. */
    {
        /* The real trailer is at the end, optionally followed by an archive
           comment of at most 65535 bytes, and try_trailer is itself linear.
           Scanning every byte made reads quadratic: 80 KB took a second and
           320 KB took twenty-five. A small fixed budget keeps it linear and
           still handles comments that happen to contain the signature. */
        size_t budget = 8;
        for (pos = size - EOCD_LEN + 1; pos-- > 0; ) {
            if (!at(d, size, pos, SIG_EOCD_TNS, 4) && !at(d, size, pos, SIG_EOCD_ZIP, 4)) continue;
            saw_trailer = true;
            trailer = pos;
            rc = try_trailer(d, size, pos, &recs, &count, &cd_start);
            if (rc == TIU_OK) {
                found = true;
                break;
            }
            if (rc != TIU_E_FORMAT) goto fail;
            if (--budget == 0) break;
        }
    }
    if (!found) {
        if (saw_trailer) {
            tiu_error_set(TIU_E_FORMAT, "not a .tns container: the record at offset %zu is "
                          "followed by no readable central directory", trailer);
        } else {
            tiu_error_set(TIU_E_FORMAT, "not a .tns container: no TIPD end-of-central-directory "
                          "record in %zu bytes", size);
        }
        rc = TIU_E_FORMAT;
        goto fail;
    }

    res = tiu_zalloc(count * sizeof *res);
    if (!res) {
        rc = TIU_E_IO;
        goto fail;
    }
    for (i = 0; i < count; i++) {
        resolved two[2];
        size_t nviews = 0;

        if (!resolve_record(d, size, &recs[i], two, &nviews)) {
            size_t shown = recs[i].namelen < 64 ? recs[i].namelen : 64;

            tiu_error_set(TIU_E_FORMAT, "zip: entry \"%.*s\" points at offset %lu, where no "
                          "local header matches", (int)shown,
                          (const char *)(d + recs[i].name_off), (unsigned long)recs[i].local_off);
            rc = TIU_E_FORMAT;
            goto fail;
        }
        res[i] = two[0];
        if (i == 0) {
            first[0] = two[0];
            first_n = nviews;
            if (nviews > 1) first[1] = two[1];
        }
    }

    /* Two readings of the first header: keep the one whose payloads tile the
       file down to the directory. */
    if (first_n > 1) {
        int keep, other;

        res[0] = first[0];
        keep = chain_score(res, count, cd_start);
        res[0] = first[1];
        other = chain_score(res, count, cd_start);
        if (other <= keep) res[0] = first[0];
    }

    z->entries = tiu_zalloc(count * sizeof *z->entries);
    if (!z->entries) {
        rc = TIU_E_IO;
        goto fail;
    }
    for (i = 0; i < count; i++) {
        rc = fill_entry(d, size, cd_start, &recs[i], &res[i].view, &z->entries[i], i);
        if (rc != TIU_OK) goto fail;
    }
    z->count = count;
    /* A successful walk always holds at least one record; the tag decides
       whether this is a TI document or a plain ZIP wearing the extension. */
    if (count > 0 && read_tag(d, size, res[0].hdr_off, &z->version)) z->mangled_first = true;
    z->self = z;   /* only a fully opened container is usable */

    rc = TIU_OK;
    goto done;

fail:
    tiu_zip_close(z);
done:
    tiu_free(res);
    tiu_free(recs);
    return rc;
}

void tiu_zip_close(tiu_zip *z) {
    if (!z) return;
    tiu_free(z->entries);
    memset(z, 0, sizeof *z);
}

long tiu_zip_index(const tiu_zip *z, const char *name) {
    size_t i;

    if (!z || !name || !z->entries || z->self != z) return -1;
    for (i = 0; i < z->count; i++) {
        if (strcmp(z->entries[i].name, name) == 0) return (long)i;
    }
    return -1;
}

const tiu_zip_entry *tiu_zip_find(const tiu_zip *z, const char *name) {
    long index = tiu_zip_index(z, name);

    return index < 0 ? NULL : &z->entries[index];
}

int tiu_zip_raw(const tiu_zip *z, const tiu_zip_entry *e, tiu_buf *out) {
    uintptr_t first, last, here;

    if (!z || !e || !out) {
        tiu_error_set(TIU_E_USAGE, "zip: raw bytes need a container, an entry and a buffer");
        return TIU_E_USAGE;
    }
    /* A container that is closed, zeroed or simply not the caller's own has no
       trustworthy entries pointer, and the range check below would happily
       read through it. Identity first. */
    if (z->self != z) {
        tiu_error_set(TIU_E_USAGE, "zip: not an open container");
        return TIU_E_USAGE;
    }
    first = (uintptr_t)z->entries;
    last = first + z->count * sizeof *z->entries;
    here = (uintptr_t)e;
    if (!z->entries || here < first || here >= last) {
        tiu_error_set(TIU_E_USAGE, "zip: entry does not belong to this container");
        return TIU_E_USAGE;
    }
    if (!z->data || (uint64_t)e->data_off > (uint64_t)z->size
            || (uint64_t)e->csize > (uint64_t)z->size - (uint64_t)e->data_off) {
        tiu_error_set(TIU_E_FORMAT, "zip: entry \"%s\" runs past the end of the file", e->name);
        return TIU_E_FORMAT;
    }
    tiu_buf_reset(out);
    return tiu_buf_append(out, z->data + e->data_off, e->csize);
}
