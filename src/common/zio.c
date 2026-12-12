#include "common/zio.h"
#include "common/err.h"
#include <zlib.h>

static uint32_t crc_table[256];
static int crc_ready;

static void crc_init(void) {
    uint32_t i, j, c;
    for (i = 0; i < 256; i++) {
        c = i;
        for (j = 0; j < 8; j++) c = (c & 1) ? (0xEDB88320u ^ (c >> 1)) : (c >> 1);
        crc_table[i] = c;
    }
    crc_ready = 1;
}

uint32_t tiu_crc32(const void *p, size_t n) {
    const uint8_t *b = p;
    uint32_t c = 0xFFFFFFFFu;
    size_t i;
    if (!crc_ready) crc_init();
    for (i = 0; i < n; i++) c = crc_table[(c ^ b[i]) & 0xFF] ^ (c >> 8);
    return c ^ 0xFFFFFFFFu;
}

int tiu_inflate(const void *src, size_t n, size_t out_limit, tiu_buf *out) {
    z_stream z;
    int rc;
    size_t have;
    uint8_t chunk[65536];
    if (n == 0) {
        tiu_error_set(TIU_E_FORMAT, "empty deflate stream");
        return TIU_E_FORMAT;
    }
    if (n > (size_t)(uInt)-1) {
        tiu_error_set(TIU_E_FORMAT, "deflate stream of %zu bytes is too large", n);
        return TIU_E_FORMAT;
    }
    /* A caller may hand in a buffer that already holds bytes: without this the
       in-loop subtraction out_limit - out->len would wrap. */
    if (out_limit && out->len > out_limit) {
        tiu_error_set(TIU_E_FORMAT, "inflated data exceeds declared size");
        return TIU_E_FORMAT;
    }
    z.next_in = (Bytef *)src;
    z.avail_in = (uInt)n;
    z.zalloc = Z_NULL;
    z.zfree = Z_NULL;
    z.opaque = Z_NULL;
    if (inflateInit2(&z, -15) != Z_OK) {
        tiu_error_set(TIU_E_FORMAT, "inflate init failed");
        return TIU_E_FORMAT;
    }
    do {
        z.next_out = chunk;
        z.avail_out = (uInt)sizeof chunk;
        rc = inflate(&z, Z_NO_FLUSH);
        if (rc == Z_BUF_ERROR || (rc == Z_OK && z.avail_in == 0 && z.avail_out == sizeof chunk)) {
            inflateEnd(&z);
            tiu_error_set(TIU_E_FORMAT, "truncated deflate stream");
            return TIU_E_FORMAT;
        }
        if (rc != Z_OK && rc != Z_STREAM_END) {
            inflateEnd(&z);
            tiu_error_set(TIU_E_FORMAT, "corrupt deflate stream (zlib %d)", rc);
            return TIU_E_FORMAT;
        }
        /* Refuse before storing: a declared size must never be overshot even
           by one chunk, and the bytes must not reach the caller's buffer. */
        have = sizeof chunk - z.avail_out;
        if (out_limit && have > out_limit - out->len) {
            inflateEnd(&z);
            tiu_error_set(TIU_E_FORMAT, "inflated data exceeds declared size");
            return TIU_E_FORMAT;
        }
        if (tiu_buf_append(out, chunk, have) != TIU_OK) {
            inflateEnd(&z);
            return TIU_E_IO;
        }
    } while (rc != Z_STREAM_END);
    if (z.avail_in > 0) {
        inflateEnd(&z);
        tiu_error_set(TIU_E_FORMAT, "deflate stream ended with %u trailing bytes", (unsigned)z.avail_in);
        return TIU_E_FORMAT;
    }
    inflateEnd(&z);
    return TIU_OK;
}

int tiu_deflate(const void *src, size_t n, int level, tiu_buf *out) {
    z_stream z;
    int rc;
    uint8_t chunk[65536];
    if (n > (size_t)(uInt)-1) {
        tiu_error_set(TIU_E_IO, "input of %zu bytes is too large to deflate", n);
        return TIU_E_IO;
    }
    z.next_in = (Bytef *)src;
    z.avail_in = (uInt)n;
    z.zalloc = Z_NULL;
    z.zfree = Z_NULL;
    z.opaque = Z_NULL;
    if (deflateInit2(&z, level, Z_DEFLATED, -15, 8, Z_DEFAULT_STRATEGY) != Z_OK) {
        tiu_error_set(TIU_E_IO, "deflate init failed");
        return TIU_E_IO;
    }
    do {
        z.next_out = chunk;
        z.avail_out = (uInt)sizeof chunk;
        rc = deflate(&z, Z_FINISH);
        if (rc != Z_OK && rc != Z_STREAM_END) {
            deflateEnd(&z);
            tiu_error_set(TIU_E_IO, "deflate failed (zlib %d)", rc);
            return TIU_E_IO;
        }
        if (tiu_buf_append(out, chunk, sizeof chunk - z.avail_out) != TIU_OK) {
            deflateEnd(&z);
            return TIU_E_IO;
        }
    } while (rc != Z_STREAM_END);
    deflateEnd(&z);
    return TIU_OK;
}
