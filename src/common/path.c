#include "common/path.h"
#include "common/err.h"
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

/* snprintf reports what it wanted to write, not what fit: a short cap is a
   truncation the caller must hear about, not a silently shorter path. */
static int snprintf_fits(int n, size_t cap) {
    if (n < 0 || (size_t)n >= cap) {
        tiu_error_set(TIU_E_IO, "path too long");
        return 0;
    }
    return 1;
}

int tiu_path_join(char *dst, size_t cap, const char *a, const char *b) {
    size_t la;
    int n;
    if (!dst || !cap) {
        tiu_error_set(TIU_E_USAGE, "path_join: no destination buffer");
        return TIU_E_USAGE;
    }
    if (!a || !*a) {
        n = snprintf(dst, cap, "%s", b ? b : "");
        return snprintf_fits(n, cap) ? TIU_OK : TIU_E_IO;
    }
    la = strlen(a);
    if (!b || !*b) {
        n = snprintf(dst, cap, "%s", a);
        return snprintf_fits(n, cap) ? TIU_OK : TIU_E_IO;
    }
    if (a[la - 1] == '/') n = snprintf(dst, cap, "%s%s", a, b);
    else n = snprintf(dst, cap, "%s/%s", a, b);
    return snprintf_fits(n, cap) ? TIU_OK : TIU_E_IO;
}

int tiu_path_dirname(char *dst, size_t cap, const char *path) {
    const char *s;
    size_t n;
    int w;
    if (!dst || !cap) {
        tiu_error_set(TIU_E_USAGE, "path_dirname: no destination buffer");
        return TIU_E_USAGE;
    }
    s = path ? strrchr(path, '/') : NULL;
    if (!s) {
        w = snprintf(dst, cap, ".");
        return snprintf_fits(w, cap) ? TIU_OK : TIU_E_IO;
    }
    if (s == path) {
        w = snprintf(dst, cap, "/");
        return snprintf_fits(w, cap) ? TIU_OK : TIU_E_IO;
    }
    n = (size_t)(s - path);
    if (n >= cap) {
        /* The answer does not fit, but dst stays a terminated prefix: some
           callers in the tree ignore the return value and use it anyway. */
        memcpy(dst, path, cap - 1);
        dst[cap - 1] = '\0';
        tiu_error_set(TIU_E_IO, "path too long");
        return TIU_E_IO;
    }
    memcpy(dst, path, n);
    dst[n] = '\0';
    return TIU_OK;
}

int tiu_path_mkdirs(const char *path) {
    char tmp[4096];
    size_t i, n;
    struct stat st;
    if (!path || !*path) {
        tiu_error_set(TIU_E_USAGE, "empty directory path");
        return TIU_E_USAGE;
    }
    n = strlen(path);
    if (n >= sizeof tmp) { tiu_error_set(TIU_E_IO, "path too long"); return TIU_E_IO; }
    memcpy(tmp, path, n + 1);
    for (i = 1; i < n; i++) {
        if (tmp[i] != '/') continue;
        tmp[i] = '\0';
        if (mkdir(tmp, 0777) != 0 && stat(tmp, &st) != 0) {
            tmp[i] = '/';
            tiu_error_set(TIU_E_IO, "cannot create directory %s", tmp);
            return TIU_E_IO;
        }
        tmp[i] = '/';
    }
    if (mkdir(tmp, 0777) != 0) {
        if (stat(tmp, &st) != 0 || !S_ISDIR(st.st_mode)) {
            tiu_error_set(TIU_E_IO, "cannot create directory %s", tmp);
            return TIU_E_IO;
        }
    }
    return TIU_OK;
}

int tiu_write_atomic(const char *path, const void *data, size_t n) {
    char tmp[4096];
    struct stat st;
    FILE *f;
    int fd, len, rc;
    if (!path) {
        tiu_error_set(TIU_E_USAGE, "write_atomic: null path");
        return TIU_E_USAGE;
    }
    if (!strcmp(path, "-")) {
        if (n && fwrite(data, 1, n, stdout) != n) {
            tiu_error_set(TIU_E_IO, "write error");
            return TIU_E_IO;
        }
        return TIU_OK;
    }
    len = snprintf(tmp, sizeof tmp, "%s.ti-tmp-XXXXXX", path);
    if (len < 0 || (size_t)len >= sizeof tmp) {
        tiu_error_set(TIU_E_IO, "path too long");
        return TIU_E_IO;
    }
    fd = mkstemp(tmp);
    if (fd < 0) { tiu_error_set(TIU_E_IO, "cannot create %s", tmp); return TIU_E_IO; }
    f = fdopen(fd, "wb");
    if (!f) {
        close(fd);
        unlink(tmp);
        tiu_error_set(TIU_E_IO, "cannot open %s", tmp);
        return TIU_E_IO;
    }
    /* mkstemp opens 0600. An overwrite keeps the mode the destination already
       had, so a rewritten .tns is not suddenly private to its owner; a new
       file gets what fopen would have given it under the current umask. */
    if (stat(path, &st) == 0) {
        (void)fchmod(fileno(f), st.st_mode & 0777);
    } else {
        mode_t mask = umask(0);
        umask(mask);
        (void)fchmod(fileno(f), 0666 & ~mask);
    }
    if (n && fwrite(data, 1, n, f) != n) {
        tiu_error_set(TIU_E_IO, "write error on %s", path);
        goto fail;
    }
    if (fflush(f) != 0) { tiu_error_set(TIU_E_IO, "write error on %s", path); goto fail; }
    if (fsync(fileno(f)) != 0 && errno != EINVAL) {
        tiu_error_set(TIU_E_IO, "sync failed on %s", path);
        goto fail;
    }
    if (fclose(f) != 0) {
        unlink(tmp);
        tiu_error_set(TIU_E_IO, "close failed on %s", path);
        return TIU_E_IO;
    }
    rc = rename(tmp, path);
    if (rc != 0) {
        unlink(tmp);
        tiu_error_set(TIU_E_IO, "cannot rename temp to %s", path);
        return TIU_E_IO;
    }
    return TIU_OK;

fail:
    fclose(f);
    unlink(tmp);
    return TIU_E_IO;
}
