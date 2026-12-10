#include "common/path.h"
#include "common/err.h"
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

int tiu_path_join(char *dst, size_t cap, const char *a, const char *b) {
    size_t la;
    if (!dst || !cap) return TIU_E_USAGE;
    if (!a || !*a) { snprintf(dst, cap, "%s", b ? b : ""); return TIU_OK; }
    la = strlen(a);
    if (!b || !*b) { snprintf(dst, cap, "%s", a); return TIU_OK; }
    if (a[la - 1] == '/') snprintf(dst, cap, "%s%s", a, b);
    else snprintf(dst, cap, "%s/%s", a, b);
    return TIU_OK;
}

int tiu_path_dirname(char *dst, size_t cap, const char *path) {
    const char *s;
    size_t n;
    if (!dst || !cap) return TIU_E_USAGE;
    s = path ? strrchr(path, '/') : NULL;
    if (!s) { snprintf(dst, cap, "."); return TIU_OK; }
    if (s == path) { snprintf(dst, cap, "/"); return TIU_OK; }
    n = (size_t)(s - path);
    if (n >= cap) n = cap - 1;
    memcpy(dst, path, n);
    dst[n] = '\0';
    return TIU_OK;
}

int tiu_path_mkdirs(const char *path) {
    char tmp[4096];
    size_t i, n;
    struct stat st;
    if (!path || !*path) return TIU_E_USAGE;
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
    FILE *f;
    int rc;
    if (!path) return TIU_E_USAGE;
    if (!strcmp(path, "-")) {
        if (n && fwrite(data, 1, n, stdout) != n) { tiu_error_set(TIU_E_IO, "write error"); return TIU_E_IO; }
        return TIU_OK;
    }
    snprintf(tmp, sizeof tmp, "%s.tiu-tmp-%ld", path, (long)getpid());
    f = fopen(tmp, "wb");
    if (!f) { tiu_error_set(TIU_E_IO, "cannot create %s", tmp); return TIU_E_IO; }
    if (n && fwrite(data, 1, n, f) != n) {
        fclose(f);
        remove(tmp);
        tiu_error_set(TIU_E_IO, "write error on %s", path);
        return TIU_E_IO;
    }
    if (fclose(f) != 0) { remove(tmp); tiu_error_set(TIU_E_IO, "close failed on %s", path); return TIU_E_IO; }
    rc = rename(tmp, path);
    if (rc != 0) { remove(tmp); tiu_error_set(TIU_E_IO, "cannot rename temp to %s", path); return TIU_E_IO; }
    return TIU_OK;
}
