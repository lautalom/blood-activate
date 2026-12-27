/* Linux: the runtime folder, and the files that `scheme_linux.blood` edits. */
#define _GNU_SOURCE
#include "posix.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

int bact_peer_uid(int fd, uid_t *uid) {
    struct ucred c;
    socklen_t n = sizeof c;
    if (getsockopt(fd, SOL_SOCKET, SO_PEERCRED, &c, &n) != 0 || n != sizeof c) return -1;
    *uid = c.uid;
    return 0;
}

static int private_dir(const char *p) {
    struct stat st;
    return p[0] == '/' && stat(p, &st) == 0 && S_ISDIR(st.st_mode) && st.st_uid == geteuid() && (st.st_mode & 077) == 0;
}

int32_t bact_instance_paths(const char *id, char *sock, char *lock, size_t cap) {
    char fallback[64];
    const char *dir = getenv("XDG_RUNTIME_DIR");
    if (dir == NULL || dir[0] == 0) {
        snprintf(fallback, sizeof fallback, "/run/user/%lu", (unsigned long)geteuid());
        dir = fallback;
    }
    if (!private_dir(dir)) return BACT_E_UNAVAILABLE;
    int a = snprintf(sock, cap, "%s/%s.sock", dir, id);
    int b = snprintf(lock, cap, "%s/%s.lock", dir, id);
    return a < 0 || b < 0 || (size_t)a >= cap || (size_t)b >= cap ? BACT_E_UNAVAILABLE : BACT_OK;
}

void bact_primary_started(void) {}
void bact_primary_stopped(void) {}

static int path_of(const uint8_t *p, size_t n, char out[BACT_PATH_MAX]) {
    if (n == 0 || n >= BACT_PATH_MAX || p[0] != '/' || memchr(p, 0, n) != NULL) return 0;
    memcpy(out, p, n);
    out[n] = 0;
    return 1;
}

static int32_t from_errno(void) {
    if (errno == ENOENT || errno == ENOTDIR) return BACT_NONE;
    return errno == EACCES || errno == EPERM || errno == EROFS ? BACT_E_ACCESS : BACT_E_FAILED;
}

int32_t bact_file_read(const uint8_t *path, size_t path_n, uint8_t *out, size_t cap, uint64_t *out_n) {
    char p[BACT_PATH_MAX];
    struct stat st;
    size_t n = 0;
    *out_n = 0;
    if (!path_of(path, path_n, p)) return BACT_E_ARGUMENT;
    int fd = open(p, O_RDONLY | O_CLOEXEC | O_NONBLOCK);
    if (fd < 0) return from_errno();
    int32_t rc = fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) ? BACT_E_FAILED : BACT_OK;
    while (rc == BACT_OK) {
        uint8_t extra;
        ssize_t k = n < cap ? read(fd, out + n, cap - n) : read(fd, &extra, 1);
        if (k == 0) break;
        if (k < 0 && errno == EINTR) continue;
        if (k < 0) rc = BACT_E_FAILED;
        else if (n == cap) rc = BACT_E_TOO_LARGE;
        else n += (size_t)k;
    }
    close(fd);
    if (rc == BACT_OK) *out_n = n;
    return rc;
}

static int32_t make_parents(char *p) {
    for (char *s = p + 1; *s != 0; s++) {
        if (*s != '/') continue;
        *s = 0;
        int bad = mkdir(p, 0700) != 0 && errno != EEXIST;
        *s = '/';
        if (bad) return from_errno() == BACT_E_ACCESS ? BACT_E_ACCESS : BACT_E_FAILED;
    }
    return BACT_OK;
}

/* Replaces the file in one step, so a reader sees the old text or the new one. A link to a file
 * elsewhere (dotfile managers) stays a link. */
int32_t bact_file_write(const uint8_t *path, size_t path_n, const uint8_t *data, size_t n) {
    char p[BACT_PATH_MAX], real[PATH_MAX], tmp[PATH_MAX + 16];
    struct stat st;
    mode_t mode = 0600;
    if (n > BACT_FILE_MAX) return BACT_E_TOO_LARGE;
    if (!path_of(path, path_n, p)) return BACT_E_ARGUMENT;
    int32_t rc = make_parents(p);
    if (rc != BACT_OK) return rc;
    if (realpath(p, real) == NULL) {
        /* A link that leads nowhere: replacing it would lose where it pointed. */
        if (errno != ENOENT || lstat(p, &st) == 0) return BACT_E_FAILED;
        memcpy(real, p, path_n + 1);
    } else {
        if (stat(real, &st) != 0 || !S_ISREG(st.st_mode)) return BACT_E_FAILED;
        mode = st.st_mode & 0777;
    }
    snprintf(tmp, sizeof tmp, "%s.XXXXXX", real);
    int fd = mkostemp(tmp, O_CLOEXEC);
    if (fd < 0) return from_errno() == BACT_E_ACCESS ? BACT_E_ACCESS : BACT_E_FAILED;
    rc = BACT_OK;
    while (n > 0 && rc == BACT_OK) {
        ssize_t k = write(fd, data, n);
        if (k < 0 && errno == EINTR) continue;
        if (k <= 0) {
            rc = BACT_E_FAILED;
        } else {
            data += k;
            n -= (size_t)k;
        }
    }
    if (rc == BACT_OK && (fchmod(fd, mode) != 0 || fsync(fd) != 0)) rc = BACT_E_FAILED;
    if (close(fd) != 0) rc = BACT_E_FAILED;
    if (rc == BACT_OK && rename(tmp, real) != 0) rc = BACT_E_FAILED;
    if (rc != BACT_OK) unlink(tmp);
    return rc;
}

int32_t bact_file_remove(const uint8_t *path, size_t path_n) {
    char p[BACT_PATH_MAX];
    if (!path_of(path, path_n, p)) return BACT_E_ARGUMENT;
    return unlink(p) == 0 ? BACT_OK : from_errno();
}

int32_t bact_exe_path(uint8_t *out, size_t cap, uint64_t *out_n) {
    char p[PATH_MAX];
    /* An AppImage runs from a mount that is gone later; the runtime gives the real file here. */
    const char *image = getenv("APPIMAGE");
    ssize_t n;
    *out_n = 0;
    if (image != NULL && image[0] == '/' && strlen(image) < sizeof p && access(image, X_OK) == 0) {
        n = (ssize_t)strlen(image);
        memcpy(p, image, (size_t)n);
    } else {
        n = readlink("/proc/self/exe", p, sizeof p);
    }
    if (n <= 0 || (size_t)n >= sizeof p || (size_t)n > cap) return BACT_E_FAILED;
    memcpy(out, p, (size_t)n);
    *out_n = (uint64_t)n;
    return BACT_OK;
}

int32_t bact_scheme_register(const uint8_t *scheme, size_t scheme_n, const uint8_t *app, size_t app_n,
                             uint8_t *state, size_t cap, uint64_t *state_n) {
    (void)scheme, (void)scheme_n, (void)app, (void)app_n, (void)state, (void)cap;
    *state_n = 0;
    return BACT_E_UNSUPPORTED;
}

int32_t bact_scheme_unregister(const uint8_t *scheme, size_t scheme_n, const uint8_t *state, size_t state_n) {
    (void)scheme, (void)scheme_n, (void)state, (void)state_n;
    return BACT_E_UNSUPPORTED;
}

int32_t bact_scheme_current(const uint8_t *scheme, size_t scheme_n, uint8_t *out, size_t cap, uint64_t *out_n) {
    (void)scheme, (void)scheme_n, (void)out, (void)cap;
    *out_n = 0;
    return BACT_E_UNSUPPORTED;
}
