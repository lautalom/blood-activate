/* Linux and macOS: who is primary, and the socket the others send to.
 *
 * A lock on `<app_id>.lock` decides. The kernel drops it when its holder dies, however it dies, so a
 * socket file found while holding the lock is always stale and can be removed. */
#ifdef __linux__
#define _GNU_SOURCE
#endif
#include "posix.h"

#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

#define CLIENT_MS 1000

static struct {
    int held;
    int lock_fd;
    int listen_fd;
    int bound; /* the socket file is ours to remove */
    int stop[2];
    pthread_t thread;
    char sock[BACT_PATH_MAX];
    char lock[BACT_PATH_MAX];
} g = {.lock_fd = -1, .listen_fd = -1, .stop = {-1, -1}};

/* Readable exactly while the queue has entries. Never closed, so an fd that a UI loop still watches
 * can't turn into some other file. */
static int g_wake[2] = {-1, -1};

static int64_t now_ms(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (int64_t)t.tv_sec * 1000 + t.tv_nsec / 1000000;
}

static void nap(void) {
    struct timespec t = {0, 20 * 1000000};
    nanosleep(&t, NULL);
}

static void shut(int *fd) {
    if (*fd >= 0) close(*fd);
    *fd = -1;
}

#ifndef __linux__
static int prepare(int fd) {
    int fl = fcntl(fd, F_GETFL);
    if (fl < 0 || fcntl(fd, F_SETFL, fl | O_NONBLOCK) < 0) return -1;
    return fcntl(fd, F_SETFD, FD_CLOEXEC);
}
#endif

static int open_pipe(int p[2]) {
#ifdef __linux__
    if (pipe2(p, O_NONBLOCK | O_CLOEXEC) != 0) return -1;
    return 0;
#else
    if (pipe(p) != 0) return -1;
    if (prepare(p[0]) == 0 && prepare(p[1]) == 0) return 0;
    shut(&p[0]);
    shut(&p[1]);
    return -1;
#endif
}

static int open_socket(void) {
#ifdef __linux__
    return socket(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
#else
    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd >= 0 && prepare(fd) != 0) shut(&fd);
    return fd;
#endif
}

void bact_wake_set(void) {
    ssize_t n;
    if (g_wake[1] < 0) return;
    do n = write(g_wake[1], "!", 1);
    while (n < 0 && errno == EINTR);
}

void bact_wake_clear(void) {
    char b[16];
    if (g_wake[0] < 0) return;
    for (;;) {
        ssize_t n = read(g_wake[0], b, sizeof b);
        if (n > 0 || (n < 0 && errno == EINTR)) continue;
        return;
    }
}

int32_t bact_poll_fd(void) { return g.held ? g_wake[0] : -1; }

static int wait_for(int fd, short what, int64_t until, int stop_fd) {
    for (;;) {
        int64_t left = until - now_ms();
        if (left <= 0) return 0;
        struct pollfd p[2] = {{fd, what, 0}, {stop_fd, POLLIN, 0}};
        nfds_t nfds = stop_fd >= 0 ? 2 : 1;
        int n = poll(p, nfds, (int)left);
        if (n > 0) {
            if (stop_fd >= 0 && p[1].revents != 0) return 0;
            return p[0].revents != 0;
        }
        if (n < 0 && errno != EINTR) return 0;
    }
}

static int send_all(int fd, const uint8_t *b, size_t n, int64_t until, int stop_fd) {
    int flags = 0;
#ifdef MSG_NOSIGNAL
    flags = MSG_NOSIGNAL;
#endif
    while (n > 0) {
        ssize_t k = send(fd, b, n, flags);
        if (k > 0) {
            b += k;
            n -= (size_t)k;
        } else if (k < 0 && errno == EINTR) {
            continue;
        } else if (k < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            if (!wait_for(fd, POLLOUT, until, stop_fd)) return 0;
        } else {
            return 0;
        }
    }
    return 1;
}

static int recv_all(int fd, uint8_t *b, size_t n, int64_t until, int stop_fd) {
    while (n > 0) {
        ssize_t k = recv(fd, b, n, 0);
        if (k > 0) {
            b += k;
            n -= (size_t)k;
        } else if (k < 0 && errno == EINTR) {
            continue;
        } else if (k < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            if (!wait_for(fd, POLLIN, until, stop_fd)) return 0;
        } else {
            return 0;
        }
    }
    return 1;
}

static void quiet(int fd) {
#ifdef SO_NOSIGPIPE
    int on = 1;
    (void)setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &on, sizeof on);
#else
    (void)fd;
#endif
}

/* The primary says 'H' first, so a sender knows that somebody is really taking its connection. A
 * message is "BAC1", then `C` with the folder, an `A` for each argument, and `E`. Each part is one
 * byte of kind, a 32-bit little-endian length and the bytes. The answer is one byte: 0 taken,
 * 1 queue full, 2 refused. */
static uint8_t receive(int fd) {
    int64_t until = now_ms() + CLIENT_MS;
    uint8_t head[5], cwd[BACT_ITEM_MAX];
    size_t cwd_n = 0, n = 0, items = 0;
    int have_cwd = 0;
    uint8_t answer = 2;
    if (!recv_all(fd, head, 4, until, g.stop[0]) || memcmp(head, "BAC1", 4) != 0) return 2;
    uint8_t *blob = malloc(BACT_BLOB_MAX);
    if (blob == NULL) return 2;
    while (recv_all(fd, head, 5, until, g.stop[0])) {
        uint32_t len = (uint32_t)head[1] | (uint32_t)head[2] << 8 | (uint32_t)head[3] << 16 | (uint32_t)head[4] << 24;
        if (len > BACT_ITEM_MAX) break;
        if (head[0] == 'E') {
            if (len != 0 || !have_cwd) break;
            int32_t rc = bact_queue_push(cwd, cwd_n, blob, n, 0);
            answer = rc == BACT_OK ? 0 : rc == BACT_E_FULL ? 1 : 2;
            break;
        }
        if (head[0] == 'C' && !have_cwd && items == 0) {
            if (!recv_all(fd, cwd, len, until, g.stop[0])) break;
            cwd_n = len;
            have_cwd = 1;
        } else if (head[0] == 'A' && have_cwd && items < BACT_ARGS_MAX) {
            if (!recv_all(fd, blob + n, len, until, g.stop[0])) break;
            if (bact_check_item(blob + n, len) != BACT_OK) break;
            n += len;
            blob[n++] = 0;
            items++;
        } else {
            break;
        }
    }
    bact_wipe(cwd, sizeof cwd);
    bact_free(blob, BACT_BLOB_MAX);
    return answer;
}

static void *serve(void *arg) {
    (void)arg;
    for (;;) {
        struct pollfd p[2] = {{g.listen_fd, POLLIN, 0}, {g.stop[0], POLLIN, 0}};
        if (poll(p, 2, -1) < 0 && errno != EINTR) return NULL;
        if (p[1].revents != 0) return NULL;
        if ((p[0].revents & POLLIN) == 0) {
            if (p[0].revents != 0) return NULL;
            continue;
        }
#ifdef __linux__
        int fd = accept4(g.listen_fd, NULL, NULL, SOCK_NONBLOCK | SOCK_CLOEXEC);
#else
        int fd = accept(g.listen_fd, NULL, NULL);
#endif
        if (fd < 0) {
            /* Out of descriptors, for one: don't spin. */
            nap();
            continue;
        }
        uid_t uid;
#ifdef __linux__
        int ready = 1;
#else
        int ready = prepare(fd) == 0;
#endif
        if (ready && bact_peer_uid(fd, &uid) == 0 && uid == geteuid()) {
            quiet(fd);
            uint8_t answer = 'H';
            if (send_all(fd, &answer, 1, now_ms() + CLIENT_MS, g.stop[0])) {
                answer = receive(fd);
                (void)send_all(fd, &answer, 1, now_ms() + CLIENT_MS, g.stop[0]);
            }
        }
        close(fd);
    }
}

/* Takes the lock if it is free. 1 taken, 0 held by another process, or an error. The file may be
 * unlinked by the previous holder between open and flock, so the inode is compared afterwards. */
static int32_t try_lock(void) {
    for (int i = 0; i < 100; i++) {
        struct stat a, b;
        int fd = open(g.lock, O_RDWR | O_CREAT | O_NOFOLLOW | O_CLOEXEC, 0600);
        if (fd < 0) return errno == EACCES || errno == ELOOP ? BACT_E_ACCESS : BACT_E_UNAVAILABLE;
        if (fstat(fd, &a) != 0 || !S_ISREG(a.st_mode) || a.st_uid != geteuid() ||
            ((a.st_mode & 077) != 0 && fchmod(fd, 0600) != 0)) {
            close(fd);
            return BACT_E_ACCESS;
        }
        while (flock(fd, LOCK_EX | LOCK_NB) != 0) {
            if (errno == EINTR) continue;
            int busy = errno == EWOULDBLOCK;
            close(fd);
            return busy ? 0 : BACT_E_UNAVAILABLE;
        }
        if (lstat(g.lock, &b) == 0 && a.st_dev == b.st_dev && a.st_ino == b.st_ino) {
            g.lock_fd = fd;
            return 1;
        }
        close(fd);
    }
    return BACT_E_FAILED;
}

static void drop_lock(void) {
    if (g.lock_fd < 0) return;
    unlink(g.lock);
    shut(&g.lock_fd);
}

static int32_t address(struct sockaddr_un *a) {
    memset(a, 0, sizeof *a);
    a->sun_family = AF_UNIX;
    if (strlen(g.sock) >= sizeof a->sun_path) return BACT_E_UNAVAILABLE;
    memcpy(a->sun_path, g.sock, strlen(g.sock));
    return BACT_OK;
}

static int32_t listen_here(void) {
    struct sockaddr_un a;
    struct stat st;
    int32_t rc = address(&a);
    if (rc != BACT_OK) return rc;
    if (lstat(g.sock, &st) == 0) {
        /* We hold the lock, so no live process of this app is behind it. */
        if (!S_ISSOCK(st.st_mode) || st.st_uid != geteuid()) return BACT_E_ACCESS;
        if (unlink(g.sock) != 0) return BACT_E_ACCESS;
    }
    if (g_wake[0] < 0 && open_pipe(g_wake) != 0) return BACT_E_FAILED;
    if (open_pipe(g.stop) != 0) return BACT_E_FAILED;
    g.listen_fd = open_socket();
    if (g.listen_fd < 0) return BACT_E_FAILED;
    /* The folder is private, so nobody else can connect before chmod. Listening comes last. */
    if (bind(g.listen_fd, (struct sockaddr *)&a, sizeof a) != 0) return BACT_E_UNAVAILABLE;
    g.bound = 1;
    if (chmod(g.sock, 0600) != 0 || listen(g.listen_fd, 16) != 0) return BACT_E_FAILED;
    /* Signals belong to the app's threads. */
    sigset_t all, old;
    sigfillset(&all);
    pthread_sigmask(SIG_SETMASK, &all, &old);
    int err = pthread_create(&g.thread, NULL, serve, NULL);
    pthread_sigmask(SIG_SETMASK, &old, NULL);
    return err == 0 ? BACT_OK : BACT_E_FAILED;
}

static void stop_listening(void) {
    shut(&g.listen_fd);
    shut(&g.stop[0]);
    shut(&g.stop[1]);
    if (g.bound) unlink(g.sock);
    g.bound = 0;
}

static uint8_t *put(uint8_t *at, uint8_t kind, const uint8_t *b, size_t n) {
    at[0] = kind;
    for (int i = 0; i < 4; i++) at[1 + i] = (uint8_t)(n >> (8 * i));
    if (n > 0) memcpy(at + 5, b, n);
    return at + 5 + n;
}

/* BACT_FORWARDED, BACT_NONE to look at the lock again, or an error that ends `acquire`. */
static int32_t forward(const uint8_t *args, size_t args_n, int64_t until) {
    struct sockaddr_un a;
    int32_t rc = address(&a);
    if (rc != BACT_OK) return rc;
    int fd = open_socket();
    if (fd < 0) return BACT_E_FAILED;
    quiet(fd);
    /* EAGAIN (Linux) is a full backlog. The rest is a primary that is starting or stopping. */
    if (connect(fd, (struct sockaddr *)&a, sizeof a) != 0) {
        int denied = errno == EACCES || errno == EPERM;
        close(fd);
        return denied ? BACT_E_ACCESS : BACT_NONE;
    }
    uid_t uid;
    if (bact_peer_uid(fd, &uid) != 0) {
        close(fd);
        return BACT_NONE;
    }
    if (uid != geteuid()) {
        close(fd);
        return BACT_E_ACCESS;
    }
    uint8_t answer = 0xff;
    if (!recv_all(fd, &answer, 1, until, -1) || answer != 'H') {
        close(fd);
        return BACT_NONE;
    }
    char cwd[BACT_ITEM_MAX + 1] = {0};
    size_t cwd_n = getcwd(cwd, sizeof cwd) == NULL ? 0 : strlen(cwd);
    if (cwd[0] != '/' || bact_check_item((const uint8_t *)cwd, cwd_n) != BACT_OK) cwd_n = 0;
    size_t cap = 4 + 5 * (BACT_ARGS_MAX + 2) + cwd_n + args_n;
    uint8_t *msg = malloc(cap);
    if (msg == NULL) {
        bact_wipe(cwd, sizeof cwd);
        close(fd);
        return BACT_E_FAILED;
    }
    memcpy(msg, "BAC1", 4);
    uint8_t *at = put(msg + 4, 'C', (const uint8_t *)cwd, cwd_n);
    for (size_t i = 0; i < args_n;) {
        size_t len = strlen((const char *)args + i);
        at = put(at, 'A', args + i, len);
        i += len + 1;
    }
    at = put(at, 'E', NULL, 0);
    int sent = send_all(fd, msg, (size_t)(at - msg), until, -1);
    int answered = sent && recv_all(fd, &answer, 1, until, -1);
    bact_wipe(cwd, sizeof cwd);
    bact_free(msg, cap);
    close(fd);
    if (answered) return answer == 0 ? BACT_FORWARDED : answer == 1 ? BACT_E_FULL : BACT_E_FAILED;
    /* Before the end of the message is sent nothing can have been queued, so trying again is safe.
     * After that the primary may have taken it, and sending twice could open a link twice. */
    return sent ? BACT_E_TIMEOUT : BACT_NONE;
}

int32_t bact_acquire(const uint8_t *app, size_t app_n, const uint8_t *args, size_t args_n) {
    if (!bact_valid_app_id(app, app_n)) return BACT_E_APP_ID;
    int32_t rc = bact_check_blob(args, args_n, BACT_ARGS_MAX, NULL);
    if (rc != BACT_OK) return rc;
    if (g.held) return BACT_E_ALREADY;
    char id[BACT_APP_ID_MAX + 1];
    memcpy(id, app, app_n);
    id[app_n] = 0;
    rc = bact_instance_paths(id, g.sock, g.lock, sizeof g.sock);
    if (rc != BACT_OK) return rc;
    int64_t until = now_ms() + BACT_WAIT_MS;
    for (;;) {
        rc = try_lock();
        if (rc < 0) return rc;
        if (rc == 1) break;
        rc = forward(args, args_n, until);
        if (rc != BACT_NONE) return rc;
        if (now_ms() >= until) return BACT_E_TIMEOUT;
        nap();
    }
    if (g_wake[0] < 0 && open_pipe(g_wake) != 0) {
        drop_lock();
        return BACT_E_FAILED;
    }
    if (args_n > 0) {
        rc = bact_queue_push(NULL, 0, args, args_n, 1);
        if (rc != BACT_OK) {
            drop_lock();
            return rc;
        }
    }
    rc = listen_here();
    if (rc != BACT_OK) {
        bact_queue_clear();
        stop_listening();
        drop_lock();
        return rc;
    }
    g.held = 1;
    bact_primary_started();
    return BACT_OK;
}

void bact_release(void) {
    if (!g.held) return;
    bact_primary_stopped();
    ssize_t n;
    do n = write(g.stop[1], "!", 1);
    while (n < 0 && errno == EINTR);
    pthread_join(g.thread, NULL);
    stop_listening();
    drop_lock();
    g.held = 0;
    bact_queue_clear();
}
