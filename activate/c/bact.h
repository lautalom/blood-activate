/* C side of `activate`. Every function takes buffers with their length and returns a BACT_* status.
 * Nothing here prints or stores a link outside the queue, and queue memory is wiped when freed. */
#ifndef BACT_H
#define BACT_H

#include <stddef.h>
#include <stdint.h>

#define BACT_ITEM_MAX 8192u
#define BACT_ARGS_MAX 64u
#define BACT_APP_ID_MAX 64u
#define BACT_SCHEME_MAX 64u
#define BACT_SCHEMES_MAX 16u
#define BACT_PENDING_MAX 64u
#define BACT_PATH_MAX 4096u
/* Every argument and the folder, each with its NUL. */
#define BACT_BLOB_MAX ((BACT_ARGS_MAX + 1u) * (BACT_ITEM_MAX + 1u))
#define BACT_FILE_MAX (1024u * 1024u)
#define BACT_WAIT_MS 3000

enum {
    BACT_OK = 0,
    BACT_FORWARDED = 1,
    BACT_NONE = 2,
    BACT_OPENED = 3,
    BACT_LAUNCHED = 4,
    BACT_E_APP_ID = -1,
    BACT_E_SCHEME = -2,
    BACT_E_ARGUMENT = -3,
    BACT_E_TOO_LARGE = -4,
    BACT_E_ALREADY = -5,
    BACT_E_NOT_ACQUIRED = -6,
    BACT_E_TIMEOUT = -7,
    BACT_E_FULL = -8,
    BACT_E_ACCESS = -9,
    BACT_E_REGISTERED = -10,
    BACT_E_NOT_OWNER = -11,
    BACT_E_NOT_DECLARED = -12,
    BACT_E_STATE = -13,
    BACT_E_UNAVAILABLE = -14,
    BACT_E_UNSUPPORTED = -15,
    BACT_E_FAILED = -16,
    BACT_E_SMALL = -17
};

/* Checks, repeated from validate.blood. */
int bact_valid_app_id(const uint8_t *s, size_t n);
int bact_valid_scheme(const uint8_t *s, size_t n);
/* 0, BACT_E_TOO_LARGE or BACT_E_ARGUMENT. */
int32_t bact_check_item(const uint8_t *s, size_t n);
/* Checks a list of NUL-terminated items and counts them. */
int32_t bact_check_blob(const uint8_t *s, size_t n, size_t max_items, size_t *count);
void bact_wipe(void *p, size_t n);
void bact_free(void *p, size_t n);
/* Lowercase SHA-256 hex digest with trailing NUL. */
void bact_sha256_hex(const uint8_t *s, size_t n, char out[65]);

/* The queue. `blob` holds NUL-terminated arguments; `cwd` may be empty. With `links_only`, whatever
 * is not an accepted link is dropped when it is taken. */
int32_t bact_queue_push(const uint8_t *cwd, size_t cwd_n, const uint8_t *blob, size_t blob_n, int links_only);
void bact_queue_clear(void);

/* Given by each system: called with the queue lock held, when it gets its first entry or loses its
 * last one. */
void bact_wake_set(void);
void bact_wake_clear(void);

/* Called from Blood. */
int32_t bact_acquire(const uint8_t *app, size_t app_n, const uint8_t *args, size_t args_n);
int32_t bact_can_accept(const uint8_t *scheme, size_t n);
int32_t bact_accept(const uint8_t *scheme, size_t n);
/* BACT_OPENED: `out` is the link. BACT_LAUNCHED: `out` is the folder, then the arguments, each with a
 * NUL. BACT_E_SMALL: nothing was taken and `out_n` is the size needed. */
int32_t bact_next(uint8_t *out, size_t cap, uint64_t *out_n);
int32_t bact_poll_fd(void);
void bact_release(void);
/* macOS and Windows. `state` is a list of NUL-terminated `key=value` lines. */
int32_t bact_scheme_register(const uint8_t *scheme, size_t scheme_n, const uint8_t *app, size_t app_n,
                             uint8_t *state, size_t cap, uint64_t *state_n);
int32_t bact_scheme_unregister(const uint8_t *scheme, size_t scheme_n, const uint8_t *state, size_t state_n);
int32_t bact_scheme_current(const uint8_t *scheme, size_t scheme_n, uint8_t *out, size_t cap, uint64_t *out_n);
/* Linux. Paths come from Blood without a NUL. */
int32_t bact_file_read(const uint8_t *path, size_t path_n, uint8_t *out, size_t cap, uint64_t *out_n);
int32_t bact_file_write(const uint8_t *path, size_t path_n, const uint8_t *data, size_t n);
int32_t bact_file_remove(const uint8_t *path, size_t path_n);
int32_t bact_exe_path(uint8_t *out, size_t cap, uint64_t *out_n);

#endif
