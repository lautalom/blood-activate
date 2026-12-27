/* Checks and the queue between the listening thread and `bact_next`. */
#include "bact.h"

#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#include <windows.h>
static SRWLOCK g_lock = SRWLOCK_INIT;
static void lock(void) { AcquireSRWLockExclusive(&g_lock); }
static void unlock(void) { ReleaseSRWLockExclusive(&g_lock); }
#else
#include <pthread.h>
static pthread_mutex_t g_lock = PTHREAD_MUTEX_INITIALIZER;
static void lock(void) { (void)pthread_mutex_lock(&g_lock); }
static void unlock(void) { (void)pthread_mutex_unlock(&g_lock); }
#endif

typedef struct entry {
    struct entry *next;
    size_t size; /* of the whole allocation */
    size_t cwd_n;
    size_t blob_n; /* shrinks as links are taken */
    int links_only;
    int had_link;
    uint8_t bytes[]; /* cwd, then blob */
} entry;

static entry *g_first;
static entry **g_last = &g_first;
static size_t g_count;
static uint8_t g_schemes[BACT_SCHEMES_MAX][BACT_SCHEME_MAX];
static size_t g_scheme_n[BACT_SCHEMES_MAX];
static size_t g_scheme_count;

static int lower(uint8_t b) { return b >= 'a' && b <= 'z'; }
static int upper(uint8_t b) { return b >= 'A' && b <= 'Z'; }
static int digit(uint8_t b) { return b >= '0' && b <= '9'; }

int bact_valid_app_id(const uint8_t *s, size_t n) {
    if (s == NULL || n == 0 || n > BACT_APP_ID_MAX) return 0;
    for (size_t i = 0; i < n; i++) {
        int plain = lower(s[i]) || upper(s[i]) || digit(s[i]);
        int mark = s[i] == '.' || s[i] == '_' || s[i] == '-';
        if (!plain && (i == 0 || !mark)) return 0;
        if (i > 0 && s[i] == '.' && s[i - 1] == '.') return 0;
    }
    return 1;
}

int bact_valid_scheme(const uint8_t *s, size_t n) {
    if (s == NULL || n < 2 || n > BACT_SCHEME_MAX) return 0;
    for (size_t i = 0; i < n; i++) {
        int rest = digit(s[i]) || s[i] == '+' || s[i] == '.' || s[i] == '-';
        if (!lower(s[i]) && (i == 0 || !rest)) return 0;
    }
    return 1;
}

int32_t bact_check_item(const uint8_t *s, size_t n) {
    if (n > BACT_ITEM_MAX) return BACT_E_TOO_LARGE;
    for (size_t i = 0; i < n; i++) {
        if (s[i] < 32 || s[i] == 127) return BACT_E_ARGUMENT;
    }
    return BACT_OK;
}

int32_t bact_check_blob(const uint8_t *s, size_t n, size_t max_items, size_t *count) {
    size_t at = 0, items = 0;
    if (n > BACT_BLOB_MAX) return BACT_E_TOO_LARGE;
    while (at < n) {
        const uint8_t *end = memchr(s + at, 0, n - at);
        if (end == NULL) return BACT_E_ARGUMENT;
        size_t len = (size_t)(end - (s + at));
        int32_t rc = bact_check_item(s + at, len);
        if (rc != BACT_OK) return rc;
        if (++items > max_items) return BACT_E_TOO_LARGE;
        at += len + 1;
    }
    if (count != NULL) *count = items;
    return BACT_OK;
}

void bact_wipe(void *p, size_t n) {
    volatile uint8_t *b = p;
    while (n > 0) b[--n] = 0;
}

void bact_free(void *p, size_t n) {
    if (p == NULL) return;
    bact_wipe(p, n);
    free(p);
}

/* All with the lock held from here to `bact_accept`. */
static void drop_first(void) {
    entry *e = g_first;
    g_first = e->next;
    if (g_first == NULL) g_last = &g_first;
    bact_free(e, e->size);
    if (--g_count == 0) bact_wake_clear();
}

static int accepted(const uint8_t *s, size_t n) {
    for (size_t k = 0; k < g_scheme_count; k++) {
        size_t len = g_scheme_n[k], i = 0;
        if (n <= len || s[len] != ':') continue;
        while (i < len && (upper(s[i]) ? s[i] + 32 : s[i]) == g_schemes[k][i]) i++;
        if (i == len) return 1;
    }
    return 0;
}

int32_t bact_queue_push(const uint8_t *cwd, size_t cwd_n, const uint8_t *blob, size_t blob_n, int links_only) {
    int32_t rc = bact_check_item(cwd, cwd_n);
    if (rc == BACT_OK) rc = bact_check_blob(blob, blob_n, BACT_ARGS_MAX, NULL);
    if (rc != BACT_OK) return rc;
    size_t size = sizeof(entry) + cwd_n + blob_n;
    entry *e = malloc(size);
    if (e == NULL) return BACT_E_FAILED;
    e->next = NULL;
    e->size = size;
    e->cwd_n = cwd_n;
    e->blob_n = blob_n;
    e->links_only = links_only;
    e->had_link = 0;
    if (cwd_n > 0) memcpy(e->bytes, cwd, cwd_n);
    if (blob_n > 0) memcpy(e->bytes + cwd_n, blob, blob_n);
    lock();
    if (g_count >= BACT_PENDING_MAX) {
        unlock();
        bact_free(e, size);
        return BACT_E_FULL;
    }
    *g_last = e;
    g_last = &e->next;
    if (g_count++ == 0) bact_wake_set();
    unlock();
    return BACT_OK;
}

void bact_queue_clear(void) {
    lock();
    while (g_first != NULL) drop_first();
    unlock();
}

int32_t bact_accept(const uint8_t *scheme, size_t n) {
    if (!bact_valid_scheme(scheme, n)) return BACT_E_SCHEME;
    int32_t rc = BACT_OK;
    lock();
    for (size_t k = 0; k < g_scheme_count; k++) {
        if (g_scheme_n[k] == n && memcmp(g_schemes[k], scheme, n) == 0) {
            unlock();
            return BACT_OK;
        }
    }
    if (g_scheme_count == BACT_SCHEMES_MAX) {
        rc = BACT_E_FULL;
    } else {
        memcpy(g_schemes[g_scheme_count], scheme, n);
        g_scheme_n[g_scheme_count++] = n;
    }
    unlock();
    return rc;
}

int32_t bact_next(uint8_t *out, size_t cap, uint64_t *out_n) {
    int32_t rc = BACT_NONE;
    *out_n = 0;
    lock();
    while (g_first != NULL) {
        entry *e = g_first;
        uint8_t *blob = e->bytes + e->cwd_n;
        size_t at = 0, len = 0;
        while (at < e->blob_n) {
            len = strlen((const char *)blob + at);
            if (accepted(blob + at, len)) break;
            at += len + 1;
        }
        if (at < e->blob_n) {
            *out_n = len;
            if (len > cap) {
                rc = BACT_E_SMALL;
                break;
            }
            memcpy(out, blob + at, len);
            memmove(blob + at, blob + at + len + 1, e->blob_n - at - len - 1);
            e->blob_n -= len + 1;
            e->had_link = 1;
            if (e->blob_n == 0) drop_first();
            rc = BACT_OPENED;
            break;
        }
        if (e->links_only || (e->had_link && e->blob_n == 0)) {
            drop_first();
            continue;
        }
        size_t need = e->cwd_n + 1 + e->blob_n;
        *out_n = need;
        if (need > cap) {
            rc = BACT_E_SMALL;
            break;
        }
        if (e->cwd_n > 0) memcpy(out, e->bytes, e->cwd_n);
        out[e->cwd_n] = 0;
        if (e->blob_n > 0) memcpy(out + e->cwd_n + 1, blob, e->blob_n);
        drop_first();
        rc = BACT_LAUNCHED;
        break;
    }
    unlock();
    return rc;
}
