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
    if (n > 0 && s == NULL) return BACT_E_ARGUMENT;
    if (n > BACT_ITEM_MAX) return BACT_E_TOO_LARGE;
    for (size_t i = 0; i < n; i++) {
        if (s[i] < 32 || s[i] == 127) return BACT_E_ARGUMENT;
    }
    return BACT_OK;
}

int32_t bact_check_blob(const uint8_t *s, size_t n, size_t max_items, size_t *count) {
    size_t at = 0, items = 0;
    if (n > 0 && s == NULL) return BACT_E_ARGUMENT;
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

/* FIPS 180-4 SHA-256, used to shorten socket, lock, mutex and pipe names. */
static uint32_t rotr(uint32_t x, unsigned n) { return (x >> n) | (x << (32u - n)); }

static void sha256_block(uint32_t h[8], const uint8_t block[64]) {
    static const uint32_t K[64] = {
        0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u, 0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u,
        0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u, 0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u,
        0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu, 0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
        0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u, 0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u,
        0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u, 0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
        0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u, 0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
        0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u, 0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
        0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u, 0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u,
    };
    uint32_t w[64];
    for (int i = 0; i < 16; i++) {
        w[i] = ((uint32_t)block[i * 4] << 24) | ((uint32_t)block[i * 4 + 1] << 16) |
               ((uint32_t)block[i * 4 + 2] << 8) | (uint32_t)block[i * 4 + 3];
    }
    for (int i = 16; i < 64; i++) {
        uint32_t s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >> 3);
        uint32_t s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }
    uint32_t a = h[0], b = h[1], c = h[2], d = h[3], e = h[4], f = h[5], g = h[6], hh = h[7];
    for (int i = 0; i < 64; i++) {
        uint32_t S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
        uint32_t ch = (e & f) ^ ((~e) & g);
        uint32_t t1 = hh + S1 + ch + K[i] + w[i];
        uint32_t S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
        uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
        uint32_t t2 = S0 + maj;
        hh = g; g = f; f = e; e = d + t1;
        d = c; c = b; b = a; a = t1 + t2;
    }
    h[0] += a; h[1] += b; h[2] += c; h[3] += d;
    h[4] += e; h[5] += f; h[6] += g; h[7] += hh;
    bact_wipe(w, sizeof w);
}

void bact_sha256_hex(const uint8_t *s, size_t n, char out[65]) {
    static const char HEX[] = "0123456789abcdef";
    uint32_t h[8] = {
        0x6a09e667u, 0xbb67ae85u, 0x3c6ef372u, 0xa54ff53au,
        0x510e527fu, 0x9b05688cu, 0x1f83d9abu, 0x5be0cd19u,
    };
    uint8_t buf[64];
    size_t at = 0;
    while (n - at >= 64) {
        sha256_block(h, s + at);
        at += 64;
    }
    size_t rem = n - at;
    memset(buf, 0, sizeof buf);
    if (rem > 0) memcpy(buf, s + at, rem);
    buf[rem] = 0x80u;
    if (rem > 55) {
        sha256_block(h, buf);
        memset(buf, 0, sizeof buf);
    }
    uint64_t bits = (uint64_t)n * 8u;
    for (int i = 0; i < 8; i++) buf[63 - i] = (uint8_t)(bits >> (8 * i));
    sha256_block(h, buf);
    for (int i = 0; i < 8; i++) {
        for (int j = 3; j >= 0; j--) {
            uint8_t byte = (uint8_t)(h[i] >> (8 * j));
            out[i * 8 + (3 - j) * 2] = HEX[byte >> 4];
            out[i * 8 + (3 - j) * 2 + 1] = HEX[byte & 15];
        }
    }
    out[64] = 0;
    bact_wipe(buf, sizeof buf);
    bact_wipe(h, sizeof h);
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

int32_t bact_can_accept(const uint8_t *scheme, size_t n) {
    if (!bact_valid_scheme(scheme, n)) return BACT_E_SCHEME;
    int32_t rc = BACT_E_FULL;
    lock();
    for (size_t k = 0; k < g_scheme_count; k++) {
        if (g_scheme_n[k] == n && memcmp(g_schemes[k], scheme, n) == 0) {
            rc = BACT_OK;
            break;
        }
    }
    if (rc != BACT_OK && g_scheme_count < BACT_SCHEMES_MAX) rc = BACT_OK;
    unlock();
    return rc;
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
            bact_wipe(blob + e->blob_n, len + 1);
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
