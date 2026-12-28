/* Windows: a named mutex decides who is primary, a named pipe carries launches, and scheme handlers
 * live in HKEY_CURRENT_USER\Software\Classes. HKEY_LOCAL_MACHINE is never written. */
#ifndef UNICODE
#define UNICODE
#endif
#ifndef _UNICODE
#define _UNICODE
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00
#endif
#include "bact.h"

#include <windows.h>

#include <aclapi.h>
#include <limits.h>
#include <sddl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

#define CLIENT_MS 1000
#define SID_MAX_W 256
#define NAME_MAX_W 128

static struct {
    int held;
    HANDLE mutex, pipe, stop, thread;
} g;

/* No descriptor for a UI loop here: the app calls `next` from a timer or its idle hook. */
void bact_wake_set(void) {}
void bact_wake_clear(void) {}
int32_t bact_poll_fd(void) { return -1; }

static void shut(HANDLE *h) {
    if (*h != NULL && *h != INVALID_HANDLE_VALUE) CloseHandle(*h);
    *h = NULL;
}

/* The user's SID; free with free(). */
static TOKEN_USER *current_user(void) {
    HANDLE token = NULL;
    DWORD n = 0;
    TOKEN_USER *u = NULL;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) return NULL;
    GetTokenInformation(token, TokenUser, NULL, 0, &n);
    if (n > 0 && (u = malloc(n)) != NULL && !GetTokenInformation(token, TokenUser, u, n, &n)) {
        free(u);
        u = NULL;
    }
    CloseHandle(token);
    return u;
}

static void wappend(wchar_t *dst, size_t cap, size_t *at, const wchar_t *src) {
    size_t n = wcslen(src);
    if (*at + n >= cap) n = cap - *at - 1;
    if (n > 0) memcpy(dst + *at, src, n * sizeof(wchar_t));
    *at += n;
    dst[*at] = 0;
}

/* Names hash user, session and app id so they always stay well below Windows's 256-char pipe limit. */
static int names(const uint8_t *app, size_t app_n, const wchar_t *sid, wchar_t *mutex, wchar_t *pipe) {
    uint8_t material[SID_MAX_W + 1 + 16 + 1 + BACT_APP_ID_MAX];
    DWORD session = 0;
    size_t sid_len = wcslen(sid), at = 0;
    if (sid_len == 0 || sid_len > SID_MAX_W) return 0;
    if (!ProcessIdToSessionId(GetCurrentProcessId(), &session)) return 0;
    for (size_t i = 0; i < sid_len; i++) {
        if (sid[i] == 0 || sid[i] > 127) return 0;
        material[at++] = (uint8_t)sid[i];
    }
    material[at++] = 0;
    int sn = snprintf((char *)material + at, 16, "%lu", (unsigned long)session);
    if (sn <= 0 || sn >= 16) return 0;
    at += (size_t)sn;
    material[at++] = 0;
    memcpy(material + at, app, app_n);
    at += app_n;
    char hex[65];
    bact_sha256_hex(material, at, hex);
    wchar_t tag[33];
    for (int i = 0; i < 32; i++) tag[i] = (wchar_t)hex[i];
    tag[32] = 0;
    size_t mat = 0, pat = 0;
    wappend(mutex, NAME_MAX_W, &mat, L"Local\\blood-activate-");
    wappend(mutex, NAME_MAX_W, &mat, tag);
    wappend(pipe, NAME_MAX_W, &pat, L"\\\\.\\pipe\\blood-activate-");
    wappend(pipe, NAME_MAX_W, &pat, tag);
    return 1;
}

/* Waits for an overlapped call. Gives the bytes moved, or -1 on failure, timeout or stop. */
static int finish(HANDLE h, OVERLAPPED *o, BOOL started, HANDLE stop, ULONGLONG until, DWORD *moved) {
    if (!started && GetLastError() != ERROR_IO_PENDING) return 0;
    if (!started) {
        HANDLE both[2] = {o->hEvent, stop};
        ULONGLONG now = GetTickCount64();
        DWORD left = until == 0 ? INFINITE : until > now ? (DWORD)(until - now) : 0;
        if (WaitForMultipleObjects(stop == NULL ? 1 : 2, both, FALSE, left) != WAIT_OBJECT_0) {
            CancelIoEx(h, o);
            GetOverlappedResult(h, o, moved, TRUE);
            return 0;
        }
    }
    return GetOverlappedResult(h, o, moved, TRUE);
}

static int transfer(HANDLE h, int writing, uint8_t *b, size_t n, HANDLE stop, ULONGLONG until) {
    OVERLAPPED o;
    HANDLE event = CreateEventW(NULL, TRUE, FALSE, NULL);
    if (event == NULL) return 0;
    while (n > 0) {
        DWORD moved = 0, want = n > 65536 ? 65536 : (DWORD)n;
        memset(&o, 0, sizeof o);
        o.hEvent = event;
        ResetEvent(event);
        BOOL ok = writing ? WriteFile(h, b, want, NULL, &o) : ReadFile(h, b, want, NULL, &o);
        if (!finish(h, &o, ok, stop, until, &moved) || moved == 0) break;
        b += moved;
        n -= moved;
    }
    CloseHandle(event);
    return n == 0;
}

/* The same message as in posix.c. */
static uint8_t receive(HANDLE h, ULONGLONG until) {
    uint8_t head[5], answer = 2;
    size_t cwd_n = 0, n = 0, items = 0;
    int have_cwd = 0;
    if (!transfer(h, 0, head, 4, g.stop, until) || memcmp(head, "BAC1", 4) != 0) return 2;
    uint8_t *cwd = malloc(BACT_ITEM_MAX);
    uint8_t *blob = malloc(BACT_BLOB_MAX);
    while (cwd != NULL && blob != NULL && transfer(h, 0, head, 5, g.stop, until)) {
        uint32_t len = (uint32_t)head[1] | (uint32_t)head[2] << 8 | (uint32_t)head[3] << 16 | (uint32_t)head[4] << 24;
        if (len > BACT_ITEM_MAX) break;
        if (head[0] == 'E') {
            if (len != 0 || !have_cwd) break;
            int32_t rc = bact_queue_push(cwd, cwd_n, blob, n, 0);
            answer = rc == BACT_OK ? 0 : rc == BACT_E_FULL ? 1 : 2;
            break;
        }
        if (head[0] == 'C' && !have_cwd && items == 0) {
            if (!transfer(h, 0, cwd, len, g.stop, until)) break;
            cwd_n = len;
            have_cwd = 1;
        } else if (head[0] == 'A' && have_cwd && items < BACT_ARGS_MAX) {
            if (!transfer(h, 0, blob + n, len, g.stop, until)) break;
            if (bact_check_item(blob + n, len) != BACT_OK) break;
            n += len;
            blob[n++] = 0;
            items++;
        } else {
            break;
        }
    }
    bact_free(cwd, BACT_ITEM_MAX);
    bact_free(blob, BACT_BLOB_MAX);
    return answer;
}

static DWORD WINAPI serve(void *arg) {
    (void)arg;
    HANDLE event = CreateEventW(NULL, TRUE, FALSE, NULL);
    while (event != NULL && WaitForSingleObject(g.stop, 0) != WAIT_OBJECT_0) {
        OVERLAPPED o;
        DWORD moved = 0;
        memset(&o, 0, sizeof o);
        o.hEvent = event;
        ResetEvent(event);
        BOOL ok = ConnectNamedPipe(g.pipe, &o);
        if (!ok && GetLastError() == ERROR_PIPE_CONNECTED) ok = TRUE;
        else ok = finish(g.pipe, &o, ok, g.stop, 0, &moved);
        if (ok) {
            ULONGLONG until = GetTickCount64() + CLIENT_MS;
            uint8_t answer = 'H';
            if (transfer(g.pipe, 1, &answer, 1, g.stop, until)) {
                answer = receive(g.pipe, until);
                /* Disconnecting drops unread bytes, so wait for the other side to close first. */
                until = GetTickCount64() + CLIENT_MS;
                if (transfer(g.pipe, 1, &answer, 1, g.stop, until)) (void)transfer(g.pipe, 0, &answer, 1, g.stop, until);
            }
        } else if (WaitForSingleObject(g.stop, 20) == WAIT_OBJECT_0) {
            break;
        }
        DisconnectNamedPipe(g.pipe);
    }
    shut(&event);
    return 0;
}

static int32_t listen_here(const wchar_t *pipe, SECURITY_ATTRIBUTES *sa) {
    g.stop = CreateEventW(NULL, TRUE, FALSE, NULL);
    /* FIRST_PIPE_INSTANCE: fails if anybody made a pipe with this name before us. */
    g.pipe = CreateNamedPipeW(pipe, PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE | FILE_FLAG_OVERLAPPED,
                              PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS, 1, 65536,
                              65536, 0, sa);
    if (g.pipe == INVALID_HANDLE_VALUE) return GetLastError() == ERROR_ACCESS_DENIED ? BACT_E_ACCESS : BACT_E_FAILED;
    if (g.stop == NULL) return BACT_E_FAILED;
    g.thread = CreateThread(NULL, 0, serve, NULL, 0, NULL);
    return g.thread == NULL ? BACT_E_FAILED : BACT_OK;
}

static uint8_t *put(uint8_t *at, uint8_t kind, const uint8_t *b, size_t n) {
    at[0] = kind;
    for (int i = 0; i < 4; i++) at[1 + i] = (uint8_t)(n >> (8 * i));
    if (n > 0) memcpy(at + 5, b, n);
    return at + 5 + n;
}

static size_t folder(uint8_t *out) {
    wchar_t w[BACT_ITEM_MAX];
    DWORD n = GetCurrentDirectoryW(BACT_ITEM_MAX, w);
    if (n == 0 || n >= BACT_ITEM_MAX) return 0;
    int k = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, w, (int)n, (char *)out, BACT_ITEM_MAX, NULL, NULL);
    return k > 0 && bact_check_item(out, (size_t)k) == BACT_OK ? (size_t)k : 0;
}

/* BACT_FORWARDED, BACT_NONE to try again, or an error that ends `acquire`. */
static int32_t forward(const wchar_t *pipe, PSID me, const uint8_t *args, size_t args_n, ULONGLONG until) {
    /* IDENTIFICATION: whoever is behind the pipe can't act as this user. */
    HANDLE h = CreateFileW(pipe, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING,
                           FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION, NULL);
    if (h == INVALID_HANDLE_VALUE) return GetLastError() == ERROR_ACCESS_DENIED ? BACT_E_ACCESS : BACT_NONE;
    PSID owner = NULL;
    PSECURITY_DESCRIPTOR sd = NULL;
    DWORD err = GetSecurityInfo(h, SE_KERNEL_OBJECT, OWNER_SECURITY_INFORMATION, &owner, NULL, NULL, NULL, &sd);
    int mine = err == ERROR_SUCCESS && owner != NULL && EqualSid(owner, me);
    if (sd != NULL) LocalFree(sd);
    if (!mine) {
        CloseHandle(h);
        return BACT_E_ACCESS;
    }
    uint8_t answer = 0xff;
    size_t cap = 4 + 5 * (BACT_ARGS_MAX + 2) + BACT_ITEM_MAX + args_n;
    uint8_t *cwd = malloc(BACT_ITEM_MAX);
    uint8_t *msg = malloc(cap);
    int32_t rc = BACT_NONE;
    if (cwd == NULL || msg == NULL) {
        rc = BACT_E_FAILED;
    } else if (transfer(h, 0, &answer, 1, NULL, until) && answer == 'H') {
        memcpy(msg, "BAC1", 4);
        uint8_t *at = put(msg + 4, 'C', cwd, folder(cwd));
        for (size_t i = 0; i < args_n;) {
            size_t len = strlen((const char *)args + i);
            at = put(at, 'A', args + i, len);
            i += len + 1;
        }
        at = put(at, 'E', NULL, 0);
        /* After the end is sent, sending again could open a link twice. */
        if (transfer(h, 1, msg, (size_t)(at - msg), NULL, until)) {
            rc = !transfer(h, 0, &answer, 1, NULL, until) ? BACT_E_TIMEOUT
                 : answer == 0                            ? BACT_FORWARDED
                 : answer == 1                            ? BACT_E_FULL
                                                          : BACT_E_FAILED;
        }
    }
    bact_free(cwd, BACT_ITEM_MAX);
    bact_free(msg, cap);
    CloseHandle(h);
    return rc;
}

static void close_all(void) {
    shut(&g.thread);
    shut(&g.pipe);
    shut(&g.stop);
    shut(&g.mutex);
}

int32_t bact_acquire(const uint8_t *app, size_t app_n, const uint8_t *args, size_t args_n) {
    if (!bact_valid_app_id(app, app_n)) return BACT_E_APP_ID;
    int32_t rc = bact_check_blob(args, args_n, BACT_ARGS_MAX, NULL);
    if (rc != BACT_OK) return rc;
    if (g.held) return BACT_E_ALREADY;
    wchar_t mutex[NAME_MAX_W], pipe[NAME_MAX_W], sddl[SID_MAX_W * 2 + 64];
    LPWSTR sid = NULL;
    SECURITY_ATTRIBUTES sa = {sizeof sa, NULL, FALSE};
    TOKEN_USER *user = current_user();
    if (user == NULL) return BACT_E_FAILED;
    rc = BACT_E_FAILED;
    if (ConvertSidToStringSidW(user->User.Sid, &sid) && names(app, app_n, sid, mutex, pipe)) {
        /* Owned by this user, open to this user alone, nothing inherited. */
        size_t sat = 0, scap = sizeof sddl / sizeof sddl[0];
        wappend(sddl, scap, &sat, L"O:");
        wappend(sddl, scap, &sat, sid);
        wappend(sddl, scap, &sat, L"D:P(A;;GA;;;");
        wappend(sddl, scap, &sat, sid);
        wappend(sddl, scap, &sat, L")");
        if (ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl, SDDL_REVISION_1, &sa.lpSecurityDescriptor, NULL))
            rc = BACT_NONE;
    }
    int queued = 0;
    ULONGLONG until = GetTickCount64() + BACT_WAIT_MS;
    while (rc == BACT_NONE) {
        /* Having made the mutex is what counts, not owning it: ownership belongs to a thread and ends
         * with it, while the name lasts until the last handle is closed or its process dies. */
        g.mutex = CreateMutexW(&sa, FALSE, mutex);
        DWORD err = GetLastError();
        if (g.mutex != NULL && err != ERROR_ALREADY_EXISTS) {
            if (args_n > 0) {
                rc = bact_queue_push(NULL, 0, args, args_n, 1);
                if (rc != BACT_OK) break;
                queued = 1;
            }
            rc = listen_here(pipe, &sa);
            break;
        }
        shut(&g.mutex);
        if (err != ERROR_ALREADY_EXISTS) {
            rc = err == ERROR_ACCESS_DENIED ? BACT_E_ACCESS : BACT_E_FAILED;
            break;
        }
        rc = forward(pipe, user->User.Sid, args, args_n, until);
        if (rc == BACT_NONE && GetTickCount64() >= until) rc = BACT_E_TIMEOUT;
        if (rc == BACT_NONE) Sleep(20);
    }
    if (sa.lpSecurityDescriptor != NULL) LocalFree(sa.lpSecurityDescriptor);
    if (sid != NULL) LocalFree(sid);
    free(user);
    if (rc == BACT_OK) {
        g.held = 1;
    } else {
        if (queued) bact_queue_clear();
        close_all();
    }
    return rc;
}

void bact_release(void) {
    if (!g.held) return;
    SetEvent(g.stop);
    WaitForSingleObject(g.thread, INFINITE);
    close_all();
    g.held = 0;
    bact_queue_clear();
}

/* --- Schemes --- */

#define VALUE_MAX 16384u
#define PATH_W 32768u
static const wchar_t MARK[] = L"blood-activate";

/* The keys below Software\Classes\<scheme>, and the values that `register` writes. */
static const wchar_t *const KEYS[4] = {L"", L"\\shell", L"\\shell\\open", L"\\shell\\open\\command"};
static const struct {
    int key;
    const wchar_t *name;
    const char *undo;
} VALUES[5] = {{0, L"", "undo.name="},
               {0, L"URL Protocol", "undo.protocol="},
               {0, MARK, "undo.mark="},
               {3, L"", "undo.command="},
               {3, L"DelegateExecute", "undo.delegate="}};

typedef struct {
    int there;
    DWORD type, n;
    uint8_t *data; /* VALUE_MAX + 2 bytes, so a string always ends */
} value;

static void key_path(const uint8_t *scheme, size_t n, int key, wchar_t out[200]) {
    size_t at = 0;
    wappend(out, 200, &at, L"Software\\Classes\\");
    for (size_t i = 0; i < n && at + 1 < 200; i++) out[at++] = scheme[i];
    out[at] = 0;
    wappend(out, 200, &at, KEYS[key]);
}

static int32_t reg_error(LSTATUS e) {
    return e == ERROR_SUCCESS ? BACT_OK : e == ERROR_ACCESS_DENIED ? BACT_E_ACCESS : BACT_E_FAILED;
}

static int32_t read_value(HKEY root, const wchar_t *path, const wchar_t *name, value *v) {
    HKEY k;
    v->there = 0;
    v->n = VALUE_MAX;
    LSTATUS e = RegOpenKeyExW(root, path, 0, KEY_QUERY_VALUE, &k);
    if (e == ERROR_FILE_NOT_FOUND) return BACT_OK;
    if (e != ERROR_SUCCESS) return reg_error(e);
    memset(v->data, 0, VALUE_MAX + 2);
    e = RegQueryValueExW(k, name, NULL, &v->type, v->data, &v->n);
    RegCloseKey(k);
    if (e == ERROR_FILE_NOT_FOUND) return BACT_OK;
    v->there = e == ERROR_SUCCESS;
    return reg_error(e);
}

static int32_t write_value(const wchar_t *path, const wchar_t *name, DWORD type, const void *data, DWORD n) {
    HKEY k;
    LSTATUS e = RegOpenKeyExW(HKEY_CURRENT_USER, path, 0, KEY_SET_VALUE, &k);
    if (e == ERROR_FILE_NOT_FOUND && data == NULL) return BACT_OK;
    if (e != ERROR_SUCCESS) return reg_error(e);
    e = data == NULL ? RegDeleteValueW(k, name) : RegSetValueExW(k, name, 0, type, data, n);
    RegCloseKey(k);
    return data == NULL && e == ERROR_FILE_NOT_FOUND ? BACT_OK : reg_error(e);
}

static int32_t write_text(const wchar_t *path, const wchar_t *name, const wchar_t *s) {
    return write_value(path, name, REG_SZ, s, (DWORD)((wcslen(s) + 1) * sizeof(wchar_t)));
}

/* Deletes a key only if nothing is left in it. */
static void drop_empty(const wchar_t *path) {
    HKEY k;
    DWORD keys = 1, vals = 1;
    if (RegOpenKeyExW(HKEY_CURRENT_USER, path, 0, KEY_READ, &k) != ERROR_SUCCESS) return;
    LSTATUS e = RegQueryInfoKeyW(k, NULL, NULL, NULL, &keys, NULL, NULL, &vals, NULL, NULL, NULL, NULL);
    RegCloseKey(k);
    if (e == ERROR_SUCCESS && keys == 0 && vals == 0) RegDeleteKeyW(HKEY_CURRENT_USER, path);
}

/* The mark is "<app_id> <command>". It counts only while the command is still the one we wrote, so
 * another program that takes the scheme makes it void without knowing of it. */
static int is_marked(const uint8_t *scheme, size_t scheme_n, const uint8_t *app, size_t app_n) {
    wchar_t path[200];
    value mark = {0, 0, 0, malloc(VALUE_MAX + 2)}, cmd = {0, 0, 0, malloc(VALUE_MAX + 2)};
    int ok = 0;
    if (mark.data != NULL && cmd.data != NULL) {
        key_path(scheme, scheme_n, 0, path);
        ok = read_value(HKEY_CURRENT_USER, path, MARK, &mark) == BACT_OK && mark.there && mark.type == REG_SZ;
        key_path(scheme, scheme_n, 3, path);
        ok = ok && read_value(HKEY_CURRENT_USER, path, L"", &cmd) == BACT_OK && cmd.there && cmd.type == REG_SZ;
        const wchar_t *m = (const wchar_t *)(void *)mark.data;
        for (size_t i = 0; ok && i < app_n; i++) ok = m[i] == app[i];
        ok = ok && m[app_n] == L' ' && wcscmp(m + app_n + 1, (const wchar_t *)(void *)cmd.data) == 0;
    }
    free(mark.data);
    free(cmd.data);
    return ok;
}

static int32_t write_ours(const uint8_t *scheme, size_t scheme_n, const uint8_t *app, size_t app_n,
                          const wchar_t *command) {
    wchar_t top[200], cmd[200], name[BACT_APP_ID_MAX + 8] = L"URL:";
    size_t len = wcslen(command);
    wchar_t *mark = malloc((app_n + len + 2) * sizeof(wchar_t));
    if (mark == NULL) return BACT_E_FAILED;
    for (size_t i = 0; i < app_n; i++) name[4 + i] = mark[i] = app[i];
    name[4 + app_n] = 0;
    mark[app_n] = L' ';
    memcpy(mark + app_n + 1, command, (len + 1) * sizeof(wchar_t));
    key_path(scheme, scheme_n, 0, top);
    key_path(scheme, scheme_n, 3, cmd);
    int32_t rc = write_text(top, L"", name);
    if (rc == BACT_OK) rc = write_text(top, L"URL Protocol", L"");
    if (rc == BACT_OK) rc = write_text(top, MARK, mark);
    if (rc == BACT_OK) rc = write_text(cmd, L"", command);
    /* Explorer would prefer this one to the command. */
    if (rc == BACT_OK) rc = write_value(cmd, L"DelegateExecute", 0, NULL, 0);
    free(mark);
    return rc;
}

static int append(uint8_t *out, size_t cap, size_t *at, const void *s, size_t n) {
    if (n > cap - *at) return 0;
    memcpy(out + *at, s, n);
    *at += n;
    return 1;
}

static int append_hex(uint8_t *out, size_t cap, size_t *at, const uint8_t *b, size_t n) {
    static const char HEX[] = "0123456789abcdef";
    for (size_t i = 0; i < n; i++) {
        char two[2] = {HEX[b[i] >> 4], HEX[b[i] & 15]};
        if (!append(out, cap, at, two, 2)) return 0;
    }
    return 1;
}

static int hex(uint8_t c) { return c >= '0' && c <= '9' ? c - '0' : c >= 'a' && c <= 'f' ? c - 'a' + 10 : -1; }

static int to_utf8(const wchar_t *w, uint8_t *out, size_t cap) {
    if (cap == 0 || cap > INT_MAX) return -1;
    int n = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, w, -1, (char *)out, (int)cap, NULL, NULL);
    return n > 0 && bact_check_item(out, (size_t)n - 1) == BACT_OK ? n - 1 : -1;
}

/* Puts the saved values back and removes the keys that `register` made. */
static int32_t put_back(const uint8_t *scheme, size_t scheme_n, const uint8_t *state, size_t state_n) {
    wchar_t path[200];
    int32_t rc = BACT_OK;
    unsigned made = 0;
    uint8_t *data = malloc(VALUE_MAX);
    if (data == NULL) return BACT_E_FAILED;
    /* The first pass only checks, so a damaged state changes nothing. */
    for (int pass = 0; pass < 2 && rc == BACT_OK; pass++) {
        unsigned seen = 0;
        int saw_keys = 0;
        for (size_t at = 0; at < state_n;) {
            const uint8_t *line = state + at;
            size_t len = strlen((const char *)line);
            at += len + 1;
            if (len >= 10 && memcmp(line, "undo.keys=", 10) == 0) {
                if (saw_keys || len != 11 || hex(line[10]) < 0) {
                    rc = BACT_E_STATE;
                    break;
                }
                saw_keys = 1;
                made = (unsigned)hex(line[10]) | 16;
                continue;
            }
            for (int i = 0; i < 5; i++) {
                size_t head = strlen(VALUES[i].undo), n = 0;
                if (len < head || memcmp(line, VALUES[i].undo, head) != 0) continue;
                if (seen & (1u << i)) {
                    rc = BACT_E_STATE;
                    break;
                }
                /* Nothing: there was no value. Otherwise 8 digits of type, then the bytes. */
                const uint8_t *h = line + head;
                size_t digits = len - head;
                DWORD type = 0;
                if (digits != 0 && (digits < 8 || digits % 2 != 0 || digits > 8 + 2 * VALUE_MAX)) rc = BACT_E_STATE;
                for (size_t j = 0; j < digits && rc == BACT_OK; j++) {
                    int d = hex(h[j]);
                    if (d < 0) rc = BACT_E_STATE;
                    else if (j < 8) type = type << 4 | (DWORD)d;
                    else if (j % 2 == 0) data[n] = (uint8_t)(d << 4);
                    else data[n++] |= (uint8_t)d;
                }
                seen |= 1u << i;
                if (rc != BACT_OK || pass == 0) continue;
                key_path(scheme, scheme_n, VALUES[i].key, path);
                rc = write_value(path, VALUES[i].name, type, digits == 0 ? NULL : data, (DWORD)n);
            }
            if (rc != BACT_OK) break;
        }
        if (seen != 31 || made == 0) rc = rc == BACT_OK ? BACT_E_STATE : rc;
    }
    free(data);
    for (int i = 3; i >= 0 && rc == BACT_OK; i--) {
        key_path(scheme, scheme_n, i, path);
        if (made & (1u << i)) drop_empty(path);
    }
    return rc;
}

/* `"<program>" "%1"`. The quotes keep a link one argument; a link can't hold a quote, since browsers
 * and Explorer encode it. A `%` in the executable path is rejected because ShellExecuteEx expands it. */
static wchar_t *our_command(int32_t *err) {
    *err = BACT_E_FAILED;
    wchar_t *w = malloc(PATH_W * sizeof(wchar_t));
    if (w == NULL) return NULL;
    w[0] = L'"';
    DWORD n = GetModuleFileNameW(NULL, w + 1, PATH_W - 16);
    if (n == 0 || n >= PATH_W - 16 || (n + 8) * sizeof(wchar_t) > VALUE_MAX / 2) {
        free(w);
        return NULL;
    }
    for (DWORD i = 0; i < n; i++) {
        if (w[1 + i] == L'%') {
            free(w);
            *err = BACT_E_UNSUPPORTED;
            return NULL;
        }
    }
    memcpy(w + 1 + n, L"\" \"%1\"", 7 * sizeof(wchar_t));
    *err = BACT_OK;
    return w;
}

int32_t bact_scheme_register(const uint8_t *scheme, size_t scheme_n, const uint8_t *app, size_t app_n,
                             uint8_t *state, size_t cap, uint64_t *state_n) {
    wchar_t path[200];
    size_t at = 0;
    unsigned made = 0;
    int32_t cmd_err = BACT_OK;
    *state_n = 0;
    if (!bact_valid_scheme(scheme, scheme_n)) return BACT_E_SCHEME;
    if (!bact_valid_app_id(app, app_n)) return BACT_E_APP_ID;
    wchar_t *command = our_command(&cmd_err);
    if (command == NULL) return cmd_err;
    value v = {0, 0, 0, malloc(VALUE_MAX + 2)};
    uint8_t *utf8 = malloc(BACT_ITEM_MAX + 1);
    int32_t rc = v.data == NULL || utf8 == NULL ? BACT_E_FAILED : BACT_OK;
    int n = rc == BACT_OK ? to_utf8(command, utf8, BACT_ITEM_MAX + 1) : -1;
    if (rc == BACT_OK && n <= 0) rc = BACT_E_FAILED;
    if (rc == BACT_OK && is_marked(scheme, scheme_n, app, app_n)) {
        rc = write_ours(scheme, scheme_n, app, app_n, command);
        free(v.data);
        free(utf8);
        free(command);
        return rc == BACT_OK ? BACT_E_REGISTERED : rc;
    }
    int ok = rc == BACT_OK && append(state, cap, &at, "installed=", 10) && append(state, cap, &at, utf8, (size_t)n) &&
             append(state, cap, &at, "\nundo.app=", 10) && append(state, cap, &at, app, app_n) &&
             append(state, cap, &at, "\n", 1);
    if (ok) {
        uint64_t cur_n = 0;
        int32_t cur_rc = bact_scheme_current(scheme, scheme_n, utf8, BACT_ITEM_MAX, &cur_n);
        if (cur_rc == BACT_OK) {
            ok = append(state, cap, &at, "handler=", 8) && append(state, cap, &at, utf8, (size_t)cur_n) &&
                 append(state, cap, &at, "\n", 1);
        } else if (cur_rc != BACT_NONE) {
            rc = cur_rc;
            ok = 0;
        }
    }
    for (int i = 0; i < 5 && ok && rc == BACT_OK; i++) {
        key_path(scheme, scheme_n, VALUES[i].key, path);
        rc = read_value(HKEY_CURRENT_USER, path, VALUES[i].name, &v);
        ok = append(state, cap, &at, VALUES[i].undo, strlen(VALUES[i].undo));
        if (v.there) {
            uint8_t type[4] = {(uint8_t)(v.type >> 24), (uint8_t)(v.type >> 16), (uint8_t)(v.type >> 8), (uint8_t)v.type};
            ok = ok && append_hex(state, cap, &at, type, 4) && append_hex(state, cap, &at, v.data, v.n);
        }
        ok = ok && append(state, cap, &at, "\n", 1);
    }
    if (rc == BACT_OK && (!ok || at + 12 > cap)) rc = BACT_E_FAILED;
    for (int i = 0; i < 4 && rc == BACT_OK; i++) {
        HKEY k;
        DWORD how = 0;
        key_path(scheme, scheme_n, i, path);
        rc = reg_error(RegCreateKeyExW(HKEY_CURRENT_USER, path, 0, NULL, 0, KEY_READ, NULL, &k, &how));
        if (rc != BACT_OK) break;
        RegCloseKey(k);
        if (how == REG_CREATED_NEW_KEY) made |= 1u << i;
    }
    uint8_t keys[] = "undo.keys=0\n";
    keys[10] = (uint8_t)"0123456789abcdef"[made];
    if (rc == BACT_OK && !append(state, cap, &at, keys, 12)) rc = BACT_E_FAILED;
    if (rc == BACT_OK) {
        rc = write_ours(scheme, scheme_n, app, app_n, command);
        if (rc != BACT_OK) {
            /* Half written: undo it from the state that was about to be returned. */
            for (size_t i = 0; i < at; i++) state[i] = state[i] == '\n' ? 0 : state[i];
            (void)put_back(scheme, scheme_n, state, at);
        }
    } else {
        for (int i = 3; i >= 0; i--) {
            key_path(scheme, scheme_n, i, path);
            if (made & (1u << i)) drop_empty(path);
        }
    }
    free(v.data);
    free(utf8);
    free(command);
    if (rc == BACT_OK) *state_n = at;
    return rc;
}

int32_t bact_scheme_unregister(const uint8_t *scheme, size_t scheme_n, const uint8_t *state, size_t state_n) {
    if (!bact_valid_scheme(scheme, scheme_n)) return BACT_E_SCHEME;
    if (state_n == 0 || state[state_n - 1] != 0) return BACT_E_STATE;
    const uint8_t *app = NULL;
    size_t app_n = 0;
    for (size_t at = 0; at < state_n;) {
        const uint8_t *line = state + at;
        size_t len = strlen((const char *)line);
        at += len + 1;
        if (len < 9 || memcmp(line, "undo.app=", 9) != 0) continue;
        if (app != NULL || !bact_valid_app_id(line + 9, len - 9)) return BACT_E_STATE;
        app = line + 9;
        app_n = len - 9;
    }
    if (app == NULL) return BACT_E_STATE;
    if (!is_marked(scheme, scheme_n, app, app_n)) return BACT_E_NOT_OWNER;
    return put_back(scheme, scheme_n, state, state_n);
}

/* What Explorer would run, from the merged view. Reading HKEY_CLASSES_ROOT includes the machine's own
 * handlers; nothing is written there. */
int32_t bact_scheme_current(const uint8_t *scheme, size_t scheme_n, uint8_t *out, size_t cap, uint64_t *out_n) {
    wchar_t path[200];
    *out_n = 0;
    if (!bact_valid_scheme(scheme, scheme_n)) return BACT_E_SCHEME;
    value v = {0, 0, 0, malloc(VALUE_MAX + 2)};
    if (v.data == NULL) return BACT_E_FAILED;
    key_path(scheme, scheme_n, 3, path);
    int32_t rc = read_value(HKEY_CLASSES_ROOT, path + wcslen(L"Software\\Classes\\"), L"", &v);
    if (rc == BACT_OK && (!v.there || (v.type != REG_SZ && v.type != REG_EXPAND_SZ))) rc = BACT_NONE;
    if (rc == BACT_OK) {
        int n = to_utf8((const wchar_t *)(void *)v.data, out, cap > INT_MAX ? INT_MAX : cap);
        if (n < 0) rc = BACT_E_FAILED;
        else if (n == 0) rc = BACT_NONE;
        else *out_n = (uint64_t)n;
    }
    free(v.data);
    return rc;
}

int32_t bact_file_read(const uint8_t *path, size_t path_n, uint8_t *out, size_t cap, uint64_t *out_n) {
    (void)path, (void)path_n, (void)out, (void)cap;
    *out_n = 0;
    return BACT_E_UNSUPPORTED;
}

int32_t bact_file_write(const uint8_t *path, size_t path_n, const uint8_t *data, size_t n) {
    (void)path, (void)path_n, (void)data, (void)n;
    return BACT_E_UNSUPPORTED;
}

int32_t bact_file_remove(const uint8_t *path, size_t path_n) {
    (void)path, (void)path_n;
    return BACT_E_UNSUPPORTED;
}

int32_t bact_exe_path(uint8_t *out, size_t cap, uint64_t *out_n) {
    (void)out, (void)cap;
    *out_n = 0;
    return BACT_E_UNSUPPORTED;
}
