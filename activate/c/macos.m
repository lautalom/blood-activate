// macOS: the folder for the socket, links from Launch Services, and the default handler of a scheme.
#import <AppKit/AppKit.h>

#include "posix.h"

#include <errno.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

int bact_peer_uid(int fd, uid_t *uid) {
    gid_t gid;
    return getpeereid(fd, uid, &gid);
}

int32_t bact_instance_paths(const char *id, char *sock, char *lock, size_t cap) {
    @autoreleasepool {
        NSString *caches = NSSearchPathForDirectoriesInDomains(NSCachesDirectory, NSUserDomainMask, YES).firstObject;
        if (caches == nil) return BACT_E_UNAVAILABLE;
        const char *dir = [caches stringByAppendingPathComponent:@"bact"].fileSystemRepresentation;
        struct stat st;
        if (mkdir(dir, 0700) != 0 && errno != EEXIST) return BACT_E_UNAVAILABLE;
        if (lstat(dir, &st) != 0 || !S_ISDIR(st.st_mode) || st.st_uid != geteuid() || (st.st_mode & 077) != 0) {
            return BACT_E_UNAVAILABLE;
        }
        char hex[65];
        bact_sha256_hex((const uint8_t *)id, strlen(id), hex);
        int a = snprintf(sock, cap, "%s/%.24s.sock", dir, hex);
        int b = snprintf(lock, cap, "%s/%.24s.lock", dir, hex);
        return a < 0 || b < 0 || (size_t)a >= cap || (size_t)b >= cap ? BACT_E_UNAVAILABLE : BACT_OK;
    }
}

@interface BactLinks : NSObject
@end

@implementation BactLinks
- (void)open:(NSAppleEventDescriptor *)event reply:(NSAppleEventDescriptor *)reply {
    (void)reply;
    NSString *s = [event paramDescriptorForKeyword:keyDirectObject].stringValue;
    if (s == nil) return;
    NSData *d = [s dataUsingEncoding:NSUTF8StringEncoding];
    // Too long, or with a control byte (including embedded NUL): dropped without logging.
    if (d == nil || d.length == 0 || d.length > BACT_ITEM_MAX) return;
    if (bact_check_item((const uint8_t *)d.bytes, d.length) != BACT_OK) return;
    uint8_t buf[BACT_ITEM_MAX + 1];
    memcpy(buf, d.bytes, d.length);
    buf[d.length] = 0;
    (void)bact_queue_push(NULL, 0, buf, d.length + 1, 1);
    bact_wipe(buf, d.length + 1);
}
@end

static BactLinks *g_links;

void bact_primary_started(void) {
    void (^install)(void) = ^{
        @autoreleasepool {
            g_links = [BactLinks new];
            [NSAppleEventManager.sharedAppleEventManager setEventHandler:g_links
                                                             andSelector:@selector(open:reply:)
                                                           forEventClass:kInternetEventClass
                                                              andEventID:kAEGetURL];
        }
    };
    if (NSThread.isMainThread) install();
    else dispatch_sync(dispatch_get_main_queue(), install);
}

void bact_primary_stopped(void) {
    void (^remove)(void) = ^{
        @autoreleasepool {
            [NSAppleEventManager.sharedAppleEventManager removeEventHandlerForEventClass:kInternetEventClass
                                                                              andEventID:kAEGetURL];
            g_links = nil;
        }
    };
    if (NSThread.isMainThread) remove();
    else dispatch_sync(dispatch_get_main_queue(), remove);
}

static NSString *text(const uint8_t *s, size_t n) {
    return [[NSString alloc] initWithBytes:s length:n encoding:NSUTF8StringEncoding];
}

static NSURL *handler(NSString *scheme) {
    NSURL *probe = [NSURL URLWithString:[scheme stringByAppendingString:@"://"]];
    return probe == nil ? nil : [NSWorkspace.sharedWorkspace URLForApplicationToOpenURL:probe];
}

static NSString *name_of(NSURL *app) {
    return [NSBundle bundleWithURL:app].bundleIdentifier ?: app.path;
}

static BOOL declared(NSString *scheme) {
    NSArray *types = [NSBundle.mainBundle objectForInfoDictionaryKey:@"CFBundleURLTypes"];
    if (![types isKindOfClass:NSArray.class]) return NO;
    for (NSDictionary *type in types) {
        if (![type isKindOfClass:NSDictionary.class]) continue;
        NSArray *names = type[@"CFBundleURLSchemes"];
        if (![names isKindOfClass:NSArray.class]) continue;
        for (NSString *name in names) {
            if ([name isKindOfClass:NSString.class] && [name caseInsensitiveCompare:scheme] == NSOrderedSame) return YES;
        }
    }
    return NO;
}

static int32_t set_handler(NSURL *app, NSString *scheme) {
    dispatch_semaphore_t done = dispatch_semaphore_create(0);
    __block BOOL ok = NO;
    [NSWorkspace.sharedWorkspace setDefaultApplicationAtURL:app
                                       toOpenURLsWithScheme:scheme
                                          completionHandler:^(NSError *error) {
                                              ok = error == nil;
                                              dispatch_semaphore_signal(done);
                                          }];
    // The system may ask the person first, so this waits for a while. The main thread keeps its run
    // loop going in case the answer is delivered there.
    NSDate *until = [NSDate dateWithTimeIntervalSinceNow:60];
    while (dispatch_semaphore_wait(done, dispatch_time(DISPATCH_TIME_NOW, 20 * NSEC_PER_MSEC)) != 0) {
        if (until.timeIntervalSinceNow <= 0) return BACT_E_TIMEOUT;
        if (NSThread.isMainThread) CFRunLoopRunInMode(kCFRunLoopDefaultMode, 0.01, true);
    }
    return ok ? BACT_OK : BACT_E_FAILED;
}

static BOOL valid_nsstring(NSString *s) {
    if (s == nil || s.length == 0) return NO;
    NSData *d = [s dataUsingEncoding:NSUTF8StringEncoding];
    return d != nil && d.length > 0 && bact_check_item((const uint8_t *)d.bytes, d.length) == BACT_OK;
}

static int32_t give(NSString *s, uint8_t *out, size_t cap, uint64_t *out_n) {
    NSData *d = [s dataUsingEncoding:NSUTF8StringEncoding];
    *out_n = 0;
    if (d == nil || d.length > cap) return BACT_E_FAILED;
    if (d.length > 0) memcpy(out, d.bytes, d.length);
    *out_n = d.length;
    return BACT_OK;
}

int32_t bact_scheme_register(const uint8_t *scheme, size_t scheme_n, const uint8_t *app, size_t app_n,
                             uint8_t *state, size_t cap, uint64_t *state_n) {
    *state_n = 0;
    if (!bact_valid_scheme(scheme, scheme_n)) return BACT_E_SCHEME;
    if (!bact_valid_app_id(app, app_n)) return BACT_E_APP_ID;
    @autoreleasepool {
        NSString *name = text(scheme, scheme_n);
        NSURL *me = NSBundle.mainBundle.bundleURL;
        NSString *my_id = NSBundle.mainBundle.bundleIdentifier;
        if (my_id == nil || !declared(name)) return BACT_E_NOT_DECLARED;
        if (!valid_nsstring(my_id)) return BACT_E_FAILED;
        NSURL *old = handler(name);
        NSString *old_name = old == nil ? nil : name_of(old);
        if (old != nil && [old_name isEqualToString:my_id]) {
            // Another copy of this app, say in Downloads: this one takes over.
            BOOL same = [old.URLByResolvingSymlinksInPath.path isEqualToString:me.URLByResolvingSymlinksInPath.path];
            if (!same) (void)set_handler(me, name);
            return BACT_E_REGISTERED;
        }
        NSMutableString *lines = [NSMutableString stringWithFormat:@"installed=%@\n", my_id];
        if (old != nil) {
            NSString *old_path = old.path;
            if (!valid_nsstring(old_path) || !valid_nsstring(old_name)) return BACT_E_FAILED;
            [lines appendFormat:@"handler=%@\nundo.path=%@\n", old_name, old_path];
        }
        int32_t rc = give(lines, state, cap, state_n);
        if (rc == BACT_OK) rc = set_handler(me, name);
        if (rc != BACT_OK) *state_n = 0;
        return rc;
    }
}

int32_t bact_scheme_unregister(const uint8_t *scheme, size_t scheme_n, const uint8_t *state, size_t state_n) {
    if (!bact_valid_scheme(scheme, scheme_n)) return BACT_E_SCHEME;
    if (state_n == 0 || state[state_n - 1] != 0) return BACT_E_STATE;
    @autoreleasepool {
        NSString *name = text(scheme, scheme_n), *installed = nil, *path = nil;
        for (size_t at = 0; at < state_n; at += strlen((const char *)state + at) + 1) {
            NSString *line = [[NSString alloc] initWithUTF8String:(const char *)state + at];
            if (line == nil) return BACT_E_STATE;
            if ([line hasPrefix:@"installed="]) {
                if (installed != nil) return BACT_E_STATE;
                installed = [line substringFromIndex:10];
            } else if ([line hasPrefix:@"undo.path="]) {
                if (path != nil) return BACT_E_STATE;
                path = [line substringFromIndex:10];
            }
        }
        if (installed == nil) return BACT_E_STATE;
        NSURL *now = handler(name);
        if (now == nil || ![name_of(now) isEqualToString:installed]) return BACT_E_NOT_OWNER;
        // Launch Services can't be told "nobody".
        if (path == nil) return BACT_OK;
        if (![NSFileManager.defaultManager fileExistsAtPath:path]) return BACT_E_UNAVAILABLE;
        return set_handler([NSURL fileURLWithPath:path], name);
    }
}

int32_t bact_scheme_current(const uint8_t *scheme, size_t scheme_n, uint8_t *out, size_t cap, uint64_t *out_n) {
    *out_n = 0;
    if (!bact_valid_scheme(scheme, scheme_n)) return BACT_E_SCHEME;
    @autoreleasepool {
        NSURL *app = handler(text(scheme, scheme_n));
        return app == nil ? BACT_NONE : give(name_of(app), out, cap, out_n);
    }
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
