// SPDX-License-Identifier: AGPL-3.0-or-later
// LCStudio.dylib — in-process agent for LiveContainer guest apps.
//
// Loaded by LiveContainer's TweakLoader (or injected into any IPA). On load it:
//   * identifies the guest executable (not image 0 under LiveContainer) and fingerprints it
//     (UUID, code_sha256 over live __TEXT sections, file SHA-256 of the on-disk slice)
//   * compares with the last launch and emits a `version_changed` event when the build changed
//   * serves newline-delimited JSON-RPC 2.0 on TCP (LAN / usbmux) with token auth, plus a file
//     mailbox fallback in Documents/LCStudio/mailbox
//   * writes report.json / endpoint.json / events.jsonl into Documents/LCStudio
// Nothing is hooked or patched until a client asks; every RPC result is JSON.
#import "LCSAgent.h"
#import <UIKit/UIKit.h>
#import <CommonCrypto/CommonDigest.h>
#import <mach-o/dyld.h>
#import <mach-o/loader.h>
#import <mach-o/fat.h>
#import <dlfcn.h>
#import <ifaddrs.h>
#import <net/if.h>
#import <netinet/in.h>
#import <arpa/inet.h>
#import <sys/socket.h>
#import <netinet/tcp.h>
#import <objc/runtime.h>
#import <os/lock.h>
#include <stdatomic.h>

static NSMutableDictionary<NSString *, NSDictionary *> *gMethods;   // name -> {handler, usage, main}
static NSMutableDictionary *gConfig;
static NSString *gDataDir;
static NSDictionary *gIdentity;
static NSMutableArray<LCSConn *> *gConns;
static NSMutableArray<NSDictionary *> *gEvents;     // recent events (trace hits, lifecycle…)
static os_unfair_lock gEventLock = OS_UNFAIR_LOCK_INIT;
static int gPort = 0;
static const struct mach_header_64 *gMainHeader;
static intptr_t gMainSlide;
static NSString *gMainPath;
static NSMutableDictionary<NSString *, NSDictionary *> *gPatches;   // id -> {addr, original, bytes}
static dispatch_queue_t gMailboxQ;
static BOOL gDisabled;

// ================================================================= helpers
NSError *LCSError(NSInteger code, NSString *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    NSString *msg = [[NSString alloc] initWithFormat:fmt arguments:ap];
    va_end(ap);
    return [NSError errorWithDomain:@"LCStudio" code:code userInfo:@{NSLocalizedDescriptionKey: msg}];
}

NSString *LCSHex(uint64_t v) { return [NSString stringWithFormat:@"0x%llx", (unsigned long long)v]; }

NSString *LCSDataDir(void) { return gDataDir; }

id LCSConfigValue(NSString *key) { @synchronized (gConfig) { return gConfig[key]; } }

static void LCSLog(NSString *fmt, ...) NS_FORMAT_FUNCTION(1, 2);
static void LCSLog(NSString *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    NSString *s = [[NSString alloc] initWithFormat:fmt arguments:ap];
    va_end(ap);
    NSLog(@"[LCStudio] %@", s);
    if (!gDataDir) return;
    NSString *line = [NSString stringWithFormat:@"%@ %@\n", [NSDate date], s];
    NSString *p = [gDataDir stringByAppendingPathComponent:@"agent.log"];
    static dispatch_queue_t q;
    static dispatch_once_t once;
    dispatch_once(&once, ^{ q = dispatch_queue_create("lcs.log", DISPATCH_QUEUE_SERIAL); });
    dispatch_async(q, ^{
        NSFileHandle *h = [NSFileHandle fileHandleForWritingAtPath:p];
        if (!h) { [line writeToFile:p atomically:NO encoding:NSUTF8StringEncoding error:nil]; return; }
        [h seekToEndOfFile];
        [h writeData:[line dataUsingEncoding:NSUTF8StringEncoding]];
        [h closeFile];
        NSDictionary *a = [NSFileManager.defaultManager attributesOfItemAtPath:p error:nil];
        if (a.fileSize > 2 * 1024 * 1024) [NSFileManager.defaultManager moveItemAtPath:p toPath:[p stringByAppendingString:@".1"] error:nil];
    });
}

static BOOL LCSWriteJSON(id obj, NSString *name) {
    if (!gDataDir) return NO;
    NSData *d = [NSJSONSerialization dataWithJSONObject:obj options:NSJSONWritingPrettyPrinted | NSJSONWritingSortedKeys error:nil];
    return [d writeToFile:[gDataDir stringByAppendingPathComponent:name] atomically:YES];
}

static NSDictionary *LCSReadJSON(NSString *path) {
    NSData *d = [NSData dataWithContentsOfFile:path];
    if (!d) return nil;
    id o = [NSJSONSerialization JSONObjectWithData:d options:0 error:nil];
    return [o isKindOfClass:NSDictionary.class] ? o : nil;
}

static void LCSAppendLine(NSString *name, id obj) {
    NSData *d = [NSJSONSerialization dataWithJSONObject:obj options:0 error:nil];
    if (!d || !gDataDir) return;
    NSString *p = [gDataDir stringByAppendingPathComponent:name];
    NSFileHandle *h = [NSFileHandle fileHandleForWritingAtPath:p];
    if (!h) { [NSFileManager.defaultManager createFileAtPath:p contents:nil attributes:nil]; h = [NSFileHandle fileHandleForWritingAtPath:p]; }
    [h seekToEndOfFile];
    [h writeData:d];
    [h writeData:[@"\n" dataUsingEncoding:NSUTF8StringEncoding]];
    [h closeFile];
}

// ================================================================= images
static NSString *LCSResolved(NSString *p) { return p.stringByResolvingSymlinksInPath.stringByStandardizingPath; }

static void LCSFindMainImage(void) {
    NSString *exe = NSBundle.mainBundle.executablePath;
    NSString *exeR = exe ? LCSResolved(exe) : nil;
    NSString *bundleR = LCSResolved(NSBundle.mainBundle.bundlePath ?: @"/nonexistent");
    const struct mach_header_64 *fallback = NULL;
    intptr_t fallbackSlide = 0;
    NSString *fallbackPath = nil;
    uint32_t n = _dyld_image_count();
    for (uint32_t i = 0; i < n; i++) {
        const char *cp = _dyld_get_image_name(i);
        if (!cp) continue;
        NSString *p = @(cp);
        NSString *pr = LCSResolved(p);
        if (exe && ([p isEqualToString:exe] || [pr isEqualToString:exeR])) {
            gMainHeader = (const void *)_dyld_get_image_header(i);
            gMainSlide = _dyld_get_image_vmaddr_slide(i);
            gMainPath = p;
            return;
        }
        // LiveContainer patches the guest to MH_DYLIB; take the first image inside the bundle that
        // isn't in Frameworks/ or PlugIns/ as a fallback.
        if (!fallback && [pr hasPrefix:bundleR] && ![pr containsString:@"/Frameworks/"] && ![pr containsString:@"/PlugIns/"]) {
            fallback = (const void *)_dyld_get_image_header(i);
            fallbackSlide = _dyld_get_image_vmaddr_slide(i);
            fallbackPath = p;
        }
    }
    if (fallback) { gMainHeader = fallback; gMainSlide = fallbackSlide; gMainPath = fallbackPath; return; }
    gMainHeader = (const void *)_dyld_get_image_header(0);
    gMainSlide = _dyld_get_image_vmaddr_slide(0);
    gMainPath = @(_dyld_get_image_name(0));
}

NSArray<NSDictionary *> *LCSImages(void) {
    NSMutableArray *out = [NSMutableArray array];
    uint32_t n = _dyld_image_count();
    for (uint32_t i = 0; i < n; i++) {
        const char *p = _dyld_get_image_name(i);
        if (!p) continue;
        const struct mach_header *h = _dyld_get_image_header(i);
        [out addObject:@{@"index": @(i), @"name": @(p).lastPathComponent, @"path": @(p), @"base": LCSHex((uint64_t)(uintptr_t)h),
                         @"slide": LCSHex((uint64_t)_dyld_get_image_vmaddr_slide(i)), @"main": @((const void *)h == (const void *)gMainHeader)}];
    }
    return out;
}

BOOL LCSImageNamed(NSString *name, lcs_image_info *out) {
    if (!name || name.length == 0 || [name isEqualToString:@"main"]) {
        if (!gMainHeader) LCSFindMainImage();
        return lcs_image_parse((const uint8_t *)gMainHeader, gMainSlide, out) == 0;
    }
    uint32_t n = _dyld_image_count();
    for (uint32_t i = 0; i < n; i++) {
        const char *p = _dyld_get_image_name(i);
        if (!p) continue;
        NSString *s = @(p);
        if ([s isEqualToString:name] || [s.lastPathComponent isEqualToString:name])
            return lcs_image_parse((const uint8_t *)_dyld_get_image_header(i), _dyld_get_image_vmaddr_slide(i), out) == 0;
    }
    return NO;
}

BOOL LCSImageContaining(uint64_t addr, lcs_image_info *out, NSString **name) {
    Dl_info info;
    if (!dladdr((const void *)(uintptr_t)addr, &info) || !info.dli_fbase) return NO;
    uint32_t n = _dyld_image_count();
    for (uint32_t i = 0; i < n; i++) {
        if ((const void *)_dyld_get_image_header(i) == info.dli_fbase) {
            if (name) *name = @(_dyld_get_image_name(i)).lastPathComponent;
            return lcs_image_parse((const uint8_t *)info.dli_fbase, _dyld_get_image_vmaddr_slide(i), out) == 0;
        }
    }
    return NO;
}

NSDictionary *LCSAddrInfo(uint64_t addr) {
    Dl_info info;
    NSMutableDictionary *d = [NSMutableDictionary dictionaryWithObject:LCSHex(addr) forKey:@"addr"];
    if (dladdr((const void *)(uintptr_t)addr, &info) && info.dli_fbase) {
        d[@"image"] = info.dli_fname ? @(info.dli_fname).lastPathComponent : @"?";
        d[@"rva"] = LCSHex(addr - (uint64_t)(uintptr_t)info.dli_fbase);
        if ((const void *)info.dli_fbase == (const void *)gMainHeader) d[@"main"] = @YES;
        if (info.dli_sname && info.dli_saddr) {
            d[@"symbol"] = @(info.dli_sname);
            uint64_t off = addr - (uint64_t)(uintptr_t)info.dli_saddr;
            if (off) d[@"symbol_offset"] = @(off);
        }
    }
    return d;
}

BOOL LCSParseAddr(id v, uint64_t *out, NSError **err) {
    if ([v isKindOfClass:NSNumber.class]) { *out = [v unsignedLongLongValue]; return YES; }
    if (![v isKindOfClass:NSString.class]) { if (err) *err = LCSError(LCSErrParams, @"address must be a number or string"); return NO; }
    NSString *s = [v stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceCharacterSet];
    if ([s hasPrefix:@"$"]) {
        id o = LCSObjectFrom(s, err);
        if (!o) return NO;
        *out = (uint64_t)(uintptr_t)(__bridge void *)o;
        return YES;
    }
    if ([s hasPrefix:@"sym:"]) {
        NSString *name = [s substringFromIndex:4];
        NSString *img = nil;
        NSRange bang = [name rangeOfString:@"!"];
        if (bang.location != NSNotFound) { img = [name substringToIndex:bang.location]; name = [name substringFromIndex:bang.location + 1]; }
        if (!img) {
            void *p = dlsym(RTLD_DEFAULT, [name hasPrefix:@"_"] ? [name substringFromIndex:1].UTF8String : name.UTF8String);
            if (p) { *out = (uint64_t)(uintptr_t)p; return YES; }
        }
        lcs_image_info im;
        if (LCSImageNamed(img ?: @"main", &im)) {
            uint64_t a = lcs_image_find_symbol(&im, name.UTF8String);
            if (!a && ![name hasPrefix:@"_"]) a = lcs_image_find_symbol(&im, [@"_" stringByAppendingString:name].UTF8String);
            if (a) { *out = a; return YES; }
        }
        if (err) *err = LCSError(LCSErrNotFound, @"symbol %@ not found", name);
        return NO;
    }
    NSRange plus = [s rangeOfString:@"+" options:NSBackwardsSearch];
    uint64_t base = 0;
    NSString *num = s;
    if (plus.location != NSNotFound && plus.location > 0) {
        NSString *img = [s substringToIndex:plus.location];
        lcs_image_info im;
        if (!LCSImageNamed(img, &im)) { if (err) *err = LCSError(LCSErrNotFound, @"image %@ not loaded", img); return NO; }
        base = (uint64_t)(uintptr_t)im.header;
        num = [s substringFromIndex:plus.location + 1];
    }
    unsigned long long x = 0;
    NSScanner *sc = [NSScanner scannerWithString:num];
    BOOL ok = [num hasPrefix:@"0x"] || [num hasPrefix:@"0X"] ? [sc scanHexLongLong:&x] : [sc scanUnsignedLongLong:&x];
    if (!ok || !sc.isAtEnd) { if (err) *err = LCSError(LCSErrParams, @"bad address '%@'", s); return NO; }
    *out = base + x;
    return YES;
}

// ================================================================= identity / fingerprint
static NSString *LCSArchName(uint32_t cpu, uint32_t sub) {
    if (cpu == 0x0100000C) return (sub & 0xFFFFFF) == 2 ? @"arm64e" : @"arm64";
    if (cpu == 0x01000007) return @"x86_64";
    return [NSString stringWithFormat:@"cpu%x", cpu];
}

static NSString *LCSFileSliceSHA256(NSString *path, uint32_t cpu, uint32_t sub) {
    NSFileHandle *h = [NSFileHandle fileHandleForReadingAtPath:path];
    if (!h) return nil;
    NSData *head = [h readDataOfLength:4096];
    if (head.length < 8) return nil;
    uint64_t off = 0, size = 0;
    uint32_t magic = OSSwapBigToHostInt32(*(const uint32_t *)head.bytes);
    if (magic == FAT_MAGIC || magic == FAT_MAGIC_64) {
        uint32_t nfat = OSSwapBigToHostInt32(((const uint32_t *)head.bytes)[1]);
        for (uint32_t i = 0; i < nfat && i < 32; i++) {
            if (magic == FAT_MAGIC) {
                const struct fat_arch *a = (const void *)((const uint8_t *)head.bytes + 8 + i * sizeof(struct fat_arch));
                if ((uint8_t *)(a + 1) > (uint8_t *)head.bytes + head.length) break;
                if ((uint32_t)OSSwapBigToHostInt32(a->cputype) == cpu && ((uint32_t)OSSwapBigToHostInt32(a->cpusubtype) & 0xFFFFFF) == (sub & 0xFFFFFF)) {
                    off = OSSwapBigToHostInt32(a->offset); size = OSSwapBigToHostInt32(a->size);
                }
            } else {
                const struct fat_arch_64 *a = (const void *)((const uint8_t *)head.bytes + 8 + i * sizeof(struct fat_arch_64));
                if ((uint8_t *)(a + 1) > (uint8_t *)head.bytes + head.length) break;
                if ((uint32_t)OSSwapBigToHostInt32(a->cputype) == cpu && ((uint32_t)OSSwapBigToHostInt32(a->cpusubtype) & 0xFFFFFF) == (sub & 0xFFFFFF)) {
                    off = OSSwapBigToHostInt64(a->offset); size = OSSwapBigToHostInt64(a->size);
                }
            }
        }
        if (!size) return nil;
    } else {
        size = [h seekToEndOfFile];
    }
    [h seekToFileOffset:off];
    CC_SHA256_CTX c;
    CC_SHA256_Init(&c);
    uint64_t left = size;
    while (left) {
        @autoreleasepool {
            NSData *d = [h readDataOfLength:(NSUInteger)MIN(left, (uint64_t)(4 << 20))];
            if (!d.length) break;
            CC_SHA256_Update(&c, d.bytes, (CC_LONG)d.length);
            left -= d.length;
        }
    }
    [h closeFile];
    uint8_t dg[32];
    CC_SHA256_Final(dg, &c);
    char hex[65];
    lcs_hex(dg, 32, hex);
    return @(hex);
}

static NSDictionary *LCSComputeIdentity(void) {
    if (!gMainHeader) LCSFindMainImage();
    lcs_image_info im;
    NSMutableDictionary *d = [NSMutableDictionary dictionary];
    NSBundle *b = NSBundle.mainBundle;
    d[@"bundle_id"] = b.bundleIdentifier ?: [NSNull null];
    d[@"name"] = [b objectForInfoDictionaryKey:@"CFBundleDisplayName"] ?: [b objectForInfoDictionaryKey:@"CFBundleName"] ?: [NSNull null];
    NSString *v = [b objectForInfoDictionaryKey:@"CFBundleShortVersionString"], *bv = [b objectForInfoDictionaryKey:@"CFBundleVersion"];
    d[@"version"] = (v && bv && ![v isEqualToString:bv]) ? [NSString stringWithFormat:@"%@ (%@)", v, bv] : (v ?: bv ?: [NSNull null]);
    d[@"image"] = gMainPath.lastPathComponent ?: [NSNull null];
    d[@"path"] = gMainPath ?: [NSNull null];
    if (lcs_image_parse((const uint8_t *)gMainHeader, gMainSlide, &im) == 0) {
        char uuid[37], sha[65];
        lcs_uuid_string(im.uuid, uuid);
        lcs_image_code_sha256(&im, sha);
        d[@"uuid"] = im.has_uuid ? @(uuid) : [NSNull null];
        d[@"code_sha256"] = @(sha);
        d[@"arch"] = LCSArchName(im.cputype, im.cpusubtype);
        d[@"encrypted"] = @(im.encrypted);
        d[@"base"] = LCSHex((uint64_t)(uintptr_t)gMainHeader);
        d[@"slide"] = LCSHex((uint64_t)gMainSlide);
        d[@"filetype"] = im.filetype == 2 ? @"execute" : im.filetype == 6 ? @"dylib (patched by LiveContainer)" : @(im.filetype);
        NSString *fs = gMainPath ? LCSFileSliceSHA256(gMainPath, im.cputype, im.cpusubtype) : nil;
        d[@"sha256"] = fs ?: [NSNull null];
        d[@"sha256_note"] = @"sha256 = on-disk slice (LiveContainer/signers rewrite headers + signature, so it differs from the IPA). Match builds by code_sha256/uuid.";
    }
    return d;
}

static void LCSCheckFingerprint(void) {
    NSString *path = [gDataDir stringByAppendingPathComponent:@"fingerprint.json"];
    NSDictionary *prev = LCSReadJSON(path);
    NSDictionary *cur = gIdentity;
    NSMutableArray *history = [prev[@"history"] isKindOfClass:NSArray.class] ? [prev[@"history"] mutableCopy] : [NSMutableArray array];
    BOOL changed = prev && (![prev[@"code_sha256"] isEqual:cur[@"code_sha256"]] || ![prev[@"uuid"] isEqual:cur[@"uuid"]]);
    if (changed) {
        NSMutableDictionary *ev = [@{@"type": @"version_changed",
                                     @"old": @{@"version": prev[@"version"] ?: [NSNull null], @"code_sha256": prev[@"code_sha256"] ?: [NSNull null], @"uuid": prev[@"uuid"] ?: [NSNull null]},
                                     @"new": @{@"version": cur[@"version"], @"code_sha256": cur[@"code_sha256"], @"uuid": cur[@"uuid"]},
                                     @"hint": @"binary changed: run `lcstudio hooks update <new.ipa>` (or `lcstudio pull` + update) before trusting old hook tables"} mutableCopy];
        LCSRecordEvent(ev);
        LCSLog(@"version changed %@ -> %@", prev[@"version"], cur[@"version"]);
    }
    if (!prev || changed) {
        [history addObject:@{@"version": cur[@"version"] ?: [NSNull null], @"code_sha256": cur[@"code_sha256"] ?: [NSNull null],
                             @"uuid": cur[@"uuid"] ?: [NSNull null], @"first_seen": @([NSDate date].timeIntervalSince1970)}];
        while (history.count > 50) [history removeObjectAtIndex:0];
    }
    NSMutableDictionary *save = [cur mutableCopy];
    save[@"history"] = history;
    save[@"last_launch"] = @([NSDate date].timeIntervalSince1970);
    save[@"changed_this_launch"] = @(changed);
    [[NSJSONSerialization dataWithJSONObject:save options:NSJSONWritingPrettyPrinted error:nil] writeToFile:path atomically:YES];
}

// ================================================================= config
static NSString *LCSRandomToken(void) {
    static const char *a = "abcdefghjkmnpqrstuvwxyz23456789";
    char t[17];
    for (int i = 0; i < 16; i++) t[i] = a[arc4random_uniform((uint32_t)strlen(a))];
    t[16] = 0;
    return @(t);
}

static void LCSLoadConfig(void) {
    gConfig = [@{@"enabled": @YES, @"port": @7420, @"bind": @"0.0.0.0", @"auth": @YES, @"trust_loopback": @YES,
                 @"mailbox": @YES, @"pairing_alert": @YES, @"trace_file": @NO, @"max_clients": @4,
                 @"allow_write": @YES, @"allow_call": @YES, @"allow_patch": @YES, @"exclude": @[]} mutableCopy];
    // shared defaults next to the dylib (LiveContainer tweak folder), then per-app config
    Dl_info self;
    if (dladdr((const void *)&LCSLoadConfig, &self) && self.dli_fname) {
        NSDictionary *shared = LCSReadJSON([@(self.dli_fname).stringByDeletingLastPathComponent stringByAppendingPathComponent:@"LCStudio.json"]);
        if (shared) [gConfig addEntriesFromDictionary:shared];
    }
    NSString *cp = [gDataDir stringByAppendingPathComponent:@"config.json"];
    NSDictionary *app = LCSReadJSON(cp);
    if (app) [gConfig addEntriesFromDictionary:app];
    if (![gConfig[@"token"] isKindOfClass:NSString.class] || [gConfig[@"token"] length] == 0) {
        gConfig[@"token"] = LCSRandomToken();
    }
    [[NSJSONSerialization dataWithJSONObject:gConfig options:NSJSONWritingPrettyPrinted | NSJSONWritingSortedKeys error:nil] writeToFile:cp atomically:YES];
}

static void LCSSaveConfigKey(NSString *k, id v) {
    @synchronized (gConfig) {
        gConfig[k] = v;
        NSString *cp = [gDataDir stringByAppendingPathComponent:@"config.json"];
        NSMutableDictionary *app = [LCSReadJSON(cp) mutableCopy] ?: [NSMutableDictionary dictionary];
        app[k] = v;
        [[NSJSONSerialization dataWithJSONObject:app options:NSJSONWritingPrettyPrinted | NSJSONWritingSortedKeys error:nil] writeToFile:cp atomically:YES];
    }
}

// ================================================================= events
void LCSBroadcast(NSDictionary *event, BOOL onlyStreaming) {
    NSArray *conns;
    @synchronized (gConns) { conns = [gConns copy]; }
    NSDictionary *msg = @{@"jsonrpc": @"2.0", @"method": @"event", @"params": event};
    for (LCSConn *c in conns) if (c.authed && (!onlyStreaming || c.stream)) [c send:msg];
}

void LCSRecordEvent(NSMutableDictionary *ev) {
    ev[@"seq"] = @(lcs_next_seq());
    if (!ev[@"time"]) ev[@"time"] = @(lcs_now());
    BOOL trace = [ev[@"type"] isEqual:@"trace"];
    os_unfair_lock_lock(&gEventLock);
    [gEvents addObject:ev];
    if (gEvents.count > 20000) [gEvents removeObjectsInRange:NSMakeRange(0, 5000)];
    os_unfair_lock_unlock(&gEventLock);
    if (!trace) LCSAppendLine(@"events.jsonl", ev);
    else if ([LCSConfigValue(@"trace_file") boolValue]) LCSAppendLine(@"trace.jsonl", ev);
    LCSBroadcast(ev, trace);
}

static void LCSDrainCRing(void) {
    static lcs_cevent buf[512];
    size_t n;
    while ((n = lcs_ring_drain(buf, 512)) > 0) {
        for (size_t i = 0; i < n; i++) {
            lcs_cevent *e = &buf[i];
            lcs_cslot *s = lcs_chook_slot(e->slot);
            NSMutableArray *x = [NSMutableArray arrayWithCapacity:8], *dd = [NSMutableArray arrayWithCapacity:4];
            for (int k = 0; k < 8; k++) [x addObject:LCSHex(e->x[k])];
            for (int k = 0; k < 4; k++) [dd addObject:isfinite(e->d[k]) ? @(e->d[k]) : @(0)];
            NSMutableDictionary *ev = [@{@"type": @"trace", @"kind": @"c", @"hook": [NSString stringWithFormat:@"c%d", e->slot],
                                         @"name": s ? @(s->name) : @"?", @"x": x, @"d": dd, @"caller": LCSAddrInfo(e->lr),
                                         @"tid": @(e->tid), @"time": @(e->time)} mutableCopy];
            LCSRecordEvent(ev);
        }
    }
}

// ================================================================= connections
@implementation LCSConn {
    dispatch_queue_t _q;
}
- (instancetype)init { if ((self = [super init])) _q = dispatch_queue_create("lcs.conn", DISPATCH_QUEUE_SERIAL); return self; }
- (void)send:(NSDictionary *)msg {
    NSData *d = [NSJSONSerialization dataWithJSONObject:msg options:0 error:nil];
    if (!d) d = [NSJSONSerialization dataWithJSONObject:@{@"jsonrpc": @"2.0", @"id": msg[@"id"] ?: [NSNull null],
                                                         @"error": @{@"code": @(LCSErrInternal), @"message": @"result not JSON-serializable"}} options:0 error:nil];
    NSMutableData *m = [d mutableCopy];
    [m appendBytes:"\n" length:1];
    int fd = self.fd;
    dispatch_async(_q, ^{
        const uint8_t *p = m.bytes;
        size_t left = m.length;
        while (left) {
            ssize_t w = write(fd, p, left);
            if (w <= 0) { if (errno == EINTR) continue; shutdown(fd, SHUT_RDWR); return; }
            p += w; left -= (size_t)w;
        }
    });
}
@end

static NSDictionary *LCSHello(LCSConn *c) {
    BOOL authReq = [LCSConfigValue(@"auth") boolValue] && !c.authed;
    return @{@"type": @"hello", @"agent": @"LCStudio", @"agent_version": @LCS_AGENT_VERSION, @"pid": @(getpid()),
             @"bundle_id": gIdentity[@"bundle_id"] ?: [NSNull null], @"version": gIdentity[@"version"] ?: [NSNull null],
             @"code_sha256": gIdentity[@"code_sha256"] ?: [NSNull null], @"uuid": gIdentity[@"uuid"] ?: [NSNull null],
             @"auth_required": @(authReq), @"protocol": @"jsonrpc-2.0/ndjson"};
}

static NSDictionary *LCSDispatch(NSDictionary *req, LCSConn *conn) {
    id rid = req[@"id"] ?: [NSNull null];
    NSString *method = req[@"method"];
    NSDictionary *params = [req[@"params"] isKindOfClass:NSDictionary.class] ? req[@"params"] : @{};
    NSDictionary *(^fail)(NSInteger, NSString *) = ^(NSInteger code, NSString *msg) {
        return @{@"jsonrpc": @"2.0", @"id": rid, @"error": @{@"code": @(code), @"message": msg ?: @"error"}};
    };
    if (![method isKindOfClass:NSString.class]) return fail(LCSErrInvalid, @"missing method");
    NSDictionary *entry = gMethods[method];
    if (!entry) return fail(LCSErrNoMethod, [NSString stringWithFormat:@"unknown method %@ (try `help`)", method]);
    if (!conn.authed && ![method isEqualToString:@"auth"] && ![method isEqualToString:@"ping"] && ![method isEqualToString:@"help"])
        return fail(LCSErrAuth, @"auth required: call auth {token} first (token is in Documents/LCStudio/config.json)");
    LCSHandler h = entry[@"handler"];
    NSString *thread = params[@"thread"] ?: ([entry[@"main"] boolValue] ? @"main" : @"any");
    __block id result = nil;
    __block NSError *err = nil;
    __block NSString *exc = nil;
    void (^run)(void) = ^{
        @autoreleasepool {
            @try { NSError *e = nil; result = h(params, conn, &e); err = e; }
            @catch (NSException *x) { exc = [NSString stringWithFormat:@"%@: %@", x.name, x.reason]; }
        }
    };
    if ([thread isEqualToString:@"main"] && !NSThread.isMainThread) {
        dispatch_semaphore_t sem = dispatch_semaphore_create(0);
        dispatch_async(dispatch_get_main_queue(), ^{ run(); dispatch_semaphore_signal(sem); });
        double timeout = [params[@"timeout"] doubleValue] ?: 10;
        if (dispatch_semaphore_wait(sem, dispatch_time(DISPATCH_TIME_NOW, (int64_t)(timeout * NSEC_PER_SEC))) != 0)
            return fail(LCSErrTimeout, @"main thread did not run the call in time (app busy, suspended or in background); it may still run later");
    } else {
        run();
    }
    if (exc) return fail(LCSErrException, exc);
    if (err) return @{@"jsonrpc": @"2.0", @"id": rid, @"error": @{@"code": @(err.code), @"message": err.localizedDescription ?: @"error"}};
    return @{@"jsonrpc": @"2.0", @"id": rid, @"result": result ?: [NSNull null]};
}

id LCSCallJSON(NSString *method, NSDictionary *params, NSError **err) {
    LCSConn *c = [LCSConn new];
    c.fd = -1;
    c.authed = YES;
    NSDictionary *resp = LCSDispatch(@{@"jsonrpc": @"2.0", @"id": @0, @"method": method ?: @"", @"params": params ?: @{}}, c);
    NSDictionary *e = resp[@"error"];
    if (e) {
        if (err) *err = LCSError([e[@"code"] integerValue], @"%@", e[@"message"] ?: @"error");
        return nil;
    }
    id r = resp[@"result"];
    return r == [NSNull null] ? nil : r;
}

static void LCSServeConn(LCSConn *c) {
    @autoreleasepool { [c send:@{@"jsonrpc": @"2.0", @"method": @"event", @"params": LCSHello(c)}]; }
    FILE *f = fdopen(c.fd, "r");
    if (!f) { close(c.fd); return; }
    char *line = NULL;
    size_t cap = 0;
    ssize_t n;
    while ((n = getline(&line, &cap, f)) > 0) {
        @autoreleasepool {
            if (n > 64 * 1024 * 1024) break;
            NSData *d = [NSData dataWithBytesNoCopy:line length:(NSUInteger)n freeWhenDone:NO];
            id req = [NSJSONSerialization JSONObjectWithData:d options:0 error:nil];
            NSDictionary *resp;
            if (![req isKindOfClass:NSDictionary.class]) {
                NSString *s = [[[NSString alloc] initWithData:d encoding:NSUTF8StringEncoding] stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceAndNewlineCharacterSet];
                if (!s.length) continue;
                resp = @{@"jsonrpc": @"2.0", @"id": [NSNull null], @"error": @{@"code": @(LCSErrParse), @"message": @"invalid JSON"}};
            } else {
                resp = LCSDispatch(req, c);
            }
            if (req && [req isKindOfClass:NSDictionary.class] && !req[@"id"]) continue;   // notification
            [c send:resp];
        }
    }
    free(line);
    fclose(f);
    @synchronized (gConns) { [gConns removeObject:c]; }
}

static BOOL LCSIsLoopback(const struct sockaddr_storage *ss) {
    if (ss->ss_family == AF_INET) return ((const struct sockaddr_in *)ss)->sin_addr.s_addr == htonl(INADDR_LOOPBACK);
    if (ss->ss_family == AF_INET6) {
        const struct in6_addr *a = &((const struct sockaddr_in6 *)ss)->sin6_addr;
        if (IN6_IS_ADDR_LOOPBACK(a)) return YES;
        if (IN6_IS_ADDR_V4MAPPED(a)) return a->s6_addr[12] == 127;
    }
    return NO;
}

static NSString *LCSPeer(const struct sockaddr_storage *ss) {
    char b[INET6_ADDRSTRLEN] = "?";
    if (ss->ss_family == AF_INET) inet_ntop(AF_INET, &((const struct sockaddr_in *)ss)->sin_addr, b, sizeof b);
    else if (ss->ss_family == AF_INET6) inet_ntop(AF_INET6, &((const struct sockaddr_in6 *)ss)->sin6_addr, b, sizeof b);
    return @(b);
}

static int LCSListen(void) {
    int base = [LCSConfigValue(@"port") intValue] ?: 7420;
    BOOL loopbackOnly = [LCSConfigValue(@"bind") isEqual:@"127.0.0.1"];
    for (int port = base; port < base + 10; port++) {
        int fd = socket(AF_INET6, SOCK_STREAM, 0);
        if (fd < 0) return -1;
        int one = 1, zero = 0;
        setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
        setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &zero, sizeof zero);
        struct sockaddr_in6 a = {0};
        a.sin6_len = sizeof a;
        a.sin6_family = AF_INET6;
        a.sin6_port = htons((uint16_t)port);
        if (loopbackOnly) { inet_pton(AF_INET6, "::ffff:127.0.0.1", &a.sin6_addr); }
        else a.sin6_addr = in6addr_any;
        if (bind(fd, (struct sockaddr *)&a, sizeof a) == 0 && listen(fd, 8) == 0) { gPort = port; return fd; }
        close(fd);
    }
    return -1;
}

static void LCSAcceptLoop(int lfd) {
    for (;;) {
        struct sockaddr_storage ss;
        socklen_t sl = sizeof ss;
        int fd = accept(lfd, (struct sockaddr *)&ss, &sl);
        if (fd < 0) { if (errno == EINTR || errno == ECONNABORTED) continue; usleep(200000); continue; }
        int one = 1;
        setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof one);
        setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof one);
        struct timeval tv = {10, 0};
        setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof tv);
        LCSConn *c = [LCSConn new];
        c.fd = fd;
        c.peer = LCSPeer(&ss);
        c.authed = ![LCSConfigValue(@"auth") boolValue] || ([LCSConfigValue(@"trust_loopback") boolValue] && LCSIsLoopback(&ss));
        @synchronized (gConns) {
            if ((NSInteger)gConns.count >= [LCSConfigValue(@"max_clients") integerValue]) {
                const char *busy = "{\"jsonrpc\":\"2.0\",\"method\":\"event\",\"params\":{\"type\":\"busy\",\"message\":\"too many clients\"}}\n";
                write(fd, busy, strlen(busy));
                close(fd);
                continue;
            }
            [gConns addObject:c];
        }
        LCSLog(@"client %@ connected (authed=%d)", c.peer, c.authed);
        [NSThread detachNewThreadWithBlock:^{ LCSServeConn(c); }];
    }
}

static NSArray<NSString *> *LCSLocalIPs(void) {
    NSMutableArray *out = [NSMutableArray array];
    struct ifaddrs *ifa = NULL;
    if (getifaddrs(&ifa) != 0) return out;
    for (struct ifaddrs *i = ifa; i; i = i->ifa_next) {
        if (!i->ifa_addr || i->ifa_addr->sa_family != AF_INET || !(i->ifa_flags & IFF_UP) || (i->ifa_flags & IFF_LOOPBACK)) continue;
        char b[INET_ADDRSTRLEN];
        inet_ntop(AF_INET, &((struct sockaddr_in *)i->ifa_addr)->sin_addr, b, sizeof b);
        [out addObject:[NSString stringWithFormat:@"%s (%s)", b, i->ifa_name]];
    }
    freeifaddrs(ifa);
    return out;
}

// ================================================================= mailbox (file transport)
static void LCSMailboxTick(void) {
    NSString *inbox = [gDataDir stringByAppendingPathComponent:@"mailbox/inbox"];
    NSString *outbox = [gDataDir stringByAppendingPathComponent:@"mailbox/outbox"];
    NSArray *files = [[NSFileManager.defaultManager contentsOfDirectoryAtPath:inbox error:nil] sortedArrayUsingSelector:@selector(compare:)];
    for (NSString *f in files) {
        if (![f hasSuffix:@".json"] || [f hasPrefix:@"."]) continue;
        @autoreleasepool {
            NSString *p = [inbox stringByAppendingPathComponent:f];
            NSDictionary *req = LCSReadJSON(p);
            [NSFileManager.defaultManager removeItemAtPath:p error:nil];
            if (!req) continue;
            LCSConn *c = [LCSConn new];
            c.fd = -1;
            c.authed = ![LCSConfigValue(@"auth") boolValue] || [req[@"token"] isEqual:LCSConfigValue(@"token")];
            NSDictionary *resp = LCSDispatch(req, c);
            NSData *d = [NSJSONSerialization dataWithJSONObject:resp options:0 error:nil];
            NSString *name = [req[@"id"] description] ?: f.stringByDeletingPathExtension;
            [d writeToFile:[outbox stringByAppendingPathComponent:[name stringByAppendingPathExtension:@"json"]] atomically:YES];
        }
    }
}

// ================================================================= reports / UI
static NSDictionary *LCSReport(void) {
    return @{@"agent_version": @LCS_AGENT_VERSION, @"identity": gIdentity ?: @{},
             @"host": NSClassFromString(@"LCSharedUtils") || ![gMainPath isEqual:@(_dyld_get_image_name(0))] ? @"LiveContainer" : @"standalone",
             @"jit": @(lcs_has_jit()), @"cs_flags": LCSHex(lcs_cs_flags()), @"pid": @(getpid()),
             @"endpoint": @{@"port": @(gPort), @"addresses": LCSLocalIPs(), @"auth": LCSConfigValue(@"auth") ?: @YES},
             @"images": @(_dyld_image_count()), @"substrate": @(dlsym(RTLD_DEFAULT, "MSHookFunction") != NULL),
             @"time": @([NSDate date].timeIntervalSince1970)};
}

static UIViewController *LCSTopVC(void) {
    UIWindow *win = nil;
    if (@available(iOS 13.0, *)) {
        for (UIScene *s in UIApplication.sharedApplication.connectedScenes) {
            if (![s isKindOfClass:UIWindowScene.class] || s.activationState != UISceneActivationStateForegroundActive) continue;
            for (UIWindow *w in ((UIWindowScene *)s).windows) if (w.isKeyWindow) { win = w; break; }
            if (!win) win = ((UIWindowScene *)s).windows.firstObject;
        }
    }
    UIViewController *vc = win.rootViewController;
    while (vc.presentedViewController) vc = vc.presentedViewController;
    return vc;
}

static void LCSShowPairing(int attempt) {
    if (![LCSConfigValue(@"auth") boolValue] || ![LCSConfigValue(@"pairing_alert") boolValue] || [LCSConfigValue(@"paired") boolValue]) return;
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, 3 * NSEC_PER_SEC), dispatch_get_main_queue(), ^{
        UIViewController *vc = LCSTopVC();
        if (!vc || vc.isBeingPresented) { if (attempt < 10) LCSShowPairing(attempt + 1); return; }
        NSArray *ips = LCSLocalIPs();
        NSString *ip = ips.count ? [ips.firstObject componentsSeparatedByString:@" "].firstObject : @"<device-ip>";
        NSString *token = LCSConfigValue(@"token");
        NSString *msg = [NSString stringWithFormat:@"Agent listening on %@:%d\nToken: %@\n\nlcstudio connect %@:%d --token %@",
                         ip, gPort, token, ip, gPort, token];
        UIAlertController *a = [UIAlertController alertControllerWithTitle:@"LCStudio" message:msg preferredStyle:UIAlertControllerStyleAlert];
        [a addAction:[UIAlertAction actionWithTitle:@"Copy command" style:UIAlertActionStyleDefault handler:^(UIAlertAction *x) {
            UIPasteboard.generalPasteboard.string = [NSString stringWithFormat:@"lcstudio connect %@:%d --token %@", ip, gPort, token];
        }]];
        [a addAction:[UIAlertAction actionWithTitle:@"Don't show again" style:UIAlertActionStyleDestructive handler:^(UIAlertAction *x) {
            LCSSaveConfigKey(@"pairing_alert", @NO);
        }]];
        [a addAction:[UIAlertAction actionWithTitle:@"OK" style:UIAlertActionStyleCancel handler:nil]];
        @try { [vc presentViewController:a animated:YES completion:nil]; } @catch (NSException *e) {}
    });
}

// ================================================================= RPC: core methods
void LCSRegister(NSString *name, NSString *usage, BOOL mainThreadDefault, LCSHandler h) {
    gMethods[name] = @{@"handler": [h copy], @"usage": usage, @"main": @(mainThreadDefault)};
}

static NSData *LCSHexToData(NSString *s, NSError **err) {
    NSString *c = [[s stringByReplacingOccurrencesOfString:@" " withString:@""] stringByReplacingOccurrencesOfString:@"0x" withString:@""];
    if (c.length % 2) { if (err) *err = LCSError(LCSErrParams, @"odd number of hex digits"); return nil; }
    NSMutableData *d = [NSMutableData dataWithLength:c.length / 2];
    uint8_t *p = d.mutableBytes;
    for (NSUInteger i = 0; i < c.length / 2; i++) {
        unsigned v;
        if (sscanf([c substringWithRange:NSMakeRange(i * 2, 2)].UTF8String, "%2x", &v) != 1) { if (err) *err = LCSError(LCSErrParams, @"bad hex"); return nil; }
        p[i] = (uint8_t)v;
    }
    return d;
}

static NSString *LCSDataToHex(const void *b, size_t n) {
    char *h = malloc(n * 2 + 1);
    lcs_hex(b, n, h);
    NSString *s = @(h);
    free(h);
    return s;
}

static NSDictionary *LCSSegmentsJSON(const lcs_image_info *im) {
    NSMutableArray *segs = [NSMutableArray array], *sects = [NSMutableArray array];
    for (int i = 0; i < im->nsegs; i++) {
        const lcs_segment *s = &im->segs[i];
        [segs addObject:@{@"name": @(s->name), @"addr": LCSHex(s->addr), @"vmaddr": LCSHex(s->vmaddr), @"size": @(s->vmsize),
                          @"initprot": @(s->initprot), @"maxprot": @(s->maxprot)}];
    }
    for (int i = 0; i < im->nsects; i++) {
        const lcs_section *s = &im->sects[i];
        [sects addObject:@{@"name": [NSString stringWithFormat:@"%s,%s", s->segname, s->sectname], @"addr": LCSHex(s->addr), @"size": @(s->size)}];
    }
    return @{@"base": LCSHex((uint64_t)(uintptr_t)im->header), @"slide": LCSHex((uint64_t)im->slide), @"segments": segs, @"sections": sects};
}

typedef struct { void *out, *seen, *filter; NSUInteger limit; uint64_t base; } LCSSymCtx;
static int LCSSymCB(void *ctx, const char *name, uint64_t addr, int k) {
    LCSSymCtx *x = ctx;
    NSMutableArray *out = (__bridge NSMutableArray *)x->out;
    NSMutableSet *seen = (__bridge NSMutableSet *)x->seen;
    NSString *filter = (__bridge NSString *)x->filter;
    if (out.count >= x->limit) return 1;
    NSString *n = @(name);
    if (!n || [seen containsObject:n]) return 0;
    if (filter && [n rangeOfString:filter options:NSCaseInsensitiveSearch].location == NSNotFound) return 0;
    [seen addObject:n];
    [out addObject:@{@"name": n, @"addr": LCSHex(addr), @"rva": LCSHex(addr - x->base),
                     @"kind": k == LCS_SYM_EXPORT ? @"export" : k == LCS_SYM_EXTERNAL ? @"external" : @"local"}];
    return 0;
}

static void LCSRegisterCoreMethods(void) {
    LCSRegister(@"ping", @"-> {pong, time}", NO, ^id(NSDictionary *p, LCSConn *c, NSError **err) {
        return @{@"pong": @YES, @"time": @(lcs_now())};
    });
    LCSRegister(@"help", @"-> {method: usage}", NO, ^id(NSDictionary *p, LCSConn *c, NSError **err) {
        NSMutableDictionary *d = [NSMutableDictionary dictionary];
        for (NSString *k in gMethods) d[k] = gMethods[k][@"usage"];
        return d;
    });
    LCSRegister(@"auth", @"{token} -> {ok}", NO, ^id(NSDictionary *p, LCSConn *c, NSError **err) {
        if (![p[@"token"] isKindOfClass:NSString.class] || ![p[@"token"] isEqualToString:LCSConfigValue(@"token")]) {
            usleep(300000);   // slow down guessing
            LCSFail(LCSErrAuth, @"bad token");
        }
        c.authed = YES;
        if (![LCSConfigValue(@"paired") boolValue]) LCSSaveConfigKey(@"paired", @YES);
        return @{@"ok": @YES};
    });
    LCSRegister(@"info", @"-> identity, arch, sha256/code_sha256, jit, images", NO, ^id(NSDictionary *p, LCSConn *c, NSError **err) {
        NSMutableDictionary *d = [LCSReport() mutableCopy];
        if ([p[@"images"] boolValue]) d[@"image_list"] = LCSImages();
        lcs_image_info im;
        if (LCSImageNamed(@"main", &im)) d[@"main_segments"] = LCSSegmentsJSON(&im)[@"segments"];
        return d;
    });
    LCSRegister(@"images", @"{filter?} -> [{index,name,path,base,slide,main}]", NO, ^id(NSDictionary *p, LCSConn *c, NSError **err) {
        NSArray *all = LCSImages();
        NSString *f = p[@"filter"];
        if (![f isKindOfClass:NSString.class] || !f.length) return all;
        return [all filteredArrayUsingPredicate:[NSPredicate predicateWithFormat:@"path CONTAINS[c] %@", f]];
    });
    LCSRegister(@"image_segments", @"{image='main'} -> segments + sections with live addresses", NO, ^id(NSDictionary *p, LCSConn *c, NSError **err) {
        lcs_image_info im;
        if (!LCSImageNamed(p[@"image"], &im)) LCSFail(LCSErrNotFound, @"image %@ not loaded", p[@"image"]);
        return LCSSegmentsJSON(&im);
    });
    LCSRegister(@"fingerprint", @"-> {uuid, code_sha256 (live), sha256 (disk), changed_this_launch, patched}", NO, ^id(NSDictionary *p, LCSConn *c, NSError **err) {
        lcs_image_info im;
        LCSImageNamed(@"main", &im);
        char sha[65];
        lcs_image_code_sha256(&im, sha);
        NSDictionary *fp = LCSReadJSON([gDataDir stringByAppendingPathComponent:@"fingerprint.json"]) ?: @{};
        return @{@"identity": gIdentity ?: @{}, @"live_code_sha256": @(sha),
                 @"patched_in_memory": @(![@(sha) isEqualToString:gIdentity[@"code_sha256"] ?: @""]),
                 @"changed_this_launch": fp[@"changed_this_launch"] ?: @NO, @"history": fp[@"history"] ?: @[]};
    });
    LCSRegister(@"symbols", @"{image='main', filter?, kind=all|exports|symtab, limit=5000} -> [{name, addr, rva}]", NO, ^id(NSDictionary *p, LCSConn *c, NSError **err) {
        lcs_image_info im;
        if (!LCSImageNamed(p[@"image"], &im)) LCSFail(LCSErrNotFound, @"image %@ not loaded", p[@"image"]);
        NSString *filter = [p[@"filter"] isKindOfClass:NSString.class] ? p[@"filter"] : nil;
        NSString *kind = p[@"kind"] ?: @"all";
        NSUInteger limit = [p[@"limit"] unsignedIntegerValue] ?: 5000;
        NSMutableArray *out = [NSMutableArray array];
        LCSSymCtx cx = {(__bridge void *)out, (__bridge void *)[NSMutableSet set], (__bridge void *)filter, limit, (uint64_t)(uintptr_t)im.header};
        if (![kind isEqual:@"symtab"]) lcs_image_exports(&im, LCSSymCB, &cx);
        if (![kind isEqual:@"exports"]) lcs_image_symbols(&im, LCSSymCB, &cx);
        return @{@"image": p[@"image"] ?: @"main", @"count": @(out.count), @"truncated": @(out.count >= limit), @"symbols": out};
    });
    LCSRegister(@"scan", @"{pattern, mask?, image='main', section='__TEXT,__text', align=4, limit=100} -> {hits:[{addr,rva}]}", NO, ^id(NSDictionary *p, LCSConn *c, NSError **err) {
        NSString *pat = p[@"pattern"];
        if (![pat isKindOfClass:NSString.class]) LCSFail(LCSErrParams, @"pattern required");
        lcs_pattern lp;
        char e[160];
        NSString *mask = [p[@"mask"] isKindOfClass:NSString.class] ? p[@"mask"] : nil;
        if (lcs_pattern_parse(&lp, pat.UTF8String, mask.UTF8String, e, sizeof e) != 0) LCSFail(LCSErrParams, @"pattern: %s", e);
        NSString *section = p[@"section"] ?: @"__TEXT,__text";
        NSArray *sp = [section componentsSeparatedByString:@","];
        NSMutableArray *imgs = [NSMutableArray array];
        if ([p[@"image"] isEqual:@"*"]) { for (NSDictionary *i in LCSImages()) if (![i[@"path"] hasPrefix:@"/System/"] && ![i[@"path"] hasPrefix:@"/usr/"]) [imgs addObject:i[@"path"]]; }
        else [imgs addObject:p[@"image"] ?: @"main"];
        size_t align = [p[@"align"] unsignedIntegerValue] ?: 4;
        size_t limit = [p[@"limit"] unsignedIntegerValue] ?: 100;
        NSMutableArray *hits = [NSMutableArray array];
        size_t total = 0;
        size_t *buf = calloc(limit, sizeof(size_t));
        for (NSString *img in imgs) {
            lcs_image_info im;
            if (!LCSImageNamed(img, &im)) continue;
            const lcs_section *s = lcs_image_section(&im, sp.count > 1 ? [sp[0] UTF8String] : NULL, [sp.lastObject UTF8String]);
            if (!s) continue;
            size_t n = lcs_scan((const uint8_t *)(uintptr_t)s->addr, (size_t)s->size, &lp, align, buf, limit);
            total += n;
            for (size_t i = 0; i < n && i < limit && hits.count < limit; i++) {
                uint64_t a = s->addr + buf[i];
                [hits addObject:@{@"addr": LCSHex(a), @"rva": LCSHex(a - (uint64_t)(uintptr_t)im.header), @"image": img.lastPathComponent}];
            }
        }
        free(buf);
        lcs_pattern_free(&lp);
        return @{@"count": @(total), @"truncated": @(total > hits.count), @"hits": hits};
    });
    LCSRegister(@"read", @"{addr, len<=16MB, encoding=hex|base64} -> {addr, data}", NO, ^id(NSDictionary *p, LCSConn *c, NSError **err) {
        uint64_t a;
        if (!LCSParseAddr(p[@"addr"], &a, err)) return nil;
        NSUInteger len = [p[@"len"] unsignedIntegerValue] ?: 64;
        if (len > 16 * 1024 * 1024) LCSFail(LCSErrParams, @"len too large (max 16MB per call)");
        NSMutableData *d = [NSMutableData dataWithLength:len];
        if (!lcs_mem_read(a, d.mutableBytes, len)) {
            // partial read up to the first unmapped page
            NSUInteger ok = 0;
            while (ok < len) {
                NSUInteger chunk = MIN(len - ok, 4096 - ((a + ok) & 4095));
                if (!lcs_mem_read(a + ok, (uint8_t *)d.mutableBytes + ok, chunk)) break;
                ok += chunk;
            }
            if (!ok) LCSFail(LCSErrMemory, @"0x%llx is not readable", (unsigned long long)a);
            d.length = ok;
        }
        BOOL b64 = [p[@"encoding"] isEqual:@"base64"];
        return @{@"addr": LCSHex(a), @"len": @(d.length), @"data": b64 ? [d base64EncodedStringWithOptions:0] : LCSDataToHex(d.bytes, d.length),
                 @"encoding": b64 ? @"base64" : @"hex", @"where": LCSAddrInfo(a)};
    });
    LCSRegister(@"readstr", @"{addr, max=4096} -> {string}", NO, ^id(NSDictionary *p, LCSConn *c, NSError **err) {
        uint64_t a;
        if (!LCSParseAddr(p[@"addr"], &a, err)) return nil;
        NSUInteger max = [p[@"max"] unsignedIntegerValue] ?: 4096;
        NSMutableData *d = [NSMutableData data];
        uint8_t chunk[256];
        while (d.length < max) {
            size_t n = MIN(sizeof chunk, 4096 - ((a + d.length) & 4095));
            if (!lcs_mem_read(a + d.length, chunk, n)) break;
            void *z = memchr(chunk, 0, n);
            if (z) { [d appendBytes:chunk length:(size_t)((uint8_t *)z - chunk)]; break; }
            [d appendBytes:chunk length:n];
        }
        if (!d.length && !lcs_mem_read(a, chunk, 1)) LCSFail(LCSErrMemory, @"not readable");
        NSString *s = [[NSString alloc] initWithData:d encoding:NSUTF8StringEncoding] ?: [[NSString alloc] initWithData:d encoding:NSISOLatin1StringEncoding];
        return @{@"addr": LCSHex(a), @"string": s ?: @"", @"len": @(d.length)};
    });
    LCSRegister(@"write", @"{addr, bytes(hex)} -> data pages only (use patch for code)", NO, ^id(NSDictionary *p, LCSConn *c, NSError **err) {
        if (![LCSConfigValue(@"allow_write") boolValue]) LCSFail(LCSErrDenied, @"write disabled in config");
        uint64_t a;
        if (!LCSParseAddr(p[@"addr"], &a, err)) return nil;
        NSData *d = LCSHexToData(p[@"bytes"] ?: @"", err);
        if (!d) return nil;
        if (!d.length) LCSFail(LCSErrParams, @"bytes required");
        NSMutableData *old = [NSMutableData dataWithLength:d.length];
        lcs_mem_read(a, old.mutableBytes, d.length);
        char e[200];
        if (lcs_mem_write(a, d.bytes, d.length, e, sizeof e) != 0) LCSFail(LCSErrMemory, @"%s", e);
        return @{@"addr": LCSHex(a), @"written": @(d.length), @"previous": LCSDataToHex(old.bytes, old.length)};
    });
    LCSRegister(@"patch", @"{addr, bytes, expect?(hex), id?} -> in-memory code patch (JIT), reversible with unpatch", NO, ^id(NSDictionary *p, LCSConn *c, NSError **err) {
        if (![LCSConfigValue(@"allow_patch") boolValue]) LCSFail(LCSErrDenied, @"patch disabled in config");
        uint64_t a;
        if (!LCSParseAddr(p[@"addr"], &a, err)) return nil;
        NSData *d = LCSHexToData(p[@"bytes"] ?: @"", err);
        if (!d || !d.length) LCSFail(LCSErrParams, @"bytes required");
        NSMutableData *old = [NSMutableData dataWithLength:d.length];
        if (!lcs_mem_read(a, old.mutableBytes, d.length)) LCSFail(LCSErrMemory, @"not readable");
        if (p[@"expect"]) {
            NSData *ex = LCSHexToData(p[@"expect"], err);
            if (!ex) return nil;
            if (![old isEqualToData:ex]) LCSFail(LCSErrParams, @"expected %@ but found %@ — the code changed; re-resolve the hook", p[@"expect"], LCSDataToHex(old.bytes, old.length));
        }
        char e[240];
        if (lcs_mem_patch(a, d.bytes, d.length, e, sizeof e) != 0) LCSFail(strncmp(e, "needs_jit", 9) == 0 ? LCSErrNeedsJIT : LCSErrMemory, @"%s", e);
        NSString *pid = p[@"id"] ?: [NSString stringWithFormat:@"p%lu", (unsigned long)gPatches.count + 1];
        @synchronized (gPatches) { gPatches[pid] = @{@"addr": LCSHex(a), @"original": LCSDataToHex(old.bytes, old.length), @"bytes": LCSDataToHex(d.bytes, d.length)}; }
        return @{@"id": pid, @"addr": LCSHex(a), @"original": LCSDataToHex(old.bytes, old.length), @"where": LCSAddrInfo(a)};
    });
    LCSRegister(@"unpatch", @"{id} -> restore original bytes", NO, ^id(NSDictionary *p, LCSConn *c, NSError **err) {
        NSDictionary *pt;
        @synchronized (gPatches) { pt = gPatches[p[@"id"] ?: @""]; }
        if (!pt) LCSFail(LCSErrNotFound, @"no patch %@", p[@"id"]);
        uint64_t a;
        LCSParseAddr(pt[@"addr"], &a, NULL);
        NSData *orig = LCSHexToData(pt[@"original"], err);
        char e[200];
        if (lcs_mem_patch(a, orig.bytes, orig.length, e, sizeof e) != 0) LCSFail(LCSErrMemory, @"%s", e);
        @synchronized (gPatches) { [gPatches removeObjectForKey:p[@"id"]]; }
        return @{@"ok": @YES};
    });
    LCSRegister(@"disasm", @"{addr, len=64} -> raw bytes + basic arm64 decode (full disasm on the laptop)", NO, ^id(NSDictionary *p, LCSConn *c, NSError **err) {
        uint64_t a;
        if (!LCSParseAddr(p[@"addr"], &a, err)) return nil;
        a &= ~3ULL;
        NSUInteger len = MIN([p[@"len"] unsignedIntegerValue] ?: 64, (NSUInteger)65536) & ~3UL;
        if (!len) len = 4;
        NSMutableData *d = [NSMutableData dataWithLength:len];
        if (!lcs_mem_read(a, d.mutableBytes, len)) LCSFail(LCSErrMemory, @"0x%llx not readable", (unsigned long long)a);
        size_t n = len / 4;
        lcs_insn *ins = calloc(n, sizeof *ins);
        lcs_analyze(d.bytes, n, a, ins);
        NSMutableArray *out = [NSMutableArray arrayWithCapacity:n];
        for (size_t i = 0; i < n; i++) {
            char t[160];
            lcs_insn_text(&ins[i], t, sizeof t);
            NSMutableDictionary *x = [@{@"addr": LCSHex(ins[i].addr), @"word": [NSString stringWithFormat:@"%08x", ins[i].word],
                                        @"kind": @(lcs_ikind_name(ins[i].kind)), @"text": @(t), @"size": @4} mutableCopy];
            if (ins[i].has_target) {
                x[@"target"] = LCSHex(ins[i].target);
                if (ins[i].kind == LCS_I_BL || ins[i].kind == LCS_I_B) { NSDictionary *w = LCSAddrInfo(ins[i].target); if (w[@"symbol"]) x[@"target_symbol"] = w[@"symbol"]; }
            }
            [out addObject:x];
        }
        free(ins);
        return @{@"addr": LCSHex(a), @"bytes": LCSDataToHex(d.bytes, d.length), @"insns": out, @"where": LCSAddrInfo(a)};
    });
    LCSRegister(@"memory_regions", @"{limit=4000, filter?} -> [{start,end,prot,maxprot,tag,image?}]", NO, ^id(NSDictionary *p, LCSConn *c, NSError **err) {
        size_t limit = [p[@"limit"] unsignedIntegerValue] ?: 4000;
        lcs_region *r = calloc(limit, sizeof *r);
        size_t n = lcs_mem_regions(r, limit);
        NSMutableArray *out = [NSMutableArray arrayWithCapacity:n];
        for (size_t i = 0; i < n; i++) {
            char prot[4] = {(r[i].prot & 1) ? 'r' : '-', (r[i].prot & 2) ? 'w' : '-', (r[i].prot & 4) ? 'x' : '-', 0};
            NSMutableDictionary *x = [@{@"start": LCSHex(r[i].start), @"end": LCSHex(r[i].end), @"size": @(r[i].end - r[i].start),
                                        @"prot": @(prot), @"maxprot": @(r[i].maxprot), @"tag": @(r[i].tag)} mutableCopy];
            Dl_info di;
            if (dladdr((const void *)(uintptr_t)r[i].start, &di) && di.dli_fname && (uint64_t)(uintptr_t)di.dli_fbase <= r[i].start)
                x[@"image"] = @(di.dli_fname).lastPathComponent;
            if ([p[@"filter"] length] && ![[x description] localizedCaseInsensitiveContainsString:p[@"filter"]]) continue;
            [out addObject:x];
        }
        free(r);
        return @{@"count": @(out.count), @"regions": out};
    });
    LCSRegister(@"hook", @"{target: addr|sym:_name|'-[C s]', action=trace|return|block, value?, float?, mode=auto|inline|rebind, stream?} -> {id}", NO,
                ^id(NSDictionary *p, LCSConn *c, NSError **err) {
        NSString *t = p[@"target"];
        if ([t isKindOfClass:NSString.class] && ([t hasPrefix:@"-["] || [t hasPrefix:@"+["])) {
            NSMutableDictionary *q = [p mutableCopy];
            q[@"method"] = t;
            return ((LCSHandler)gMethods[@"objc_hook"][@"handler"])(q, c, err);
        }
        uint64_t a;
        if (!LCSParseAddr(t, &a, err)) return nil;
        NSString *act = p[@"action"] ?: @"trace";
        lcs_action action = [act isEqual:@"return"] ? LCS_ACT_RETURN : [act isEqual:@"block"] ? LCS_ACT_BLOCK : LCS_ACT_TRACE;
        int mode = [p[@"mode"] isEqual:@"inline"] ? LCS_MODE_INLINE : [p[@"mode"] isEqual:@"rebind"] ? LCS_MODE_REBIND : 0;
        uint64_t val = 0;
        BOOL isFloat = [p[@"float"] boolValue];
        if (p[@"value"]) {
            if (isFloat) { double dv = [p[@"value"] doubleValue]; memcpy(&val, &dv, 8); }
            else if (!LCSParseAddr(p[@"value"], &val, err)) return nil;
        }
        NSDictionary *w = LCSAddrInfo(a);
        NSString *name = p[@"name"] ?: (w[@"symbol"] ? [NSString stringWithFormat:@"%@", w[@"symbol"]] : [NSString stringWithFormat:@"%@+%@", w[@"image"], w[@"rva"]]);
        char e[240];
        int slot = lcs_chook_install(a, name.UTF8String, mode, action, val, isFloat, e, sizeof e);
        if (slot < 0) LCSFail(strncmp(e, "needs_jit", 9) == 0 || strstr(e, "enable JIT") ? LCSErrNeedsJIT : LCSErrInternal, @"%s", e);
        if ([p[@"stream"] boolValue] || action == LCS_ACT_TRACE) c.stream = c.stream || [p[@"stream"] boolValue];
        lcs_cslot *s = lcs_chook_slot(slot);
        return @{@"id": [NSString stringWithFormat:@"c%d", slot], @"name": name, @"mode": s->mode == LCS_MODE_INLINE ? @"inline" : @"rebind",
                 @"rebound_pointers": @(s->rebound_slots), @"where": w,
                 @"note": s->mode == LCS_MODE_REBIND ? @"rebind mode only sees calls made through import tables (other images calling this function)" : @"inline"};
    });
    LCSRegister(@"trace", @"{target: '-[C s]' | addr | sym:_x, class?: 'C' (all methods), stream=true} -> {ids}", NO, ^id(NSDictionary *p, LCSConn *c, NSError **err) {
        NSMutableDictionary *q = [p mutableCopy];
        q[@"action"] = @"trace";
        if (!p[@"stream"]) q[@"stream"] = @YES;
        c.stream = c.stream || [q[@"stream"] boolValue];
        if (p[@"class"]) return ((LCSHandler)gMethods[@"objc_trace_class"][@"handler"])(q, c, err);
        return ((LCSHandler)gMethods[@"hook"][@"handler"])(q, c, err);
    });
    LCSRegister(@"unhook", @"{id} -> remove a hook (c* = C, o* = ObjC)", NO, ^id(NSDictionary *p, LCSConn *c, NSError **err) {
        NSString *hid = p[@"id"];
        if (![hid isKindOfClass:NSString.class]) LCSFail(LCSErrParams, @"id required");
        if ([hid hasPrefix:@"c"]) {
            char e[160];
            if (lcs_chook_remove([hid substringFromIndex:1].intValue, e, sizeof e) != 0) LCSFail(LCSErrNotFound, @"%s", e);
            return @{@"ok": @YES};
        }
        if (!LCSObjCUnhook(hid, err)) return nil;
        return @{@"ok": @YES};
    });
    gMethods[@"untrace"] = gMethods[@"unhook"];
    LCSRegister(@"hooks", @"-> active hooks with call counts", NO, ^id(NSDictionary *p, LCSConn *c, NSError **err) {
        NSMutableArray *out = [NSMutableArray array];
        for (int i = 0; i < LCS_NSLOTS; i++) {
            lcs_cslot *s = lcs_chook_slot(i);
            if (!s->used) continue;
            [out addObject:@{@"id": [NSString stringWithFormat:@"c%d", i], @"kind": @"c", @"name": @(s->name), @"target": LCSHex(s->target),
                             @"mode": s->mode == LCS_MODE_INLINE ? @"inline" : @"rebind", @"calls": @(s->calls), @"dropped": @(s->dropped),
                             @"action": @[@"trace", @"return", @"block", @"detached"][s->action]}];
        }
        [out addObjectsFromArray:LCSObjCHookList()];
        NSMutableArray *patches = [NSMutableArray array];
        @synchronized (gPatches) { for (NSString *k in gPatches) [patches addObject:[@{@"id": k} mutableCopy]]; }
        return @{@"hooks": out, @"patches": patches};
    });
    LCSRegister(@"trace_read", @"{since=0, limit=500, hook?, type?} -> {events, last_seq}", NO, ^id(NSDictionary *p, LCSConn *c, NSError **err) {
        LCSDrainCRing();
        uint64_t since = [p[@"since"] unsignedLongLongValue];
        NSUInteger limit = [p[@"limit"] unsignedIntegerValue] ?: 500;
        NSString *hook = p[@"hook"], *type = p[@"type"];
        NSMutableArray *out = [NSMutableArray array];
        uint64_t last = since;
        os_unfair_lock_lock(&gEventLock);
        for (NSDictionary *e in gEvents) {
            uint64_t s = [e[@"seq"] unsignedLongLongValue];
            if (s <= since) continue;
            if (hook && ![e[@"hook"] isEqual:hook]) continue;
            if (type && ![e[@"type"] isEqual:type]) continue;
            [out addObject:e];
            last = MAX(last, s);
            if (out.count >= limit) break;
        }
        os_unfair_lock_unlock(&gEventLock);
        return @{@"events": out, @"last_seq": @(last)};
    });
    LCSRegister(@"log_stream", @"{enable=true, file?} -> stream events (trace hits, logs) to this connection as JSON lines", NO, ^id(NSDictionary *p, LCSConn *c, NSError **err) {
        c.stream = p[@"enable"] ? [p[@"enable"] boolValue] : YES;
        if (p[@"file"]) LCSSaveConfigKey(@"trace_file", @([p[@"file"] boolValue]));
        return @{@"streaming": @(c.stream), @"trace_file": LCSConfigValue(@"trace_file") ?: @NO,
                 @"trace_path": [gDataDir stringByAppendingPathComponent:@"trace.jsonl"]};
    });
    LCSRegister(@"pull", @"{path='main' | sandbox path, offset=0, len<=8MB} -> {size, data(base64), eof}", NO, ^id(NSDictionary *p, LCSConn *c, NSError **err) {
        NSString *path = p[@"path"] ?: @"main";
        if ([path isEqual:@"main"]) path = gMainPath;
        NSFileHandle *h = [NSFileHandle fileHandleForReadingAtPath:path];
        if (!h) LCSFail(LCSErrNotFound, @"cannot open %@", path);
        unsigned long long size = [h seekToEndOfFile];
        unsigned long long off = [p[@"offset"] unsignedLongLongValue];
        NSUInteger len = MIN([p[@"len"] unsignedIntegerValue] ?: (4 << 20), (NSUInteger)(8 << 20));
        [h seekToFileOffset:MIN(off, size)];
        NSData *d = [h readDataOfLength:len];
        [h closeFile];
        return @{@"path": path, @"size": @(size), @"offset": @(off), @"len": @(d.length), @"eof": @(off + d.length >= size),
                 @"data": [d base64EncodedStringWithOptions:0]};
    });
    LCSRegister(@"report", @"-> rewrite Documents/LCStudio/report.json and return it", NO, ^id(NSDictionary *p, LCSConn *c, NSError **err) {
        NSDictionary *r = LCSReport();
        LCSWriteJSON(r, @"report.json");
        return r;
    });
    LCSRegister(@"selftest", @"-> run the agent's internal checks against the live process", NO, ^id(NSDictionary *p, LCSConn *c, NSError **err) {
        NSMutableArray *res = [NSMutableArray array];
        void (^check)(NSString *, BOOL, id) = ^(NSString *n, BOOL ok, id detail) {
            [res addObject:@{@"check": n, @"ok": @(ok), @"detail": detail ?: [NSNull null]}];
        };
        lcs_image_info im;
        BOOL haveMain = LCSImageNamed(@"main", &im);
        check(@"main_image", haveMain, gMainPath);
        const lcs_section *t = haveMain ? lcs_image_section(&im, "__TEXT", "__text") : NULL;
        check(@"text_section", t != NULL, t ? LCSHex(t->addr) : nil);
        if (t && t->size >= 32) {
            // scanning for the first 16 bytes of __text must find offset 0
            uint8_t b[16];
            lcs_mem_read(t->addr, b, 16);
            NSString *hex = LCSDataToHex(b, 16);
            lcs_pattern lp; char e[64];
            lcs_pattern_parse(&lp, hex.UTF8String, NULL, e, sizeof e);
            size_t hit = (size_t)-1;
            size_t n = lcs_scan((const uint8_t *)(uintptr_t)t->addr, (size_t)t->size, &lp, 4, &hit, 1);
            lcs_pattern_free(&lp);
            check(@"scan", n >= 1 && hit == 0, @(n));
        }
        uint8_t z;
        check(@"safe_read_unmapped", !lcs_mem_read(8, &z, 1), nil);
        char sha[65];
        if (haveMain) { lcs_image_code_sha256(&im, sha); check(@"code_sha256_stable", [@(sha) isEqualToString:gIdentity[@"code_sha256"] ?: @""], @(sha)); }
        uint64_t fs[4];
        check(@"function_starts", haveMain && lcs_image_function_starts(&im, fs, 4) > 0, nil);
        check(@"objc_runtime", objc_getClass("NSObject") != Nil, nil);
        check(@"jit", YES, @(lcs_has_jit()));
        check(@"substrate", YES, @(dlsym(RTLD_DEFAULT, "MSHookFunction") != NULL));
        BOOL all = YES;
        for (NSDictionary *r in res) all &= [r[@"ok"] boolValue];
        return @{@"ok": @(all), @"checks": res};
    });
    LCSRegister(@"safe_mode", @"{enable} -> create/remove Documents/LCStudio/safe_mode (generated mods skip their hooks)", NO, ^id(NSDictionary *p, LCSConn *c, NSError **err) {
        NSString *f = [gDataDir stringByAppendingPathComponent:@"safe_mode"];
        if ([p[@"enable"] boolValue]) [@"1" writeToFile:f atomically:YES encoding:NSUTF8StringEncoding error:nil];
        else [NSFileManager.defaultManager removeItemAtPath:f error:nil];
        return @{@"safe_mode": @([NSFileManager.defaultManager fileExistsAtPath:f])};
    });
}

// ================================================================= startup
static BOOL LCSCrashGuard(void) {
    NSString *g = [gDataDir stringByAppendingPathComponent:@"launching"];
    int n = [[NSString stringWithContentsOfFile:g encoding:NSUTF8StringEncoding error:nil] intValue];
    if (n >= 3) {
        LCSLog(@"agent disabled: %d launches in a row didn't survive 10 s. Delete %@ to re-enable.", n, g);
        LCSWriteJSON(@{@"disabled": @"crash_loop", @"launches": @(n), @"fix": @"delete Documents/LCStudio/launching"}, @"report.json");
        return NO;
    }
    [[NSString stringWithFormat:@"%d", n + 1] writeToFile:g atomically:YES encoding:NSUTF8StringEncoding error:nil];
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, 10 * NSEC_PER_SEC), dispatch_get_global_queue(0, 0), ^{
        [NSFileManager.defaultManager removeItemAtPath:g error:nil];
    });
    return YES;
}

static void LCSStart(void) {
    @autoreleasepool {
        gIdentity = LCSComputeIdentity();
        LCSCheckFingerprint();
        int lfd = LCSListen();
        if (lfd < 0) LCSLog(@"could not listen on ports %@..+9: %s (mailbox still works)", LCSConfigValue(@"port"), strerror(errno));
        else {
            LCSLog(@"listening on port %d (%@)", gPort, [LCSLocalIPs() componentsJoinedByString:@", "]);
            [NSThread detachNewThreadWithBlock:^{ LCSAcceptLoop(lfd); }];
        }
        NSDictionary *r = LCSReport();
        LCSWriteJSON(r, @"report.json");
        LCSWriteJSON(@{@"port": @(gPort), @"addresses": LCSLocalIPs(), @"pid": @(getpid()), @"bundle_id": gIdentity[@"bundle_id"] ?: [NSNull null],
                       @"time": @([NSDate date].timeIntervalSince1970)}, @"endpoint.json");
        LCSRecordEvent([@{@"type": @"launch", @"identity": gIdentity ?: @{}, @"port": @(gPort)} mutableCopy]);
        if ([LCSConfigValue(@"mailbox") boolValue]) {
            [NSFileManager.defaultManager createDirectoryAtPath:[gDataDir stringByAppendingPathComponent:@"mailbox/inbox"] withIntermediateDirectories:YES attributes:nil error:nil];
            [NSFileManager.defaultManager createDirectoryAtPath:[gDataDir stringByAppendingPathComponent:@"mailbox/outbox"] withIntermediateDirectories:YES attributes:nil error:nil];
            gMailboxQ = dispatch_queue_create("lcs.mailbox", DISPATCH_QUEUE_SERIAL);
            dispatch_source_t t = dispatch_source_create(DISPATCH_SOURCE_TYPE_TIMER, 0, 0, gMailboxQ);
            dispatch_source_set_timer(t, dispatch_time(DISPATCH_TIME_NOW, NSEC_PER_SEC), NSEC_PER_SEC, NSEC_PER_SEC / 4);
            dispatch_source_set_event_handler(t, ^{ LCSMailboxTick(); });
            dispatch_resume(t);
            objc_setAssociatedObject(NSProcessInfo.processInfo, &gMailboxQ, t, OBJC_ASSOCIATION_RETAIN);
        }
        // drain C trace ring 10x/s
        dispatch_source_t d = dispatch_source_create(DISPATCH_SOURCE_TYPE_TIMER, 0, 0, dispatch_get_global_queue(QOS_CLASS_UTILITY, 0));
        dispatch_source_set_timer(d, DISPATCH_TIME_NOW, NSEC_PER_SEC / 10, NSEC_PER_SEC / 20);
        dispatch_source_set_event_handler(d, ^{ @autoreleasepool { LCSDrainCRing(); } });
        dispatch_resume(d);
        objc_setAssociatedObject(NSProcessInfo.processInfo, &gConns, d, OBJC_ASSOCIATION_RETAIN);
        LCSShowPairing(0);
        LCSDeezAgentBridgeStart();
    }
}

__attribute__((constructor)) static void LCSAgentInit(void) {
    @autoreleasepool {
        // only one agent per process even if the dylib is present in two tweak folders
        if (getenv("LCSTUDIO_AGENT_LOADED")) return;
        setenv("LCSTUDIO_AGENT_LOADED", "1", 1);
        NSBundle *mb = NSBundle.mainBundle;
        // never in real app extensions (memory limits, port clashes) — but LiveContainer's multitasking
        // host LiveProcess.appex runs full guest apps, so it is allowed.
        if ([mb.bundlePath hasSuffix:@".appex"] && ![mb.bundlePath.lastPathComponent hasPrefix:@"LiveProcess"]) return;
        NSString *docs = NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES).firstObject;
        gDataDir = [docs stringByAppendingPathComponent:@"LCStudio"];
        [NSFileManager.defaultManager createDirectoryAtPath:gDataDir withIntermediateDirectories:YES attributes:nil error:nil];
        if ([NSFileManager.defaultManager fileExistsAtPath:[gDataDir stringByAppendingPathComponent:@"disabled"]]) { gDisabled = YES; return; }
        LCSLoadConfig();
        if (![gConfig[@"enabled"] boolValue] || [gConfig[@"exclude"] containsObject:mb.bundleIdentifier ?: @""]) { gDisabled = YES; return; }
        if (!LCSCrashGuard()) { gDisabled = YES; return; }
        gMethods = [NSMutableDictionary dictionary];
        gConns = [NSMutableArray array];
        gEvents = [NSMutableArray array];
        gPatches = [NSMutableDictionary dictionary];
        LCSRegisterCoreMethods();
        LCSRegisterObjCMethods();
        LCSFindMainImage();
        LCSLog(@"loaded into %@ (%@), main image %@", mb.bundleIdentifier, mb.bundlePath.lastPathComponent, gMainPath);
        // keep the server alive briefly when the app is backgrounded
        __block UIBackgroundTaskIdentifier bg = UIBackgroundTaskInvalid;
        [NSNotificationCenter.defaultCenter addObserverForName:UIApplicationDidEnterBackgroundNotification object:nil queue:nil usingBlock:^(NSNotification *n) {
            LCSRecordEvent([@{@"type": @"lifecycle", @"state": @"background", @"note": @"iOS will suspend the app soon; bring it to the foreground to keep the connection"} mutableCopy]);
            bg = [UIApplication.sharedApplication beginBackgroundTaskWithName:@"LCStudio" expirationHandler:^{
                [UIApplication.sharedApplication endBackgroundTask:bg];
                bg = UIBackgroundTaskInvalid;
            }];
        }];
        [NSNotificationCenter.defaultCenter addObserverForName:UIApplicationWillEnterForegroundNotification object:nil queue:nil usingBlock:^(NSNotification *n) {
            LCSRecordEvent([@{@"type": @"lifecycle", @"state": @"foreground"} mutableCopy]);
            if (bg != UIBackgroundTaskInvalid) { [UIApplication.sharedApplication endBackgroundTask:bg]; bg = UIBackgroundTaskInvalid; }
        }];
        // heavy work (hashing, sockets) off the loader thread
        dispatch_async(dispatch_get_global_queue(QOS_CLASS_UTILITY, 0), ^{ LCSStart(); });
    }
}
