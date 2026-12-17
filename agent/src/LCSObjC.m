// SPDX-License-Identifier: AGPL-3.0-or-later
// ObjC runtime RPCs: classlist / methods / ivars / props / call / objc_hook / trace / instances /
// ivar get+set / dump. Method hooks use _objc_msgForward + a swizzled -forwardInvocation:, so any
// signature can be traced or overridden without JIT or a substrate.
#import "LCSAgent.h"
#import <objc/runtime.h>
#import <objc/message.h>
#import <malloc/malloc.h>
#import <mach/mach.h>
#import <CoreGraphics/CoreGraphics.h>
#import <UIKit/UIKit.h>

static NSMutableArray *gHandles;                       // "$n" -> strong ref
static NSMutableDictionary<NSString *, id> *gOHooks;    // "o<n>" -> LCSOHook
static NSMutableDictionary<NSString *, NSValue *> *gFwdOrig;   // "%p" class -> original forwardInvocation: IMP
static NSUInteger gOHookCounter;
static BOOL gHasInvokeUsingIMP;

@interface LCSOHook : NSObject
@property (nonatomic, copy) NSString *hid, *name, *types;
@property (nonatomic) Class cls;
@property (nonatomic) SEL sel;
@property (nonatomic) IMP orig;
@property (nonatomic) BOOL meta, describe, addedToClass;
@property (nonatomic) int action;     // 0 trace, 1 return, 2 block, 3 return_after
@property (nonatomic, strong) id value;
@property (atomic) uint64_t calls;
@end
@implementation LCSOHook
@end

// ================================================================= value boxing
static const char *LCSSkipQ(const char *t) { while (t && *t && strchr("rnNoORVA", *t)) t++; return t; }

static BOOL LCSIsStruct(const char *t, const char *name) {
    size_t n = strlen(name);
    return t[0] == '{' && strncmp(t + 1, name, n) == 0 && (t[1 + n] == '=' || t[1 + n] == '}');
}

static NSString *LCSHexBytes(const void *b, size_t n) {
    NSMutableString *s = [NSMutableString stringWithCapacity:n * 2];
    for (size_t i = 0; i < n; i++) [s appendFormat:@"%02x", ((const uint8_t *)b)[i]];
    return s;
}

static BOOL LCSLooksLikeObject(const void *p) {
    if (!p) return NO;
#if __LP64__
    if ((uintptr_t)p & (1ULL << 63)) return YES;   // tagged pointer
#endif
    if ((uintptr_t)p & 7) return NO;
    uintptr_t isa;
    if (!lcs_mem_read((uint64_t)(uintptr_t)p, &isa, sizeof isa)) return NO;
#if __has_feature(ptrauth_calls)
    uintptr_t cls = isa & 0x007ffffffffffff8ULL;
#else
    uintptr_t cls = isa & 0x0000000ffffffff8ULL;
#endif
    if (!cls) return NO;
    uintptr_t meta;
    return lcs_mem_read(cls, &meta, sizeof meta);
}

id LCSBoxValue(const char *type, const void *buf, BOOL describe) {
    const char *t = LCSSkipQ(type);
    switch (t[0]) {
    case 'v': return [NSNull null];
    case 'B': return @(*(const bool *)buf);
    case 'c': return @(*(const signed char *)buf);
    case 'C': return @(*(const unsigned char *)buf);
    case 's': return @(*(const short *)buf);
    case 'S': return @(*(const unsigned short *)buf);
    case 'i': return @(*(const int *)buf);
    case 'I': return @(*(const unsigned int *)buf);
    case 'l': return @(*(const long *)buf);
    case 'L': return @(*(const unsigned long *)buf);
    case 'q': return @(*(const long long *)buf);
    case 'Q': { unsigned long long v = *(const unsigned long long *)buf; return v > (1ULL << 53) ? (id)LCSHex(v) : @(v); }
    case 'f': { float f = *(const float *)buf; return isfinite(f) ? @(f) : (id)[NSString stringWithFormat:@"%f", f]; }
    case 'd': { double d = *(const double *)buf; return isfinite(d) ? @(d) : (id)[NSString stringWithFormat:@"%f", d]; }
    case ':': { SEL s = *(SEL const *)buf; return s ? NSStringFromSelector(s) : [NSNull null]; }
    case '#': { Class c = *(Class const *)buf; return c ? @{@"class": NSStringFromClass(c)} : [NSNull null]; }
    case '*': {
        const char *p = *(const char *const *)buf;
        if (!p) return [NSNull null];
        char tmp[257] = {0};
        size_t i = 0;
        while (i < 256 && lcs_mem_read((uint64_t)(uintptr_t)(p + i), &tmp[i], 1) && tmp[i]) i++;
        tmp[i] = 0;
        return @(tmp) ?: LCSHexBytes(tmp, i);
    }
    case '^': case '?': return LCSHex((uint64_t)(uintptr_t)*(void *const *)buf);
    case '@': {
        __unsafe_unretained id o = *(__unsafe_unretained id const *)buf;
        if (!o) return [NSNull null];
        if (t[1] == '?') return @{@"block": LCSHex((uint64_t)(uintptr_t)(__bridge void *)o)};
        if (!LCSLooksLikeObject((__bridge void *)o)) return @{@"ptr": LCSHex((uint64_t)(uintptr_t)(__bridge void *)o), @"invalid": @YES};
        NSMutableDictionary *d = [NSMutableDictionary dictionary];
        d[@"ptr"] = LCSHex((uint64_t)(uintptr_t)(__bridge void *)o);
        Class c = object_getClass(o);
        d[@"class"] = c ? NSStringFromClass(c) : @"?";
        @try {
            if ([o isKindOfClass:NSString.class]) d[@"value"] = [(NSString *)o length] > 2000 ? [[(NSString *)o substringToIndex:2000] stringByAppendingString:@"…"] : o;
            else if ([o isKindOfClass:NSNumber.class]) d[@"value"] = o;
            else if ([o isKindOfClass:NSNull.class]) d[@"value"] = o;
            else if (([o isKindOfClass:NSArray.class] || [o isKindOfClass:NSDictionary.class]) && [(NSArray *)o count] <= 64 && [NSJSONSerialization isValidJSONObject:o]) d[@"value"] = o;
            else if ([o isKindOfClass:NSArray.class] || [o isKindOfClass:NSDictionary.class] || [o isKindOfClass:NSSet.class]) d[@"count"] = @([(NSArray *)o count]);
            if (describe && !d[@"value"]) {
                NSString *desc = [o description];
                d[@"description"] = desc.length > 1000 ? [[desc substringToIndex:1000] stringByAppendingString:@"…"] : desc ?: @"";
            }
        } @catch (NSException *e) { d[@"description_error"] = e.reason ?: e.name; }
        return d;
    }
    case '{': {
        if (LCSIsStruct(t, "CGRect")) { CGRect r = *(const CGRect *)buf; return @{@"x": @(r.origin.x), @"y": @(r.origin.y), @"width": @(r.size.width), @"height": @(r.size.height)}; }
        if (LCSIsStruct(t, "CGPoint")) { CGPoint p = *(const CGPoint *)buf; return @{@"x": @(p.x), @"y": @(p.y)}; }
        if (LCSIsStruct(t, "CGSize")) { CGSize s = *(const CGSize *)buf; return @{@"width": @(s.width), @"height": @(s.height)}; }
        if (LCSIsStruct(t, "_NSRange") || LCSIsStruct(t, "NSRange")) { NSRange r = *(const NSRange *)buf; return @{@"location": @(r.location), @"length": @(r.length)}; }
        if (LCSIsStruct(t, "UIEdgeInsets")) { UIEdgeInsets e = *(const UIEdgeInsets *)buf; return @{@"top": @(e.top), @"left": @(e.left), @"bottom": @(e.bottom), @"right": @(e.right)}; }
        NSUInteger size = 0, align = 0;
        @try { NSGetSizeAndAlignment(t, &size, &align); } @catch (NSException *e) { size = 0; }
        return @{@"struct": @(t), @"hex": LCSHexBytes(buf, MIN(size, (NSUInteger)256))};
    }
    default: {
        NSUInteger size = 0, align = 0;
        @try { NSGetSizeAndAlignment(t, &size, &align); } @catch (NSException *e) { size = 8; }
        return @{@"type": @(t), @"hex": LCSHexBytes(buf, MIN(size, (NSUInteger)64))};
    }
    }
}

static NSMutableDictionary<NSString *, id> *LCSHandleMap(void);
id LCSObjectFrom(id v, NSError **err) {
    if (!v || v == [NSNull null]) return nil;
    if ([v isKindOfClass:NSDictionary.class]) {
        if (v[@"class"]) {
            Class c = NSClassFromString(v[@"class"]);
            if (!c && err) *err = LCSError(LCSErrNotFound, @"class %@ not found", v[@"class"]);
            return c;
        }
        if (v[@"ptr"]) return LCSObjectFrom(v[@"ptr"], err);
        if (v[@"string"]) return [v[@"string"] description];
        if (v[@"handle"]) return LCSObjectFrom(v[@"handle"], err);
    }
    if ([v isKindOfClass:NSString.class] && [v hasPrefix:@"$"]) {
        NSUInteger i = (NSUInteger)[[v substringFromIndex:1] integerValue];
        @synchronized (gHandles) {
            if (i >= 1 && i <= gHandles.count) return gHandles[i - 1];
        }
        if (err) *err = LCSError(LCSErrNotFound, @"no handle %@", v);
        return nil;
    }
    if ([v isKindOfClass:NSString.class] && [v hasPrefix:@"0x"]) {
        unsigned long long x = 0;
        [[NSScanner scannerWithString:v] scanHexLongLong:&x];
        if (!LCSLooksLikeObject((void *)(uintptr_t)x)) { if (err) *err = LCSError(LCSErrMemory, @"%@ does not look like an ObjC object", v); return nil; }
        return (__bridge id)(void *)(uintptr_t)x;
    }
    if ([v isKindOfClass:NSString.class] || [v isKindOfClass:NSNumber.class] || [v isKindOfClass:NSArray.class]) return v;
    if ([v isKindOfClass:NSDictionary.class]) return v;
    return nil;
}

static NSString *LCSKeepHandle(id o) {
    if (!o) return nil;
    @synchronized (gHandles) {
        NSUInteger i = [gHandles indexOfObjectIdenticalTo:o];
        if (i == NSNotFound) { [gHandles addObject:o]; i = gHandles.count - 1; }
        return [NSString stringWithFormat:@"$%lu", (unsigned long)i + 1];
    }
}

static NSMutableDictionary<NSString *, id> *LCSHandleMap(void) { return nil; }

BOOL LCSUnboxValue(id j, const char *type, void *buf, size_t bufSize, NSMutableArray *keep, NSError **err) {
    const char *t = LCSSkipQ(type);
    NSUInteger size = 0, align = 0;
    @try { NSGetSizeAndAlignment(t, &size, &align); } @catch (NSException *e) { if (err) *err = LCSError(LCSErrParams, @"unsupported type %s", t); return NO; }
    if (size > bufSize) { if (err) *err = LCSError(LCSErrParams, @"type %s too large", t); return NO; }
    memset(buf, 0, size);
    BOOL isNull = !j || j == [NSNull null];
    uint64_t addr = 0;
    switch (t[0]) {
    case 'B': *(bool *)buf = !isNull && [j boolValue]; return YES;
    case 'c': *(signed char *)buf = (signed char)[j intValue]; return YES;
    case 'C': *(unsigned char *)buf = (unsigned char)[j unsignedIntValue]; return YES;
    case 's': *(short *)buf = (short)[j intValue]; return YES;
    case 'S': *(unsigned short *)buf = (unsigned short)[j unsignedIntValue]; return YES;
    case 'i': *(int *)buf = [j intValue]; return YES;
    case 'I': *(unsigned *)buf = [j unsignedIntValue]; return YES;
    case 'l': case 'q': *(long long *)buf = [j isKindOfClass:NSString.class] && [j hasPrefix:@"0x"] ? (long long)strtoull([j UTF8String], NULL, 16) : [j longLongValue]; return YES;
    case 'L': case 'Q': *(unsigned long long *)buf = [j isKindOfClass:NSString.class] && [j hasPrefix:@"0x"] ? strtoull([j UTF8String], NULL, 16) : [j unsignedLongLongValue]; return YES;
    case 'f': *(float *)buf = [j floatValue]; return YES;
    case 'd': *(double *)buf = [j doubleValue]; return YES;
    case ':': if (!isNull) *(SEL *)buf = NSSelectorFromString([j description]); return YES;
    case '#': if (!isNull) { Class c = [j isKindOfClass:NSDictionary.class] ? NSClassFromString(j[@"class"]) : NSClassFromString([j description]); *(__unsafe_unretained Class *)buf = c; } return YES;
    case '*': if (!isNull) { NSData *d = [[j description] dataUsingEncoding:NSUTF8StringEncoding]; NSMutableData *z = [d mutableCopy]; [z appendBytes:"" length:1]; [keep addObject:z]; *(const char **)buf = z.bytes; } return YES;
    case '^': case '?':
        if (isNull) return YES;
        if (!LCSParseAddr(j, &addr, err)) return NO;
        *(void **)buf = (void *)(uintptr_t)addr;
        return YES;
    case '@': {
        if (isNull) return YES;
        id o = LCSObjectFrom(j, err);
        if (!o && err && *err) return NO;
        if (o) [keep addObject:o];
        *(__unsafe_unretained id *)buf = o;
        return YES;
    }
    case '{': {
        NSDictionary *d = [j isKindOfClass:NSDictionary.class] ? j : nil;
        NSArray *a = [j isKindOfClass:NSArray.class] ? j : nil;
        double (^num)(NSString *, NSUInteger) = ^double(NSString *k, NSUInteger i) { return a ? (i < a.count ? [a[i] doubleValue] : 0) : [d[k] doubleValue]; };
        if (LCSIsStruct(t, "CGRect")) { *(CGRect *)buf = CGRectMake(num(@"x", 0), num(@"y", 1), num(@"width", 2), num(@"height", 3)); return YES; }
        if (LCSIsStruct(t, "CGPoint")) { *(CGPoint *)buf = CGPointMake(num(@"x", 0), num(@"y", 1)); return YES; }
        if (LCSIsStruct(t, "CGSize")) { *(CGSize *)buf = CGSizeMake(num(@"width", 0), num(@"height", 1)); return YES; }
        if (LCSIsStruct(t, "_NSRange") || LCSIsStruct(t, "NSRange")) { *(NSRange *)buf = NSMakeRange((NSUInteger)num(@"location", 0), (NSUInteger)num(@"length", 1)); return YES; }
        if (LCSIsStruct(t, "UIEdgeInsets")) { *(UIEdgeInsets *)buf = UIEdgeInsetsMake(num(@"top", 0), num(@"left", 1), num(@"bottom", 2), num(@"right", 3)); return YES; }
        if (d[@"hex"]) {
            NSString *h = d[@"hex"];
            for (NSUInteger i = 0; i + 1 < h.length && i / 2 < size; i += 2) {
                unsigned v; sscanf([h substringWithRange:NSMakeRange(i, 2)].UTF8String, "%2x", &v); ((uint8_t *)buf)[i / 2] = (uint8_t)v;
            }
            return YES;
        }
        if (err) *err = LCSError(LCSErrParams, @"struct %s: pass {\"hex\": \"…\"}", t);
        return NO;
    }
    default:
        if (err) *err = LCSError(LCSErrParams, @"unsupported argument type %s", t);
        return NO;
    }
}

// ================================================================= method spec
static BOOL LCSParseSpec(NSString *spec, Class *cls, SEL *sel, BOOL *meta, NSError **err) {
    NSString *s = [spec stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceCharacterSet];
    BOOL m = NO;
    if ([s hasPrefix:@"-["] || [s hasPrefix:@"+["]) { m = [s hasPrefix:@"+"]; s = [[s substringFromIndex:2] stringByTrimmingCharactersInSet:[NSCharacterSet characterSetWithCharactersInString:@"] "]]; }
    NSArray *parts = [s componentsSeparatedByCharactersInSet:NSCharacterSet.whitespaceCharacterSet];
    parts = [parts filteredArrayUsingPredicate:[NSPredicate predicateWithFormat:@"length > 0"]];
    if (parts.count != 2) { if (err) *err = LCSError(LCSErrParams, @"method spec must look like '-[Class sel:]' or 'Class sel:'"); return NO; }
    NSString *c = parts[0], *sl = parts[1];
    if ([sl hasPrefix:@"+"] || [sl hasPrefix:@"-"]) { m = [sl hasPrefix:@"+"]; sl = [sl substringFromIndex:1]; }
    Class k = NSClassFromString(c);
    if (!k) { if (err) *err = LCSError(LCSErrNotFound, @"class %@ not found", c); return NO; }
    *cls = k; *sel = NSSelectorFromString(sl); *meta = m;
    return YES;
}

// ================================================================= forwarding hooks
static void LCSForward(id self, SEL _cmd, NSInvocation *inv);

static NSString *LCSKey(Class c, SEL s) { return [NSString stringWithFormat:@"%p|%s", (__bridge void *)c, sel_getName(s)]; }
static NSMutableDictionary<NSString *, LCSOHook *> *gOHookByKey;

static void LCSCallOrig(NSInvocation *inv, LCSOHook *h) {
    if (gHasInvokeUsingIMP) {
        ((void (*)(id, SEL, IMP))objc_msgSend)(inv, sel_registerName("invokeUsingIMP:"), h.orig);
    } else {
        SEL alias = NSSelectorFromString([@"__lcs_orig_" stringByAppendingString:NSStringFromSelector(h.sel)]);
        SEL keep = inv.selector;
        inv.selector = alias;
        [inv invoke];
        inv.selector = keep;
    }
}

static void LCSFallbackForward(id self, NSInvocation *inv) {
    for (Class k = object_getClass(self); k; k = class_getSuperclass(k)) {
        NSValue *v;
        @synchronized (gFwdOrig) { v = gFwdOrig[[NSString stringWithFormat:@"%p", (__bridge void *)k]]; }
        IMP o = (IMP)v.pointerValue;
        if (v && o && o != (IMP)LCSForward) { ((void (*)(id, SEL, NSInvocation *))o)(self, @selector(forwardInvocation:), inv); return; }
    }
    [self doesNotRecognizeSelector:inv.selector];
}

static void LCSForward(id self, SEL _cmd, NSInvocation *inv) {
    SEL sel = inv.selector;
    NSMutableDictionary *td = NSThread.currentThread.threadDictionary;
    NSMutableArray *stack = td[@"lcs.stack"];
    if (!stack) { stack = [NSMutableArray array]; td[@"lcs.stack"] = stack; }
    // skip hook levels already active for (self, sel) on this thread so [super sel] reaches the
    // next hooked ancestor instead of looping.
    NSInteger skipDepth = -1;
    NSString *selfKey = [NSString stringWithFormat:@"%p|%s", (__bridge void *)self, sel_getName(sel)];
    for (NSDictionary *f in stack) if ([f[@"k"] isEqual:selfKey]) skipDepth = MAX(skipDepth, [f[@"depth"] integerValue]);
    LCSOHook *h = nil;
    NSInteger depth = 0;
    for (Class k = object_getClass(self); k; k = class_getSuperclass(k), depth++) {
        if (depth <= skipDepth) continue;
        @synchronized (gOHookByKey) { h = gOHookByKey[LCSKey(k, sel)]; }
        if (h) break;
    }
    if (!h) { LCSFallbackForward(self, inv); return; }
    h.calls++;
    BOOL quiet = [td[@"lcs.formatting"] boolValue];
    NSMutableArray *args = nil;
    NSMethodSignature *sig = inv.methodSignature;
    if (!quiet) {
        td[@"lcs.formatting"] = @YES;
        args = [NSMutableArray array];
        for (NSUInteger i = 2; i < sig.numberOfArguments; i++) {
            NSUInteger sz = 0;
            NSGetSizeAndAlignment([sig getArgumentTypeAtIndex:i], &sz, NULL);
            void *b = calloc(1, MAX(sz, 16));
            [inv getArgument:b atIndex:(NSInteger)i];
            [args addObject:LCSBoxValue([sig getArgumentTypeAtIndex:i], b, h.describe) ?: [NSNull null]];
            free(b);
        }
        td[@"lcs.formatting"] = nil;
    }
    [stack addObject:@{@"k": selfKey, @"depth": @(depth)}];
    const char *rt = sig.methodReturnType;
    @try {
        if (h.action == 0 || h.action == 3 || quiet) LCSCallOrig(inv, h);
        if (!quiet && (h.action == 1 || h.action == 2 || h.action == 3) && rt[0] != 'v') {
            NSMutableArray *keep = [NSMutableArray array];
            uint8_t buf[256] = {0};
            NSError *e = nil;
            if (h.action == 2 || LCSUnboxValue(h.value, rt, buf, sizeof buf, keep, &e)) {
                if (rt[0] == '@' && *(void **)buf) CFAutorelease(CFRetain(*(CFTypeRef *)buf));   // +0 return stays alive
                [inv setReturnValue:buf];
            }
        }
    } @finally {
        [stack removeLastObject];
    }
    if (quiet) return;
    td[@"lcs.formatting"] = @YES;
    id ret = [NSNull null];
    if (rt[0] != 'v') {
        void *b = calloc(1, MAX(sig.methodReturnLength, 16));
        [inv getReturnValue:b];
        ret = LCSBoxValue(rt, b, h.describe);
        free(b);
    }
    NSMutableDictionary *ev = [@{@"type": @"trace", @"kind": @"objc", @"hook": h.hid, @"name": h.name,
                                 @"self": LCSBoxValue("@", (void *)&self, NO), @"args": args ?: @[], @"ret": ret ?: [NSNull null],
                                 @"thread": NSThread.isMainThread ? @"main" : [NSString stringWithFormat:@"%p", NSThread.currentThread],
                                 @"action": @[@"trace", @"return", @"block", @"return_after"][h.action]} mutableCopy];
    td[@"lcs.formatting"] = nil;
    LCSRecordEvent(ev);
}

static LCSOHook *LCSInstallObjCHook(Class c, SEL sel, BOOL meta, int action, id value, BOOL describe, NSError **err) {
    Class target = meta ? object_getClass(c) : c;
    Method m = class_getInstanceMethod(target, sel);
    NSString *name = [NSString stringWithFormat:@"%@[%@ %@]", meta ? @"+" : @"-", NSStringFromClass(c), NSStringFromSelector(sel)];
    if (!m) { if (err) *err = LCSError(LCSErrNotFound, @"%@ not found", name); return nil; }
    static NSSet *banned;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        banned = [NSSet setWithArray:@[@"forwardInvocation:", @"methodSignatureForSelector:", @"respondsToSelector:", @"retain", @"release",
                                       @"autorelease", @"dealloc", @".cxx_destruct", @"retainCount", @"_tryRetain", @"_isDeallocating",
                                       @"allowsWeakReference", @"retainWeakReference", @"class", @"isKindOfClass:", @"alloc", @"allocWithZone:",
                                       @"doesNotRecognizeSelector:", @"forwardingTargetForSelector:", @"resolveInstanceMethod:", @"resolveClassMethod:"]];
    });
    if ([banned containsObject:NSStringFromSelector(sel)]) { if (err) *err = LCSError(LCSErrDenied, @"%@ can't be hooked safely by the forwarding engine", name); return nil; }
    NSString *key = LCSKey(target, sel);
    LCSOHook *existing;
    @synchronized (gOHookByKey) { existing = gOHookByKey[key]; }
    if (existing) { existing.action = action; existing.value = value; existing.describe = describe; return existing; }
    IMP imp = method_getImplementation(m);
    if (imp == (IMP)_objc_msgForward) {
        for (Class k = class_getSuperclass(target); k; k = class_getSuperclass(k)) {
            LCSOHook *a;
            @synchronized (gOHookByKey) { a = gOHookByKey[LCSKey(k, sel)]; }
            if (a) { imp = a.orig; break; }
        }
        if (imp == (IMP)_objc_msgForward) { if (err) *err = LCSError(LCSErrDenied, @"%@ already forwards (another hooking library?)", name); return nil; }
    }
    const char *types = method_getTypeEncoding(m);
    if (types && strchr(types, '.')) { if (err) *err = LCSError(LCSErrDenied, @"variadic methods can't be forwarded"); return nil; }
    LCSOHook *h = [LCSOHook new];
    h.hid = [NSString stringWithFormat:@"o%lu", (unsigned long)++gOHookCounter];
    h.name = name; h.cls = target; h.sel = sel; h.orig = imp; h.meta = meta; h.types = @(types ?: "");
    h.action = action; h.value = value; h.describe = describe;
    if (!gHasInvokeUsingIMP) {
        SEL alias = NSSelectorFromString([@"__lcs_orig_" stringByAppendingString:NSStringFromSelector(sel)]);
        if (!class_addMethod(target, alias, imp, types)) class_replaceMethod(target, alias, imp, types);
    }
    NSString *ck = [NSString stringWithFormat:@"%p", (__bridge void *)target];
    @synchronized (gFwdOrig) {
        if (!gFwdOrig[ck]) {
            Method fm = class_getInstanceMethod(target, @selector(forwardInvocation:));
            gFwdOrig[ck] = [NSValue valueWithPointer:(const void *)(fm ? method_getImplementation(fm) : NULL)];
            class_replaceMethod(target, @selector(forwardInvocation:), (IMP)LCSForward, "v@:@");
        }
    }
    @synchronized (gOHookByKey) { gOHookByKey[key] = h; }
    @synchronized (gOHooks) { gOHooks[h.hid] = h; }
    // the method may be inherited: add it on target (affects target + subclasses only), else replace
    h.addedToClass = class_addMethod(target, sel, (IMP)_objc_msgForward, types);
    if (!h.addedToClass) class_replaceMethod(target, sel, (IMP)_objc_msgForward, types);
    return h;
}

BOOL LCSObjCUnhook(NSString *hid, NSError **err) {
    LCSOHook *h;
    @synchronized (gOHooks) { h = gOHooks[hid]; }
    if (!h) { if (err) *err = LCSError(LCSErrNotFound, @"no hook %@", hid); return NO; }
    Method m = class_getInstanceMethod(h.cls, h.sel);
    if (m) method_setImplementation(m, h.orig);
    @synchronized (gOHookByKey) { [gOHookByKey removeObjectForKey:LCSKey(h.cls, h.sel)]; }
    @synchronized (gOHooks) { [gOHooks removeObjectForKey:hid]; }
    return YES;
}

NSArray<NSDictionary *> *LCSObjCHookList(void) {
    NSMutableArray *out = [NSMutableArray array];
    @synchronized (gOHooks) {
        for (LCSOHook *h in gOHooks.allValues)
            [out addObject:@{@"id": h.hid, @"kind": @"objc", @"name": h.name, @"types": h.types, @"calls": @(h.calls),
                             @"action": @[@"trace", @"return", @"block", @"return_after"][h.action], @"orig": LCSAddrInfo((uint64_t)(uintptr_t)h.orig)}];
    }
    return out;
}

// ================================================================= heap instances
typedef struct { __unsafe_unretained const Class *classes; size_t nclasses; void **found; size_t max, n; BOOL subclasses; } LCSHeapCtx;

static kern_return_t LCSReader(task_t task, vm_address_t addr, vm_size_t size, void **local) {
    *local = (void *)addr;
    return KERN_SUCCESS;
}

static void LCSRangeCB(task_t task, void *ctx, unsigned type, vm_range_t *ranges, unsigned count) {
    LCSHeapCtx *c = ctx;
    for (unsigned i = 0; i < count && c->n < c->max; i++) {
        if (ranges[i].size < sizeof(void *) * 2) continue;
        uintptr_t isa = *(uintptr_t *)ranges[i].address;
#if __has_feature(ptrauth_calls)
        uintptr_t cls = isa & 0x007ffffffffffff8ULL;
#else
        uintptr_t cls = isa & 0x0000000ffffffff8ULL;
#endif
        for (size_t k = 0; k < c->nclasses; k++) {
            if ((uintptr_t)(__bridge void *)c->classes[k] == cls) {
                if (ranges[i].size >= class_getInstanceSize(c->classes[k])) c->found[c->n++] = (void *)ranges[i].address;
                break;
            }
        }
    }
}

static NSArray *LCSInstances(Class cls, BOOL subclasses, size_t max, NSError **err) {
    // collect the target classes first (allocation is forbidden while zones are locked)
    unsigned int nall = 0;
    Class *all = objc_copyClassList(&nall);
    __unsafe_unretained Class *want = (__unsafe_unretained Class *)calloc(nall + 1, sizeof(Class));
    size_t nw = 0;
    want[nw++] = cls;
    if (subclasses) {
        for (unsigned i = 0; i < nall; i++) {
            for (Class s = class_getSuperclass(all[i]); s; s = class_getSuperclass(s)) if (s == cls) { want[nw++] = all[i]; break; }
        }
    }
    free(all);
    void **found = calloc(max, sizeof(void *));
    LCSHeapCtx ctx = {want, nw, found, max, 0, subclasses};
    vm_address_t *zones = NULL;
    unsigned nz = 0;
    if (malloc_get_all_zones(mach_task_self(), LCSReader, &zones, &nz) != KERN_SUCCESS) {
        free(want); free(found);
        if (err) *err = LCSError(LCSErrInternal, @"malloc_get_all_zones failed");
        return nil;
    }
    for (unsigned z = 0; z < nz && ctx.n < max; z++) {
        malloc_zone_t *zone = (malloc_zone_t *)zones[z];
        if (!zone || !zone->introspect || !zone->introspect->enumerator) continue;
        zone->introspect->force_lock(zone);
        zone->introspect->enumerator(mach_task_self(), &ctx, MALLOC_PTR_IN_USE_RANGE_TYPE, (vm_address_t)zone, LCSReader, LCSRangeCB);
        zone->introspect->force_unlock(zone);
    }
    NSMutableArray *out = [NSMutableArray arrayWithCapacity:ctx.n];
    for (size_t i = 0; i < ctx.n; i++) [out addObject:@{@"ptr": LCSHex((uint64_t)(uintptr_t)found[i]),
                                                        @"class": NSStringFromClass(object_getClass((__bridge id)found[i])) ?: @"?"}];
    free(want); free(found);
    return out;
}

// ================================================================= ivars
static Ivar LCSFindIvar(Class c, NSString *name) {
    for (Class k = c; k; k = class_getSuperclass(k)) {
        Ivar v = class_getInstanceVariable(k, name.UTF8String);
        if (v) return v;
    }
    return NULL;
}

static id LCSIvarValue(id obj, Ivar v, BOOL describe) {
    const char *t = ivar_getTypeEncoding(v);
    ptrdiff_t off = ivar_getOffset(v);
    if (!t || !t[0]) return [NSNull null];
    if (t[0] == '@') {
        __unsafe_unretained id o = object_getIvar(obj, v);
        return LCSBoxValue("@", (void *)&o, describe);
    }
    NSUInteger size = 8;
    @try { NSGetSizeAndAlignment(t, &size, NULL); } @catch (NSException *e) { size = 8; }
    uint8_t buf[256] = {0};
    if (t[0] == 'b') size = 8;   // bitfield: return the containing word
    lcs_mem_read((uint64_t)(uintptr_t)(__bridge void *)obj + (uint64_t)off, buf, MIN(size, sizeof buf));
    return t[0] == 'b' ? LCSHexBytes(buf, 8) : LCSBoxValue(t, buf, describe);
}

// ================================================================= registration
void LCSRegisterObjCMethods(void) {
    gHandles = [NSMutableArray array];
    gOHooks = [NSMutableDictionary dictionary];
    gOHookByKey = [NSMutableDictionary dictionary];
    gFwdOrig = [NSMutableDictionary dictionary];
    gHasInvokeUsingIMP = [NSInvocation instancesRespondToSelector:sel_registerName("invokeUsingIMP:")];

    LCSRegister(@"classlist", @"{filter?, image?('main'|name|'*'), limit=50000} -> {count, classes}", NO, ^id(NSDictionary *p, LCSConn *c, NSError **err) {
        NSString *filter = [p[@"filter"] isKindOfClass:NSString.class] ? p[@"filter"] : nil;
        NSString *image = p[@"image"];
        NSUInteger limit = [p[@"limit"] unsignedIntegerValue] ?: 50000;
        NSMutableArray *names = [NSMutableArray array];
        if (image && ![image isEqual:@"*"]) {
            NSString *path = nil;
            for (NSDictionary *i in LCSImages()) {
                if (([image isEqual:@"main"] && [i[@"main"] boolValue]) || [i[@"name"] isEqual:image] || [i[@"path"] isEqual:image]) { path = i[@"path"]; break; }
            }
            if (!path) LCSFail(LCSErrNotFound, @"image %@ not loaded", image);
            unsigned int n = 0;
            const char **cn = objc_copyClassNamesForImage(path.UTF8String, &n);
            for (unsigned i = 0; i < n; i++) [names addObject:@(cn[i])];
            free(cn);
        } else {
            unsigned int n = 0;
            Class *cl = objc_copyClassList(&n);
            for (unsigned i = 0; i < n; i++) [names addObject:@(class_getName(cl[i]))];
            free(cl);
        }
        if (filter) [names filterUsingPredicate:[NSPredicate predicateWithFormat:@"SELF CONTAINS[c] %@", filter]];
        [names sortUsingSelector:@selector(compare:)];
        NSUInteger total = names.count;
        if (names.count > limit) [names removeObjectsInRange:NSMakeRange(limit, names.count - limit)];
        return @{@"count": @(total), @"truncated": @(total > limit), @"image": image ?: @"*", @"classes": names};
    });
    LCSRegister(@"methods", @"{class, inherited=false} -> {instance:[{sel,types,imp,rva,image}], class:[...]}", NO, ^id(NSDictionary *p, LCSConn *c, NSError **err) {
        Class cls = NSClassFromString(p[@"class"] ?: @"");
        if (!cls) LCSFail(LCSErrNotFound, @"class %@ not found", p[@"class"]);
        BOOL inherited = [p[@"inherited"] boolValue];
        NSMutableArray *(^dump)(Class) = ^NSMutableArray *(Class k0) {
            NSMutableArray *out = [NSMutableArray array];
            NSMutableSet *seen = [NSMutableSet set];
            for (Class k = k0; k; k = inherited ? class_getSuperclass(k) : Nil) {
                unsigned int n = 0;
                Method *ms = class_copyMethodList(k, &n);
                for (unsigned i = 0; i < n; i++) {
                    NSString *sel = NSStringFromSelector(method_getName(ms[i]));
                    if ([seen containsObject:sel]) continue;
                    [seen addObject:sel];
                    uint64_t imp = (uint64_t)(uintptr_t)method_getImplementation(ms[i]);
                    NSMutableDictionary *d = [@{@"sel": sel, @"types": @(method_getTypeEncoding(ms[i]) ?: ""), @"imp": LCSHex(imp)} mutableCopy];
                    NSDictionary *w = LCSAddrInfo(imp);
                    if (w[@"rva"]) { d[@"rva"] = w[@"rva"]; d[@"image"] = w[@"image"]; }
                    if (imp == (uint64_t)(uintptr_t)_objc_msgForward) d[@"hooked"] = @YES;
                    if (k != k0) d[@"defined_in"] = NSStringFromClass(k);
                    [out addObject:d];
                }
                free(ms);
                if (!inherited) break;
            }
            return out;
        };
        NSMutableArray *chain = [NSMutableArray array];
        for (Class k = class_getSuperclass(cls); k; k = class_getSuperclass(k)) [chain addObject:NSStringFromClass(k)];
        return @{@"class": NSStringFromClass(cls), @"superclasses": chain, @"image": @(class_getImageName(cls) ?: "").lastPathComponent,
                 @"instance_size": @(class_getInstanceSize(cls)), @"instance": dump(cls), @"class_methods": dump(object_getClass(cls))};
    });
    LCSRegister(@"ivars", @"{class} -> [{name, type, offset}]", NO, ^id(NSDictionary *p, LCSConn *c, NSError **err) {
        Class cls = NSClassFromString(p[@"class"] ?: @"");
        if (!cls) LCSFail(LCSErrNotFound, @"class %@ not found", p[@"class"]);
        NSMutableArray *out = [NSMutableArray array];
        for (Class k = cls; k; k = [p[@"inherited"] boolValue] ? class_getSuperclass(k) : Nil) {
            unsigned int n = 0;
            Ivar *iv = class_copyIvarList(k, &n);
            for (unsigned i = 0; i < n; i++)
                [out addObject:@{@"name": @(ivar_getName(iv[i]) ?: "?"), @"type": @(ivar_getTypeEncoding(iv[i]) ?: ""),
                                 @"offset": @(ivar_getOffset(iv[i])), @"class": NSStringFromClass(k)}];
            free(iv);
            if (![p[@"inherited"] boolValue]) break;
        }
        return @{@"class": NSStringFromClass(cls), @"instance_size": @(class_getInstanceSize(cls)), @"ivars": out};
    });
    LCSRegister(@"props", @"{class} -> [{name, attributes}]", NO, ^id(NSDictionary *p, LCSConn *c, NSError **err) {
        Class cls = NSClassFromString(p[@"class"] ?: @"");
        if (!cls) LCSFail(LCSErrNotFound, @"class %@ not found", p[@"class"]);
        NSMutableArray *out = [NSMutableArray array];
        unsigned int n = 0;
        objc_property_t *ps = class_copyPropertyList(cls, &n);
        for (unsigned i = 0; i < n; i++) [out addObject:@{@"name": @(property_getName(ps[i])), @"attributes": @(property_getAttributes(ps[i]) ?: "")}];
        free(ps);
        unsigned int np = 0;
        Protocol *__unsafe_unretained *pr = class_copyProtocolList(cls, &np);
        NSMutableArray *protos = [NSMutableArray array];
        for (unsigned i = 0; i < np; i++) [protos addObject:@(protocol_getName(pr[i]))];
        free(pr);
        return @{@"class": NSStringFromClass(cls), @"props": out, @"protocols": protos};
    });
    LCSRegister(@"call", @"{method:'+[C sel:]'|'-[C sel:]', target? (for -), args=[], describe?, thread=main} -> boxed result ($n handle for objects)", YES,
                ^id(NSDictionary *p, LCSConn *c, NSError **err) {
        if (![LCSConfigValue(@"allow_call") boolValue]) LCSFail(LCSErrDenied, @"call disabled in config");
        Class cls; SEL sel; BOOL meta;
        if (!LCSParseSpec(p[@"method"] ?: @"", &cls, &sel, &meta, err)) return nil;
        id target = meta ? (id)cls : LCSObjectFrom(p[@"target"], err);
        if (!target) { if (err && !*err) *err = LCSError(LCSErrParams, @"instance method needs target (\"$n\" handle or 0x pointer)"); return nil; }
        if (![target respondsToSelector:sel]) LCSFail(LCSErrNotFound, @"%@ does not respond to %@", object_getClass(target), NSStringFromSelector(sel));
        NSMethodSignature *sig = [target methodSignatureForSelector:sel];
        if (!sig) LCSFail(LCSErrInternal, @"no method signature");
        NSArray *args = [p[@"args"] isKindOfClass:NSArray.class] ? p[@"args"] : @[];
        if (args.count != sig.numberOfArguments - 2) LCSFail(LCSErrParams, @"%@ takes %lu args, got %lu", NSStringFromSelector(sel), (unsigned long)sig.numberOfArguments - 2, (unsigned long)args.count);
        NSInvocation *inv = [NSInvocation invocationWithMethodSignature:sig];
        inv.target = target;
        inv.selector = sel;
        NSMutableArray *keep = [NSMutableArray array];
        for (NSUInteger i = 0; i < args.count; i++) {
            uint8_t buf[256];
            if (!LCSUnboxValue(args[i], [sig getArgumentTypeAtIndex:i + 2], buf, sizeof buf, keep, err)) return nil;
            [inv setArgument:buf atIndex:(NSInteger)i + 2];
        }
        [inv retainArguments];
        [inv invoke];
        const char *rt = sig.methodReturnType;
        if (rt[0] == 'v') return @{@"type": @"v", @"value": [NSNull null]};
        void *rb = calloc(1, MAX(sig.methodReturnLength, 16));
        [inv getReturnValue:rb];
        id boxed = LCSBoxValue(rt, rb, [p[@"describe"] boolValue]);
        NSMutableDictionary *res = [@{@"type": @(rt), @"value": boxed ?: [NSNull null]} mutableCopy];
        if (LCSSkipQ(rt)[0] == '@' || LCSSkipQ(rt)[0] == '#') {
            __unsafe_unretained id o = *(__unsafe_unretained id *)rb;
            if (o) res[@"handle"] = LCSKeepHandle(o);
        }
        free(rb);
        return res;
    });
    LCSRegister(@"handles", @"{release?:true} -> list/release objects kept alive for chaining", NO, ^id(NSDictionary *p, LCSConn *c, NSError **err) {
        NSMutableArray *out = [NSMutableArray array];
        @synchronized (gHandles) {
            if ([p[@"release"] boolValue]) [gHandles removeAllObjects];
            for (NSUInteger i = 0; i < gHandles.count; i++) [out addObject:@{@"handle": [NSString stringWithFormat:@"$%lu", (unsigned long)i + 1],
                                                                            @"class": NSStringFromClass(object_getClass(gHandles[i])) ?: @"?",
                                                                            @"ptr": LCSHex((uint64_t)(uintptr_t)(__bridge void *)gHandles[i])}];
        }
        return out;
    });
    LCSRegister(@"objc_hook", @"{method:'-[C sel:]', action=trace|return|block|return_after, value?, describe?, stream?} -> {id}", NO,
                ^id(NSDictionary *p, LCSConn *c, NSError **err) {
        Class cls; SEL sel; BOOL meta;
        if (!LCSParseSpec(p[@"method"] ?: @"", &cls, &sel, &meta, err)) return nil;
        NSString *a = p[@"action"] ?: @"trace";
        int action = [a isEqual:@"return"] ? 1 : [a isEqual:@"block"] ? 2 : [a isEqual:@"return_after"] ? 3 : 0;
        __block LCSOHook *h = nil;
        __block NSError *e = nil;
        void (^install)(void) = ^{ h = LCSInstallObjCHook(cls, sel, meta, action, p[@"value"], [p[@"describe"] boolValue], &e); };
        if (NSThread.isMainThread) install(); else dispatch_sync(dispatch_get_main_queue(), install);   // swap IMPs on main: UIKit classes
        if (!h) { if (err) *err = e; return nil; }
        if ([p[@"stream"] boolValue]) c.stream = YES;
        return @{@"id": h.hid, @"name": h.name, @"types": h.types, @"orig": LCSAddrInfo((uint64_t)(uintptr_t)h.orig), @"engine": @"forwardInvocation (no JIT needed)"};
    });
    LCSRegister(@"objc_trace_class", @"{class, filter?, include_class_methods?, stream=true} -> trace every method of a class", NO, ^id(NSDictionary *p, LCSConn *c, NSError **err) {
        Class cls = NSClassFromString(p[@"class"] ?: @"");
        if (!cls) LCSFail(LCSErrNotFound, @"class %@ not found", p[@"class"]);
        NSMutableArray *ids = [NSMutableArray array], *skipped = [NSMutableArray array];
        NSString *filter = p[@"filter"];
        for (int pass = 0; pass < ([p[@"include_class_methods"] boolValue] ? 2 : 1); pass++) {
            unsigned int n = 0;
            Method *ms = class_copyMethodList(pass ? object_getClass(cls) : cls, &n);
            for (unsigned i = 0; i < n; i++) {
                SEL s = method_getName(ms[i]);
                NSString *sn = NSStringFromSelector(s);
                if ([sn hasPrefix:@"."] || [sn hasPrefix:@"_"] || [sn isEqual:@"description"] || [sn isEqual:@"debugDescription"] || [sn isEqual:@"hash"] || [sn isEqual:@"isEqual:"]) continue;
                if (filter.length && [sn rangeOfString:filter options:NSCaseInsensitiveSearch].location == NSNotFound) continue;
                __block NSError *e = nil;
                __block LCSOHook *h = nil;
                void (^install)(void) = ^{ h = LCSInstallObjCHook(cls, s, pass == 1, 0, nil, NO, &e); };
                if (NSThread.isMainThread) install(); else dispatch_sync(dispatch_get_main_queue(), install);
                if (h) [ids addObject:@{@"id": h.hid, @"name": h.name}];
                else [skipped addObject:@{@"sel": sn, @"reason": e.localizedDescription ?: @"?"}];
            }
            free(ms);
        }
        c.stream = p[@"stream"] ? [p[@"stream"] boolValue] : YES;
        return @{@"hooks": ids, @"skipped": skipped};
    });
    LCSRegister(@"instances", @"{class, subclasses=false, limit=50, keep=false} -> live heap objects (best effort)", NO, ^id(NSDictionary *p, LCSConn *c, NSError **err) {
        Class cls = NSClassFromString(p[@"class"] ?: @"");
        if (!cls) LCSFail(LCSErrNotFound, @"class %@ not found", p[@"class"]);
        size_t limit = [p[@"limit"] unsignedIntegerValue] ?: 50;
        NSArray *found = LCSInstances(cls, [p[@"subclasses"] boolValue], MIN(limit, (size_t)5000), err);
        if (!found) return nil;
        if ([p[@"keep"] boolValue]) {
            NSMutableArray *out = [NSMutableArray array];
            for (NSDictionary *f in found) {
                id o = LCSObjectFrom(f[@"ptr"], NULL);
                NSMutableDictionary *d = [f mutableCopy];
                if (o) d[@"handle"] = LCSKeepHandle(o);
                [out addObject:d];
            }
            found = out;
        }
        return @{@"class": NSStringFromClass(cls), @"count": @(found.count), @"instances": found,
                 @"note": @"heap scan: objects may be mid-deallocation; prefer keep=true only when needed"};
    });
    LCSRegister(@"getivar", @"{object, ivar, describe?} -> value", NO, ^id(NSDictionary *p, LCSConn *c, NSError **err) {
        id o = LCSObjectFrom(p[@"object"], err);
        if (!o) { if (err && !*err) *err = LCSError(LCSErrParams, @"object required"); return nil; }
        Ivar v = LCSFindIvar(object_getClass(o), p[@"ivar"] ?: @"");
        if (!v) LCSFail(LCSErrNotFound, @"%@ has no ivar %@", object_getClass(o), p[@"ivar"]);
        return @{@"ivar": p[@"ivar"], @"type": @(ivar_getTypeEncoding(v) ?: ""), @"offset": @(ivar_getOffset(v)),
                 @"value": LCSIvarValue(o, v, [p[@"describe"] boolValue]) ?: [NSNull null]};
    });
    LCSRegister(@"setivar", @"{object, ivar, value} -> previous value", YES, ^id(NSDictionary *p, LCSConn *c, NSError **err) {
        if (![LCSConfigValue(@"allow_write") boolValue]) LCSFail(LCSErrDenied, @"write disabled in config");
        id o = LCSObjectFrom(p[@"object"], err);
        if (!o) { if (err && !*err) *err = LCSError(LCSErrParams, @"object required"); return nil; }
        Ivar v = LCSFindIvar(object_getClass(o), p[@"ivar"] ?: @"");
        if (!v) LCSFail(LCSErrNotFound, @"%@ has no ivar %@", object_getClass(o), p[@"ivar"]);
        const char *t = ivar_getTypeEncoding(v);
        id prev = LCSIvarValue(o, v, NO);
        if (t[0] == '@') {
            id nv = LCSObjectFrom(p[@"value"], err);
            if (err && *err) return nil;
            object_setIvarWithStrongDefault(o, v, nv);
        } else {
            uint8_t buf[256];
            NSMutableArray *keep = [NSMutableArray array];
            if (!LCSUnboxValue(p[@"value"], t, buf, sizeof buf, keep, err)) return nil;
            NSUInteger size = 0;
            NSGetSizeAndAlignment(t, &size, NULL);
            memcpy((uint8_t *)(__bridge void *)o + ivar_getOffset(v), buf, size);
        }
        return @{@"ivar": p[@"ivar"], @"previous": prev ?: [NSNull null], @"value": LCSIvarValue(o, v, NO) ?: [NSNull null]};
    });
    LCSRegister(@"dump", @"{object, describe?} -> class, ivar values, description", NO, ^id(NSDictionary *p, LCSConn *c, NSError **err) {
        id o = LCSObjectFrom(p[@"object"], err);
        if (!o) { if (err && !*err) *err = LCSError(LCSErrParams, @"object required"); return nil; }
        NSMutableArray *ivars = [NSMutableArray array];
        for (Class k = object_getClass(o); k && k != NSObject.class; k = class_getSuperclass(k)) {
            unsigned int n = 0;
            Ivar *iv = class_copyIvarList(k, &n);
            for (unsigned i = 0; i < n; i++)
                [ivars addObject:@{@"class": NSStringFromClass(k), @"name": @(ivar_getName(iv[i]) ?: "?"), @"type": @(ivar_getTypeEncoding(iv[i]) ?: ""),
                                   @"offset": @(ivar_getOffset(iv[i])), @"value": LCSIvarValue(o, iv[i], NO) ?: [NSNull null]}];
            free(iv);
        }
        NSMutableDictionary *d = [@{@"object": LCSBoxValue("@", (void *)&o, [p[@"describe"] boolValue]), @"ivars": ivars} mutableCopy];
        return d;
    });
}
