// SPDX-License-Identifier: AGPL-3.0-or-later
// lcs_mod.h — header-only runtime for LCStudio-generated mods.
//
// Resolves hook targets DYNAMICALLY at load time (ObjC runtime -> symbol -> AOB signature over the
// live image), never from hardcoded offsets, then installs hooks with the best method available:
//   ObjC methods : method_setImplementation (works everywhere, no JIT needed)
//   C functions  : MSHookFunction (needs JIT on stock iOS) -> import rebinding fallback (no JIT,
//                  only catches calls that go through the import tables, e.g. libc/framework calls)
//   patches      : in-place write (needs JIT for __TEXT)
// Every outcome is written to Documents/LCStudio/mods/<mod>.json so failures after a game update
// are visible without a debugger, and a crash-loop guard turns the mod off after 3 failed launches.
#pragma once
#import <Foundation/Foundation.h>
#include <dlfcn.h>
#include <mach-o/dyld.h>
#include <mach-o/getsect.h>
#include <mach-o/loader.h>
#include <mach-o/nlist.h>
#include <mach/mach.h>
#include <objc/runtime.h>
#include <string.h>
#include <stdatomic.h>
#include <libkern/OSCacheControl.h>
#include <sys/types.h>
#if __has_include(<ptrauth.h>)
#include <ptrauth.h>
#endif

#ifndef LCS_MOD_NAME
#define LCS_MOD_NAME "mod"
#endif

#if __has_feature(ptrauth_calls)
#define LCS_STRIP(p) ptrauth_strip((void *)(p), ptrauth_key_asia)
#define LCS_SIGN_FN(p) ptrauth_sign_unauthenticated(LCS_STRIP(p), ptrauth_key_asia, 0)
#else
#define LCS_STRIP(p) ((void *)(p))
#define LCS_SIGN_FN(p) ((void *)(p))
#endif

typedef struct {
    const char *id;
    const char *objc;      // "-[Class sel:]" / "+[Class sel]" or NULL
    const char *symbol;    // "_name" or NULL
    const char *bytes;     // signature hex (masked) or NULL
    const char *mask;      // mask hex (same length) or NULL = all bits
    long offset;           // hook address = match + offset
    long func_offset;      // for objc/symbol targets: offset of the hook inside the function
    const char *image;     // image basename; NULL = main executable
} lcs_target;

static NSMutableArray *lcs__report;
static NSString *lcs__dir;
static const struct mach_header_64 *lcs__main;
static intptr_t lcs__main_slide;

static void lcs_log(NSDictionary *entry) {
    if (!lcs__report) lcs__report = [NSMutableArray array];
    @synchronized (lcs__report) {
        [lcs__report addObject:entry];
        NSDictionary *doc = @{@"mod": @LCS_MOD_NAME, @"time": @([[NSDate date] timeIntervalSince1970]),
                              @"bundle_id": NSBundle.mainBundle.bundleIdentifier ?: @"?", @"hooks": lcs__report};
        NSData *d = [NSJSONSerialization dataWithJSONObject:doc options:NSJSONWritingPrettyPrinted error:nil];
        [d writeToFile:[lcs__dir stringByAppendingPathComponent:@LCS_MOD_NAME ".json"] atomically:YES];
    }
    NSLog(@"[LCS:%s] %@", LCS_MOD_NAME, entry);
}

static bool lcs_has_jit(void) {
    int flags = 0;
    extern int csops(pid_t, unsigned int, void *, size_t);
    if (csops(getpid(), 0, &flags, sizeof(flags)) != 0) return false;
    return (flags & 0x10000000) != 0;   // CS_DEBUGGED: code pages may be modified
}

static const struct mach_header_64 *lcs_image(const char *name, intptr_t *slide) {
    if (!name) { if (slide) *slide = lcs__main_slide; return lcs__main; }
    for (uint32_t i = 0; i < _dyld_image_count(); i++) {
        const char *p = _dyld_get_image_name(i);
        const char *b = strrchr(p, '/');
        if (strcmp(b ? b + 1 : p, name) == 0) {
            if (slide) *slide = _dyld_get_image_vmaddr_slide(i);
            return (const struct mach_header_64 *)_dyld_get_image_header(i);
        }
    }
    return NULL;
}

static int lcs__hex(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static size_t lcs__unhex(const char *s, uint8_t *out, size_t cap) {
    size_t n = 0;
    while (s && *s && n < cap) {
        while (*s == ' ') s++;
        if (!s[0] || !s[1]) break;
        int a = lcs__hex(s[0]), b = lcs__hex(s[1]);
        out[n++] = (a < 0 || b < 0) ? 0 : (uint8_t)(a << 4 | b);
        s += 2;
    }
    return n;
}

// masked AOB scan over __TEXT,__text of an image; returns the unique hit or NULL (count in *hits)
static void *lcs_scan(const struct mach_header_64 *mh, const char *bytes, const char *mask, int *hits) {
    uint8_t pat[512], msk[512];
    size_t n = lcs__unhex(bytes, pat, sizeof pat);
    if (mask) lcs__unhex(mask, msk, sizeof msk); else memset(msk, 0xFF, n);
    unsigned long size = 0;
    uint8_t *text = getsectiondata(mh, "__TEXT", "__text", &size);
    *hits = 0;
    if (!text || !n || size < n) return NULL;
    // anchor on the first fully fixed byte
    size_t a = 0;
    while (a < n && msk[a] != 0xFF) a++;
    void *found = NULL;
    for (size_t i = 0; i + n <= size; i += 4) {
        if (a < n && text[i + a] != pat[a]) continue;
        size_t k = 0;
        for (; k < n; k++) if ((text[i + k] & msk[k]) != pat[k]) break;
        if (k == n) { if (++*hits == 1) found = text + i; else return NULL; }
    }
    return found;
}

static void *lcs_symbol(const struct mach_header_64 *mh, intptr_t slide, const char *name) {
    void *p = dlsym(RTLD_DEFAULT, name[0] == '_' ? name + 1 : name);
    if (p) return LCS_STRIP(p);
    // walk the image's own symtab (non-exported symbols survive in debug/unstripped builds)
    const struct load_command *lc = (const void *)(mh + 1);
    const struct symtab_command *st = NULL;
    const struct segment_command_64 *le = NULL;
    for (uint32_t i = 0; i < mh->ncmds; i++, lc = (const void *)((const char *)lc + lc->cmdsize)) {
        if (lc->cmd == LC_SYMTAB) st = (const void *)lc;
        else if (lc->cmd == LC_SEGMENT_64 && strcmp(((const struct segment_command_64 *)lc)->segname, "__LINKEDIT") == 0) le = (const void *)lc;
    }
    if (!st || !le) return NULL;
    uintptr_t base = (uintptr_t)slide + le->vmaddr - le->fileoff;
    const struct nlist_64 *syms = (const void *)(base + st->symoff);
    const char *strs = (const char *)(base + st->stroff);
    for (uint32_t i = 0; i < st->nsyms; i++) {
        if ((syms[i].n_type & N_TYPE) == N_SECT && syms[i].n_un.n_strx < st->strsize &&
            strcmp(strs + syms[i].n_un.n_strx, name) == 0)
            return (void *)(syms[i].n_value + slide);
    }
    return NULL;
}

static Method lcs_method(const char *spec, Class *outCls, SEL *outSel) {
    char cls[256] = {0}, sel[512] = {0};
    bool meta = spec[0] == '+';
    if (sscanf(spec + 2, "%255s %511[^]]", cls, sel) != 2) return NULL;
    Class c = objc_getClass(cls);
    if (!c) return NULL;
    if (meta) c = object_getClass((id)c);
    SEL s = sel_registerName(sel);
    if (outCls) *outCls = c;
    if (outSel) *outSel = s;
    return class_getInstanceMethod(c, s);
}

// resolve a target: objc -> symbol -> signature. Returns NULL (and logs) when it cannot be found
// uniquely, so a stale mod degrades to "hook skipped" instead of patching the wrong code.
static void *lcs_resolve(const lcs_target *t) {
    intptr_t slide = 0;
    const struct mach_header_64 *mh = lcs_image(t->image, &slide);
    if (!mh) { lcs_log(@{@"id": @(t->id), @"status": @"image_missing"}); return NULL; }
    void *addr = NULL;
    NSString *via = nil;
    if (t->objc) {
        Method m = lcs_method(t->objc, NULL, NULL);
        if (m) { addr = (char *)LCS_STRIP(method_getImplementation(m)) + t->func_offset; via = @"objc"; }
    }
    if (!addr && t->symbol) {
        void *p = lcs_symbol(mh, slide, t->symbol);
        if (p) { addr = (char *)p + t->func_offset; via = @"symbol"; }
    }
    int hits = 0;
    void *sigaddr = NULL;
    if (t->bytes) {
        sigaddr = lcs_scan(mh, t->bytes, t->mask, &hits);
        if (sigaddr) sigaddr = (char *)sigaddr + t->offset;
        if (!addr && sigaddr) { addr = sigaddr; via = @"aob"; }
    }
    lcs_log(@{@"id": @(t->id), @"status": addr ? @"resolved" : (hits > 1 ? @"ambiguous" : @"not_found"),
              @"via": via ?: @"", @"rva": addr ? [NSString stringWithFormat:@"0x%lx", (long)((uintptr_t)addr - (uintptr_t)mh)] : @"",
              @"signature_hits": @(hits),
              @"signature_agrees": @(!t->bytes || !addr || sigaddr == addr)});
    return addr;
}

// --- import rebinding (no-JIT fallback for C functions) -----------------------------------
static bool lcs__write_ptr(void **slot, void *value) {
    vm_address_t page = (vm_address_t)slot & ~(vm_address_t)(vm_page_size - 1);
    if (vm_protect(mach_task_self(), page, vm_page_size, false, VM_PROT_READ | VM_PROT_WRITE | VM_PROT_COPY) != KERN_SUCCESS) return false;
    *slot = value;
    return true;
}

static int lcs_rebind_all(void *target, void *replacement) {
    int count = 0;
    target = LCS_STRIP(target);
    for (uint32_t i = 0; i < _dyld_image_count(); i++) {
        const struct mach_header_64 *mh = (const void *)_dyld_get_image_header(i);
        const char *names[] = {"__got", "__la_symbol_ptr", "__auth_got", "__nl_symbol_ptr"};
        const char *segs[] = {"__DATA_CONST", "__DATA", "__AUTH_CONST", "__DATA_DIRTY"};
        for (int s = 0; s < 4; s++) for (int n = 0; n < 4; n++) {
            unsigned long size = 0;
            void **p = (void **)getsectiondata(mh, segs[s], names[n], &size);
            if (!p) continue;
            for (unsigned long k = 0; k < size / sizeof(void *); k++) {
                if (LCS_STRIP(p[k]) == target) {
                    void *v = replacement;
#if __has_feature(ptrauth_calls)
                    if (strcmp(names[n], "__auth_got") == 0) v = ptrauth_sign_unauthenticated(LCS_STRIP(replacement), ptrauth_key_asia, &p[k]);
#endif
                    if (lcs__write_ptr(&p[k], v)) count++;
                }
            }
        }
    }
    return count;
}

static bool lcs_hook_function(const char *id, void *addr, void *replacement, void **orig) {
    if (!addr) return false;
    typedef void (*hookfn)(void *, void *, void **);
    hookfn MSHookFunction_ = (hookfn)dlsym(RTLD_DEFAULT, "MSHookFunction");
    if (MSHookFunction_ && lcs_has_jit()) {
        MSHookFunction_(addr, replacement, orig);
        lcs_log(@{@"id": @(id), @"status": @"hooked", @"method": @"inline"});
        return true;
    }
    *orig = LCS_SIGN_FN(addr);
    int n = lcs_rebind_all(addr, replacement);
    lcs_log(@{@"id": @(id), @"status": n ? @"hooked" : @"needs_jit", @"method": @"rebind", @"slots": @(n),
              @"hint": n ? @"only calls through import tables are hooked" : @"enable JIT for inline hooks of internal functions"});
    return n > 0;
}

static bool lcs_hook_objc(const char *id, const char *spec, IMP replacement, IMP *orig) {
    Class c; SEL s;
    Method m = lcs_method(spec, &c, &s);
    if (!m) { lcs_log(@{@"id": @(id), @"status": @"not_found", @"objc": @(spec)}); return false; }
    // add to the class itself first so a superclass implementation isn't replaced for every subclass
    IMP cur = method_getImplementation(m);
    if (class_addMethod(c, s, replacement, method_getTypeEncoding(m))) *orig = cur;
    else *orig = method_setImplementation(m, replacement);
    lcs_log(@{@"id": @(id), @"status": @"hooked", @"method": @"objc", @"types": @(method_getTypeEncoding(m) ?: "")});
    return true;
}

static bool lcs_patch(const char *id, void *addr, const char *bytes_hex, const char *expect_hex) {
    if (!addr) return false;
    uint8_t b[256], e[256];
    size_t n = lcs__unhex(bytes_hex, b, sizeof b);
    size_t ne = expect_hex ? lcs__unhex(expect_hex, e, sizeof e) : 0;
    if (ne && memcmp(addr, e, ne) != 0) {
        lcs_log(@{@"id": @(id), @"status": @"original_mismatch", @"hint": @"code at the patch site changed; re-run `lcstudio hooks update`"});
        return false;
    }
    if (!lcs_has_jit()) { lcs_log(@{@"id": @(id), @"status": @"needs_jit"}); return false; }
    vm_address_t page = (vm_address_t)addr & ~(vm_address_t)(vm_page_size - 1);
    vm_size_t len = ((vm_address_t)addr + n - page + vm_page_size - 1) & ~(vm_page_size - 1);
    if (vm_protect(mach_task_self(), page, len, false, VM_PROT_READ | VM_PROT_WRITE | VM_PROT_COPY) != KERN_SUCCESS) {
        lcs_log(@{@"id": @(id), @"status": @"protect_failed"});
        return false;
    }
    memcpy(addr, b, n);
    vm_protect(mach_task_self(), page, len, false, VM_PROT_READ | VM_PROT_EXECUTE);
    sys_icache_invalidate(addr, n);
    lcs_log(@{@"id": @(id), @"status": @"patched"});
    return true;
}

// call first from the mod constructor. Returns false (skip everything) when the bundle id doesn't
// match or the crash-loop guard tripped.
static bool lcs_mod_begin(const char *bundle_id) {
    NSString *docs = NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES).firstObject;
    lcs__dir = [docs stringByAppendingPathComponent:@"LCStudio/mods"];
    [NSFileManager.defaultManager createDirectoryAtPath:lcs__dir withIntermediateDirectories:YES attributes:nil error:nil];
    lcs__main = (const struct mach_header_64 *)_dyld_get_image_header(0);
    lcs__main_slide = _dyld_get_image_vmaddr_slide(0);
    // LiveContainer: the guest executable isn't image 0 (LiveContainer is); find the image whose
    // path is the main bundle's executable.
    NSString *exe = NSBundle.mainBundle.executablePath;
    for (uint32_t i = 0; exe && i < _dyld_image_count(); i++) {
        if ([exe isEqualToString:@(_dyld_get_image_name(i))] ||
            [exe.stringByResolvingSymlinksInPath isEqualToString:@(_dyld_get_image_name(i)).stringByResolvingSymlinksInPath]) {
            lcs__main = (const void *)_dyld_get_image_header(i);
            lcs__main_slide = _dyld_get_image_vmaddr_slide(i);
            break;
        }
    }
    NSString *bid = NSBundle.mainBundle.bundleIdentifier;
    if (bundle_id && bid && ![bid isEqualToString:@(bundle_id)]) return false;
    NSString *guard = [lcs__dir stringByAppendingPathComponent:@LCS_MOD_NAME ".launching"];
    int n = [[NSString stringWithContentsOfFile:guard encoding:NSUTF8StringEncoding error:nil] intValue];
    if (n >= 3 || [NSFileManager.defaultManager fileExistsAtPath:[docs stringByAppendingPathComponent:@"LCStudio/safe_mode"]]) {
        lcs_log(@{@"id": @"*", @"status": @"disabled", @"reason": n >= 3 ? @"crash loop (3 launches without settling); delete the .launching file to retry" : @"safe_mode file present"});
        return false;
    }
    [[NSString stringWithFormat:@"%d", n + 1] writeToFile:guard atomically:YES encoding:NSUTF8StringEncoding error:nil];
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, 15 * NSEC_PER_SEC), dispatch_get_main_queue(), ^{
        [NSFileManager.defaultManager removeItemAtPath:guard error:nil];   // survived 15 s: settled
    });
    return true;
}
