// SPDX-License-Identifier: AGPL-3.0-or-later
#include "lcs_native.h"
#include <dlfcn.h>
#include <mach-o/dyld.h>
#include <mach-o/getsect.h>
#include <mach-o/loader.h>
#include <mach/mach.h>
#include <libkern/OSCacheControl.h>
#include <os/lock.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <string.h>
#include <sys/time.h>
#include <unistd.h>
#if __has_include(<ptrauth.h>)
#include <ptrauth.h>
#endif

#if __has_feature(ptrauth_calls)
#define STRIP(p) ((uint64_t)ptrauth_strip((void *)(uintptr_t)(p), ptrauth_key_asia))
#else
#define STRIP(p) ((uint64_t)(uintptr_t)(p))
#endif

extern int csops(pid_t pid, unsigned int ops, void *useraddr, size_t usersize);

// ===================================================================== memory
bool lcs_mem_read(uint64_t addr, void *out, size_t len) {
    if (!len) return true;
    vm_size_t got = 0;
    kern_return_t kr = vm_read_overwrite(mach_task_self(), (vm_address_t)addr, (vm_size_t)len, (vm_address_t)out, &got);
    return kr == KERN_SUCCESS && got == len;
}

bool lcs_mem_prot(uint64_t addr, int *prot) {
    vm_address_t a = (vm_address_t)addr;
    vm_size_t size = 0;
    vm_region_basic_info_data_64_t info;
    mach_msg_type_number_t cnt = VM_REGION_BASIC_INFO_COUNT_64;
    mach_port_t obj = MACH_PORT_NULL;
    if (vm_region_64(mach_task_self(), &a, &size, VM_REGION_BASIC_INFO_64, (vm_region_info_t)&info, &cnt, &obj) != KERN_SUCCESS) return false;
    if (a > addr) return false;   // addr is in a hole before the next region
    if (prot) *prot = info.protection;
    return true;
}

static int protect_range(uint64_t addr, size_t len, vm_prot_t prot) {
    vm_address_t page = (vm_address_t)addr & ~(vm_address_t)(vm_page_size - 1);
    vm_size_t span = (((vm_address_t)addr + len) - page + vm_page_size - 1) & ~(vm_size_t)(vm_page_size - 1);
    return vm_protect(mach_task_self(), page, span, false, prot);
}

int lcs_mem_write(uint64_t addr, const void *data, size_t len, char *err, size_t errlen) {
    int prot = 0;
    for (size_t off = 0; off < len; off += vm_page_size) {
        int p;
        if (!lcs_mem_prot(addr + off, &p)) { snprintf(err, errlen, "address 0x%llx is not mapped", (unsigned long long)(addr + off)); return -1; }
        prot |= p;
    }
    if (!lcs_mem_prot(addr + len - 1, NULL)) { snprintf(err, errlen, "range end not mapped"); return -1; }
    if (prot & VM_PROT_EXECUTE) { snprintf(err, errlen, "executable page: use `patch` (needs JIT)"); return -1; }
    if (prot & VM_PROT_WRITE) {
        if (vm_write(mach_task_self(), (vm_address_t)addr, (vm_offset_t)data, (mach_msg_type_number_t)len) == KERN_SUCCESS) return 0;
    }
    // read-only data (e.g. __DATA_CONST): make writable, write, restore
    if (protect_range(addr, len, VM_PROT_READ | VM_PROT_WRITE) != KERN_SUCCESS &&
        protect_range(addr, len, VM_PROT_READ | VM_PROT_WRITE | VM_PROT_COPY) != KERN_SUCCESS) {
        snprintf(err, errlen, "vm_protect(RW) failed"); return -1;
    }
    kern_return_t kr = vm_write(mach_task_self(), (vm_address_t)addr, (vm_offset_t)data, (mach_msg_type_number_t)len);
    if (!(prot & VM_PROT_WRITE)) protect_range(addr, len, (vm_prot_t)prot);
    if (kr != KERN_SUCCESS) { snprintf(err, errlen, "vm_write failed (%d)", kr); return -1; }
    return 0;
}

int lcs_mem_patch(uint64_t addr, const void *data, size_t len, char *err, size_t errlen) {
    int prot = 0;
    if (!lcs_mem_prot(addr, &prot)) { snprintf(err, errlen, "address not mapped"); return -1; }
    if (!(prot & VM_PROT_EXECUTE)) return lcs_mem_write(addr, data, len, err, errlen);
    if (!lcs_has_jit()) {
        snprintf(err, errlen, "needs_jit: code pages are immutable without JIT (enable JIT for this app in LiveContainer via SideStore/StikDebug)");
        return -1;
    }
    if (protect_range(addr, len, VM_PROT_READ | VM_PROT_WRITE | VM_PROT_COPY) != KERN_SUCCESS) {
        snprintf(err, errlen, "vm_protect(RW|COPY) refused even with JIT (TXM devices need the JIT script mode)");
        return -1;
    }
    memcpy((void *)(uintptr_t)addr, data, len);
    protect_range(addr, len, VM_PROT_READ | VM_PROT_EXECUTE);
    sys_icache_invalidate((void *)(uintptr_t)addr, len);
    return 0;
}

size_t lcs_mem_regions(lcs_region *out, size_t max) {
    size_t n = 0;
    vm_address_t a = 0;
    while (n < max) {
        vm_size_t size = 0;
        natural_t depth = 0;
        vm_region_submap_info_data_64_t info;
        mach_msg_type_number_t cnt = VM_REGION_SUBMAP_INFO_COUNT_64;
        if (vm_region_recurse_64(mach_task_self(), &a, &size, &depth, (vm_region_recurse_info_t)&info, &cnt) != KERN_SUCCESS) break;
        out[n].start = a; out[n].end = a + size; out[n].prot = info.protection; out[n].maxprot = info.max_protection;
        out[n].tag = info.user_tag; out[n].share = info.share_mode;
        n++;
        a += size;
    }
    return n;
}

// ===================================================================== process
uint32_t lcs_cs_flags(void) {
    uint32_t flags = 0;
    if (csops(getpid(), 0 /* CS_OPS_STATUS */, &flags, sizeof flags) != 0) return 0;
    return flags;
}

bool lcs_has_jit(void) { return (lcs_cs_flags() & 0x10000000 /* CS_DEBUGGED */) != 0; }

double lcs_now(void) { struct timeval tv; gettimeofday(&tv, NULL); return tv.tv_sec + tv.tv_usec / 1e6; }

static _Atomic uint64_t g_seq = 1;
uint64_t lcs_next_seq(void) { return atomic_fetch_add(&g_seq, 1); }

// ===================================================================== ring
#define RING 8192
static lcs_cevent g_ring[RING];
static size_t g_ring_head, g_ring_count;
static os_unfair_lock g_ring_lock = OS_UNFAIR_LOCK_INIT;

static void ring_push(const lcs_cevent *e) {
    os_unfair_lock_lock(&g_ring_lock);
    g_ring[(g_ring_head + g_ring_count) % RING] = *e;
    if (g_ring_count < RING) g_ring_count++;
    else g_ring_head = (g_ring_head + 1) % RING;   // overwrite oldest
    os_unfair_lock_unlock(&g_ring_lock);
}

size_t lcs_ring_drain(lcs_cevent *out, size_t max) {
    os_unfair_lock_lock(&g_ring_lock);
    size_t n = g_ring_count < max ? g_ring_count : max;
    for (size_t i = 0; i < n; i++) out[i] = g_ring[(g_ring_head + i) % RING];
    g_ring_head = (g_ring_head + n) % RING;
    g_ring_count -= n;
    os_unfair_lock_unlock(&g_ring_lock);
    return n;
}

// ===================================================================== C hooks
uint64_t lcs_thunk_orig[LCS_NSLOTS];                 // read by the trampolines (lcs_thunks.S)
extern const uint64_t lcs_thunk_table[LCS_NSLOTS];   // trampoline entry points
static lcs_cslot g_slots[LCS_NSLOTS];
static pthread_mutex_t g_slot_mu = PTHREAD_MUTEX_INITIALIZER;
static _Thread_local int t_in_handler;

typedef struct { uint64_t win_start; uint32_t n; } rate_t;
static rate_t g_rate[LCS_NSLOTS];

// called by every trampoline. regs: x0..x7 (0..7), x8 (8), pad (9), q0..q7 (16 bytes each from byte 80)
// return 1 = skip the original and return regs[0]/q0; 0 = continue into the original.
int lcs_thunk_handler(uint64_t slot, uint64_t *regs, uint64_t lr);
int lcs_thunk_handler(uint64_t slot, uint64_t *regs, uint64_t lr) {
    if (slot >= LCS_NSLOTS) return 0;
    lcs_cslot *s = &g_slots[slot];
    int act = s->action;
    if (t_in_handler || act == LCS_ACT_PASS) return 0;
    t_in_handler = 1;
    __atomic_add_fetch(&s->calls, 1, __ATOMIC_RELAXED);
    // rate limit: at most 500 events per slot per second; the rest are only counted
    uint64_t sec = (uint64_t)lcs_now();
    rate_t *r = &g_rate[slot];
    if (r->win_start != sec) { r->win_start = sec; r->n = 0; }
    if (++r->n <= 500) {
        lcs_cevent e;
        e.seq = lcs_next_seq(); e.time = lcs_now(); e.slot = (int)slot; e.lr = STRIP(lr);
        for (int i = 0; i < 8; i++) e.x[i] = regs[i];
        for (int i = 0; i < 4; i++) memcpy(&e.d[i], (uint8_t *)regs + 80 + 16 * i, 8);
        pthread_threadid_np(NULL, &e.tid);
        ring_push(&e);
    } else {
        __atomic_add_fetch(&s->dropped, 1, __ATOMIC_RELAXED);
    }
    int skip = 0;
    if (act == LCS_ACT_RETURN || act == LCS_ACT_BLOCK) {
        uint64_t v = act == LCS_ACT_RETURN ? s->retval : 0;
        if (s->retval_float) memcpy((uint8_t *)regs + 80, &v, 8);
        else regs[0] = v;
        skip = 1;
    }
    t_in_handler = 0;
    return skip;
}

static bool write_ptr(void **slot, void *value) {
    vm_address_t page = (vm_address_t)slot & ~(vm_address_t)(vm_page_size - 1);
    int prot = 0;
    lcs_mem_prot((uint64_t)(uintptr_t)slot, &prot);
    if (!(prot & VM_PROT_WRITE) &&
        vm_protect(mach_task_self(), page, vm_page_size, false, VM_PROT_READ | VM_PROT_WRITE | VM_PROT_COPY) != KERN_SUCCESS)
        return false;
    *slot = value;
    return true;
}

int lcs_rebind(uint64_t target, uint64_t replacement) {
    static const char *segs[] = {"__DATA_CONST", "__DATA", "__AUTH_CONST", "__DATA_DIRTY", "__AUTH"};
    static const char *sects[] = {"__got", "__la_symbol_ptr", "__auth_got", "__nl_symbol_ptr", "__auth_ptr"};
    Dl_info self;
    dladdr((const void *)&lcs_rebind, &self);
    int count = 0;
    target = STRIP(target);
    for (uint32_t i = 0; i < _dyld_image_count(); i++) {
        const struct mach_header_64 *mh = (const void *)_dyld_get_image_header(i);
        if ((const void *)mh == self.dli_fbase) continue;          // never rebind our own imports
        for (size_t s = 0; s < sizeof segs / sizeof *segs; s++) for (size_t k = 0; k < sizeof sects / sizeof *sects; k++) {
            unsigned long size = 0;
            void **p = (void **)getsectiondata(mh, segs[s], sects[k], &size);
            if (!p) continue;
            for (unsigned long j = 0; j < size / sizeof(void *); j++) {
                if (STRIP(p[j]) != target) continue;
                void *v = (void *)(uintptr_t)replacement;
#if __has_feature(ptrauth_calls)
                if (strncmp(sects[k], "__auth", 6) == 0) v = ptrauth_sign_unauthenticated(ptrauth_strip(v, ptrauth_key_asia), ptrauth_key_asia, &p[j]);
#endif
                if (write_ptr(&p[j], v)) count++;
            }
        }
    }
    return count;
}

int lcs_chook_install(uint64_t target, const char *name, int mode, lcs_action action, uint64_t retval,
                      bool retval_float, char *err, size_t errlen) {
    target = STRIP(target);
    pthread_mutex_lock(&g_slot_mu);
    int slot = -1;
    for (int i = 0; i < LCS_NSLOTS; i++) {
        if (g_slots[i].used && g_slots[i].target == target && g_slots[i].action != LCS_ACT_PASS) {
            snprintf(err, errlen, "0x%llx is already hooked (slot %d)", (unsigned long long)target, i);
            pthread_mutex_unlock(&g_slot_mu); return -1;
        }
    }
    // reuse a detached inline slot for the same target (inline hooks can't be removed, only bypassed)
    for (int i = 0; i < LCS_NSLOTS && slot < 0; i++)
        if (g_slots[i].used && g_slots[i].target == target && g_slots[i].action == LCS_ACT_PASS) slot = i;
    if (slot >= 0) {
        lcs_cslot *s = &g_slots[slot];
        s->retval = retval; s->retval_float = retval_float; s->calls = 0; s->dropped = 0;
        snprintf(s->name, sizeof s->name, "%s", name ? name : "");
        s->action = action;
        pthread_mutex_unlock(&g_slot_mu);
        return slot;
    }
    for (int i = 0; i < LCS_NSLOTS && slot < 0; i++) if (!g_slots[i].used) slot = i;
    if (slot < 0) { snprintf(err, errlen, "all %d hook slots in use", LCS_NSLOTS); pthread_mutex_unlock(&g_slot_mu); return -1; }
    lcs_cslot *s = &g_slots[slot];
    memset(s, 0, sizeof *s);
    s->target = target; s->action = LCS_ACT_PASS; s->retval = retval; s->retval_float = retval_float;
    snprintf(s->name, sizeof s->name, "%s", name ? name : "");
    snprintf(s->id, sizeof s->id, "c%d", slot);
    void *thunk = (void *)(uintptr_t)lcs_thunk_table[slot];
#if __has_feature(ptrauth_calls)
    thunk = ptrauth_sign_unauthenticated(ptrauth_strip(thunk, ptrauth_key_asia), ptrauth_key_asia, 0);
#endif
    typedef void (*ms_t)(void *, void *, void **);
    ms_t ms = (ms_t)dlsym(RTLD_DEFAULT, "MSHookFunction");
    bool jit = lcs_has_jit();
    if (mode == 0) mode = (ms && jit) ? LCS_MODE_INLINE : LCS_MODE_REBIND;
    if (mode == LCS_MODE_INLINE) {
        if (!ms) { snprintf(err, errlen, "MSHookFunction not available (CydiaSubstrate/ElleKit not loaded)"); pthread_mutex_unlock(&g_slot_mu); return -1; }
        if (!jit) { snprintf(err, errlen, "needs_jit: inline hooks rewrite code; enable JIT or use mode=rebind for imported functions"); pthread_mutex_unlock(&g_slot_mu); return -1; }
        void *orig = NULL;
        lcs_thunk_orig[slot] = 0;
        ms((void *)(uintptr_t)target, thunk, &orig);
        if (!orig) { snprintf(err, errlen, "MSHookFunction returned no trampoline"); pthread_mutex_unlock(&g_slot_mu); return -1; }
        lcs_thunk_orig[slot] = STRIP(orig);
    } else {
        lcs_thunk_orig[slot] = target;
        s->rebound_slots = lcs_rebind(target, (uint64_t)(uintptr_t)thunk);
        if (!s->rebound_slots) {
            snprintf(err, errlen, "rebind found no import pointer to 0x%llx: it is only called directly (internal function); enable JIT for an inline hook",
                     (unsigned long long)target);
            pthread_mutex_unlock(&g_slot_mu); return -1;
        }
    }
    s->mode = (lcs_mode)mode;
    s->used = true;
    __atomic_store_n(&s->action, action, __ATOMIC_RELEASE);
    pthread_mutex_unlock(&g_slot_mu);
    return slot;
}

int lcs_chook_remove(int slot, char *err, size_t errlen) {
    if (slot < 0 || slot >= LCS_NSLOTS || !g_slots[slot].used) { snprintf(err, errlen, "no such hook"); return -1; }
    lcs_cslot *s = &g_slots[slot];
    pthread_mutex_lock(&g_slot_mu);
    if (s->mode == LCS_MODE_REBIND) {
        lcs_rebind(lcs_thunk_table[slot], s->target);
        s->used = false;
    } else {
        s->action = LCS_ACT_PASS;   // trampoline stays but forwards straight to the original
    }
    pthread_mutex_unlock(&g_slot_mu);
    return 0;
}

lcs_cslot *lcs_chook_slot(int slot) { return (slot >= 0 && slot < LCS_NSLOTS) ? &g_slots[slot] : NULL; }
