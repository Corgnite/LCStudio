// SPDX-License-Identifier: AGPL-3.0-or-later
// Apple-only native layer: safe memory access, JIT detection, function hooks (inline / import
// rebinding) routed through pre-assembled trampolines, and the lock-protected event ring they feed.
#pragma once
#include "lcs_core.h"
#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>

#define LCS_NSLOTS 64

// ---- memory
bool lcs_mem_read(uint64_t addr, void *out, size_t len);          // never faults
int  lcs_mem_write(uint64_t addr, const void *data, size_t len, char *err, size_t errlen);  // data pages only
int  lcs_mem_patch(uint64_t addr, const void *data, size_t len, char *err, size_t errlen);  // code pages (JIT)
typedef struct { uint64_t start, end; int prot, maxprot; unsigned tag; int share; } lcs_region;
size_t lcs_mem_regions(lcs_region *out, size_t max);
bool lcs_mem_prot(uint64_t addr, int *prot);                      // false if unmapped

// ---- process
bool lcs_has_jit(void);
uint32_t lcs_cs_flags(void);

// ---- function hooks
typedef enum { LCS_ACT_TRACE = 0, LCS_ACT_RETURN = 1, LCS_ACT_BLOCK = 2, LCS_ACT_PASS = 3 } lcs_action;
typedef enum { LCS_MODE_INLINE = 1, LCS_MODE_REBIND = 2 } lcs_mode;
typedef struct {
    bool used;
    char id[32];
    char name[160];
    uint64_t target;
    lcs_mode mode;
    volatile int action;
    uint64_t retval;
    bool retval_float;
    volatile uint64_t calls;
    volatile uint64_t dropped;
    int rebound_slots;
} lcs_cslot;

// mode: 0 = auto (inline when JIT + MSHookFunction, else rebind). Returns slot index or -1.
int lcs_chook_install(uint64_t target, const char *name, int mode, lcs_action action, uint64_t retval,
                      bool retval_float, char *err, size_t errlen);
int lcs_chook_remove(int slot, char *err, size_t errlen);
lcs_cslot *lcs_chook_slot(int slot);
int lcs_rebind(uint64_t target, uint64_t replacement);           // # of GOT/lazy pointers rewritten

// ---- event ring (C hooks write here without allocating; the agent drains it)
typedef struct {
    uint64_t seq;
    double time;
    int slot;
    uint64_t x[8];
    double d[4];
    uint64_t lr;
    uint64_t tid;
} lcs_cevent;
size_t lcs_ring_drain(lcs_cevent *out, size_t max);
uint64_t lcs_next_seq(void);
double lcs_now(void);
