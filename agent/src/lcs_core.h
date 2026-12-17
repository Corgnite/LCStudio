// SPDX-License-Identifier: AGPL-3.0-or-later
// LCStudio agent — portable C core (no Apple APIs): SHA-256, AOB patterns, ARM64 decode,
// Mach-O parsing of an image that is mapped in memory. Unit-tested on Linux (agent/tests).
#pragma once
#include <stddef.h>
#include <stdint.h>
#include <stdbool.h>

#ifdef __cplusplus
extern "C" {
#endif

// ---------------------------------------------------------------- sha256
typedef struct { uint32_t h[8]; uint64_t len; uint8_t buf[64]; size_t n; } lcs_sha256_ctx;
void lcs_sha256_init(lcs_sha256_ctx *c);
void lcs_sha256_update(lcs_sha256_ctx *c, const void *data, size_t len);
void lcs_sha256_final(lcs_sha256_ctx *c, uint8_t out[32]);
void lcs_hex(const uint8_t *in, size_t n, char *out);   // out: 2n+1

// ---------------------------------------------------------------- patterns
typedef struct { uint8_t *data; uint8_t *mask; size_t len; size_t anchor_off, anchor_len; } lcs_pattern;
// text: "FD 7B ?? A9 9?" (or contiguous hex); mask_hex: optional precise bit mask (hex)
// returns 0 on success, -1 on syntax error (err filled)
int lcs_pattern_parse(lcs_pattern *p, const char *text, const char *mask_hex, char *err, size_t errlen);
void lcs_pattern_free(lcs_pattern *p);
// scan [buf, buf+len) ; offsets relative to buf ; align: 1 or 4 ; returns hit count (<= max stored)
size_t lcs_scan(const uint8_t *buf, size_t len, const lcs_pattern *p, size_t align,
                size_t *hits, size_t max_hits);

// ---------------------------------------------------------------- arm64
typedef enum {
    LCS_I_OTHER = 0, LCS_I_B, LCS_I_BL, LCS_I_BCOND, LCS_I_CBZ, LCS_I_TBZ, LCS_I_ADR, LCS_I_ADRP,
    LCS_I_LDR_LIT, LCS_I_ADD_IMM, LCS_I_LDST_UIMM, LCS_I_RET, LCS_I_BR, LCS_I_BLR
} lcs_ikind;
typedef struct {
    uint64_t addr; uint32_t word; lcs_ikind kind;
    bool has_target; uint64_t target;
    int rd, rn; uint64_t imm; uint32_t mask;
} lcs_insn;
void lcs_decode(uint32_t word, uint64_t addr, lcs_insn *out);
const char *lcs_ikind_name(lcs_ikind k);
// decode n words and resolve ADRP+ADD/LDR pairs (sets target + masks imm12) — like arm64.analyze()
void lcs_analyze(const uint8_t *code, size_t n_insns, uint64_t addr, lcs_insn *out);
// render one instruction as text (fallback disassembly)
void lcs_insn_text(const lcs_insn *i, char *out, size_t len);

// ---------------------------------------------------------------- mach-o in memory
typedef struct {
    char segname[17], sectname[17];
    uint64_t addr;      // live address (slid)
    uint64_t size;
    uint32_t flags;
} lcs_section;

typedef struct {
    char name[17];
    uint64_t vmaddr;    // unslid
    uint64_t addr;      // live
    uint64_t vmsize, fileoff, filesize;
    int initprot, maxprot;
    uint32_t nsects;
} lcs_segment;

typedef struct {
    const uint8_t *header;   // live mach_header_64
    intptr_t slide;
    uint32_t cputype, cpusubtype, filetype, ncmds;
    lcs_segment segs[32]; int nsegs;
    lcs_section sects[256]; int nsects;
    uint8_t uuid[16]; bool has_uuid;
    bool encrypted; uint32_t cryptid;
    // linkedit-derived (live pointers; NULL when absent)
    const uint8_t *symtab; uint32_t nsyms;
    const char *strtab; uint32_t strsize;
    const uint8_t *exports; uint32_t exports_size;
    const uint8_t *fstarts; uint32_t fstarts_size;
    uint64_t text_vmaddr;    // unslid __TEXT vmaddr
} lcs_image_info;

// parse an image mapped at `header` with `slide`; `max_len` bounds load-command parsing.
int lcs_image_parse(const uint8_t *header, intptr_t slide, lcs_image_info *out);
const lcs_section *lcs_image_section(const lcs_image_info *im, const char *seg, const char *sect);
void lcs_uuid_string(const uint8_t uuid[16], char out[37]);
// SHA-256 over every __TEXT section's live bytes (see lcstudio.macho.MachO.code_sha256)
void lcs_image_code_sha256(const lcs_image_info *im, char out_hex[65]);

typedef int (*lcs_symbol_cb)(void *ctx, const char *name, uint64_t live_addr, int kind);  // return !=0 to stop
enum { LCS_SYM_LOCAL = 0, LCS_SYM_EXTERNAL = 1, LCS_SYM_EXPORT = 2 };
void lcs_image_symbols(const lcs_image_info *im, lcs_symbol_cb cb, void *ctx);   // symtab
void lcs_image_exports(const lcs_image_info *im, lcs_symbol_cb cb, void *ctx);   // export trie
uint64_t lcs_image_find_symbol(const lcs_image_info *im, const char *name);       // 0 if none
// iterate LC_FUNCTION_STARTS (live addresses); returns count
size_t lcs_image_function_starts(const lcs_image_info *im, uint64_t *out, size_t max);

#ifdef __cplusplus
}
#endif
