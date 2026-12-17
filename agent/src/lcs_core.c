// SPDX-License-Identifier: AGPL-3.0-or-later
#include "lcs_core.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>

// ================================================================== SHA-256
static const uint32_t K[64] = {
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2};
#define ROR(x, n) (((x) >> (n)) | ((x) << (32 - (n))))

static void sha_block(lcs_sha256_ctx *c, const uint8_t *p) {
    uint32_t w[64], a, b, d, e, f, g, h, cc, t1, t2;
    for (int i = 0; i < 16; i++) w[i] = (uint32_t)p[i * 4] << 24 | (uint32_t)p[i * 4 + 1] << 16 | (uint32_t)p[i * 4 + 2] << 8 | p[i * 4 + 3];
    for (int i = 16; i < 64; i++) {
        uint32_t s0 = ROR(w[i - 15], 7) ^ ROR(w[i - 15], 18) ^ (w[i - 15] >> 3);
        uint32_t s1 = ROR(w[i - 2], 17) ^ ROR(w[i - 2], 19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }
    a = c->h[0]; b = c->h[1]; cc = c->h[2]; d = c->h[3]; e = c->h[4]; f = c->h[5]; g = c->h[6]; h = c->h[7];
    for (int i = 0; i < 64; i++) {
        t1 = h + (ROR(e, 6) ^ ROR(e, 11) ^ ROR(e, 25)) + ((e & f) ^ (~e & g)) + K[i] + w[i];
        t2 = (ROR(a, 2) ^ ROR(a, 13) ^ ROR(a, 22)) + ((a & b) ^ (a & cc) ^ (b & cc));
        h = g; g = f; f = e; e = d + t1; d = cc; cc = b; b = a; a = t1 + t2;
    }
    c->h[0] += a; c->h[1] += b; c->h[2] += cc; c->h[3] += d; c->h[4] += e; c->h[5] += f; c->h[6] += g; c->h[7] += h;
}

void lcs_sha256_init(lcs_sha256_ctx *c) {
    static const uint32_t iv[8] = {0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19};
    memcpy(c->h, iv, sizeof iv);
    c->len = 0; c->n = 0;
}

void lcs_sha256_update(lcs_sha256_ctx *c, const void *data, size_t len) {
    const uint8_t *p = data;
    c->len += len;
    if (c->n) {
        size_t k = 64 - c->n < len ? 64 - c->n : len;
        memcpy(c->buf + c->n, p, k); c->n += k; p += k; len -= k;
        if (c->n == 64) { sha_block(c, c->buf); c->n = 0; }
    }
    while (len >= 64) { sha_block(c, p); p += 64; len -= 64; }
    if (len) { memcpy(c->buf, p, len); c->n = len; }
}

void lcs_sha256_final(lcs_sha256_ctx *c, uint8_t out[32]) {
    uint64_t bits = c->len * 8;
    uint8_t pad = 0x80, z = 0;
    lcs_sha256_update(c, &pad, 1);
    while (c->n != 56) lcs_sha256_update(c, &z, 1);
    uint8_t L[8];
    for (int i = 0; i < 8; i++) L[i] = (uint8_t)(bits >> (56 - 8 * i));
    lcs_sha256_update(c, L, 8);
    for (int i = 0; i < 8; i++) { out[i * 4] = c->h[i] >> 24; out[i * 4 + 1] = c->h[i] >> 16; out[i * 4 + 2] = c->h[i] >> 8; out[i * 4 + 3] = c->h[i]; }
}

void lcs_hex(const uint8_t *in, size_t n, char *out) {
    static const char *d = "0123456789abcdef";
    for (size_t i = 0; i < n; i++) { out[i * 2] = d[in[i] >> 4]; out[i * 2 + 1] = d[in[i] & 15]; }
    out[n * 2] = 0;
}

// ================================================================== patterns
static int hexv(int c) {
    if (c >= '0' && c <= '9') return c - '0';
    c = tolower(c);
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    return -1;
}

int lcs_pattern_parse(lcs_pattern *p, const char *text, const char *mask_hex, char *err, size_t errlen) {
    memset(p, 0, sizeof *p);
    size_t cap = strlen(text) / 2 + 2;
    p->data = calloc(cap, 1); p->mask = calloc(cap, 1);
    if (!p->data || !p->mask) { snprintf(err, errlen, "oom"); return -1; }
    const char *s = text;
    while (*s) {
        while (*s == ' ' || *s == ',' || *s == '\t') s++;
        if (!*s) break;
        if (s[0] == '?' && (s[1] == 0 || s[1] == ' ')) { p->data[p->len] = 0; p->mask[p->len++] = 0; s++; continue; }
        if (!s[1]) { snprintf(err, errlen, "odd number of hex digits"); lcs_pattern_free(p); return -1; }
        int hi = s[0] == '?' ? -2 : hexv(s[0]), lo = s[1] == '?' ? -2 : hexv(s[1]);
        if (hi == -1 || lo == -1) { snprintf(err, errlen, "bad token near '%.4s'", s); lcs_pattern_free(p); return -1; }
        p->data[p->len] = (uint8_t)((hi >= 0 ? hi << 4 : 0) | (lo >= 0 ? lo : 0));
        p->mask[p->len] = (uint8_t)((hi >= 0 ? 0xF0 : 0) | (lo >= 0 ? 0x0F : 0));
        p->len++; s += 2;
    }
    if (!p->len) { snprintf(err, errlen, "empty pattern"); lcs_pattern_free(p); return -1; }
    if (mask_hex && *mask_hex) {
        size_t n = 0;
        for (const char *m = mask_hex; *m && n < p->len;) {
            while (*m == ' ') m++;
            if (!m[0] || !m[1]) break;
            int a = hexv(m[0]), b = hexv(m[1]);
            if (a < 0 || b < 0) { snprintf(err, errlen, "bad mask"); lcs_pattern_free(p); return -1; }
            p->mask[n++] = (uint8_t)(a << 4 | b); m += 2;
        }
        if (n != p->len) { snprintf(err, errlen, "mask length %zu != pattern length %zu", n, p->len); lcs_pattern_free(p); return -1; }
    }
    for (size_t i = 0; i < p->len; i++) p->data[i] &= p->mask[i];
    // longest fully-fixed run = anchor for memchr/memcmp acceleration
    size_t best = 0, bo = 0, cur = 0, co = 0;
    for (size_t i = 0; i <= p->len; i++) {
        if (i < p->len && p->mask[i] == 0xFF) { if (!cur) co = i; cur++; }
        else { if (cur > best) { best = cur; bo = co; } cur = 0; }
    }
    p->anchor_off = bo; p->anchor_len = best;
    return 0;
}

void lcs_pattern_free(lcs_pattern *p) { free(p->data); free(p->mask); p->data = p->mask = NULL; p->len = 0; }

static inline bool pat_match(const uint8_t *b, const lcs_pattern *p) {
    for (size_t k = 0; k < p->len; k++) if ((b[k] & p->mask[k]) != p->data[k]) return false;
    return true;
}

size_t lcs_scan(const uint8_t *buf, size_t len, const lcs_pattern *p, size_t align, size_t *hits, size_t max_hits) {
    size_t n = 0;
    if (!p->len || len < p->len) return 0;
    if (align == 0) align = 1;
    if (p->anchor_len) {
        const uint8_t *a = p->data + p->anchor_off;
        uint8_t first = a[0];
        size_t i = p->anchor_off;
        size_t last = len - p->len + p->anchor_off;
        while (i <= last) {
            const uint8_t *q = memchr(buf + i, first, last - i + 1);
            if (!q) break;
            i = (size_t)(q - buf);
            size_t o = i - p->anchor_off;
            if ((o % align) == 0 && memcmp(q, a, p->anchor_len) == 0 && pat_match(buf + o, p)) {
                if (n < max_hits && hits) hits[n] = o;
                n++;
            }
            i++;
        }
    } else {
        for (size_t o = 0; o + p->len <= len; o += align) {
            if (pat_match(buf + o, p)) { if (n < max_hits && hits) hits[n] = o; n++; }
        }
    }
    return n;
}

// ================================================================== arm64
static int64_t sx(uint64_t v, int bits) { return (v & (1ULL << (bits - 1))) ? (int64_t)(v - (1ULL << bits)) : (int64_t)v; }

void lcs_decode(uint32_t w, uint64_t addr, lcs_insn *o) {
    memset(o, 0, sizeof *o);
    o->addr = addr; o->word = w; o->mask = 0xFFFFFFFF; o->rd = o->rn = -1;
    if ((w & 0x7C000000) == 0x14000000) {
        o->kind = (w & 0x80000000) ? LCS_I_BL : LCS_I_B; o->has_target = true;
        o->target = addr + (uint64_t)(sx(w & 0x3FFFFFF, 26) * 4); o->mask = 0xFC000000; return;
    }
    if ((w & 0xFF000010) == 0x54000000) {
        o->kind = LCS_I_BCOND; o->has_target = true; o->imm = w & 0xF;
        o->target = addr + (uint64_t)(sx((w >> 5) & 0x7FFFF, 19) * 4); o->mask = 0xFF00001F; return;
    }
    if ((w & 0x7E000000) == 0x34000000) {
        o->kind = LCS_I_CBZ; o->has_target = true; o->rd = w & 0x1F;
        o->target = addr + (uint64_t)(sx((w >> 5) & 0x7FFFF, 19) * 4); o->mask = 0xFF00001F; return;
    }
    if ((w & 0x7E000000) == 0x36000000) {
        o->kind = LCS_I_TBZ; o->has_target = true; o->rd = w & 0x1F;
        o->target = addr + (uint64_t)(sx((w >> 5) & 0x3FFF, 14) * 4); o->mask = 0xFFF8001F; return;
    }
    if ((w & 0x1F000000) == 0x10000000) {
        uint64_t imm = (((w >> 5) & 0x7FFFF) << 2) | ((w >> 29) & 3);
        o->rd = w & 0x1F; o->has_target = true; o->mask = 0x9F00001F;
        if (w & 0x80000000) { o->kind = LCS_I_ADRP; o->target = (addr & ~0xFFFULL) + (uint64_t)(sx(imm, 21) * 4096); }
        else { o->kind = LCS_I_ADR; o->target = addr + (uint64_t)sx(imm, 21); }
        return;
    }
    if ((w & 0x3B000000) == 0x18000000) {
        o->kind = LCS_I_LDR_LIT; o->rd = w & 0x1F; o->has_target = true;
        o->target = addr + (uint64_t)(sx((w >> 5) & 0x7FFFF, 19) * 4); o->mask = 0xFF00001F; return;
    }
    if ((w & 0x7F800000) == 0x11000000) {
        o->kind = LCS_I_ADD_IMM; o->rd = w & 0x1F; o->rn = (w >> 5) & 0x1F; o->imm = (w >> 10) & 0xFFF; return;
    }
    if ((w & 0x3B000000) == 0x39000000) {
        int scale = (int)(w >> 30);
        if (((w >> 26) & 1) && ((w >> 23) & 1)) scale = 4;
        o->kind = LCS_I_LDST_UIMM; o->rd = w & 0x1F; o->rn = (w >> 5) & 0x1F; o->imm = (uint64_t)((w >> 10) & 0xFFF) << scale; return;
    }
    if (w == 0xD65F03C0 || w == 0xD65F0BFF || w == 0xD65F0FFF) { o->kind = LCS_I_RET; return; }
    if ((w & 0xFFFFFC1F) == 0xD61F0000 || (w & 0xFEFFF800) == 0xD61F0800) { o->kind = LCS_I_BR; o->rn = (w >> 5) & 0x1F; return; }
    if ((w & 0xFFFFFC1F) == 0xD63F0000 || (w & 0xFEFFF800) == 0xD63F0800) { o->kind = LCS_I_BLR; o->rn = (w >> 5) & 0x1F; return; }
    o->kind = LCS_I_OTHER;
}

const char *lcs_ikind_name(lcs_ikind k) {
    static const char *n[] = {"other", "b", "bl", "bcond", "cbz", "tbz", "adr", "adrp", "ldr_lit", "add_imm", "ldst_uimm", "ret", "br", "blr"};
    return (unsigned)k < sizeof n / sizeof *n ? n[k] : "?";
}

void lcs_analyze(const uint8_t *code, size_t n, uint64_t addr, lcs_insn *out) {
    struct { bool valid; uint64_t page; size_t idx; } pages[32] = {{0}};
    for (size_t i = 0; i < n; i++) {
        uint32_t w;
        memcpy(&w, code + i * 4, 4);
        lcs_insn *o = &out[i];
        lcs_decode(w, addr + i * 4, o);
        if (o->kind == LCS_I_ADRP) { pages[o->rd].valid = true; pages[o->rd].page = o->target; pages[o->rd].idx = i; continue; }
        if ((o->kind == LCS_I_ADD_IMM || o->kind == LCS_I_LDST_UIMM) && pages[o->rn].valid) {
            if (i - pages[o->rn].idx <= 8) { o->has_target = true; o->target = pages[o->rn].page + o->imm; o->mask = 0xFFC003FF; }
            if (o->rd == o->rn) pages[o->rn].valid = false;
        } else if (o->rd >= 0 && pages[o->rd].valid && (o->kind == LCS_I_ADR || o->kind == LCS_I_LDR_LIT || o->kind == LCS_I_ADD_IMM)) {
            pages[o->rd].valid = false;
        }
        if (o->kind == LCS_I_BL || o->kind == LCS_I_BLR || o->kind == LCS_I_B || o->kind == LCS_I_BR || o->kind == LCS_I_RET)
            memset(pages, 0, sizeof pages);
    }
}

void lcs_insn_text(const lcs_insn *i, char *out, size_t len) {
    static const char *conds[] = {"eq", "ne", "hs", "lo", "mi", "pl", "vs", "vc", "hi", "ls", "ge", "lt", "gt", "le", "al", "nv"};
    switch (i->kind) {
    case LCS_I_B: snprintf(out, len, "b 0x%llx", (unsigned long long)i->target); break;
    case LCS_I_BL: snprintf(out, len, "bl 0x%llx", (unsigned long long)i->target); break;
    case LCS_I_BCOND: snprintf(out, len, "b.%s 0x%llx", conds[i->imm & 15], (unsigned long long)i->target); break;
    case LCS_I_CBZ: snprintf(out, len, "%s x%d, 0x%llx", (i->word & 0x01000000) ? "cbnz" : "cbz", i->rd, (unsigned long long)i->target); break;
    case LCS_I_TBZ: snprintf(out, len, "%s x%d, 0x%llx", (i->word & 0x01000000) ? "tbnz" : "tbz", i->rd, (unsigned long long)i->target); break;
    case LCS_I_ADR: snprintf(out, len, "adr x%d, 0x%llx", i->rd, (unsigned long long)i->target); break;
    case LCS_I_ADRP: snprintf(out, len, "adrp x%d, 0x%llx", i->rd, (unsigned long long)i->target); break;
    case LCS_I_LDR_LIT: snprintf(out, len, "ldr x%d, 0x%llx", i->rd, (unsigned long long)i->target); break;
    case LCS_I_ADD_IMM:
        if (i->has_target) snprintf(out, len, "add x%d, x%d, #0x%llx ; =0x%llx", i->rd, i->rn, (unsigned long long)i->imm, (unsigned long long)i->target);
        else snprintf(out, len, "add x%d, x%d, #0x%llx", i->rd, i->rn, (unsigned long long)i->imm);
        break;
    case LCS_I_LDST_UIMM:
        if (i->has_target) snprintf(out, len, "%s x%d, [x%d, #0x%llx] ; =0x%llx", (i->word >> 22) & 1 ? "ldr" : "str", i->rd, i->rn, (unsigned long long)i->imm, (unsigned long long)i->target);
        else snprintf(out, len, "%s x%d, [x%d, #0x%llx]", (i->word >> 22) & 1 ? "ldr" : "str", i->rd, i->rn, (unsigned long long)i->imm);
        break;
    case LCS_I_RET: snprintf(out, len, "ret"); break;
    case LCS_I_BR: snprintf(out, len, "br x%d", i->rn); break;
    case LCS_I_BLR: snprintf(out, len, "blr x%d", i->rn); break;
    default:
        if (i->word == 0xD503201F) snprintf(out, len, "nop");
        else if (i->word == 0xD503237F) snprintf(out, len, "pacibsp");
        else snprintf(out, len, ".word 0x%08x", i->word);
    }
}

// ================================================================== mach-o (in memory)
#define MH_MAGIC_64_ 0xfeedfacfu
#define LC_SEGMENT_64_ 0x19u
#define LC_SYMTAB_ 0x2u
#define LC_UUID_ 0x1bu
#define LC_ENCRYPTION_INFO_64_ 0x2cu
#define LC_FUNCTION_STARTS_ 0x26u
#define LC_DYLD_INFO_ 0x22u
#define LC_DYLD_INFO_ONLY_ 0x80000022u
#define LC_DYLD_EXPORTS_TRIE_ 0x80000033u

static uint32_t rd32(const uint8_t *p) { uint32_t v; memcpy(&v, p, 4); return v; }
static uint64_t rd64(const uint8_t *p) { uint64_t v; memcpy(&v, p, 8); return v; }

int lcs_image_parse(const uint8_t *h, intptr_t slide, lcs_image_info *im) {
    memset(im, 0, sizeof *im);
    if (!h || rd32(h) != MH_MAGIC_64_) return -1;
    im->header = h; im->slide = slide;
    im->cputype = rd32(h + 4); im->cpusubtype = rd32(h + 8); im->filetype = rd32(h + 12); im->ncmds = rd32(h + 16);
    uint32_t sizeofcmds = rd32(h + 20);
    const uint8_t *lc = h + 32, *end = h + 32 + sizeofcmds;
    uint32_t symoff = 0, stroff = 0, expoff = 0, fsoff = 0;
    bool have_symtab = false, have_exp = false, have_fs = false;
    for (uint32_t i = 0; i < im->ncmds && lc + 8 <= end; i++) {
        uint32_t cmd = rd32(lc), size = rd32(lc + 4);
        if (size < 8 || lc + size > end) return -2;
        if (cmd == LC_SEGMENT_64_ && im->nsegs < 32) {
            lcs_segment *s = &im->segs[im->nsegs++];
            memcpy(s->name, lc + 8, 16); s->name[16] = 0;
            s->vmaddr = rd64(lc + 24); s->vmsize = rd64(lc + 32); s->fileoff = rd64(lc + 40); s->filesize = rd64(lc + 48);
            s->maxprot = (int)rd32(lc + 56); s->initprot = (int)rd32(lc + 60); s->nsects = rd32(lc + 64);
            s->addr = s->vmaddr + (uint64_t)slide;
            if (strcmp(s->name, "__TEXT") == 0) im->text_vmaddr = s->vmaddr;
            const uint8_t *sp = lc + 72;
            for (uint32_t k = 0; k < s->nsects && im->nsects < 256 && sp + 80 <= lc + size; k++, sp += 80) {
                lcs_section *x = &im->sects[im->nsects++];
                memcpy(x->sectname, sp, 16); x->sectname[16] = 0;
                memcpy(x->segname, sp + 16, 16); x->segname[16] = 0;
                x->addr = rd64(sp + 32) + (uint64_t)slide; x->size = rd64(sp + 40); x->flags = rd32(sp + 64);
            }
        } else if (cmd == LC_SYMTAB_) {
            symoff = rd32(lc + 8); im->nsyms = rd32(lc + 12); stroff = rd32(lc + 16); im->strsize = rd32(lc + 20); have_symtab = true;
        } else if (cmd == LC_UUID_) {
            memcpy(im->uuid, lc + 8, 16); im->has_uuid = true;
        } else if (cmd == LC_ENCRYPTION_INFO_64_) {
            im->cryptid = rd32(lc + 16); im->encrypted = im->cryptid != 0;
        } else if (cmd == LC_FUNCTION_STARTS_) {
            fsoff = rd32(lc + 8); im->fstarts_size = rd32(lc + 12); have_fs = true;
        } else if (cmd == LC_DYLD_EXPORTS_TRIE_) {
            expoff = rd32(lc + 8); im->exports_size = rd32(lc + 12); have_exp = im->exports_size > 0;
        } else if ((cmd == LC_DYLD_INFO_ || cmd == LC_DYLD_INFO_ONLY_) && !have_exp) {
            expoff = rd32(lc + 40); im->exports_size = rd32(lc + 44); have_exp = im->exports_size > 0;
        }
        lc += size;
    }
    // linkedit: file offsets -> live addresses
    const lcs_segment *le = NULL;
    for (int i = 0; i < im->nsegs; i++) if (strcmp(im->segs[i].name, "__LINKEDIT") == 0) le = &im->segs[i];
    if (le) {
        uint64_t base = le->addr - le->fileoff;
        // In the dyld shared cache, symtab/strtab offsets are relative to the cache's linkedit and the
        // local symbols are stripped; only the export trie is reliable there. Guard every range.
        if (have_symtab && symoff >= le->fileoff && symoff + (uint64_t)im->nsyms * 16 <= le->fileoff + le->vmsize &&
            stroff >= le->fileoff && stroff + (uint64_t)im->strsize <= le->fileoff + le->vmsize) {
            im->symtab = (const uint8_t *)(uintptr_t)(base + symoff);
            im->strtab = (const char *)(uintptr_t)(base + stroff);
        } else { im->nsyms = 0; im->strsize = 0; }
        if (have_exp && expoff >= le->fileoff && expoff + (uint64_t)im->exports_size <= le->fileoff + le->vmsize)
            im->exports = (const uint8_t *)(uintptr_t)(base + expoff);
        else im->exports_size = 0;
        if (have_fs && fsoff >= le->fileoff && fsoff + (uint64_t)im->fstarts_size <= le->fileoff + le->vmsize)
            im->fstarts = (const uint8_t *)(uintptr_t)(base + fsoff);
        else im->fstarts_size = 0;
    }
    return 0;
}

const lcs_section *lcs_image_section(const lcs_image_info *im, const char *seg, const char *sect) {
    for (int i = 0; i < im->nsects; i++)
        if ((!seg || strcmp(im->sects[i].segname, seg) == 0) && strcmp(im->sects[i].sectname, sect) == 0) return &im->sects[i];
    return NULL;
}

void lcs_uuid_string(const uint8_t u[16], char out[37]) {
    snprintf(out, 37, "%02X%02X%02X%02X-%02X%02X-%02X%02X-%02X%02X-%02X%02X%02X%02X%02X%02X",
             u[0], u[1], u[2], u[3], u[4], u[5], u[6], u[7], u[8], u[9], u[10], u[11], u[12], u[13], u[14], u[15]);
}

void lcs_image_code_sha256(const lcs_image_info *im, char out[65]) {
    lcs_sha256_ctx c;
    lcs_sha256_init(&c);
    for (int i = 0; i < im->nsects; i++) {
        const lcs_section *s = &im->sects[i];
        uint32_t type = s->flags & 0xFF;
        if (strcmp(s->segname, "__TEXT") != 0 || type == 0x1 || type == 0xC) continue;
        lcs_sha256_update(&c, (const void *)(uintptr_t)s->addr, (size_t)s->size);
    }
    uint8_t d[32];
    lcs_sha256_final(&c, d);
    lcs_hex(d, 32, out);
}

void lcs_image_symbols(const lcs_image_info *im, lcs_symbol_cb cb, void *ctx) {
    if (!im->symtab) return;
    for (uint32_t i = 0; i < im->nsyms; i++) {
        const uint8_t *e = im->symtab + (size_t)i * 16;
        uint32_t strx = rd32(e);
        uint8_t type = e[4];
        uint64_t value = rd64(e + 8);
        if (type & 0xE0) continue;              // stab
        if ((type & 0x0E) != 0x0E) continue;    // N_SECT only
        if (strx >= im->strsize) continue;
        if (cb(ctx, im->strtab + strx, value + (uint64_t)im->slide, (type & 1) ? LCS_SYM_EXTERNAL : LCS_SYM_LOCAL)) return;
    }
}

static int uleb(const uint8_t *p, const uint8_t *end, uint64_t *out) {
    uint64_t r = 0; int shift = 0; const uint8_t *s = p;
    while (p < end) {
        uint8_t b = *p++;
        r |= (uint64_t)(b & 0x7F) << shift;
        if (!(b & 0x80)) { *out = r; return (int)(p - s); }
        shift += 7;
        if (shift > 63) return -1;
    }
    return -1;
}

static int trie_walk(const lcs_image_info *im, uint64_t node, char *prefix, size_t plen, int depth, lcs_symbol_cb cb, void *ctx) {
    const uint8_t *base = im->exports, *end = im->exports + im->exports_size;
    if (depth > 128 || node >= im->exports_size) return 0;
    const uint8_t *p = base + node;
    uint64_t tsize; int n = uleb(p, end, &tsize);
    if (n < 0) return 0;
    p += n;
    if (tsize) {
        const uint8_t *q = p;
        uint64_t flags; int k = uleb(q, end, &flags);
        if (k > 0 && !(flags & 0x08)) {
            q += k;
            uint64_t value; if (uleb(q, end, &value) > 0) {
                uint64_t addr = (flags & 3) == 2 ? value : im->text_vmaddr + value + (uint64_t)im->slide;
                if (cb(ctx, prefix, addr, LCS_SYM_EXPORT)) return 1;
            }
        }
    }
    p += tsize;
    if (p >= end) return 0;
    uint8_t nchild = *p++;
    for (int i = 0; i < nchild && p < end; i++) {
        size_t l = strnlen((const char *)p, (size_t)(end - p));
        if (plen + l >= 1024) return 0;
        memcpy(prefix + plen, p, l); prefix[plen + l] = 0;
        p += l + 1;
        uint64_t child; int k = uleb(p, end, &child);
        if (k < 0) return 0;
        p += k;
        if (trie_walk(im, child, prefix, plen + l, depth + 1, cb, ctx)) return 1;
        prefix[plen] = 0;
    }
    return 0;
}

void lcs_image_exports(const lcs_image_info *im, lcs_symbol_cb cb, void *ctx) {
    if (!im->exports || !im->exports_size) return;
    char prefix[1024] = {0};
    trie_walk(im, 0, prefix, 0, 0, cb, ctx);
}

struct find_ctx { const char *name; uint64_t addr; };
static int find_cb(void *c, const char *name, uint64_t addr, int kind) {
    (void)kind;
    struct find_ctx *f = c;
    if (strcmp(name, f->name) == 0) { f->addr = addr; return 1; }
    return 0;
}

uint64_t lcs_image_find_symbol(const lcs_image_info *im, const char *name) {
    struct find_ctx f = {name, 0};
    lcs_image_exports(im, find_cb, &f);
    if (!f.addr) lcs_image_symbols(im, find_cb, &f);
    return f.addr;
}

size_t lcs_image_function_starts(const lcs_image_info *im, uint64_t *out, size_t max) {
    if (!im->fstarts) return 0;
    const uint8_t *p = im->fstarts, *end = p + im->fstarts_size;
    uint64_t addr = im->text_vmaddr + (uint64_t)im->slide;
    size_t n = 0;
    while (p < end) {
        uint64_t d; int k = uleb(p, end, &d);
        if (k < 0 || d == 0) break;
        p += k; addr += d;
        if (out && n < max) out[n] = addr;
        n++;
    }
    return n;
}
