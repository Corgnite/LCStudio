// Native (Linux/macOS host) harness for the agent's C core. Maps a thin Mach-O like dyld would
// (segments copied to their vm offsets) and prints JSON so tests/test_agent_core.py can compare it
// with the Python implementation.
#include "../src/lcs_core.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static uint8_t *map_file(const char *path, intptr_t *slide_out, size_t *span_out) {
    FILE *f = fopen(path, "rb");
    if (!f) { perror(path); exit(2); }
    fseek(f, 0, SEEK_END); long n = ftell(f); fseek(f, 0, SEEK_SET);
    uint8_t *file = malloc((size_t)n);
    if (fread(file, 1, (size_t)n, f) != (size_t)n) exit(2);
    fclose(f);
    uint32_t ncmds; memcpy(&ncmds, file + 16, 4);
    uint64_t lo = UINT64_MAX, hi = 0;
    const uint8_t *lc = file + 32;
    for (uint32_t i = 0; i < ncmds; i++) {
        uint32_t cmd, size; memcpy(&cmd, lc, 4); memcpy(&size, lc + 4, 4);
        if (cmd == 0x19) {
            uint64_t vm, vs, fo, fs; memcpy(&vm, lc + 24, 8); memcpy(&vs, lc + 32, 8); memcpy(&fo, lc + 40, 8); memcpy(&fs, lc + 48, 8);
            if (fs || strcmp((const char *)lc + 8, "__PAGEZERO") != 0) {
                if (vm < lo) lo = vm;
                if (vm + vs > hi) hi = vm + vs;
            }
        }
        lc += size;
    }
    uint8_t *mem = calloc(1, (size_t)(hi - lo));
    lc = file + 32;
    for (uint32_t i = 0; i < ncmds; i++) {
        uint32_t cmd, size; memcpy(&cmd, lc, 4); memcpy(&size, lc + 4, 4);
        if (cmd == 0x19) {
            uint64_t vm, fo, fs; memcpy(&vm, lc + 24, 8); memcpy(&fo, lc + 40, 8); memcpy(&fs, lc + 48, 8);
            if (fs) memcpy(mem + (vm - lo), file + fo, (size_t)fs);
        }
        lc += size;
    }
    free(file);
    *slide_out = (intptr_t)mem - (intptr_t)lo;
    *span_out = (size_t)(hi - lo);
    return mem;
}

static int first = 1;
static uint64_t g_base;
static int sym_cb(void *ctx, const char *name, uint64_t addr, int kind) {
    (void)ctx;
    printf("%s[\"%s\",%llu,%d]", first ? "" : ",", name, (unsigned long long)(addr - g_base), kind);
    first = 0;
    return 0;
}

int main(int argc, char **argv) {
    if (argc >= 3 && strcmp(argv[1], "sha") == 0) {
        lcs_sha256_ctx c; uint8_t d[32]; char hex[65];
        lcs_sha256_init(&c);
        FILE *f = fopen(argv[2], "rb"); uint8_t buf[4096]; size_t k;
        while ((k = fread(buf, 1, sizeof buf, f)) > 0) lcs_sha256_update(&c, buf, k);
        fclose(f); lcs_sha256_final(&c, d); lcs_hex(d, 32, hex); printf("%s\n", hex);
        return 0;
    }
    if (argc >= 3 && strcmp(argv[1], "decode") == 0) {   // decode HEXWORDS(le, 8 hex per insn) ADDR
        const char *h = argv[2];
        uint64_t addr = strtoull(argv[3], NULL, 16);
        size_t n = strlen(h) / 8;
        uint8_t *code = malloc(n * 4);
        for (size_t i = 0; i < n * 4; i++) { unsigned v; sscanf(h + i * 2, "%2x", &v); code[i] = (uint8_t)v; }
        lcs_insn *ins = calloc(n, sizeof *ins);
        lcs_analyze(code, n, addr, ins);
        printf("[");
        for (size_t i = 0; i < n; i++) {
            char t[128]; lcs_insn_text(&ins[i], t, sizeof t);
            printf("%s{\"kind\":\"%s\",\"target\":%s%llu%s,\"mask\":%u,\"text\":\"%s\"}", i ? "," : "", lcs_ikind_name(ins[i].kind),
                   ins[i].has_target ? "" : "null,\"_\":", (unsigned long long)(ins[i].has_target ? ins[i].target : 0), "", ins[i].mask, t);
        }
        printf("]\n");
        return 0;
    }
    if (argc < 3) { fprintf(stderr, "usage: core_cli map|scan|sha|decode FILE ...\n"); return 2; }
    intptr_t slide; size_t span;
    uint8_t *mem = map_file(argv[2], &slide, &span);
    lcs_image_info im;
    if (lcs_image_parse(mem, slide, &im) != 0) { fprintf(stderr, "parse failed\n"); return 1; }
    g_base = (uint64_t)(uintptr_t)mem;
    if (strcmp(argv[1], "map") == 0) {
        char uuid[37], sha[65];
        lcs_uuid_string(im.uuid, uuid);
        lcs_image_code_sha256(&im, sha);
        printf("{\"uuid\":\"%s\",\"code_sha256\":\"%s\",\"nsegs\":%d,\"nsects\":%d,\"encrypted\":%d,", uuid, sha, im.nsegs, im.nsects, im.encrypted);
        printf("\"symbols\":["); first = 1; lcs_image_symbols(&im, sym_cb, NULL);
        printf("],\"exports\":["); first = 1; lcs_image_exports(&im, sym_cb, NULL);
        uint64_t fs[4096]; size_t n = lcs_image_function_starts(&im, fs, 4096);
        printf("],\"function_starts\":[");
        for (size_t i = 0; i < n && i < 4096; i++) printf("%s%llu", i ? "," : "", (unsigned long long)(fs[i] - g_base));
        printf("]}\n");
    } else if (strcmp(argv[1], "scan") == 0) {
        lcs_pattern p; char err[128];
        if (lcs_pattern_parse(&p, argv[3], argc > 4 ? argv[4] : NULL, err, sizeof err)) { fprintf(stderr, "%s\n", err); return 1; }
        const lcs_section *t = lcs_image_section(&im, "__TEXT", "__text");
        size_t hits[64];
        size_t n = lcs_scan((const uint8_t *)(uintptr_t)t->addr, (size_t)t->size, &p, 4, hits, 64);
        printf("[");
        for (size_t i = 0; i < n && i < 64; i++) printf("%s%llu", i ? "," : "", (unsigned long long)(t->addr + hits[i] - g_base));
        printf("]\n");
    }
    return 0;
}
