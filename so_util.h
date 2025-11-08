/* so_util.h -- utils to load and hook .so modules
 *
 * Copyright (C) 2021 Andy Nguyen, fgsfds
 *
 * This software may be modified and distributed under the terms
 * of the MIT license.  See the LICENSE file for details.
 */

#ifndef __SO_UTIL_H__
#define __SO_UTIL_H__

#include <stdint.h>

#include "elf.h"

#define ALIGN_MEM(x, align) (((x) + ((align) - 1)) & ~((align) - 1))
#define MAX_DATA_SEG 4
#define PATCH_SZ 0x1000
//extern void *text_base, *data_base;
//extern size_t text_size, data_size;
typedef struct {
    uintptr_t addr;
    uint32_t orig_instr[4];
    uint32_t patch_instr[4];
} so_hook64;

typedef struct so_module {
    struct so_module *next;

    int patch_blockid, text_blockid, data_blockid[MAX_DATA_SEG];
    uintptr_t patch_base, patch_head, cave_base, cave_head, text_base, data_base[MAX_DATA_SEG];
    size_t patch_size, cave_size, text_size, data_size[MAX_DATA_SEG];
    int n_data; //segments count

    Elf64_Ehdr *ehdr;
    Elf64_Phdr *phdr;
    Elf64_Shdr *shdr;

    Elf64_Dyn *dynamic;
    Elf64_Sym *dynsym;
    Elf64_Rel *reldyn;
    Elf64_Rel *relplt;

    int (** init_array)(void);
    uint64_t *hash;

    int num_dynamic;
    int num_dynsym;
    int num_reldyn;
    int num_relplt;
    int num_init_array;

    char *soname;
    char *shstr;
    char *dynstr;
} so_module;
typedef struct {
    char *symbol;
    uintptr_t func;
} so_default_dynlib;
static inline void hook_flush_icache(void *addr, size_t len) {
    // ARM64 cache flush — very important. Or code may be not update
    __builtin___clear_cache((char*)addr, (char*)addr + len);
}

so_hook64 hook_thumb(uintptr_t addr, uintptr_t dst);
so_hook64 hook_arm64(uintptr_t addr, uintptr_t dst);
so_hook64 hook_addr(uintptr_t addr, uintptr_t dst);

void so_flush_caches(so_module *mod);
int so_file_load(so_module *mod, const char *filename, uintptr_t load_addr);
int so_mem_load(so_module *mod, void * buffer, size_t so_size, uintptr_t load_addr);
//int so_load(const char *filename, void *base, size_t max_size);
int so_relocate(so_module *mod);
int so_resolve(so_module *mod, so_default_dynlib *default_dynlib, int size_default_dynlib, int default_dynlib_only);
so_default_dynlib *so_find_import(so_default_dynlib *funcs, int num_funcs, const char *name);
uintptr_t so_symbol(so_module *mod, const char *symbol);
void so_initialize(so_module *mod);
#endif
