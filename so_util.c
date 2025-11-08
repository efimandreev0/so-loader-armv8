/* so_util.c -- utils to load and hook .so modules
 *
 * Copyright (C) 2021 Andy Nguyen, fgsfds
 *
 * This software may be modified and distributed under the terms
 * of the MIT license.  See the LICENSE file for details.
 */

#include <switch.h>
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <malloc.h>

#include "config.h"
#include "so_util.h"
#include "util.h"
#include "error.h"
#include "elf.h"

typedef struct b64_enc {
  union {
    struct __attribute__((__packed__)) {
      int imm26 : 26;          // signed offset << 2 (instruction offset)
      unsigned int opc : 6;    // 0b000101 = B, 0b100101 = BL
    } bits;
    uint32_t raw;
  };
} b64_enc;


typedef struct {
  union {
    struct __attribute__((packed)) {
      unsigned int imm12 : 12;
      unsigned int rn    : 5;
      unsigned int rt    : 5;
      unsigned int op2   : 2;  // fixed 0b00
      unsigned int opc   : 2;  // 00=STR, 01=LDR
      unsigned int size  : 2;  // 10=32-bit, 11=64-bit
      unsigned int fixed : 9;  // usually 0b111000010 (for imm12 mode)
    } bits;
    uint32_t raw;
  };
} ldst64_enc;
#define B_RANGE ((1 << 25) - 1)          // 26-bit signed offset
#define B_OFFSET(x) (x / 4)
#define B64(PC, DEST, LINK) ((b_enc64){.bits = {.imm26 = ((intptr_t)(DEST)-(intptr_t)(PC)) / 4, .op = LINK ? 1 : 0, .opcode = 0b000101}})

/// Macro to encode load/store with immediate offset
#define LDR64(RT, RN, IMM, SIZE) ((ldst_enc64){.bits = {.imm12 = (IMM)/4, .rt = RT, .rn = RN, .op = 1, .size = SIZE, .opc2 = 0}}) // SIZE: 0=byte,1=half,2=word,3=double
#define STR64(RT, RN, IMM, SIZE) ((ldst_enc64){.bits = {.imm12 = (IMM)/4, .rt = RT, .rn = RN, .op = 0, .si
static so_module *head = NULL, *tail = NULL;

so_hook64 hook_thumb(uintptr_t addr, uintptr_t dst) {
  // the aarch64 doesnt have thumb
  addr &= ~3ULL;
  return hook_arm64(addr, dst);
}
so_hook64 hook_arm64(uintptr_t addr, uintptr_t dst) {
  so_hook64 h = {0};

  if (addr == 0)
    return h;

  h.addr = addr;

  // saving original instr
  memcpy(h.orig_instr, (void*)addr, sizeof(h.orig_instr));

  // creating patch:
  // LDR X17, #8        -> 0x58000051
  // BR  X17            -> 0xD61F0220
  h.patch_instr[0] = 0x58000051;        // LDR X17, #8
  h.patch_instr[1] = 0xD61F0220;        // BR X17
  *(uint64_t*)&h.patch_instr[2] = dst;  // writing

  // writing in memory
  memcpy((void*)addr, h.patch_instr, sizeof(h.patch_instr));
  hook_flush_icache((void*)addr, sizeof(h.patch_instr));

  return h;
}
so_hook64 hook_addr(uintptr_t addr, uintptr_t dst) {
  if (addr == 0)
    return hook_thumb(addr, dst);
  if (addr & 1)
    return hook_thumb(addr, dst);
  else
    return hook_arm64(addr, dst);
}
void so_flush_caches(so_module *mod) {
  armDCacheFlush((void*)mod->text_base, mod->text_size);
  armICacheInvalidate((void*)mod->text_base, mod->text_size);
}
static uintptr_t alloc_region_at(uintptr_t desired, size_t size) {
    void *ptr = aligned_alloc(0x1000, size);
    return (uintptr_t)ptr; /* return 0 on failure is handled by caller */
}

static void free_region(uintptr_t base) {
    if (base) free((void*)base);
}

static int protect_rx(uintptr_t base, size_t size) {
    /* no-op for Switch / aligned_alloc; memory is RW by default */
    (void)base; (void)size;
    return 0;
}

/* Switch-adapted ELF loader */
int _so_load(so_module *mod, uintptr_t so_blockid, void *so_data, uintptr_t load_addr) {
    int res = 0;
    uintptr_t data_addr = 0;

    if (memcmp(so_data, ELFMAG, SELFMAG) != 0) {
        res = -1;
        goto err_free_so;
    }

    mod->ehdr = (Elf64_Ehdr *)so_data;
    mod->phdr = (Elf64_Phdr *)((uintptr_t)so_data + mod->ehdr->e_phoff);
    mod->shdr = (Elf64_Shdr *)((uintptr_t)so_data + mod->ehdr->e_shoff);
    mod->shstr = (char *)((uintptr_t)so_data + mod->shdr[mod->ehdr->e_shstrndx].sh_offset);
    mod->n_data = 0;

    for (int i = 0; i < mod->ehdr->e_phnum; i++) {
        if (mod->phdr[i].p_type != PT_LOAD) continue;

        void *prog_data = NULL;
        size_t prog_size = ALIGN_MEM(mod->phdr[i].p_memsz, mod->phdr[i].p_align);

        if ((mod->phdr[i].p_flags & PF_X) == PF_X) {
            /* executable segment (.text) */
            mod->patch_size = ALIGN_MEM(PATCH_SZ, mod->phdr[i].p_align);
            mod->patch_blockid = alloc_region_at((load_addr > mod->patch_size) ? load_addr - mod->patch_size : 0, mod->patch_size);
            if (!mod->patch_blockid) { res = -4; goto err_free_so; }
            mod->patch_base = mod->patch_blockid;
            mod->patch_head = mod->patch_base;

            mod->text_blockid = alloc_region_at(load_addr, prog_size);
            if (!mod->text_blockid) { res = -5; goto err_free_patch; }
            prog_data = (void*)mod->text_blockid;

            mod->phdr[i].p_vaddr += (Elf64_Addr)prog_data;
            mod->text_base = mod->phdr[i].p_vaddr;
            mod->text_size = mod->phdr[i].p_memsz;

            mod->cave_base = mod->cave_head = ALIGN_MEM((uintptr_t)prog_data + mod->phdr[i].p_memsz, 0x4);
            mod->cave_size = prog_size - mod->phdr[i].p_memsz;
            data_addr = (uintptr_t)prog_data + prog_size;

            /* zero BSS tail */
            size_t zero_size = prog_size - mod->phdr[i].p_filesz;
            if (zero_size) {
                memset((void *)((uintptr_t)prog_data + mod->phdr[i].p_filesz), 0, zero_size);
            }

            /* copy file segment */
            memcpy((void *)mod->phdr[i].p_vaddr, (void *)((uintptr_t)so_data + mod->phdr[i].p_offset), mod->phdr[i].p_filesz);

            protect_rx((uintptr_t)prog_data, prog_size);
        } else {
            /* data segment */
            if (!data_addr) { res = -6; goto err_free_text; }
            if (mod->n_data >= MAX_DATA_SEG) { res = -7; goto err_free_data; }

            prog_size = ALIGN_MEM(mod->phdr[i].p_memsz + mod->phdr[i].p_vaddr - (data_addr - mod->text_base), mod->phdr[i].p_align);
            mod->data_blockid[mod->n_data] = alloc_region_at(data_addr, prog_size);
            if (!mod->data_blockid[mod->n_data]) { res = -8; goto err_free_text; }
            prog_data = (void*)mod->data_blockid[mod->n_data];

            data_addr = (uintptr_t)prog_data + prog_size;
            mod->phdr[i].p_vaddr += (Elf64_Addr)mod->text_base;

            mod->data_base[mod->n_data] = mod->phdr[i].p_vaddr;
            mod->data_size[mod->n_data] = mod->phdr[i].p_memsz;
            mod->n_data++;

            size_t zero_size = prog_size - mod->phdr[i].p_filesz;
            if (zero_size) {
                memset((void *)((uintptr_t)prog_data + mod->phdr[i].p_filesz), 0, zero_size);
            }
            memcpy((void *)mod->phdr[i].p_vaddr, (void *)((uintptr_t)so_data + mod->phdr[i].p_offset), mod->phdr[i].p_filesz);
        }
    }

    /* parse section headers for dynamic linking */
    for (int i = 0; i < mod->ehdr->e_shnum; i++) {
        char *sh_name = mod->shstr + mod->shdr[i].sh_name;
        uintptr_t sh_addr = mod->text_base + mod->shdr[i].sh_addr;
        size_t sh_size = mod->shdr[i].sh_size;

        if (strcmp(sh_name, ".dynamic") == 0) { mod->dynamic = (Elf64_Dyn *)sh_addr; mod->num_dynamic = sh_size / sizeof(Elf64_Dyn); }
        else if (strcmp(sh_name, ".dynstr") == 0) { mod->dynstr = (char*)sh_addr; }
        else if (strcmp(sh_name, ".dynsym") == 0) { mod->dynsym = (Elf64_Sym*)sh_addr; mod->num_dynsym = sh_size / sizeof(Elf64_Sym); }
        else if (strcmp(sh_name, ".rel.dyn") == 0) { mod->reldyn = (Elf64_Rel*)sh_addr; mod->num_reldyn = sh_size / sizeof(Elf64_Rel); }
        else if (strcmp(sh_name, ".rel.plt") == 0) { mod->relplt = (Elf64_Rel*)sh_addr; mod->num_relplt = sh_size / sizeof(Elf64_Rel); }
        else if (strcmp(sh_name, ".init_array") == 0) { mod->init_array = (void*)sh_addr; mod->num_init_array = sh_size / sizeof(void*); }
        else if (strcmp(sh_name, ".hash") == 0) { mod->hash = (void*)sh_addr; }
    }

    if (!mod->dynamic || !mod->dynstr || !mod->dynsym || !mod->reldyn || !mod->relplt) {
        res = -9;
        goto err_free_data;
    }

    for (int i = 0; i < mod->num_dynamic; i++) {
        if (mod->dynamic[i].d_tag == DT_SONAME) mod->soname = mod->dynstr + mod->dynamic[i].d_un.d_ptr;
    }

    /* free the input buffer */
    if (so_blockid) free((void*)so_blockid);

    /* link into global module list */
    if (!head && !tail) { head = mod; tail = mod; }
    else { tail->next = mod; tail = mod; }

    return 0;

err_free_data:
    for (int j = 0; j < mod->n_data; j++) free_region(mod->data_blockid[j]);
err_free_text:
    free_region(mod->text_blockid);
err_free_patch:
    free_region(mod->patch_blockid);
err_free_so:
    if (so_blockid) free((void*)so_blockid);
    return res;
}
int so_file_load(so_module *mod, const char *filename, uintptr_t load_addr) {
  uintptr_t so_blockid;
  void *so_data;

  memset(mod, 0, sizeof(so_module));

  FILE* fd = fopen(filename, "rb");
  if (fd < 0)
    return 0;

  size_t so_size = fseek(fd, 0, SEEK_END);
  fseek(fd, 0, SEEK_SET);

  size_t alloc_size = (so_size + 0xfff) & ~0xfff;
  so_blockid = (uintptr_t)aligned_alloc(0x1000, alloc_size);
  if (!so_blockid) {
    fprintf(stderr, "failed to alloc so block\n");
    return -1;
  }

  if (so_blockid < 0)
    return so_blockid;

  so_data = (void*)so_blockid;

  fread(so_data, 1, so_size, fd);
  fclose(fd);

  return _so_load(mod, so_blockid, so_data, load_addr);
}
uint32_t so_hash(const uint8_t *name) {
    uint64_t h = 0, g;
    while (*name) {
        h = (h << 4) + *name++;
        if ((g = (h & 0xf0000000)) != 0)
            h ^= g >> 24;
        h &= 0x0fffffff;
    }
    return h;
}

static int so_symbol_index(so_module *mod, const char *symbol)
{
    if (mod->hash) {
        uint64_t hash = so_hash((const uint8_t *)symbol);
        uint64_t nbucket = mod->hash[0];
        uint64_t *bucket = &mod->hash[2];
        uint64_t *chain = &bucket[nbucket];
        for (int i = bucket[hash % nbucket]; i; i = chain[i]) {
            if (mod->dynsym[i].st_shndx == SHN_UNDEF)
                continue;
            if (mod->dynsym[i].st_info != SHN_UNDEF && strcmp(mod->dynstr + mod->dynsym[i].st_name, symbol) == 0)
                return i;
        }
    }

    for (int i = 0; i < mod->num_dynsym; i++) {
        if (mod->dynsym[i].st_shndx == SHN_UNDEF)
            continue;
        if (mod->dynsym[i].st_info != SHN_UNDEF && strcmp(mod->dynstr + mod->dynsym[i].st_name, symbol) == 0)
            return i;
    }

    return -1;
}
uintptr_t so_symbol(so_module *mod, const char *symbol) {
    int index = so_symbol_index(mod, symbol);
    if (index == -1)
        return (uintptr_t)NULL;

    return mod->text_base + mod->dynsym[index].st_value;
}
uintptr_t so_resolve_link(so_module *mod, const char *symbol) {
    for (int i = 0; i < mod->num_dynamic; i++) {
        switch (mod->dynamic[i].d_tag) {
            case DT_NEEDED:
            {
                so_module *curr = head;
                while (curr) {
                    if (curr != mod && strcmp(curr->soname, mod->dynstr + mod->dynamic[i].d_un.d_ptr) == 0) {
                        uintptr_t link = so_symbol(curr, symbol);
                        if (link)
                            return link;
                    }
                    curr = curr->next;
                }

                break;
            }
            default:
                break;
        }
    }

    return 0;
}
int so_relocate(so_module *mod) {
    // Relocate all dynamic and plt relocations
    for (int i = 0; i < mod->num_reldyn + mod->num_relplt; i++) {
        Elf64_Rel *rel = i < mod->num_reldyn ? &mod->reldyn[i] : &mod->relplt[i - mod->num_reldyn];
        Elf64_Sym *sym = &mod->dynsym[ELF64_R_SYM(rel->r_info)];
        uintptr_t *ptr = (uintptr_t *)(mod->text_base + rel->r_offset);

        int type = ELF64_R_TYPE(rel->r_info);
        switch (type) {
            case R_AARCH64_ABS64:
                if (sym->st_shndx != SHN_UNDEF)
                    *ptr = mod->text_base + sym->st_value;
                break;

            case R_AARCH64_RELATIVE:
                *ptr = mod->text_base;
                break;

            case R_AARCH64_GLOB_DAT:
            case R_AARCH64_JUMP_SLOT:
                if (sym->st_shndx != SHN_UNDEF)
                    *ptr = mod->text_base + sym->st_value;
                break;

            default:
                fatal_error("Unknown relocation type %x\n", type);
                break;
        }
    }

    return 0;
}
__attribute__((naked)) void plt0_stub(void)
{
    asm volatile(
        "mov x0, x16\n"   // pass GOT entry / offset in x16 into x0 (first argument)
        "b reloc_err\n"   // branch to reloc_err
    );
}
void so_initialize(so_module *mod) {
    for (int i = 0; i < mod->num_init_array; i++) {
        if (mod->init_array[i])
            mod->init_array[i]();
    }
}
int so_resolve(so_module *mod, so_default_dynlib *default_dynlib, int size_default_dynlib, int default_dynlib_only) {
    for (int i = 0; i < mod->num_reldyn + mod->num_relplt; i++) {
        Elf64_Rel *rel = i < mod->num_reldyn ? &mod->reldyn[i] : &mod->relplt[i - mod->num_reldyn];
        Elf64_Sym *sym = &mod->dynsym[ELF64_R_SYM(rel->r_info)];
        uintptr_t *ptr = (uintptr_t *)(mod->text_base + rel->r_offset);

        int type = ELF64_R_TYPE(rel->r_info);
        switch (type) {
            case R_AARCH64_GLOB_DAT:
            case R_AARCH64_JUMP_SLOT:
            case R_AARCH64_ABS64:
                if (sym->st_shndx == SHN_UNDEF) {
                    int resolved = 0;

                    if (!default_dynlib_only) {
                        uintptr_t link = so_resolve_link(mod, mod->dynstr + sym->st_name);
                        if (link) {
                            if (type == R_AARCH64_ABS64)
                                *ptr += link;
                            else
                                *ptr = link;
                            resolved = 1;
                        }
                    }

                    // Check default dynlib
                    for (int j = 0; j < size_default_dynlib / sizeof(so_default_dynlib); j++) {
                        if (strcmp(mod->dynstr + sym->st_name, default_dynlib[j].symbol) == 0) {
                            *ptr = default_dynlib[j].func;
                            resolved = 1;
                            break;
                        }
                    }

                    // Try OS/loader symbols
                    if (!resolved) {
                        // old:
                        // void *f = vglGetProcAddress(mod->dynstr + sym->st_name);

                        // adapted:
                        void *f = NULL;

                        // first, search in default_dynlib table
                        for (int j = 0; j < size_default_dynlib / sizeof(so_default_dynlib); j++) {
                            if (strcmp(mod->dynstr + sym->st_name, default_dynlib[j].symbol) == 0) {
                                f = (void*)default_dynlib[j].func;
                                break;
                            }
                        }

                        if (f) {
                            *ptr = (uintptr_t)f;
                            resolved = 1;
                        }
                    }

                    if (!resolved && type == R_AARCH64_JUMP_SLOT) {
                        printf("Unresolved import: %s\n", mod->dynstr + sym->st_name);
                        *ptr = (uintptr_t)&plt0_stub; // fallback stub
                    }
                }
                break;

            default:
                break;
        }
    }

    return 0;
}