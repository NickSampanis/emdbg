#ifndef DBGENG_ELF_H
#define DBGENG_ELF_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "dbg.h"

#define ELF_ET_REL          1u
#define ELF_ET_EXEC         2u
#define ELF_ET_DYN          3u

#define ELF_EM_386          3u
#define ELF_EM_X86_64       62u

#define ELF_SHT_NOBITS      8u
#define ELF_SHF_ALLOC       0x2u
#define ELF_SHF_EXECINSTR   0x4u
#define ELF_SHF_COMPRESSED  0x800u

typedef struct elf_section {
    const char *name;
    uint32_t    name_offset;
    uint32_t    type;
    uint64_t    flags;
    uint64_t    addr;
    uint64_t    offset;
    uint64_t    size;
    uint32_t    link;
    uint32_t    info;
    uint64_t    entsize;
} elf_section;

typedef struct elf_segment {
    uint64_t offset;
    uint64_t vaddr;
    uint64_t file_size;
    uint64_t memory_size;
} elf_segment;

typedef struct elf_file {
    const uint8_t *data;
    size_t         size;
    bool           is_64;
    bool           big_endian;
    uint16_t       type;
    uint16_t       machine;
    elf_section   *sections;
    uint32_t       section_count;
    elf_segment   *segments;
    uint32_t       segment_count;
} elf_file;

typedef struct elf_function {
    uint64_t    start;
    uint64_t    size;
    const char *name;
    size_t      name_len;
    bool        label;
} elf_function;

bool               elf_is_elf(IN const uint8_t *data, IN size_t size);
dbg_status         elf_open(IN const uint8_t *data, IN size_t size, OUT elf_file *elf);
void               elf_close(IN OUT elf_file *elf);
const elf_section *elf_section_named(IN const elf_file *elf, IN const char *name);
bool               elf_section_has_bytes(IN const elf_file *elf, IN const elf_section *section);
bool               elf_code_span(IN const elf_file *elf, OUT uint64_t *start, OUT uint64_t *end);
const elf_section *elf_code_section_at(IN const elf_file *elf, IN uint64_t vaddr);
bool               elf_vaddr_offset(IN const elf_file *elf, IN uint64_t vaddr, OUT uint64_t *offset,
                                    OUT uint64_t *available);
dbg_status         elf_functions(IN const elf_file *elf, OUT elf_function **functions,
                                 OUT uint32_t *count);
dbg_status         elf_mark_relocated(IN const elf_file *elf, OUT uint8_t **relocated);

dbg_status         elf_parse_module(IN dbg_ctx *dbg, IN OUT sym_module *module,
                                    IN const uint8_t *data, IN size_t size);

#endif
