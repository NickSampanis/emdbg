#include "elf.h"
#include "dwarf.h"

#include <stdlib.h>
#include <string.h>

#define ELF_MAGIC            "\x7f" "ELF"
#define ELF_CLASS_32         1u
#define ELF_CLASS_64         2u
#define ELF_DATA_LSB         1u
#define ELF_DATA_MSB         2u
#define ELF_PT_LOAD          1u
#define ELF_SHT_SYMTAB       2u
#define ELF_SHT_RELA         4u
#define ELF_SHT_REL          9u
#define ELF_SHT_DYNSYM       11u
#define ELF_STT_NOTYPE       0u
#define ELF_STT_FUNC         2u
#define ELF_STT_GNU_IFUNC    10u
#define ELF_SHN_UNDEF        0u
#define ELF_SHN_XINDEX       0xffffu
#define ELF_SECTION_SIZE_32  40u
#define ELF_SECTION_SIZE_64  64u
#define ELF_SEGMENT_SIZE_32  32u
#define ELF_SEGMENT_SIZE_64  56u
#define ELF_SYMBOL_SIZE_32   16u
#define ELF_SYMBOL_SIZE_64   24u

static uint16_t read_u16(IN const elf_file *elf, IN const uint8_t *bytes)
{
    if (elf->big_endian)
        return (uint16_t)(bytes[0] << 8 | bytes[1]);
    return (uint16_t)(bytes[0] | bytes[1] << 8);
}

static uint32_t read_u32(IN const elf_file *elf, IN const uint8_t *bytes)
{
    if (elf->big_endian)
        return (uint32_t)bytes[0] << 24 | (uint32_t)bytes[1] << 16 | (uint32_t)bytes[2] << 8 |
               (uint32_t)bytes[3];
    return (uint32_t)bytes[0] | (uint32_t)bytes[1] << 8 | (uint32_t)bytes[2] << 16 |
           (uint32_t)bytes[3] << 24;
}

static uint64_t read_u64(IN const elf_file *elf, IN const uint8_t *bytes)
{
    if (elf->big_endian)
        return (uint64_t)read_u32(elf, bytes) << 32 | read_u32(elf, bytes + 4);
    return (uint64_t)read_u32(elf, bytes) | (uint64_t)read_u32(elf, bytes + 4) << 32;
}

static uint64_t read_word(IN const elf_file *elf, IN const uint8_t *bytes)
{
    return elf->is_64 ? read_u64(elf, bytes) : read_u32(elf, bytes);
}

static bool fits(IN const elf_file *elf, IN uint64_t offset, IN uint64_t len)
{
    return offset <= elf->size && len <= elf->size - offset;
}

bool elf_is_elf(IN const uint8_t *data, IN size_t size)
{
    return size >= 16 && !memcmp(data, ELF_MAGIC, 4);
}

static const char *section_name(IN const elf_file *elf, IN const elf_section *names,
                                IN uint32_t offset)
{
    const uint8_t *text;

    if (!names || !elf_section_has_bytes(elf, names) || offset >= names->size)
        return "";
    text = elf->data + names->offset + offset;
    if (!memchr(text, '\0', (size_t)(names->size - offset)))
        return "";
    return (const char *)text;
}

static dbg_status read_sections(IN OUT elf_file *elf, IN uint64_t table, IN uint32_t entry_size,
                                IN uint32_t count, IN uint32_t names_index)
{
    const uint8_t *entry;
    elf_section   *section;
    uint32_t       index;

    elf->sections = calloc(count ? count : 1, sizeof *elf->sections);
    if (!elf->sections)
        return DBG_E_NOMEM;
    elf->section_count = count;
    for (index = 0; index < count; index++) {
        entry = elf->data + table + (size_t)index * entry_size;
        section = &elf->sections[index];
        section->name_offset = read_u32(elf, entry);
        section->type = read_u32(elf, entry + 4);
        if (elf->is_64) {
            section->flags = read_u64(elf, entry + 8);
            section->addr = read_u64(elf, entry + 16);
            section->offset = read_u64(elf, entry + 24);
            section->size = read_u64(elf, entry + 32);
            section->link = read_u32(elf, entry + 40);
            section->info = read_u32(elf, entry + 44);
            section->entsize = read_u64(elf, entry + 56);
        } else {
            section->flags = read_u32(elf, entry + 8);
            section->addr = read_u32(elf, entry + 12);
            section->offset = read_u32(elf, entry + 16);
            section->size = read_u32(elf, entry + 20);
            section->link = read_u32(elf, entry + 24);
            section->info = read_u32(elf, entry + 28);
            section->entsize = read_u32(elf, entry + 36);
        }
    }
    for (index = 0; index < count; index++)
        elf->sections[index].name =
            section_name(elf, names_index < count ? &elf->sections[names_index] : NULL,
                         elf->sections[index].name_offset);
    return DBG_OK;
}

static dbg_status read_segments(IN OUT elf_file *elf, IN uint64_t table, IN uint32_t entry_size,
                                IN uint32_t count)
{
    const uint8_t *entry;
    elf_segment   *segment;
    uint32_t       index;

    elf->segments = calloc(count ? count : 1, sizeof *elf->segments);
    if (!elf->segments)
        return DBG_E_NOMEM;
    for (index = 0; index < count; index++) {
        entry = elf->data + table + (size_t)index * entry_size;
        if (read_u32(elf, entry) != ELF_PT_LOAD)
            continue;
        segment = &elf->segments[elf->segment_count];
        if (elf->is_64) {
            segment->offset = read_u64(elf, entry + 8);
            segment->vaddr = read_u64(elf, entry + 16);
            segment->file_size = read_u64(elf, entry + 32);
            segment->memory_size = read_u64(elf, entry + 40);
        } else {
            segment->offset = read_u32(elf, entry + 4);
            segment->vaddr = read_u32(elf, entry + 8);
            segment->file_size = read_u32(elf, entry + 16);
            segment->memory_size = read_u32(elf, entry + 20);
        }
        if (!fits(elf, segment->offset, 0))
            segment->file_size = 0;
        else if (!fits(elf, segment->offset, segment->file_size))
            segment->file_size = elf->size - segment->offset;
        elf->segment_count++;
    }
    return DBG_OK;
}

dbg_status elf_open(IN const uint8_t *data, IN size_t size, OUT elf_file *elf)
{
    const uint8_t *first;
    uint64_t       section_table;
    uint64_t       segment_table;
    uint32_t       section_entry;
    uint32_t       segment_entry;
    uint32_t       section_count;
    uint32_t       segment_count;
    uint32_t       names_index;
    dbg_status     status;

    memset(elf, 0, sizeof *elf);
    if (!elf_is_elf(data, size) || (data[4] != ELF_CLASS_32 && data[4] != ELF_CLASS_64) ||
        (data[5] != ELF_DATA_LSB && data[5] != ELF_DATA_MSB))
        return DBG_E_BADARG;
    elf->data = data;
    elf->size = size;
    elf->is_64 = data[4] == ELF_CLASS_64;
    elf->big_endian = data[5] == ELF_DATA_MSB;
    if (size < (elf->is_64 ? 64u : 52u))
        return DBG_E_BADARG;
    elf->type = read_u16(elf, data + 16);
    elf->machine = read_u16(elf, data + 18);
    segment_table = elf->is_64 ? read_u64(elf, data + 32) : read_u32(elf, data + 28);
    section_table = elf->is_64 ? read_u64(elf, data + 40) : read_u32(elf, data + 32);
    segment_entry = read_u16(elf, data + (elf->is_64 ? 54 : 42));
    segment_count = read_u16(elf, data + (elf->is_64 ? 56 : 44));
    section_entry = read_u16(elf, data + (elf->is_64 ? 58 : 46));
    section_count = read_u16(elf, data + (elf->is_64 ? 60 : 48));
    names_index = read_u16(elf, data + (elf->is_64 ? 62 : 50));

    if (section_table && section_entry >= (elf->is_64 ? ELF_SECTION_SIZE_64 : ELF_SECTION_SIZE_32) &&
        fits(elf, section_table, section_entry)) {
        first = data + section_table;
        if (!section_count)
            section_count = (uint32_t)(elf->is_64 ? read_u64(elf, first + 32)
                                                  : read_u32(elf, first + 20));
        if (names_index == ELF_SHN_XINDEX)
            names_index = read_u32(elf, first + (elf->is_64 ? 40 : 24));
        if (!fits(elf, section_table, (uint64_t)section_count * section_entry))
            section_count = 0;
    } else {
        section_count = 0;
    }
    status = read_sections(elf, section_table, section_entry, section_count, names_index);
    if (status != DBG_OK) {
        elf_close(elf);
        return status;
    }

    if (!segment_table || segment_entry < (elf->is_64 ? ELF_SEGMENT_SIZE_64 : ELF_SEGMENT_SIZE_32) ||
        !fits(elf, segment_table, (uint64_t)segment_count * segment_entry))
        segment_count = 0;
    status = read_segments(elf, segment_table, segment_entry, segment_count);
    if (status != DBG_OK)
        elf_close(elf);
    return status;
}

void elf_close(IN OUT elf_file *elf)
{
    free(elf->sections);
    free(elf->segments);
    elf->sections = NULL;
    elf->segments = NULL;
    elf->section_count = 0;
    elf->segment_count = 0;
}

const elf_section *elf_section_named(IN const elf_file *elf, IN const char *name)
{
    uint32_t index;

    for (index = 0; index < elf->section_count; index++)
        if (!strcmp(elf->sections[index].name, name))
            return &elf->sections[index];
    return NULL;
}

bool elf_section_has_bytes(IN const elf_file *elf, IN const elf_section *section)
{
    return section->type != ELF_SHT_NOBITS && fits(elf, section->offset, section->size);
}

static bool is_code(IN const elf_file *elf, IN const elf_section *section)
{
    return (section->flags & (ELF_SHF_ALLOC | ELF_SHF_EXECINSTR)) ==
           (ELF_SHF_ALLOC | ELF_SHF_EXECINSTR) && section->size && elf_section_has_bytes(elf, section);
}

bool elf_code_span(IN const elf_file *elf, OUT uint64_t *start, OUT uint64_t *end)
{
    const elf_section *section;
    uint32_t           index;
    bool               found;

    found = false;
    *start = 0;
    *end = 0;
    for (index = 0; index < elf->section_count; index++) {
        section = &elf->sections[index];
        if (!is_code(elf, section))
            continue;
        if (!found || section->addr < *start)
            *start = section->addr;
        if (!found || section->addr + section->size > *end)
            *end = section->addr + section->size;
        found = true;
    }
    return found;
}

const elf_section *elf_code_section_at(IN const elf_file *elf, IN uint64_t vaddr)
{
    const elf_section *section;
    uint32_t           index;

    for (index = 0; index < elf->section_count; index++) {
        section = &elf->sections[index];
        if (is_code(elf, section) && vaddr >= section->addr && vaddr - section->addr < section->size)
            return section;
    }
    return NULL;
}

bool elf_vaddr_offset(IN const elf_file *elf, IN uint64_t vaddr, OUT uint64_t *offset,
                      OUT uint64_t *available)
{
    const elf_segment *segment;
    const elf_section *section;
    uint32_t           index;

    for (index = 0; index < elf->segment_count; index++) {
        segment = &elf->segments[index];
        if (vaddr < segment->vaddr || vaddr - segment->vaddr >= segment->file_size)
            continue;
        *offset = segment->offset + (vaddr - segment->vaddr);
        *available = segment->file_size - (vaddr - segment->vaddr);
        return true;
    }
    for (index = 0; index < elf->section_count; index++) {
        section = &elf->sections[index];
        if (!(section->flags & ELF_SHF_ALLOC) || !elf_section_has_bytes(elf, section) ||
            vaddr < section->addr || vaddr - section->addr >= section->size)
            continue;
        *offset = section->offset + (vaddr - section->addr);
        *available = section->size - (vaddr - section->addr);
        return true;
    }
    return false;
}

static int compare_functions(IN const void *left, IN const void *right)
{
    const elf_function *left_function;
    const elf_function *right_function;

    left_function = left;
    right_function = right;
    if (left_function->start != right_function->start)
        return left_function->start < right_function->start ? -1 : 1;
    if (left_function->label != right_function->label)
        return left_function->label ? 1 : -1;
    if (left_function->size != right_function->size)
        return left_function->size > right_function->size ? -1 : 1;
    return strcmp(left_function->name, right_function->name);
}

static const elf_section *symbol_table(IN const elf_file *elf)
{
    uint32_t pass;
    uint32_t index;

    for (pass = 0; pass < 2; pass++)
        for (index = 0; index < elf->section_count; index++)
            if (elf->sections[index].type == (pass ? ELF_SHT_DYNSYM : ELF_SHT_SYMTAB) &&
                elf_section_has_bytes(elf, &elf->sections[index]) &&
                elf->sections[index].link < elf->section_count)
                return &elf->sections[index];
    return NULL;
}

dbg_status elf_functions(IN const elf_file *elf, OUT elf_function **functions, OUT uint32_t *count)
{
    const elf_section *table;
    const elf_section *names;
    const uint8_t     *entry;
    const char        *name;
    elf_function      *found;
    uint64_t           symbol_count;
    uint64_t           index;
    uint32_t           entry_size;
    uint32_t           name_offset;
    uint32_t           kept;
    uint16_t           section_index;
    uint8_t            info;

    *functions = NULL;
    *count = 0;
    table = symbol_table(elf);
    if (!table)
        return DBG_OK;
    names = &elf->sections[table->link];
    entry_size = elf->is_64 ? ELF_SYMBOL_SIZE_64 : ELF_SYMBOL_SIZE_32;
    if (table->entsize >= entry_size && table->entsize < 0x100)
        entry_size = (uint32_t)table->entsize;
    symbol_count = table->size / entry_size;
    found = malloc((size_t)(symbol_count ? symbol_count : 1) * sizeof *found);
    if (!found)
        return DBG_E_NOMEM;
    kept = 0;
    for (index = 1; index < symbol_count; index++) {
        entry = elf->data + table->offset + index * entry_size;
        name_offset = read_u32(elf, entry);
        info = entry[elf->is_64 ? 4 : 12];
        section_index = read_u16(elf, entry + (elf->is_64 ? 6 : 14));
        if (((info & 0xf) != ELF_STT_FUNC && (info & 0xf) != ELF_STT_GNU_IFUNC &&
             (info & 0xf) != ELF_STT_NOTYPE) ||
            section_index == ELF_SHN_UNDEF || section_index >= elf->section_count ||
            !is_code(elf, &elf->sections[section_index]))
            continue;
        name = section_name(elf, names, name_offset);
        if (!*name || *name == '$' || !strncmp(name, ".L", 2))
            continue;
        found[kept].start = elf->is_64 ? read_u64(elf, entry + 8) : read_u32(elf, entry + 4);
        found[kept].size = elf->is_64 ? read_u64(elf, entry + 16) : read_u32(elf, entry + 8);
        found[kept].name = name;
        found[kept].name_len = strlen(name);
        found[kept].label = (info & 0xf) == ELF_STT_NOTYPE;
        kept++;
    }
    qsort(found, kept, sizeof *found, compare_functions);
    *functions = found;
    *count = kept;
    return DBG_OK;
}

static uint32_t reloc_width(IN const elf_file *elf, IN uint32_t type)
{
    if (elf->machine == ELF_EM_X86_64) {
        switch (type) {
            case 0:
            case 5:
            case 35:
                return 0;
            case 1:
            case 6:
            case 7:
            case 8:
            case 16:
            case 17:
            case 18:
            case 24:
            case 25:
            case 33:
            case 37:
            case 38:
                return 8;
            case 12:
            case 13:
                return 2;
            case 14:
            case 15:
                return 1;
            case 36:
                return 16;
            default:
                return 4;
        }
    }
    if (elf->machine == ELF_EM_386) {
        switch (type) {
            case 0:
            case 5:
                return 0;
            case 20:
            case 21:
                return 2;
            case 22:
            case 23:
                return 1;
            default:
                return 4;
        }
    }
    return elf->is_64 ? 8 : 4;
}

static void mark_bytes(IN const elf_file *elf, IN uint64_t vaddr, IN uint32_t width,
                       IN OUT uint8_t *relocated)
{
    uint64_t offset;
    uint64_t available;
    uint32_t index;

    if (!width || !elf_vaddr_offset(elf, vaddr, &offset, &available))
        return;
    for (index = 0; index < width && index < available; index++)
        relocated[offset + index] = 1;
}

static void mark_table(IN const elf_file *elf, IN const elf_section *table,
                       IN OUT uint8_t *relocated)
{
    const uint8_t *entry;
    uint64_t       entry_count;
    uint64_t       index;
    uint64_t       info;
    uint32_t       entry_size;
    uint32_t       type;

    if (elf->is_64)
        entry_size = table->type == ELF_SHT_RELA ? 24u : 16u;
    else
        entry_size = table->type == ELF_SHT_RELA ? 12u : 8u;
    if (table->entsize >= entry_size && table->entsize < 0x100)
        entry_size = (uint32_t)table->entsize;
    entry_count = table->size / entry_size;
    for (index = 0; index < entry_count; index++) {
        entry = elf->data + table->offset + index * entry_size;
        if (elf->is_64) {
            info = read_u64(elf, entry + 8);
            type = (uint32_t)info;
        } else {
            info = read_u32(elf, entry + 4);
            type = (uint32_t)(info & 0xff);
        }
        mark_bytes(elf, read_word(elf, entry), reloc_width(elf, type), relocated);
    }
}

dbg_status elf_mark_relocated(IN const elf_file *elf, OUT uint8_t **relocated)
{
    const elf_section *table;
    uint32_t           index;

    *relocated = calloc(elf->size ? elf->size : 1, 1);
    if (!*relocated)
        return DBG_E_NOMEM;
    if (elf->type == ELF_ET_REL)
        return DBG_OK;
    for (index = 0; index < elf->section_count; index++) {
        table = &elf->sections[index];
        if ((table->type != ELF_SHT_RELA && table->type != ELF_SHT_REL) ||
            !elf_section_has_bytes(elf, table))
            continue;
        if (table->info && (table->info >= elf->section_count ||
                            !(elf->sections[table->info].flags & ELF_SHF_ALLOC)))
            continue;
        mark_table(elf, table, *relocated);
    }
    return DBG_OK;
}

typedef struct elf_names {
    const elf_function *functions;
    uint32_t            count;
} elf_names;

static const char *symbol_name(IN void *user, IN uint64_t start, OUT size_t *len)
{
    const elf_names *names;
    uint32_t         low;
    uint32_t         high;
    uint32_t         middle;

    names = user;
    low = 0;
    high = names->count;
    while (low < high) {
        middle = low + (high - low) / 2;
        if (names->functions[middle].start < start)
            low = middle + 1;
        else
            high = middle;
    }
    if (low == names->count || names->functions[low].start != start)
        return NULL;
    *len = names->functions[low].name_len;
    return names->functions[low].name;
}

static bool fill_sections(IN const elf_file *elf, OUT dwarf_input *input)
{
    const elf_section *section;
    uint32_t           id;
    bool               compressed;

    compressed = false;
    for (id = 0; id < DWARF_SECTION_COUNT; id++) {
        section = elf_section_named(elf, dwarf_section_name((dwarf_section_id)id));
        if (!section || !elf_section_has_bytes(elf, section))
            continue;
        if (section->flags & ELF_SHF_COMPRESSED) {
            compressed = true;
            continue;
        }
        input->sections[id].data = elf->data + section->offset;
        input->sections[id].size = section->size;
    }
    return !compressed;
}

static void add_symbol_functions(IN const elf_file *elf, IN const elf_names *names,
                                 IN const dwarf_input *input, IN OUT sym_builder *builder)
{
    const elf_function *function;
    uint32_t            index;

    for (index = 0; index < names->count; index++) {
        function = &names->functions[index];
        if (index && names->functions[index - 1].start == function->start)
            continue;
        if (function->start < input->code_start || function->start >= input->code_end ||
            !elf_code_section_at(elf, function->start))
            continue;
        symbuild_func(builder, input->bias + function->start,
                      function->size ? input->bias + function->start + function->size : 0,
                      function->name, function->name_len);
    }
}

static dbg_status build_frames(IN const elf_file *elf, IN OUT sym_module *module)
{
    const elf_section *section;
    cfi_source         source;
    cfi_table         *table;
    dbg_status         status;

    memset(&source, 0, sizeof source);
    source.big_endian = elf->big_endian;
    source.addr_size = elf->is_64 ? 8 : 4;
    source.machine = elf->machine;
    section = elf_section_named(elf, ".debug_frame");
    if (section && elf_section_has_bytes(elf, section) && !(section->flags & ELF_SHF_COMPRESSED)) {
        source.debug_frame = elf->data + section->offset;
        source.debug_frame_size = section->size;
    }
    section = elf_section_named(elf, ".eh_frame");
    if (section && elf_section_has_bytes(elf, section)) {
        source.eh_frame = elf->data + section->offset;
        source.eh_frame_size = section->size;
        source.eh_frame_vaddr = section->addr;
    }
    status = cfi_build(&source, &table);
    if (status == DBG_OK)
        module->cfi = table;
    return status;
}

dbg_status elf_parse_module(IN dbg_ctx *dbg, IN OUT sym_module *module, IN const uint8_t *data,
                            IN size_t size)
{
    elf_file      elf;
    elf_names     names;
    elf_function *functions;
    dwarf_input   input;
    sym_builder   builder;
    uint32_t      count;
    dbg_status    status;

    status = elf_open(data, size, &elf);
    if (status != DBG_OK) {
        dbg_out(dbg, DBG_OUT_ERROR, "%s: not a readable ELF file\n", module->symbol_file);
        return status == DBG_E_NOMEM ? status : DBG_E_BADARG;
    }
    memset(&input, 0, sizeof input);
    if (elf.type == ELF_ET_REL) {
        dbg_out(dbg, DBG_OUT_ERROR,
                "%s: a relocatable object; load the linked image instead\n", module->symbol_file);
        elf_close(&elf);
        return DBG_E_BADARG;
    }
    if (!elf_code_span(&elf, &input.code_start, &input.code_end)) {
        dbg_out(dbg, DBG_OUT_ERROR, "%s: no code sections\n", module->symbol_file);
        elf_close(&elf);
        return DBG_E_BADARG;
    }
    status = elf_functions(&elf, &functions, &count);
    if (status != DBG_OK) {
        elf_close(&elf);
        return status;
    }
    names.functions = functions;
    names.count = count;
    input.file = module->symbol_file;
    input.big_endian = elf.big_endian;
    input.machine = elf.machine;
    input.bias = module->bias;
    input.symbol_name = symbol_name;
    input.symbol_user = &names;
    if (!fill_sections(&elf, &input))
        dbg_out(dbg, DBG_OUT_ERROR,
                "%s: compressed debug sections are not supported yet; they are skipped\n",
                module->symbol_file);

    symbuild_init(&builder, module);
    if (input.sections[DWARF_INFO].size)
        status = dwarf_parse(dbg, &input, &builder);
    if (status == DBG_OK) {
        add_symbol_functions(&elf, &names, &input, &builder);
        status = symbuild_finish(&builder);
    } else {
        symbuild_free(&builder);
    }
    if (status == DBG_OK)
        status = build_frames(&elf, module);
    if (status == DBG_OK) {
        module->pub.base = input.bias + input.code_start;
        module->pub.end = input.bias + input.code_end;
        module->is_elf = true;
        module->sysv_abi = elf.machine == ELF_EM_X86_64;
    }
    free(functions);
    elf_close(&elf);
    return status;
}
