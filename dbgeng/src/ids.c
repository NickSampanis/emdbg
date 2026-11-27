#include "cmd.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define IDS_HEADER_SIZE      24u
#define IDS_DIRECTORY_ENTRY  24u
#define IDS_MAX_SECTIONS     64u

#define FILE_RECORD_SIZE     4u
#define FUNC_RECORD_SIZE     40u
#define LINE_RECORD_SIZE     24u
#define TYPE_RECORD_SIZE     28u
#define MEMB_RECORD_SIZE     24u
#define ENUM_RECORD_SIZE     16u
#define VAR_RECORD_SIZE      40u
#define LOC_RECORD_SIZE      32u
#define CALLER_SP_RECORD_SIZE      24u
#define SPAN_RECORD_SIZE     16u
#define IDNT_RECORD_SIZE     48u
#define IDNT_GUID_SIZE       16u

typedef struct ids_section {
    const uint8_t *data;
    uint32_t       entry_size;
    uint64_t       count;
} ids_section;

typedef struct ids_reader {
    dbg_ctx       *dbg;
    sym_module    *module;
    const uint8_t *data;
    size_t         size;
    size_t         strings_size;
} ids_reader;

static uint16_t read_u16(IN const uint8_t *bytes)
{
    return (uint16_t)(bytes[0] | bytes[1] << 8);
}

static uint32_t read_u32(IN const uint8_t *bytes)
{
    return (uint32_t)bytes[0] | (uint32_t)bytes[1] << 8 | (uint32_t)bytes[2] << 16 |
           (uint32_t)bytes[3] << 24;
}

static uint64_t read_u64(IN const uint8_t *bytes)
{
    return (uint64_t)read_u32(bytes) | (uint64_t)read_u32(bytes + 4) << 32;
}

static void *alloc_array(IN uint64_t count, IN size_t size)
{
    if (count > SIZE_MAX / size)
        return NULL;
    return calloc(count ? (size_t)count : 1, size);
}

static dbg_status corrupt(IN const ids_reader *reader, IN const char *what)
{
    dbg_out(reader->dbg, DBG_OUT_ERROR, "%s: corrupt .ids file (%s)\n",
            reader->module->symbol_file, what);
    return DBG_E_BADARG;
}

static dbg_status find_section(IN const ids_reader *reader, IN const char *tag,
                               IN uint32_t min_entry, OUT ids_section *section)
{
    const uint8_t *entry;
    uint64_t       offset;
    uint64_t       size;
    uint32_t       entry_size;
    uint32_t       count;
    uint32_t       index;

    memset(section, 0, sizeof *section);
    count = read_u32(reader->data + 8);
    for (index = 0; index < count; index++) {
        entry = reader->data + IDS_HEADER_SIZE + index * IDS_DIRECTORY_ENTRY;
        if (memcmp(entry, tag, 4))
            continue;
        entry_size = read_u32(entry + 4);
        offset = read_u64(entry + 8);
        size = read_u64(entry + 16);
        if (offset > reader->size || size > reader->size - offset || entry_size < min_entry ||
            size % entry_size)
            return corrupt(reader, tag);
        section->data = reader->data + offset;
        section->entry_size = entry_size;
        section->count = size / entry_size;
        return DBG_OK;
    }
    return DBG_OK;
}

static const uint8_t *record_at(IN const ids_section *section, IN uint64_t index)
{
    return section->data + index * section->entry_size;
}

static const char *string_at(IN const ids_reader *reader, IN uint32_t offset)
{
    if (offset >= reader->strings_size)
        return "";
    return reader->module->strings + offset;
}

static const struct reg_def *register_at(IN const ids_reader *reader, IN uint32_t offset)
{
    const char *name;

    name = string_at(reader, offset);
    if (!*name)
        return NULL;
    return reg_find(name, strlen(name));
}

static bool range_ok(IN uint32_t first, IN uint32_t count, IN uint64_t total)
{
    return first <= total && count <= total - first;
}

static dbg_status read_strings(IN OUT ids_reader *reader)
{
    ids_section section;
    dbg_status  status;

    status = find_section(reader, "STRS", 1, &section);
    if (status != DBG_OK)
        return status;
    reader->module->strings = malloc((size_t)section.count + 1);
    if (!reader->module->strings)
        return DBG_E_NOMEM;
    if (section.count)
        memcpy(reader->module->strings, section.data, (size_t)section.count);
    reader->module->strings[section.count] = '\0';
    reader->strings_size = (size_t)section.count;
    return DBG_OK;
}

static dbg_status read_files(IN OUT ids_reader *reader)
{
    ids_section section;
    sym_module *module;
    const char *path;
    uint64_t    index;
    dbg_status  status;

    module = reader->module;
    status = find_section(reader, "FILE", FILE_RECORD_SIZE, &section);
    if (status != DBG_OK)
        return status;
    module->files = alloc_array(section.count, sizeof *module->files);
    if (!module->files)
        return DBG_E_NOMEM;
    for (index = 0; index < section.count; index++) {
        path = string_at(reader, read_u32(record_at(&section, index)));
        module->files[index].path = malloc(strlen(path) + 1);
        if (!module->files[index].path)
            return DBG_E_NOMEM;
        strcpy(module->files[index].path, path);
        module->file_count++;
    }
    return DBG_OK;
}

static dbg_status read_types(IN OUT ids_reader *reader)
{
    ids_section    types;
    ids_section    members;
    ids_section    enumerators;
    sym_module    *module;
    sym_type      *type;
    sym_member    *member;
    const uint8_t *record;
    uint64_t       index;
    uint32_t       entry_loc;
    dbg_status     status;

    module = reader->module;
    status = find_section(reader, "TYPE", TYPE_RECORD_SIZE, &types);
    if (status == DBG_OK)
        status = find_section(reader, "MEMB", MEMB_RECORD_SIZE, &members);
    if (status == DBG_OK)
        status = find_section(reader, "ENUM", ENUM_RECORD_SIZE, &enumerators);
    if (status != DBG_OK)
        return status;
    if (types.count > UINT32_MAX || members.count > UINT32_MAX || enumerators.count > UINT32_MAX)
        return corrupt(reader, "too many types");

    module->types = alloc_array(types.count ? types.count : 1, sizeof *module->types);
    module->members = alloc_array(members.count, sizeof *module->members);
    module->enumerators = alloc_array(enumerators.count, sizeof *module->enumerators);
    if (!module->types || !module->members || !module->enumerators)
        return DBG_E_NOMEM;
    module->pub.type_count = types.count ? (uint32_t)types.count : 1;
    module->member_count = (uint32_t)members.count;
    module->enumerator_count = (uint32_t)enumerators.count;
    module->types[0].name = "";

    for (index = 0; index < members.count; index++) {
        record = record_at(&members, index);
        member = &module->members[index];
        member->name = string_at(reader, read_u32(record));
        member->type = read_u32(record + 4);
        member->offset = read_u64(record + 8);
        member->bit_offset = read_u16(record + 16);
        member->bit_size = read_u16(record + 18);
        entry_loc = read_u32(record + 20);
        if (member->type >= module->pub.type_count)
            member->type = 0;
        if (entry_loc && entry_loc <= module->location_count) {
            member->has_entry_loc = true;
            member->entry_loc = entry_loc - 1;
        }
    }
    for (index = 0; index < enumerators.count; index++) {
        record = record_at(&enumerators, index);
        module->enumerators[index].name = string_at(reader, read_u32(record));
        module->enumerators[index].value = (int64_t)read_u64(record + 8);
    }
    for (index = 0; index < types.count; index++) {
        record = record_at(&types, index);
        type = &module->types[index];
        type->kind = record[0];
        type->flags = record[1];
        type->call_conv = read_u16(record + 2) > SYM_CC_CUSTOM ? SYM_CC_UNKNOWN :
                          (uint8_t)read_u16(record + 2);
        type->size = read_u32(record + 4);
        type->name = string_at(reader, read_u32(record + 8));
        type->target = read_u32(record + 12);
        type->count = read_u32(record + 16);
        type->first_member = read_u32(record + 20);
        type->member_count = read_u32(record + 24);
        if (type->kind > SYM_TYPE_TYPEDEF)
            type->kind = SYM_TYPE_NONE;
        if (type->target >= module->pub.type_count)
            type->target = 0;
        if (!range_ok(type->first_member, type->member_count,
                      type->kind == SYM_TYPE_ENUM ? enumerators.count : members.count)) {
            type->first_member = 0;
            type->member_count = 0;
        }
    }
    return DBG_OK;
}

static dbg_status read_locations(IN OUT ids_reader *reader)
{
    ids_section    section;
    sym_module    *module;
    sym_location  *location;
    const uint8_t *record;
    uint64_t       index;
    dbg_status     status;

    module = reader->module;
    status = find_section(reader, "LOC ", LOC_RECORD_SIZE, &section);
    if (status != DBG_OK)
        return status;
    if (section.count > UINT32_MAX)
        return corrupt(reader, "too many locations");
    module->locations = alloc_array(section.count, sizeof *module->locations);
    if (!module->locations)
        return DBG_E_NOMEM;
    module->location_count = (uint32_t)section.count;
    for (index = 0; index < section.count; index++) {
        record = record_at(&section, index);
        location = &module->locations[index];
        location->kind = record[0] > SYM_LOC_VALUE ? SYM_LOC_NONE : record[0];
        location->reg = register_at(reader, read_u32(record + 4));
        location->offset = (int64_t)read_u64(record + 8);
        location->start = read_u64(record + 16);
        location->end = read_u64(record + 24);
        if ((location->kind == SYM_LOC_REGISTER || location->kind == SYM_LOC_REG_RELATIVE) &&
            !location->reg)
            location->kind = SYM_LOC_NONE;
    }
    return DBG_OK;
}

static dbg_status read_vars(IN ids_reader *reader, IN const char *tag, OUT sym_var **vars,
                            OUT uint32_t *count)
{
    ids_section    section;
    sym_module    *module;
    sym_var       *var;
    const uint8_t *record;
    uint64_t       index;
    dbg_status     status;

    module = reader->module;
    status = find_section(reader, tag, VAR_RECORD_SIZE, &section);
    if (status != DBG_OK)
        return status;
    if (section.count > UINT32_MAX)
        return corrupt(reader, "too many variables");
    *vars = alloc_array(section.count, sizeof **vars);
    if (!*vars)
        return DBG_E_NOMEM;
    *count = (uint32_t)section.count;
    for (index = 0; index < section.count; index++) {
        record = record_at(&section, index);
        var = &(*vars)[index];
        var->name = string_at(reader, read_u32(record));
        var->type = read_u32(record + 4);
        var->flags = read_u32(record + 8);
        var->first_loc = read_u32(record + 12);
        var->loc_count = read_u32(record + 16);
        var->scope_start = read_u64(record + 24);
        var->scope_end = read_u64(record + 32);
        if (var->type >= module->pub.type_count)
            var->type = 0;
        if (!range_ok(var->first_loc, var->loc_count, module->location_count)) {
            var->first_loc = 0;
            var->loc_count = 0;
        }
    }
    return DBG_OK;
}

static dbg_status read_caller_sps(IN OUT ids_reader *reader)
{
    ids_section    section;
    sym_module    *module;
    const uint8_t *record;
    uint64_t       index;
    dbg_status     status;

    module = reader->module;
    status = find_section(reader, "CFA ", CALLER_SP_RECORD_SIZE, &section);
    if (status != DBG_OK)
        return status;
    if (section.count > UINT32_MAX)
        return corrupt(reader, "too many frame rules");
    module->caller_sps = alloc_array(section.count, sizeof *module->caller_sps);
    if (!module->caller_sps)
        return DBG_E_NOMEM;
    module->caller_sp_count = (uint32_t)section.count;
    for (index = 0; index < section.count; index++) {
        record = record_at(&section, index);
        module->caller_sps[index].start = read_u64(record);
        module->caller_sps[index].reg = register_at(reader, read_u32(record + 8));
        module->caller_sps[index].offset = (int64_t)read_u64(record + 16);
    }
    return DBG_OK;
}

static dbg_status read_span(IN OUT ids_reader *reader)
{
    ids_section    section;
    sym_module    *module;
    const uint8_t *record;
    uint64_t       base;
    dbg_status     status;

    module = reader->module;
    base = module->bias;
    status = find_section(reader, "SPAN", SPAN_RECORD_SIZE, &section);
    if (status != DBG_OK || !section.count)
        return status;
    record = record_at(&section, 0);
    if (read_u64(record + 8) <= read_u64(record))
        return corrupt(reader, "SPAN");
    module->pub.base = base + read_u64(record);
    module->pub.end = base + read_u64(record + 8);
    return DBG_OK;
}

static dbg_status read_identity(IN OUT ids_reader *reader)
{
    ids_section    section;
    sym_module    *module;
    const uint8_t *record;
    dbg_status     status;

    module = reader->module;
    status = find_section(reader, "IDNT", IDNT_RECORD_SIZE, &section);
    if (status != DBG_OK || !section.count)
        return status;
    record = record_at(&section, 0);
    module->image_fingerprint = read_u64(record + 8);
    module->has_image_fingerprint = module->image_fingerprint != 0;
    if ((record[0] == DBG_IMAGE_PE || record[0] == DBG_IMAGE_TE) && record[1] == IDNT_GUID_SIZE) {
        memcpy(module->pdb_guid, record + 16, IDNT_GUID_SIZE);
        module->pdb_age = read_u32(record + 4);
        module->has_pdb_id = true;
    }
    return DBG_OK;
}

bool ids_file_fingerprint(IN const char *path, OUT uint64_t *fingerprint)
{
    uint8_t  header[IDS_HEADER_SIZE];
    uint8_t  entry[IDS_DIRECTORY_ENTRY];
    uint8_t  record[IDNT_RECORD_SIZE];
    uint64_t offset;
    uint32_t count;
    uint32_t index;
    FILE    *file;
    bool     found;

    found = false;
    *fingerprint = 0;
    file = fopen(path, "rb");
    if (!file)
        return false;
    if (fread(header, 1, sizeof header, file) == sizeof header &&
        !memcmp(header, IDS_MAGIC, 4) && read_u32(header + 4) == IDS_VERSION_SECTIONS) {
        count = read_u32(header + 8);
        for (index = 0; index < count && index < IDS_MAX_SECTIONS && !found; index++) {
            if (fread(entry, 1, sizeof entry, file) != sizeof entry)
                break;
            if (memcmp(entry, "IDNT", 4) || read_u32(entry + 4) < IDNT_RECORD_SIZE ||
                read_u64(entry + 16) < IDNT_RECORD_SIZE)
                continue;
            offset = read_u64(entry + 8);
            found = offset <= 0x7fffffffu && fseek(file, (long)offset, SEEK_SET) == 0 &&
                    fread(record, 1, sizeof record, file) == sizeof record;
        }
    }
    fclose(file);
    if (!found)
        return false;
    *fingerprint = read_u64(record + 8);
    return *fingerprint != 0;
}

static dbg_status read_funcs(IN OUT ids_reader *reader)
{
    ids_section    section;
    sym_module    *module;
    sym_func      *func;
    const uint8_t *record;
    uint64_t       index;
    uint64_t       base;
    dbg_status     status;

    module = reader->module;
    base = module->pub.base;
    status = find_section(reader, "FUNC", FUNC_RECORD_SIZE, &section);
    if (status != DBG_OK)
        return status;
    if (section.count > UINT32_MAX)
        return corrupt(reader, "too many functions");
    module->funcs = alloc_array(section.count, sizeof *module->funcs);
    if (!module->funcs)
        return DBG_E_NOMEM;
    for (index = 0; index < section.count; index++) {
        record = record_at(&section, index);
        func = &module->funcs[module->pub.function_count];
        func->start = base + read_u64(record);
        func->end = base + read_u64(record + 8);
        func->name = string_at(reader, read_u32(record + 16));
        func->type = read_u32(record + 20);
        func->first_var = read_u32(record + 24);
        func->var_count = read_u32(record + 28);
        func->first_caller_sp = read_u32(record + 32);
        func->caller_sp_count = read_u32(record + 36);
        if (func->end <= func->start)
            func->end = func->start + 1;
        if (func->type >= module->pub.type_count)
            func->type = 0;
        if (!range_ok(func->first_var, func->var_count, module->var_count)) {
            func->first_var = 0;
            func->var_count = 0;
        }
        if (!range_ok(func->first_caller_sp, func->caller_sp_count, module->caller_sp_count)) {
            func->first_caller_sp = 0;
            func->caller_sp_count = 0;
        }
        module->pub.function_count++;
    }
    return DBG_OK;
}

static dbg_status read_lines(IN OUT ids_reader *reader)
{
    ids_section    section;
    sym_module    *module;
    sym_line      *line;
    const uint8_t *record;
    uint64_t       index;
    uint64_t       start;
    uint64_t       end;
    uint32_t       number;
    uint32_t       file;
    dbg_status     status;

    module = reader->module;
    status = find_section(reader, "LINE", LINE_RECORD_SIZE, &section);
    if (status != DBG_OK)
        return status;
    if (section.count > UINT32_MAX)
        return corrupt(reader, "too many lines");
    module->lines = alloc_array(section.count, sizeof *module->lines);
    if (!module->lines)
        return DBG_E_NOMEM;
    for (index = 0; index < section.count; index++) {
        record = record_at(&section, index);
        start = read_u64(record);
        end = read_u64(record + 8);
        number = read_u32(record + 16);
        file = read_u32(record + 20);
        if (end <= start || number == 0 || file >= module->file_count)
            continue;
        line = &module->lines[module->pub.line_count++];
        line->start = module->pub.base + start;
        line->end = module->pub.base + end;
        line->line = number;
        line->file = file;
    }
    return DBG_OK;
}

dbg_status ids_parse_v2(IN dbg_ctx *dbg, IN OUT sym_module *module, IN const uint8_t *data,
                        IN size_t size)
{
    ids_reader reader;
    uint32_t   section_count;
    dbg_status status;

    memset(&reader, 0, sizeof reader);
    reader.dbg = dbg;
    reader.module = module;
    reader.data = data;
    reader.size = size;
    if (size < IDS_HEADER_SIZE)
        return corrupt(&reader, "header");
    section_count = read_u32(data + 8);
    if (section_count > IDS_MAX_SECTIONS ||
        IDS_HEADER_SIZE + (size_t)section_count * IDS_DIRECTORY_ENTRY > size)
        return corrupt(&reader, "section directory");
    module->pub.end = module->pub.base + read_u64(data + 16);

    status = read_strings(&reader);
    if (status == DBG_OK)
        status = read_files(&reader);
    if (status == DBG_OK)
        status = read_locations(&reader);
    if (status == DBG_OK)
        status = read_types(&reader);
    if (status == DBG_OK)
        status = read_vars(&reader, "VAR ", &module->vars, &module->var_count);
    if (status == DBG_OK)
        status = read_vars(&reader, "GVAR", &module->globals, &module->pub.global_count);
    if (status == DBG_OK)
        status = read_caller_sps(&reader);
    if (status == DBG_OK)
        status = read_funcs(&reader);
    if (status == DBG_OK)
        status = read_lines(&reader);
    if (status == DBG_OK)
        status = read_span(&reader);
    if (status == DBG_OK)
        status = read_identity(&reader);
    return status;
}
