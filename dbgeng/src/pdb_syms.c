#include "pdb.h"
#include "cmd.h"

#include <stdio.h>
#include <string.h>

#define S_END                           0x0006u
#define S_FRAMEPROC                     0x1012u
#define S_THUNK32                       0x1102u
#define S_BLOCK32                       0x1103u
#define S_WITH32                        0x1104u
#define S_REGISTER                      0x1106u
#define S_CONSTANT                      0x1107u
#define S_BPREL32                       0x110bu
#define S_LDATA32                       0x110cu
#define S_GDATA32                       0x110du
#define S_LPROC32                       0x110fu
#define S_GPROC32                       0x1110u
#define S_REGREL32                      0x1111u
#define S_SEPCODE                       0x1132u
#define S_LOCAL                         0x113eu
#define S_DEFRANGE                      0x113fu
#define S_DEFRANGE_SUBFIELD             0x1140u
#define S_DEFRANGE_REGISTER             0x1141u
#define S_DEFRANGE_FRAMEPOINTER_REL     0x1142u
#define S_DEFRANGE_SUBFIELD_REGISTER    0x1143u
#define S_DEFRANGE_FRAMEPOINTER_FULL    0x1144u
#define S_DEFRANGE_REGISTER_REL         0x1145u
#define S_LPROC32_ID                    0x1146u
#define S_GPROC32_ID                    0x1147u
#define S_INLINESITE                    0x114du
#define S_INLINESITE_END                0x114eu
#define S_PROC_ID_END                   0x114fu
#define S_LPROC32_DPC                   0x1155u
#define S_LPROC32_DPC_ID                0x1156u
#define S_INLINESITE2                   0x115du

#define BA_INVALID                      0u
#define BA_CODE_OFFSET                  1u
#define BA_CHANGE_CODE_OFFSET           3u
#define BA_CHANGE_CODE_LENGTH           4u
#define BA_CHANGE_FILE                  5u
#define BA_CHANGE_LINE_OFFSET           6u
#define BA_CHANGE_CODE_AND_LINE_OFFSET  11u
#define BA_CHANGE_LENGTH_AND_OFFSET     12u

#define LOCAL_IS_PARAM                  0x0001u
#define REGISTER_REL_PARTIAL            0xfff1u
#define SCOPE_DEPTH                     64u
#define VAR_STACK_RELATIVE              0x80000000u
#define NO_FUNC                         UINT32_MAX

#define CV_AMD64_SIL                    324u
#define CV_AMD64_RAX                    328u
#define CV_AMD64_R8                     336u
#define CV_AMD64_R8B                    344u
#define CV_AMD64_R8W                    352u
#define CV_AMD64_R8D                    360u
#define CV_AMD64_R15D                   367u
#define CV_X86_EDI                      24u

typedef struct scope {
    uint16_t kind;
    uint64_t start;
    uint64_t end;
    uint32_t site;
} scope;

typedef struct symbol_walk {
    pdb_reader     *reader;
    scope           scopes[SCOPE_DEPTH];
    uint32_t        depth;
    uint32_t        inline_depth;
    uint32_t        func;
    uint32_t        first_var;
    uint32_t        local;
    bool            have_local;
    uint32_t        frame_size;
    uint32_t        saved_size;
    const reg_def  *local_base;
    const reg_def  *param_base;
    const reg_def  *stack_reg;
} symbol_walk;

static const char *const cv_x86_names[] = {
    NULL,  "al",  "cl",  "dl",  "bl",  "ah",  "ch",  "dh",  "bh",  "ax",  "cx",  "dx",  "bx",
    "sp",  "bp",  "si",  "di",  "eax", "ecx", "edx", "ebx", "esp", "ebp", "esi", "edi",
};

static const char *const cv_amd64_names[] = {
    "sil", "dil", "bpl", "spl", "rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp",
};

static const char *const cv_amd64_high[] = { "r%u", "r%ub", "r%uw", "r%ud" };

static bool is_x86(IN const pdb_reader *reader)
{
    return reader->machine == PDB_MACHINE_X86;
}

static const reg_def *cv_register(IN uint16_t number)
{
    char     name[8];
    uint32_t group;

    if (number && number <= CV_X86_EDI)
        return reg_find(cv_x86_names[number], strlen(cv_x86_names[number]));
    if (number >= CV_AMD64_SIL && number < CV_AMD64_R8)
        return reg_find(cv_amd64_names[number - CV_AMD64_SIL],
                        strlen(cv_amd64_names[number - CV_AMD64_SIL]));
    if (number < CV_AMD64_R8 || number > CV_AMD64_R15D)
        return NULL;
    group = (number - CV_AMD64_R8) / 8;
    snprintf(name, sizeof name, cv_amd64_high[group], 8 + (number - CV_AMD64_R8) % 8);
    return reg_find(name, strlen(name));
}

static const reg_def *frame_base(IN const pdb_reader *reader, IN uint32_t encoded)
{
    static const char *const x64_bases[] = { NULL, "rsp", "rbp", "r13" };
    static const char *const x86_bases[] = { NULL, NULL, "ebp", "ebx" };
    const char              *name;

    name = is_x86(reader) ? x86_bases[encoded & 3] : x64_bases[encoded & 3];
    return name ? reg_find(name, strlen(name)) : NULL;
}

static bool is_proc(IN uint16_t kind)
{
    return kind == S_GPROC32 || kind == S_LPROC32 || kind == S_GPROC32_ID ||
           kind == S_LPROC32_ID || kind == S_LPROC32_DPC || kind == S_LPROC32_DPC_ID;
}

static bool is_inline(IN uint16_t kind)
{
    return kind == S_INLINESITE || kind == S_INLINESITE2;
}

static bool opens_scope(IN uint16_t kind)
{
    return is_proc(kind) || is_inline(kind) || kind == S_THUNK32 || kind == S_BLOCK32 ||
           kind == S_WITH32 || kind == S_SEPCODE;
}

static bool is_defrange(IN uint16_t kind)
{
    return kind >= S_DEFRANGE && kind <= S_DEFRANGE_REGISTER_REL;
}

static void push_scope(IN OUT symbol_walk *walk, IN uint16_t kind, IN uint64_t start,
                       IN uint64_t end)
{
    if (walk->depth < SCOPE_DEPTH) {
        walk->scopes[walk->depth].kind = kind;
        walk->scopes[walk->depth].start = start;
        walk->scopes[walk->depth].end = end;
        walk->scopes[walk->depth].site = SYM_NO_INLINE;
    }
    walk->depth++;
    if (is_inline(kind))
        walk->inline_depth++;
}

static bool var_owner(IN const symbol_walk *walk, OUT uint32_t *owner)
{
    uint32_t level;

    *owner = 0;
    if (!walk->inline_depth)
        return true;
    if (walk->depth > SCOPE_DEPTH)
        return false;
    for (level = walk->depth; level > 0; level--)
        if (is_inline(walk->scopes[level - 1].kind)) {
            *owner = SYM_VAR_OWNER(walk->scopes[level - 1].site);
            return *owner != 0;
        }
    return false;
}

static bool add_var(IN OUT symbol_walk *walk, IN const char *name, IN size_t len, IN uint32_t type,
                    IN uint32_t flags, OUT uint32_t *var_index)
{
    sym_builder *builder;
    build_var    var;
    const scope *inner;

    builder = &walk->reader->builder;
    memset(&var, 0, sizeof var);
    if (!var_owner(walk, &var.owner))
        return false;
    var.name = symbuild_string(builder, name, len);
    var.type = pdb_type(walk->reader, type);
    var.flags = flags;
    var.first_loc = builder->location_count;
    if (walk->depth > 1 && walk->depth <= SCOPE_DEPTH) {
        inner = &walk->scopes[walk->depth - 1];
        if (inner->kind == S_BLOCK32) {
            var.scope_start = inner->start;
            var.scope_end = inner->end;
        }
    }
    *var_index = symbuild_var(builder, false, &var);
    return builder->status == DBG_OK;
}

static void add_location(IN OUT symbol_walk *walk, IN uint32_t var, IN uint8_t kind,
                         IN const reg_def *reg, IN int64_t offset, IN uint64_t start,
                         IN uint64_t end)
{
    sym_builder *builder;
    sym_location location;

    builder = &walk->reader->builder;
    memset(&location, 0, sizeof location);
    location.kind = kind;
    location.reg = reg;
    location.offset = offset;
    location.start = start;
    location.end = end;
    symbuild_location(builder, &location);
    if (builder->status == DBG_OK)
        builder->vars[var].loc_count++;
}

static void add_ranges(IN OUT symbol_walk *walk, IN uint8_t kind, IN const reg_def *reg,
                       IN int64_t offset, IN const uint8_t *range, IN const uint8_t *gaps,
                       IN uint32_t gap_bytes)
{
    uint64_t start;
    uint64_t end;
    uint64_t piece;
    uint64_t gap_start;
    uint64_t gap_end;
    uint32_t gap;

    if (!pdb_section_rva(walk->reader, read_u16(range + 4), read_u32(range), &start))
        return;
    end = start + read_u16(range + 6);
    piece = start;
    for (gap = 0; gap + 4 <= gap_bytes; gap += 4) {
        gap_start = start + read_u16(gaps + gap);
        gap_end = gap_start + read_u16(gaps + gap + 2);
        if (gap_start > piece)
            add_location(walk, walk->local, kind, reg, offset, piece,
                         gap_start < end ? gap_start : end);
        if (gap_end > piece)
            piece = gap_end;
    }
    if (end > piece)
        add_location(walk, walk->local, kind, reg, offset, piece, end);
}

static void read_defrange(IN OUT symbol_walk *walk, IN uint16_t kind, IN const uint8_t *data,
                          IN uint32_t len)
{
    const reg_def *reg;

    switch (kind) {
        case S_DEFRANGE_REGISTER:
            if (len < 12)
                return;
            reg = cv_register(read_u16(data));
            if (reg)
                add_ranges(walk, SYM_LOC_REGISTER, reg, 0, data + 4, data + 12, len - 12);
            return;
        case S_DEFRANGE_FRAMEPOINTER_REL:
            if (len < 12)
                return;
            add_ranges(walk, SYM_LOC_REG_RELATIVE, NULL, (int32_t)read_u32(data), data + 4,
                       data + 12, len - 12);
            return;
        case S_DEFRANGE_FRAMEPOINTER_FULL:
            if (len < 4)
                return;
            add_location(walk, walk->local, SYM_LOC_REG_RELATIVE, NULL, (int32_t)read_u32(data),
                         0, 0);
            return;
        case S_DEFRANGE_REGISTER_REL:
            if (len < 16 || (read_u16(data + 2) & REGISTER_REL_PARTIAL))
                return;
            reg = cv_register(read_u16(data));
            if (reg)
                add_ranges(walk, SYM_LOC_REG_RELATIVE, reg, (int32_t)read_u32(data + 4), data + 8,
                           data + 16, len - 16);
            return;
    }
}

static void open_proc(IN OUT symbol_walk *walk, IN const uint8_t *data, IN uint32_t len)
{
    pdb_reader *reader;
    const char *name;
    size_t      name_len;
    uint64_t    rva;
    uint64_t    base;

    reader = walk->reader;
    walk->func = NO_FUNC;
    walk->frame_size = 0;
    walk->saved_size = 0;
    walk->local_base = NULL;
    walk->param_base = NULL;
    if (len < 35 || !pdb_section_rva(reader, read_u16(data + 32), read_u32(data + 28), &rva) ||
        !pdb_name(data + 35, len - 35, &name, &name_len)) {
        push_scope(walk, S_GPROC32, 0, 0);
        return;
    }
    base = reader->module->pub.base;
    push_scope(walk, S_GPROC32, rva, rva + read_u32(data + 12));
    walk->func = symbuild_func(&reader->builder, base + rva, base + rva + read_u32(data + 12),
                               name, name_len);
    walk->first_var = reader->builder.var_count;
}

static bool next_annotation(IN const uint8_t *data, IN uint32_t len, IN OUT uint32_t *offset,
                            OUT uint32_t *value)
{
    uint8_t first;

    if (*offset >= len)
        return false;
    first = data[*offset];
    if (!(first & 0x80)) {
        *value = first;
        *offset += 1;
        return true;
    }
    if ((first & 0xc0) == 0x80) {
        if (len - *offset < 2)
            return false;
        *value = (uint32_t)(first & 0x3f) << 8 | data[*offset + 1];
        *offset += 2;
        return true;
    }
    if ((first & 0xe0) == 0xc0) {
        if (len - *offset < 4)
            return false;
        *value = (uint32_t)(first & 0x1f) << 24 | (uint32_t)data[*offset + 1] << 16 |
                 (uint32_t)data[*offset + 2] << 8 | data[*offset + 3];
        *offset += 4;
        return true;
    }
    return false;
}

static int32_t signed_annotation(IN uint32_t value)
{
    return value & 1 ? -(int32_t)(value >> 1) : (int32_t)(value >> 1);
}

static void add_inline_range(IN OUT symbol_walk *walk, IN uint32_t site, IN uint32_t start,
                             IN uint32_t end, IN int64_t line, IN uint32_t file_entry)
{
    uint64_t base;
    uint32_t file;

    if (end <= start)
        return;
    base = walk->reader->module->pub.base + walk->scopes[0].start;
    symbuild_inline_range(&walk->reader->builder, site, base + start, base + end);
    if (line <= 0 || line > UINT32_MAX)
        return;
    file = pdb_file(walk->reader, file_entry);
    if (file == UINT32_MAX)
        return;
    symbuild_inline_line(&walk->reader->builder, base + start, base + end, (uint32_t)line, file,
                         walk->inline_depth);
}

static uint32_t open_inline_site(IN OUT symbol_walk *walk, IN uint32_t id)
{
    const char *name;
    size_t      name_len;
    uint32_t    parent;
    uint32_t    level;
    uint32_t    site;

    parent = SYM_NO_INLINE;
    for (level = walk->depth - 1; level > 0 && parent == SYM_NO_INLINE; level--)
        if (is_inline(walk->scopes[level - 1].kind))
            parent = walk->scopes[level - 1].site;
    if (!pdb_id_name(walk->reader, id, &name, &name_len)) {
        name = "<inlined>";
        name_len = strlen(name);
    }
    site = symbuild_inline(&walk->reader->builder, name, name_len, parent, walk->inline_depth);
    walk->scopes[walk->depth - 1].site = site;
    return site;
}

static void read_inline_site(IN OUT symbol_walk *walk, IN uint16_t kind, IN const uint8_t *data,
                             IN uint32_t len)
{
    uint32_t offset;
    uint32_t opcode;
    uint32_t value;
    uint32_t code_delta;
    uint32_t file_entry;
    uint32_t start_line;
    uint32_t code;
    uint32_t range_start;
    uint32_t range_file;
    uint32_t site;
    int64_t  line;
    int64_t  range_line;
    bool     open;

    offset = kind == S_INLINESITE2 ? 16u : 12u;
    if (len < offset)
        return;
    site = open_inline_site(walk, read_u32(data + 8));
    if (site == SYM_NO_INLINE)
        return;
    if (!pdb_inlinee_start(walk->reader, read_u32(data + 8), &file_entry, &start_line)) {
        file_entry = UINT32_MAX;
        start_line = 0;
    }
    line = start_line;
    code = 0;
    open = false;
    range_start = 0;
    range_line = 0;
    range_file = 0;
    while (next_annotation(data, len, &offset, &opcode) && opcode != BA_INVALID &&
           next_annotation(data, len, &offset, &value)) {
        switch (opcode) {
            case BA_CODE_OFFSET:
            case BA_CHANGE_CODE_OFFSET:
            case BA_CHANGE_CODE_AND_LINE_OFFSET:
                if (opcode == BA_CODE_OFFSET) {
                    code = value;
                } else if (opcode == BA_CHANGE_CODE_OFFSET) {
                    code += value;
                } else {
                    code += value & 0xf;
                    line += signed_annotation(value >> 4);
                }
                if (open)
                    add_inline_range(walk, site, range_start, code, range_line, range_file);
                open = true;
                range_start = code;
                range_line = line;
                range_file = file_entry;
                break;
            case BA_CHANGE_CODE_LENGTH:
                if (open)
                    add_inline_range(walk, site, range_start, code + value, range_line,
                                     range_file);
                open = false;
                code += value;
                break;
            case BA_CHANGE_LENGTH_AND_OFFSET:
                if (!next_annotation(data, len, &offset, &code_delta))
                    return;
                code += code_delta;
                if (open)
                    add_inline_range(walk, site, range_start, code, range_line, range_file);
                add_inline_range(walk, site, code, code + value, line, file_entry);
                open = false;
                code += value;
                break;
            case BA_CHANGE_FILE:
                file_entry = value;
                break;
            case BA_CHANGE_LINE_OFFSET:
                line += signed_annotation(value);
                break;
        }
    }
    if (open && walk->scopes[0].end > walk->scopes[0].start)
        add_inline_range(walk, site, range_start,
                         (uint32_t)(walk->scopes[0].end - walk->scopes[0].start), range_line,
                         range_file);
}

static void classify_stack_var(IN symbol_walk *walk, IN OUT build_var *var)
{
    const sym_location *location;
    int64_t             params_at;

    var->flags &= ~VAR_STACK_RELATIVE;
    if (!var->loc_count)
        return;
    location = &walk->reader->builder.locations[var->first_loc];
    params_at = (int64_t)walk->frame_size + walk->saved_size + (is_x86(walk->reader) ? 4 : 8);
    if (location->reg == walk->stack_reg && location->offset >= params_at)
        var->flags = (var->flags & ~SYM_VAR_LOCAL) | SYM_VAR_PARAM;
}

static bool described_elsewhere(IN const sym_builder *builder, IN uint32_t first,
                                IN uint32_t index)
{
    uint32_t other;

    if (!(builder->vars[index].flags & VAR_STACK_RELATIVE))
        return false;
    for (other = first; other < builder->var_count; other++)
        if (other != index && builder->vars[other].name == builder->vars[index].name &&
            builder->vars[other].owner == builder->vars[index].owner &&
            !(builder->vars[other].flags & VAR_STACK_RELATIVE))
            return true;
    return false;
}

static void drop_duplicates(IN OUT symbol_walk *walk)
{
    sym_builder *builder;
    uint32_t     index;
    uint32_t     kept;

    builder = &walk->reader->builder;
    kept = walk->first_var;
    for (index = walk->first_var; index < builder->var_count; index++)
        if (!described_elsewhere(builder, walk->first_var, index))
            builder->vars[kept++] = builder->vars[index];
    builder->var_count = kept;
}

static void close_proc(IN OUT symbol_walk *walk)
{
    sym_builder  *builder;
    build_var    *var;
    sym_location *location;
    uint32_t      index;
    uint32_t      slot;

    builder = &walk->reader->builder;
    if (walk->func == NO_FUNC || builder->status != DBG_OK)
        return;
    drop_duplicates(walk);
    for (index = walk->first_var; index < builder->var_count; index++) {
        var = &builder->vars[index];
        for (slot = 0; slot < var->loc_count; slot++) {
            location = &builder->locations[var->first_loc + slot];
            if (location->kind != SYM_LOC_REG_RELATIVE || location->reg)
                continue;
            location->reg = var->flags & SYM_VAR_PARAM ? walk->param_base : walk->local_base;
            if (!location->reg)
                location->kind = SYM_LOC_NONE;
        }
        if (var->flags & VAR_STACK_RELATIVE)
            classify_stack_var(walk, var);
    }
    symbuild_func_vars(builder, walk->func, walk->first_var, builder->var_count - walk->first_var);
    walk->func = NO_FUNC;
}

static void pop_scope(IN OUT symbol_walk *walk)
{
    uint16_t kind;

    if (!walk->depth)
        return;
    walk->depth--;
    kind = walk->depth < SCOPE_DEPTH ? walk->scopes[walk->depth].kind : S_BLOCK32;
    if (is_inline(kind) && walk->inline_depth)
        walk->inline_depth--;
    if (is_proc(kind))
        close_proc(walk);
}

static void read_frameproc(IN OUT symbol_walk *walk, IN const uint8_t *data, IN uint32_t len)
{
    uint32_t flags;

    if (len < 26)
        return;
    walk->frame_size = read_u32(data);
    walk->saved_size = read_u32(data + 12);
    flags = read_u32(data + 22);
    walk->local_base = frame_base(walk->reader, flags >> 14);
    walk->param_base = frame_base(walk->reader, flags >> 16);
}

static void read_variable(IN OUT symbol_walk *walk, IN uint16_t kind, IN const uint8_t *data,
                          IN uint32_t len)
{
    const reg_def *reg;
    const char    *name;
    size_t         name_len;
    int64_t        value;
    uint64_t       rva;
    uint32_t       used;
    uint32_t       var;

    switch (kind) {
        case S_LOCAL:
            if (len < 6 || !pdb_name(data + 6, len - 6, &name, &name_len))
                return;
            walk->have_local = add_var(walk, name, name_len, read_u32(data),
                                       read_u16(data + 4) & LOCAL_IS_PARAM ? SYM_VAR_PARAM
                                                                           : SYM_VAR_LOCAL,
                                       &walk->local);
            return;
        case S_REGREL32:
            if (len < 10 || !pdb_name(data + 10, len - 10, &name, &name_len))
                return;
            reg = cv_register(read_u16(data + 8));
            if (!add_var(walk, name, name_len, read_u32(data + 4),
                         SYM_VAR_LOCAL | (reg == walk->stack_reg ? VAR_STACK_RELATIVE : 0), &var))
                return;
            add_location(walk, var, reg ? SYM_LOC_REG_RELATIVE : SYM_LOC_NONE, reg,
                         (int32_t)read_u32(data), 0, 0);
            return;
        case S_BPREL32:
            if (len < 8 || !pdb_name(data + 8, len - 8, &name, &name_len))
                return;
            value = (int32_t)read_u32(data);
            if (!add_var(walk, name, name_len, read_u32(data + 4),
                         is_x86(walk->reader) && value > 0 ? SYM_VAR_PARAM : SYM_VAR_LOCAL, &var))
                return;
            reg = reg_find(is_x86(walk->reader) ? "ebp" : "rbp", 3);
            add_location(walk, var, SYM_LOC_REG_RELATIVE, reg, value, 0, 0);
            return;
        case S_REGISTER:
            if (len < 6 || !pdb_name(data + 6, len - 6, &name, &name_len))
                return;
            reg = cv_register(read_u16(data + 4));
            if (add_var(walk, name, name_len, read_u32(data), SYM_VAR_LOCAL, &var))
                add_location(walk, var, reg ? SYM_LOC_REGISTER : SYM_LOC_NONE, reg, 0, 0, 0);
            return;
        case S_CONSTANT:
            if (len < 4)
                return;
            used = pdb_numeric(data + 4, len - 4, &value);
            if (!used || !pdb_name(data + 4 + used, len - 4 - used, &name, &name_len))
                return;
            if (add_var(walk, name, name_len, read_u32(data), SYM_VAR_LOCAL, &var))
                add_location(walk, var, SYM_LOC_VALUE, NULL, value, 0, 0);
            return;
        case S_LDATA32:
        case S_GDATA32:
            if (len < 10 || !pdb_name(data + 10, len - 10, &name, &name_len) || !name_len ||
                !pdb_section_rva(walk->reader, read_u16(data + 8), read_u32(data + 4), &rva))
                return;
            if (add_var(walk, name, name_len, read_u32(data), SYM_VAR_LOCAL | SYM_VAR_STATIC,
                        &var))
                add_location(walk, var, SYM_LOC_ABSOLUTE, NULL, (int64_t)rva, 0, 0);
            return;
    }
}

void pdb_module_symbols(IN OUT pdb_reader *reader, IN const uint8_t *symbols, IN uint32_t size)
{
    symbol_walk    walk;
    const uint8_t *record;
    const uint8_t *data;
    uint32_t       offset;
    uint32_t       len;
    uint16_t       length;
    uint16_t       kind;
    uint64_t       start;

    memset(&walk, 0, sizeof walk);
    walk.reader = reader;
    walk.func = NO_FUNC;
    walk.stack_reg = reg_find(is_x86(reader) ? "esp" : "rsp", 3);
    for (offset = 0; offset + 4 <= size && reader->builder.status == DBG_OK;
         offset += length + 2u) {
        record = symbols + offset;
        length = read_u16(record);
        kind = read_u16(record + 2);
        if (length < 2 || length > size - offset - 2)
            break;
        data = record + 4;
        len = length - 2u;
        if (!is_defrange(kind))
            walk.have_local = false;
        if (kind == S_END || kind == S_PROC_ID_END || kind == S_INLINESITE_END) {
            pop_scope(&walk);
            continue;
        }
        if (is_proc(kind) && !walk.depth) {
            open_proc(&walk, data, len);
            continue;
        }
        if (kind == S_BLOCK32 && len >= 18 &&
            pdb_section_rva(reader, read_u16(data + 16), read_u32(data + 12), &start)) {
            push_scope(&walk, kind, start, start + read_u32(data + 8));
            continue;
        }
        if (is_inline(kind)) {
            push_scope(&walk, kind, 0, 0);
            if (walk.func != NO_FUNC && walk.depth <= SCOPE_DEPTH)
                read_inline_site(&walk, kind, data, len);
            continue;
        }
        if (opens_scope(kind)) {
            push_scope(&walk, kind, 0, 0);
            continue;
        }
        if (walk.func == NO_FUNC)
            continue;
        if (kind == S_FRAMEPROC)
            read_frameproc(&walk, data, len);
        else if (is_defrange(kind) && walk.have_local)
            read_defrange(&walk, kind, data, len);
        else
            read_variable(&walk, kind, data, len);
    }
    while (walk.depth)
        pop_scope(&walk);
}

void pdb_global_data(IN OUT pdb_reader *reader, IN const uint8_t *data, IN uint16_t kind,
                     IN uint32_t len)
{
    sym_builder *builder;
    build_var    var;
    sym_location location;
    const char  *name;
    size_t       name_len;
    uint64_t     rva;

    builder = &reader->builder;
    if (len < 10 || !pdb_name(data + 10, len - 10, &name, &name_len) || !name_len ||
        !pdb_section_rva(reader, read_u16(data + 8), read_u32(data + 4), &rva))
        return;
    memset(&var, 0, sizeof var);
    memset(&location, 0, sizeof location);
    location.kind = SYM_LOC_ABSOLUTE;
    location.offset = (int64_t)rva;
    var.name = symbuild_string(builder, name, name_len);
    var.type = pdb_type(reader, read_u32(data));
    var.flags = kind == S_GDATA32 ? SYM_VAR_GLOBAL : SYM_VAR_GLOBAL | SYM_VAR_STATIC;
    var.first_loc = symbuild_location(builder, &location);
    var.loc_count = 1;
    symbuild_var(builder, true, &var);
}
