#include "dwarf.h"

#include <stdlib.h>
#include <string.h>

#define SCOPE_DEPTH 16u

typedef struct function_walk {
    dwarf_reader *reader;
    const char   *name;
    size_t        name_len;
    uint32_t      first_func;
    uint32_t      func_count;
} function_walk;

typedef struct local_walk {
    dwarf_reader     *reader;
    dwarf_frame_base  base;
    uint64_t          scope_start;
    uint64_t          scope_end;
    uint32_t          depth;
} local_walk;

typedef struct scope_span {
    uint64_t start;
    uint64_t end;
} scope_span;

static void add_function_range(IN void *user, IN uint64_t start, IN uint64_t end)
{
    function_walk     *walk;
    const dwarf_input *input;
    const char        *name;
    size_t             name_len;
    uint32_t           index;

    walk = user;
    input = walk->reader->input;
    if (start < input->code_start || end > input->code_end)
        return;
    name = NULL;
    name_len = 0;
    if (input->symbol_name)
        name = input->symbol_name(input->symbol_user, start, &name_len);
    if (!name) {
        name = walk->name;
        name_len = walk->name_len;
    }
    if (!name_len)
        return;
    index = symbuild_func(walk->reader->builder, input->bias + start, input->bias + end, name,
                          name_len);
    if (index == UINT32_MAX)
        return;
    if (!walk->func_count)
        walk->first_func = index;
    walk->func_count++;
}

static void record_function(IN OUT dwarf_reader *reader, IN uint64_t offset, IN uint32_t first,
                            IN uint32_t count)
{
    dwarf_function *grown;
    uint32_t        capacity;

    if (reader->function_count == reader->function_cap) {
        capacity = reader->function_cap ? reader->function_cap * 2 : 256;
        grown = realloc(reader->functions, capacity * sizeof *grown);
        if (!grown) {
            reader->builder->status = DBG_E_NOMEM;
            return;
        }
        reader->functions = grown;
        reader->function_cap = capacity;
    }
    reader->functions[reader->function_count].offset = offset;
    reader->functions[reader->function_count].first_func = first;
    reader->functions[reader->function_count].func_count = count;
    reader->function_count++;
}

static void visit_function(IN void *user, IN const dwarf_die *die, IN const dwarf_parent *parents,
                           IN uint32_t depth)
{
    function_walk *walk;
    dwarf_value    value;

    (void)parents;
    (void)depth;
    walk = user;
    if (die->abbrev->tag != DW_TAG_subprogram) {
        dwarf_index_type(walk->reader, die);
        return;
    }
    if (dwarf_attr(walk->reader, die, DW_AT_declaration, &value) && value.number)
        return;
    walk->name = dwarf_die_name(walk->reader, die);
    if (!walk->name)
        walk->name = "";
    walk->name_len = strlen(walk->name);
    walk->func_count = 0;
    dwarf_die_ranges(walk->reader, die, add_function_range, walk);
    if (walk->func_count)
        record_function(walk->reader, die->offset, walk->first_func, walk->func_count);
}

static void widen_scope(IN void *user, IN uint64_t start, IN uint64_t end)
{
    scope_span *span;

    span = user;
    if (start < span->start)
        span->start = start;
    if (end > span->end)
        span->end = end;
}

static void add_local(IN void *user, IN const dwarf_die *die, IN const dwarf_parent *parents,
                      IN uint32_t depth)
{
    local_walk   *walk;
    local_walk    inner;
    scope_span    span;
    build_var     var;
    dwarf_value   value;
    const char   *name;
    uint16_t      tag;

    (void)parents;
    (void)depth;
    walk = user;
    tag = die->abbrev->tag;
    if (tag == DW_TAG_lexical_block) {
        if (walk->depth >= SCOPE_DEPTH)
            return;
        inner = *walk;
        inner.depth++;
        span.start = UINT64_MAX;
        span.end = 0;
        if (dwarf_die_ranges(walk->reader, die, widen_scope, &span) && span.end > span.start) {
            inner.scope_start = span.start;
            inner.scope_end = span.end;
        }
        dwarf_children(walk->reader, die, add_local, &inner);
        return;
    }
    if ((tag != DW_TAG_formal_parameter && tag != DW_TAG_variable) ||
        (dwarf_attr(walk->reader, die, DW_AT_declaration, &value) && value.number))
        return;
    name = dwarf_die_name(walk->reader, die);
    if (!name || !*name)
        return;
    memset(&var, 0, sizeof var);
    var.name = symbuild_string(walk->reader->builder, name, strlen(name));
    var.type = dwarf_die_type(walk->reader, die);
    var.flags = tag == DW_TAG_formal_parameter ? SYM_VAR_PARAM : SYM_VAR_LOCAL;
    var.scope_start = walk->scope_start;
    var.scope_end = walk->scope_end;
    var.first_loc = walk->reader->builder->location_count;
    var.loc_count = dwarf_var_locations(walk->reader, die, &walk->base);
    if (var.loc_count == 1 &&
        walk->reader->builder->locations[var.first_loc].kind == SYM_LOC_ABSOLUTE)
        var.flags |= SYM_VAR_STATIC;
    symbuild_var(walk->reader->builder, false, &var);
}

void dwarf_function_locals(IN OUT dwarf_reader *reader)
{
    const dwarf_function *function;
    local_walk            walk;
    dwarf_die             die;
    uint32_t              index;
    uint32_t              func;
    uint32_t              first;

    for (index = 0; index < reader->function_count && reader->builder->status == DBG_OK; index++) {
        function = &reader->functions[index];
        if (!dwarf_die_at(reader, function->offset, &die) || !die.abbrev)
            continue;
        memset(&walk, 0, sizeof walk);
        walk.reader = reader;
        dwarf_frame_base_of(reader, &die, &walk.base);
        first = reader->builder->var_count;
        dwarf_children(reader, &die, add_local, &walk);
        for (func = 0; func < function->func_count; func++)
            symbuild_func_vars(reader->builder, function->first_func + func, first,
                               reader->builder->var_count - first);
    }
}

static bool static_address(IN const dwarf_reader *reader, IN const dwarf_unit *unit,
                           IN const dwarf_value *location, OUT uint64_t *addr)
{
    dwarf_cursor cursor;
    uint8_t      op;

    if (location->value_class != DWARF_VALUE_BLOCK || !location->block_len)
        return false;
    memset(&cursor, 0, sizeof cursor);
    cursor.data = location->block;
    cursor.size = location->block_len;
    cursor.big_endian = reader->input->big_endian;
    cursor.addr_size = unit->addr_size;
    op = dwarf_u8(&cursor);
    if (op == DW_OP_addr)
        *addr = dwarf_addr(&cursor);
    else if (op != DW_OP_addrx && op != DW_OP_GNU_addr_index)
        return false;
    else if (!dwarf_indexed_addr(reader, unit, dwarf_uleb(&cursor), addr))
        return false;
    return !cursor.failed && cursor.pos == cursor.size && *addr &&
           *addr < (unit->addr_size >= 8 ? UINT64_MAX - 1 : UINT32_MAX - 1);
}

static bool is_external(IN const dwarf_reader *reader, IN const dwarf_die *die)
{
    dwarf_die   declaration;
    dwarf_value value;

    if (dwarf_attr(reader, die, DW_AT_external, &value))
        return value.number != 0;
    if (!dwarf_attr(reader, die, DW_AT_specification, &value) ||
        value.value_class != DWARF_VALUE_REFERENCE ||
        !dwarf_die_at(reader, value.number, &declaration) || !declaration.abbrev)
        return false;
    return dwarf_attr(reader, &declaration, DW_AT_external, &value) && value.number;
}

static void visit_global(IN void *user, IN const dwarf_die *die, IN const dwarf_parent *parents,
                         IN uint32_t depth)
{
    dwarf_reader *reader;
    build_var     var;
    sym_location  location;
    dwarf_value   value;
    const char   *name;
    uint64_t      addr;

    (void)parents;
    reader = user;
    if (depth != 1 || die->abbrev->tag != DW_TAG_variable ||
        (dwarf_attr(reader, die, DW_AT_declaration, &value) && value.number) ||
        !dwarf_attr(reader, die, DW_AT_location, &value) ||
        !static_address(reader, die->unit, &value, &addr))
        return;
    name = dwarf_die_name(reader, die);
    if (!name || !*name)
        return;
    memset(&var, 0, sizeof var);
    memset(&location, 0, sizeof location);
    location.kind = SYM_LOC_ABSOLUTE;
    location.offset = (int64_t)addr;
    var.name = symbuild_string(reader->builder, name, strlen(name));
    var.type = dwarf_die_type(reader, die);
    var.flags = is_external(reader, die) ? SYM_VAR_GLOBAL : SYM_VAR_GLOBAL | SYM_VAR_STATIC;
    var.first_loc = symbuild_location(reader->builder, &location);
    var.loc_count = 1;
    symbuild_var(reader->builder, true, &var);
}

void dwarf_unit_globals(IN OUT dwarf_reader *reader, IN const dwarf_unit *unit)
{
    if (!dwarf_unit_walk(reader, unit, visit_global, reader))
        reader->bad_units++;
}

void dwarf_unit_functions(IN OUT dwarf_reader *reader, IN const dwarf_unit *unit)
{
    function_walk walk;

    memset(&walk, 0, sizeof walk);
    walk.reader = reader;
    if (!dwarf_unit_walk(reader, unit, visit_function, &walk))
        reader->bad_units++;
}
