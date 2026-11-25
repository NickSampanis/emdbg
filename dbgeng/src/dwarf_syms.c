#include "dwarf.h"

#include <stdlib.h>
#include <string.h>

#define SCOPE_DEPTH 16u

typedef struct open_inline {
    uint32_t die_depth;
    uint32_t site;
} open_inline;

typedef struct function_walk {
    dwarf_reader *reader;
    const char   *name;
    size_t        name_len;
    uint32_t      first_func;
    uint32_t      func_count;
    open_inline   inlines[SCOPE_DEPTH];
    uint32_t      inline_count;
    uint32_t      site;
} function_walk;

typedef struct local_walk {
    dwarf_reader     *reader;
    dwarf_frame_base  base;
    uint64_t          scope_start;
    uint64_t          scope_end;
    uint32_t          depth;
    uint32_t          owner;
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

static void add_inline_range(IN void *user, IN uint64_t start, IN uint64_t end)
{
    function_walk     *walk;
    const dwarf_input *input;

    walk = user;
    input = walk->reader->input;
    if (start < input->code_start || end > input->code_end)
        return;
    symbuild_inline_range(walk->reader->builder, walk->site, input->bias + start,
                          input->bias + end);
}

static void remember_call(IN OUT dwarf_reader *reader, IN uint32_t site, IN uint64_t file,
                          IN uint32_t line)
{
    dwarf_call_site *grown;
    uint32_t         capacity;

    if (reader->call_site_count == reader->call_site_cap) {
        capacity = reader->call_site_cap ? reader->call_site_cap * 2 : 64;
        grown = realloc(reader->call_sites, capacity * sizeof *grown);
        if (!grown) {
            reader->builder->status = DBG_E_NOMEM;
            return;
        }
        reader->call_sites = grown;
        reader->call_site_cap = capacity;
    }
    reader->call_sites[reader->call_site_count].site = site;
    reader->call_sites[reader->call_site_count].file = file;
    reader->call_sites[reader->call_site_count].line = line;
    reader->call_site_count++;
}

static void remember_inline_die(IN OUT dwarf_reader *reader, IN uint64_t offset, IN uint32_t site)
{
    dwarf_inline_die *grown;
    uint32_t          capacity;

    if (reader->inline_die_count == reader->inline_die_cap) {
        capacity = reader->inline_die_cap ? reader->inline_die_cap * 2 : 64;
        grown = realloc(reader->inline_dies, capacity * sizeof *grown);
        if (!grown) {
            reader->builder->status = DBG_E_NOMEM;
            return;
        }
        reader->inline_dies = grown;
        reader->inline_die_cap = capacity;
    }
    reader->inline_dies[reader->inline_die_count].offset = offset;
    reader->inline_dies[reader->inline_die_count].site = site;
    reader->inline_die_count++;
}

static int compare_inline_dies(IN const void *left, IN const void *right)
{
    const dwarf_inline_die *left_die;
    const dwarf_inline_die *right_die;

    left_die = left;
    right_die = right;
    if (left_die->offset == right_die->offset)
        return 0;
    return left_die->offset < right_die->offset ? -1 : 1;
}

static uint32_t inline_site_of(IN const dwarf_reader *reader, IN uint64_t offset)
{
    dwarf_inline_die        key;
    const dwarf_inline_die *found;

    if (!reader->inline_die_count)
        return SYM_NO_INLINE;
    key.offset = offset;
    found = bsearch(&key, reader->inline_dies, reader->inline_die_count,
                    sizeof *reader->inline_dies, compare_inline_dies);
    return found ? found->site : SYM_NO_INLINE;
}

static void visit_inline(IN OUT function_walk *walk, IN const dwarf_die *die, IN uint32_t depth)
{
    dwarf_value value;
    const char *name;
    uint64_t    file;
    uint32_t    line;
    uint32_t    parent;

    if (walk->inline_count >= SCOPE_DEPTH)
        return;
    name = dwarf_die_name(walk->reader, die);
    if (!name || !*name)
        name = "<inlined>";
    parent = walk->inline_count ? walk->inlines[walk->inline_count - 1].site : SYM_NO_INLINE;
    walk->site = symbuild_inline(walk->reader->builder, name, strlen(name), parent,
                                 walk->inline_count + 1);
    if (walk->site == SYM_NO_INLINE)
        return;
    walk->inlines[walk->inline_count].die_depth = depth;
    walk->inlines[walk->inline_count].site = walk->site;
    walk->inline_count++;
    remember_inline_die(walk->reader, die->offset, walk->site);
    symbuild_inline_call(walk->reader->builder, walk->site, UINT32_MAX, 0);
    dwarf_die_ranges(walk->reader, die, add_inline_range, walk);
    file = dwarf_attr(walk->reader, die, DW_AT_call_file, &value) ? value.number : 0;
    line = dwarf_attr(walk->reader, die, DW_AT_call_line, &value) && value.number <= UINT32_MAX
               ? (uint32_t)value.number
               : 0;
    if (line && die->unit->has_stmt_list)
        remember_call(walk->reader, walk->site, file, line);
}

static void visit_function(IN void *user, IN const dwarf_die *die, IN const dwarf_parent *parents,
                           IN uint32_t depth)
{
    function_walk *walk;
    dwarf_value    value;

    (void)parents;
    walk = user;
    while (walk->inline_count && walk->inlines[walk->inline_count - 1].die_depth >= depth)
        walk->inline_count--;
    if (die->abbrev->tag == DW_TAG_inlined_subroutine) {
        visit_inline(walk, die, depth);
        return;
    }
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
    if (tag == DW_TAG_inlined_subroutine) {
        if (walk->depth >= SCOPE_DEPTH)
            return;
        inner = *walk;
        inner.depth++;
        inner.scope_start = 0;
        inner.scope_end = 0;
        inner.owner = SYM_VAR_OWNER(inline_site_of(walk->reader, die->offset));
        if (inner.owner)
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
    var.owner = walk->owner;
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

    if (reader->inline_die_count)
        qsort(reader->inline_dies, reader->inline_die_count, sizeof *reader->inline_dies,
              compare_inline_dies);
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
