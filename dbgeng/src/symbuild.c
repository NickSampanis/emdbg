#include "dbg.h"

#include <stdlib.h>
#include <string.h>

#define BUILD_FNV_OFFSET  0x811c9dc5u
#define BUILD_FNV_PRIME   0x01000193u
#define BUILD_NO_SLOT     UINT32_MAX

static uint32_t hash_text(IN const char *text, IN size_t len)
{
    uint32_t hash;
    size_t   index;

    hash = BUILD_FNV_OFFSET;
    for (index = 0; index < len; index++) {
        hash ^= (uint8_t)text[index];
        hash *= BUILD_FNV_PRIME;
    }
    return hash;
}

static bool grow(IN OUT sym_builder *builder, IN OUT void **array, IN OUT uint32_t *cap,
                 IN uint32_t count, IN size_t size)
{
    void    *grown;
    uint32_t capacity;

    if (count < *cap)
        return true;
    capacity = *cap ? *cap * 2 : 64;
    grown = realloc(*array, (size_t)capacity * size);
    if (!grown) {
        builder->status = DBG_E_NOMEM;
        return false;
    }
    *array = grown;
    *cap = capacity;
    return true;
}

static bool rehash(IN OUT sym_builder *builder)
{
    uint32_t *slots;
    uint32_t  capacity;
    uint32_t  index;
    uint32_t  slot;
    uint32_t  offset;
    size_t    len;

    capacity = builder->slot_cap ? builder->slot_cap * 2 : 1024;
    slots = malloc((size_t)capacity * sizeof *slots);
    if (!slots) {
        builder->status = DBG_E_NOMEM;
        return false;
    }
    memset(slots, 0xff, (size_t)capacity * sizeof *slots);
    for (index = 0; index < builder->slot_cap; index++) {
        offset = builder->slots[index];
        if (offset == BUILD_NO_SLOT)
            continue;
        len = strlen(builder->strings + offset);
        slot = hash_text(builder->strings + offset, len) & (capacity - 1);
        while (slots[slot] != BUILD_NO_SLOT)
            slot = (slot + 1) & (capacity - 1);
        slots[slot] = offset;
    }
    free(builder->slots);
    builder->slots = slots;
    builder->slot_cap = capacity;
    return true;
}

void symbuild_init(OUT sym_builder *builder, IN sym_module *module)
{
    build_type none;

    memset(builder, 0, sizeof *builder);
    memset(&none, 0, sizeof none);
    builder->module = module;
    builder->status = DBG_OK;
    symbuild_string(builder, "", 0);
    symbuild_type(builder, &none);
}

uint32_t symbuild_string(IN OUT sym_builder *builder, IN const char *text, IN size_t len)
{
    char    *grown;
    uint32_t slot;
    uint32_t offset;
    size_t   capacity;

    if (builder->status != DBG_OK)
        return 0;
    if ((builder->slot_used + 1) * 2 > builder->slot_cap && !rehash(builder))
        return 0;
    slot = hash_text(text, len) & (builder->slot_cap - 1);
    while (builder->slots[slot] != BUILD_NO_SLOT) {
        offset = builder->slots[slot];
        if (!strncmp(builder->strings + offset, text, len) && !builder->strings[offset + len])
            return offset;
        slot = (slot + 1) & (builder->slot_cap - 1);
    }
    if (builder->string_len + len + 1 > UINT32_MAX) {
        builder->status = DBG_E_NOMEM;
        return 0;
    }
    if (builder->string_len + len + 1 > builder->string_cap) {
        capacity = builder->string_cap ? builder->string_cap * 2 : 65536;
        while (capacity < builder->string_len + len + 1)
            capacity *= 2;
        grown = realloc(builder->strings, capacity);
        if (!grown) {
            builder->status = DBG_E_NOMEM;
            return 0;
        }
        builder->strings = grown;
        builder->string_cap = capacity;
    }
    offset = (uint32_t)builder->string_len;
    memcpy(builder->strings + offset, text, len);
    builder->strings[offset + len] = '\0';
    builder->string_len += len + 1;
    builder->slots[slot] = offset;
    builder->slot_used++;
    return offset;
}

uint32_t symbuild_func(IN OUT sym_builder *builder, IN uint64_t start, IN uint64_t end,
                       IN const char *name, IN size_t len)
{
    build_func *func;

    if (builder->status != DBG_OK ||
        !grow(builder, (void **)&builder->funcs, &builder->func_cap, builder->func_count,
              sizeof *builder->funcs))
        return UINT32_MAX;
    func = &builder->funcs[builder->func_count];
    memset(func, 0, sizeof *func);
    func->start = start;
    func->end = end;
    func->name = symbuild_string(builder, name, len);
    if (builder->status != DBG_OK)
        return UINT32_MAX;
    return builder->func_count++;
}

void symbuild_func_vars(IN OUT sym_builder *builder, IN uint32_t func, IN uint32_t first,
                        IN uint32_t count)
{
    if (func >= builder->func_count)
        return;
    builder->funcs[func].first_var = first;
    builder->funcs[func].var_count = count;
}

uint32_t symbuild_type(IN OUT sym_builder *builder, IN const build_type *type)
{
    if (builder->status != DBG_OK ||
        !grow(builder, (void **)&builder->types, &builder->type_cap, builder->type_count,
              sizeof *builder->types))
        return 0;
    builder->types[builder->type_count] = *type;
    return builder->type_count++;
}

void symbuild_type_set(IN OUT sym_builder *builder, IN uint32_t index, IN const build_type *type)
{
    if (index && index < builder->type_count)
        builder->types[index] = *type;
}

uint32_t symbuild_member(IN OUT sym_builder *builder, IN const build_member *member)
{
    if (builder->status != DBG_OK ||
        !grow(builder, (void **)&builder->members, &builder->member_cap, builder->member_count,
              sizeof *builder->members))
        return 0;
    builder->members[builder->member_count] = *member;
    return builder->member_count++;
}

uint32_t symbuild_enum(IN OUT sym_builder *builder, IN const build_enum *value)
{
    if (builder->status != DBG_OK ||
        !grow(builder, (void **)&builder->enums, &builder->enum_cap, builder->enum_count,
              sizeof *builder->enums))
        return 0;
    builder->enums[builder->enum_count] = *value;
    return builder->enum_count++;
}

uint32_t symbuild_location(IN OUT sym_builder *builder, IN const sym_location *location)
{
    if (builder->status != DBG_OK ||
        !grow(builder, (void **)&builder->locations, &builder->location_cap,
              builder->location_count, sizeof *builder->locations))
        return 0;
    builder->locations[builder->location_count] = *location;
    return builder->location_count++;
}

uint32_t symbuild_var(IN OUT sym_builder *builder, IN bool global, IN const build_var *var)
{
    build_var **array;
    uint32_t   *count;
    uint32_t   *cap;

    array = global ? &builder->globals : &builder->vars;
    count = global ? &builder->global_count : &builder->var_count;
    cap = global ? &builder->global_cap : &builder->var_cap;
    if (builder->status != DBG_OK || !grow(builder, (void **)array, cap, *count, sizeof **array))
        return 0;
    (*array)[*count] = *var;
    return (*count)++;
}

uint32_t symbuild_expr(IN OUT sym_builder *builder, IN const uint8_t *code, IN uint32_t len,
                       IN const sym_expr *info)
{
    uint8_t *grown;
    uint32_t capacity;

    if (builder->status != DBG_OK || len > UINT32_MAX - builder->expr_bytes_len ||
        !grow(builder, (void **)&builder->exprs, &builder->expr_cap, builder->expr_count,
              sizeof *builder->exprs))
        return UINT32_MAX;
    if (builder->expr_bytes_len + len > builder->expr_bytes_cap) {
        capacity = builder->expr_bytes_cap ? builder->expr_bytes_cap : 4096;
        while (capacity < builder->expr_bytes_len + len)
            capacity *= 2;
        grown = realloc(builder->expr_bytes, capacity);
        if (!grown) {
            builder->status = DBG_E_NOMEM;
            return UINT32_MAX;
        }
        builder->expr_bytes = grown;
        builder->expr_bytes_cap = capacity;
    }
    memcpy(builder->expr_bytes + builder->expr_bytes_len, code, len);
    builder->exprs[builder->expr_count] = *info;
    builder->exprs[builder->expr_count].offset = builder->expr_bytes_len;
    builder->exprs[builder->expr_count].len = len;
    builder->expr_bytes_len += len;
    return builder->expr_count++;
}

uint32_t symbuild_file(IN OUT sym_builder *builder, IN const char *path, IN size_t len)
{
    uint32_t offset;
    uint32_t index;

    offset = symbuild_string(builder, path, len);
    if (builder->status != DBG_OK)
        return 0;
    for (index = 0; index < builder->file_count; index++)
        if (builder->files[index] == offset)
            return index;
    if (!grow(builder, (void **)&builder->files, &builder->file_cap, builder->file_count,
              sizeof *builder->files))
        return 0;
    builder->files[builder->file_count] = offset;
    return builder->file_count++;
}

void symbuild_line(IN OUT sym_builder *builder, IN uint64_t start, IN uint64_t end,
                   IN uint32_t line, IN uint32_t file)
{
    sym_line *entry;

    if (builder->status != DBG_OK || end <= start || !line || file >= builder->file_count ||
        !grow(builder, (void **)&builder->lines, &builder->line_cap, builder->line_count,
              sizeof *builder->lines))
        return;
    entry = &builder->lines[builder->line_count++];
    entry->start = start;
    entry->end = end;
    entry->line = line;
    entry->file = file;
}

void symbuild_inline_line(IN OUT sym_builder *builder, IN uint64_t start, IN uint64_t end,
                          IN uint32_t line, IN uint32_t file, IN uint32_t depth)
{
    build_line *entry;

    if (builder->status != DBG_OK || end <= start || !line || !depth ||
        file >= builder->file_count ||
        !grow(builder, (void **)&builder->inline_lines, &builder->inline_line_cap,
              builder->inline_line_count, sizeof *builder->inline_lines))
        return;
    entry = &builder->inline_lines[builder->inline_line_count++];
    entry->line.start = start;
    entry->line.end = end;
    entry->line.line = line;
    entry->line.file = file;
    entry->depth = depth;
    if (depth > builder->inline_depth_max)
        builder->inline_depth_max = depth;
}

uint32_t symbuild_inline(IN OUT sym_builder *builder, IN const char *name, IN size_t len,
                         IN uint32_t parent, IN uint32_t depth)
{
    build_inline *site;

    if (builder->status != DBG_OK || !depth ||
        (parent != SYM_NO_INLINE && parent >= builder->inline_count) ||
        !grow(builder, (void **)&builder->inlines, &builder->inline_cap, builder->inline_count,
              sizeof *builder->inlines))
        return SYM_NO_INLINE;
    site = &builder->inlines[builder->inline_count];
    memset(site, 0, sizeof *site);
    site->name = symbuild_string(builder, name, len);
    site->parent = parent;
    site->depth = depth;
    site->call_file = UINT32_MAX;
    site->call_from_lines = true;
    site->entry = UINT64_MAX;
    if (builder->status != DBG_OK)
        return SYM_NO_INLINE;
    return builder->inline_count++;
}

void symbuild_inline_call(IN OUT sym_builder *builder, IN uint32_t site, IN uint32_t file,
                          IN uint32_t line)
{
    if (site >= builder->inline_count)
        return;
    builder->inlines[site].call_from_lines = false;
    builder->inlines[site].call_file = file < builder->file_count && line ? file : UINT32_MAX;
    builder->inlines[site].call_line = file < builder->file_count ? line : 0;
}

void symbuild_inline_range(IN OUT sym_builder *builder, IN uint32_t site, IN uint64_t start,
                           IN uint64_t end)
{
    sym_inline_range *range;

    if (builder->status != DBG_OK || site >= builder->inline_count || end <= start ||
        !grow(builder, (void **)&builder->inline_ranges, &builder->inline_range_cap,
              builder->inline_range_count, sizeof *builder->inline_ranges))
        return;
    range = &builder->inline_ranges[builder->inline_range_count++];
    range->start = start;
    range->end = end;
    range->site = site;
    if (start < builder->inlines[site].entry)
        builder->inlines[site].entry = start;
}

static int compare_build_funcs(IN const void *left, IN const void *right)
{
    const build_func *left_func;
    const build_func *right_func;

    left_func = left;
    right_func = right;
    if (left_func->start != right_func->start)
        return left_func->start < right_func->start ? -1 : 1;
    if ((left_func->end != 0) != (right_func->end != 0))
        return left_func->end ? -1 : 1;
    if (left_func->var_count != right_func->var_count)
        return left_func->var_count > right_func->var_count ? -1 : 1;
    return 0;
}

static uint32_t merge_funcs(IN OUT sym_builder *builder)
{
    build_func *funcs;
    uint32_t    count;
    uint32_t    index;

    funcs = builder->funcs;
    qsort(funcs, builder->func_count, sizeof *funcs, compare_build_funcs);
    count = 0;
    for (index = 0; index < builder->func_count; index++) {
        if (count && funcs[count - 1].start == funcs[index].start)
            continue;
        funcs[count++] = funcs[index];
    }
    for (index = 0; index < count; index++) {
        if (funcs[index].end > funcs[index].start)
            continue;
        if (index + 1 < count)
            funcs[index].end = funcs[index + 1].start;
        else
            funcs[index].end = funcs[index].start + 1;
    }
    return count;
}

EM_STATIC_ASSERT(offsetof(sym_line, start) == 0 && offsetof(sym_line, end) == 8 &&
                 offsetof(sym_inline_range, start) == 0 && offsetof(sym_inline_range, end) == 8,
                 "spans start with their start and end addresses");

static uint64_t span_start(IN const void *span)
{
    uint64_t start;

    memcpy(&start, span, sizeof start);
    return start;
}

static uint64_t span_end(IN const void *span)
{
    uint64_t end;

    memcpy(&end, (const uint8_t *)span + 8, sizeof end);
    return end;
}

static void span_set(IN OUT void *span, IN uint64_t start, IN uint64_t end)
{
    memcpy(span, &start, sizeof start);
    memcpy((uint8_t *)span + 8, &end, sizeof end);
}

static void *span_at(IN const void *spans, IN uint32_t index, IN size_t size)
{
    return (uint8_t *)spans + (size_t)index * size;
}

static int compare_spans(IN const void *left, IN const void *right)
{
    if (span_start(left) == span_start(right))
        return 0;
    return span_start(left) < span_start(right) ? -1 : 1;
}

static uint32_t clip_spans(IN OUT void *spans, IN uint32_t span_count, IN size_t size)
{
    void    *span;
    uint32_t count;
    uint32_t index;

    qsort(spans, span_count, size, compare_spans);
    count = 0;
    for (index = 0; index < span_count; index++) {
        span = span_at(spans, index, size);
        if (index + 1 < span_count && span_end(span) > span_start(span_at(spans, index + 1, size)))
            span_set(span, span_start(span), span_start(span_at(spans, index + 1, size)));
        if (span_end(span) > span_start(span))
            memmove(span_at(spans, count++, size), span, size);
    }
    return count;
}

static void add_piece(IN OUT void *spans, IN OUT uint32_t *count, IN const void *source,
                      IN uint64_t start, IN uint64_t end, IN size_t size)
{
    void *piece;

    piece = span_at(spans, (*count)++, size);
    memcpy(piece, source, size);
    span_set(piece, start, end);
}

static bool overlay_spans(IN OUT void **base, IN OUT uint32_t *base_count,
                          IN OUT uint32_t *base_cap, IN OUT void *overlay,
                          IN uint32_t overlay_count, IN size_t size)
{
    const void *outer;
    const void *inner;
    void       *merged;
    uint32_t    merged_count;
    uint32_t    index;
    uint32_t    next;
    uint32_t    cover;
    uint64_t    piece;
    size_t      capacity;

    if (!overlay_count)
        return true;
    capacity = 2 * ((size_t)*base_count + overlay_count) + 1;
    if (capacity > UINT32_MAX)
        return false;
    merged = malloc(capacity * size);
    if (!merged)
        return false;
    overlay_count = clip_spans(overlay, overlay_count, size);
    merged_count = 0;
    next = 0;
    for (index = 0; index < *base_count; index++) {
        outer = span_at(*base, index, size);
        while (next < overlay_count && span_end(span_at(overlay, next, size)) <= span_start(outer))
            next++;
        piece = span_start(outer);
        for (cover = next; cover < overlay_count; cover++) {
            inner = span_at(overlay, cover, size);
            if (span_start(inner) >= span_end(outer))
                break;
            if (span_start(inner) > piece)
                add_piece(merged, &merged_count, outer, piece, span_start(inner), size);
            if (span_end(inner) > piece)
                piece = span_end(inner);
        }
        if (piece < span_end(outer))
            add_piece(merged, &merged_count, outer, piece, span_end(outer), size);
    }
    memcpy(span_at(merged, merged_count, size), overlay, (size_t)overlay_count * size);
    merged_count += overlay_count;
    qsort(merged, merged_count, size, compare_spans);
    free(*base);
    *base = merged;
    *base_count = merged_count;
    *base_cap = (uint32_t)capacity;
    return true;
}

static bool overlay_lines(IN OUT sym_builder *builder, IN uint32_t depth)
{
    sym_line *overlay;
    uint32_t  count;
    uint32_t  index;
    bool      done;

    count = 0;
    for (index = 0; index < builder->inline_line_count; index++)
        count += builder->inline_lines[index].depth == depth;
    if (!count)
        return true;
    overlay = malloc((size_t)count * sizeof *overlay);
    if (!overlay)
        return false;
    count = 0;
    for (index = 0; index < builder->inline_line_count; index++)
        if (builder->inline_lines[index].depth == depth)
            overlay[count++] = builder->inline_lines[index].line;
    done = overlay_spans((void **)&builder->lines, &builder->line_count, &builder->line_cap,
                         overlay, count, sizeof *overlay);
    free(overlay);
    return done;
}

static bool overlay_inlines(IN OUT sym_builder *builder, IN OUT sym_inline_range **map,
                            IN OUT uint32_t *map_count, IN OUT uint32_t *map_cap,
                            IN uint32_t depth)
{
    sym_inline_range *overlay;
    uint32_t          count;
    uint32_t          index;
    bool              done;

    count = 0;
    for (index = 0; index < builder->inline_range_count; index++)
        count += builder->inlines[builder->inline_ranges[index].site].depth == depth;
    if (!count)
        return true;
    overlay = malloc((size_t)count * sizeof *overlay);
    if (!overlay)
        return false;
    count = 0;
    for (index = 0; index < builder->inline_range_count; index++)
        if (builder->inlines[builder->inline_ranges[index].site].depth == depth)
            overlay[count++] = builder->inline_ranges[index];
    done = overlay_spans((void **)map, map_count, map_cap, overlay, count, sizeof *overlay);
    free(overlay);
    return done;
}

static const sym_line *line_covering(IN const sym_builder *builder, IN uint64_t addr)
{
    uint32_t low;
    uint32_t high;
    uint32_t middle;

    low = 0;
    high = builder->line_count;
    while (low < high) {
        middle = low + (high - low) / 2;
        if (builder->lines[middle].start <= addr)
            low = middle + 1;
        else
            high = middle;
    }
    if (low == 0 || addr >= builder->lines[low - 1].end)
        return NULL;
    return &builder->lines[low - 1];
}

static void calls_from_lines(IN OUT sym_builder *builder, IN uint32_t depth)
{
    build_inline   *site;
    const sym_line *line;
    uint32_t        index;

    for (index = 0; index < builder->inline_count; index++) {
        site = &builder->inlines[index];
        if (site->depth != depth || !site->call_from_lines || site->entry == UINT64_MAX)
            continue;
        line = line_covering(builder, site->entry);
        if (!line)
            continue;
        site->call_file = line->file;
        site->call_line = line->line;
    }
}

static bool finish_lines(IN OUT sym_builder *builder, OUT sym_inline_range **map,
                         OUT uint32_t *map_count)
{
    uint32_t map_cap;
    uint32_t depth;
    uint32_t depth_max;
    uint32_t index;

    *map = NULL;
    *map_count = 0;
    map_cap = 0;
    builder->line_count = clip_spans(builder->lines, builder->line_count, sizeof *builder->lines);
    depth_max = builder->inline_depth_max;
    for (index = 0; index < builder->inline_count; index++)
        if (builder->inlines[index].depth > depth_max)
            depth_max = builder->inlines[index].depth;
    for (depth = 1; depth <= depth_max; depth++) {
        calls_from_lines(builder, depth);
        if (!overlay_lines(builder, depth) ||
            !overlay_inlines(builder, map, map_count, &map_cap, depth)) {
            free(*map);
            *map = NULL;
            return false;
        }
    }
    return true;
}

static dbg_status finish_types(IN sym_builder *builder, IN OUT sym_module *module)
{
    const build_type *type;
    uint32_t          index;

    module->types = calloc(builder->type_count ? builder->type_count : 1, sizeof *module->types);
    module->members = calloc(builder->member_count ? builder->member_count : 1,
                             sizeof *module->members);
    module->enumerators = calloc(builder->enum_count ? builder->enum_count : 1,
                                 sizeof *module->enumerators);
    if (!module->types || !module->members || !module->enumerators)
        return DBG_E_NOMEM;
    for (index = 0; index < builder->type_count; index++) {
        type = &builder->types[index];
        module->types[index].kind = type->kind;
        module->types[index].flags = type->flags;
        module->types[index].size = type->size;
        module->types[index].name = module->strings + type->name;
        module->types[index].target = type->target < builder->type_count ? type->target : 0;
        module->types[index].count = type->count;
        module->types[index].first_member = type->first_member;
        module->types[index].member_count = type->member_count;
    }
    module->pub.type_count = builder->type_count ? builder->type_count : 1;
    module->types[0].name = module->strings;
    for (index = 0; index < builder->member_count; index++) {
        module->members[index].name = module->strings + builder->members[index].name;
        module->members[index].type = builder->members[index].type;
        module->members[index].offset = builder->members[index].offset;
        module->members[index].bit_offset = builder->members[index].bit_offset;
        module->members[index].bit_size = builder->members[index].bit_size;
    }
    module->member_count = builder->member_count;
    for (index = 0; index < builder->enum_count; index++) {
        module->enumerators[index].name = module->strings + builder->enums[index].name;
        module->enumerators[index].value = builder->enums[index].value;
    }
    module->enumerator_count = builder->enum_count;
    return DBG_OK;
}

static sym_var *convert_vars(IN const sym_builder *builder, IN const build_var *vars,
                             IN uint32_t count)
{
    sym_var *out;
    uint32_t index;

    out = calloc(count ? count : 1, sizeof *out);
    if (!out)
        return NULL;
    for (index = 0; index < count; index++) {
        out[index].name = builder->module->strings + vars[index].name;
        out[index].type = vars[index].type < builder->type_count ? vars[index].type : 0;
        out[index].flags = vars[index].flags;
        out[index].first_loc = vars[index].first_loc;
        out[index].loc_count = vars[index].loc_count;
        out[index].scope_start = vars[index].scope_start;
        out[index].scope_end = vars[index].scope_end;
        out[index].owner = vars[index].owner;
    }
    return out;
}

static dbg_status finish_vars(IN OUT sym_builder *builder, IN OUT sym_module *module)
{
    module->vars = convert_vars(builder, builder->vars, builder->var_count);
    module->globals = convert_vars(builder, builder->globals, builder->global_count);
    if (!module->vars || !module->globals)
        return DBG_E_NOMEM;
    module->var_count = builder->var_count;
    module->pub.global_count = builder->global_count;
    module->locations = builder->locations;
    module->location_count = builder->location_count;
    builder->locations = NULL;
    return DBG_OK;
}

static void finish_inlines(IN const sym_builder *builder, IN OUT sym_module *module)
{
    const build_inline *site;
    uint32_t            index;

    for (index = 0; index < builder->inline_count; index++) {
        site = &builder->inlines[index];
        module->inlines[index].name = module->strings + site->name;
        module->inlines[index].parent = site->parent;
        module->inlines[index].call_file = site->call_file;
        module->inlines[index].call_line = site->call_file == UINT32_MAX ? 0 : site->call_line;
        module->inlines[index].entry = site->entry;
    }
    module->inline_count = builder->inline_count;
}

dbg_status symbuild_finish(IN OUT sym_builder *builder)
{
    sym_module       *module;
    sym_inline_range *map;
    uint32_t          map_count;
    uint32_t          count;
    uint32_t          index;

    module = builder->module;
    if (builder->status != DBG_OK) {
        symbuild_free(builder);
        return builder->status;
    }
    count = merge_funcs(builder);
    if (!finish_lines(builder, &map, &map_count)) {
        symbuild_free(builder);
        return DBG_E_NOMEM;
    }
    module->funcs = calloc(count ? count : 1, sizeof *module->funcs);
    module->files = calloc(builder->file_count ? builder->file_count : 1, sizeof *module->files);
    module->inlines = calloc(builder->inline_count ? builder->inline_count : 1,
                             sizeof *module->inlines);
    module->inline_ranges = map;
    module->inline_range_count = map_count;
    if (!module->funcs || !module->files || !module->inlines) {
        symbuild_free(builder);
        return DBG_E_NOMEM;
    }
    module->strings = builder->strings;
    builder->strings = NULL;
    for (index = 0; index < count; index++) {
        module->funcs[index].start = builder->funcs[index].start;
        module->funcs[index].end = builder->funcs[index].end;
        module->funcs[index].name = module->strings + builder->funcs[index].name;
        module->funcs[index].first_var = builder->funcs[index].first_var;
        module->funcs[index].var_count = builder->funcs[index].var_count;
    }
    module->pub.function_count = count;
    finish_inlines(builder, module);
    if (finish_types(builder, module) != DBG_OK || finish_vars(builder, module) != DBG_OK) {
        symbuild_free(builder);
        return DBG_E_NOMEM;
    }
    for (index = 0; index < builder->file_count; index++) {
        module->files[index].path = malloc(strlen(module->strings + builder->files[index]) + 1);
        if (!module->files[index].path) {
            symbuild_free(builder);
            return DBG_E_NOMEM;
        }
        strcpy(module->files[index].path, module->strings + builder->files[index]);
        module->file_count++;
    }
    module->lines = builder->lines;
    module->pub.line_count = builder->line_count;
    builder->lines = NULL;
    module->expr_bytes = builder->expr_bytes;
    module->exprs = builder->exprs;
    module->expr_count = builder->expr_count;
    builder->expr_bytes = NULL;
    builder->exprs = NULL;
    symbuild_free(builder);
    return DBG_OK;
}

void symbuild_free(IN OUT sym_builder *builder)
{
    free(builder->strings);
    free(builder->slots);
    free(builder->funcs);
    free(builder->files);
    free(builder->lines);
    free(builder->inline_lines);
    free(builder->inlines);
    free(builder->inline_ranges);
    free(builder->types);
    free(builder->members);
    free(builder->enums);
    free(builder->vars);
    free(builder->globals);
    free(builder->locations);
    free(builder->expr_bytes);
    free(builder->exprs);
    builder->expr_bytes = NULL;
    builder->exprs = NULL;
    builder->strings = NULL;
    builder->slots = NULL;
    builder->funcs = NULL;
    builder->files = NULL;
    builder->lines = NULL;
    builder->inline_lines = NULL;
    builder->inlines = NULL;
    builder->inline_ranges = NULL;
    builder->types = NULL;
    builder->members = NULL;
    builder->enums = NULL;
    builder->vars = NULL;
    builder->globals = NULL;
    builder->locations = NULL;
}
