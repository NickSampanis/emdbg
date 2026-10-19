#include "dwarf.h"

#include <stdlib.h>
#include <string.h>

#define TYPE_DEPTH       32
#define FLATTEN_DEPTH    8u
#define MAX_DIMENSIONS   8u
#define MAX_TYPE_HOPS    8u
#define NAME_STRUCT      1u
#define NAME_UNION       2u
#define NAME_ENUM        3u
#define FNV_OFFSET       0x811c9dc5u
#define FNV_PRIME        0x01000193u

typedef struct member_walk {
    dwarf_reader *reader;
    uint64_t      base;
    uint32_t      depth;
} member_walk;

typedef struct enum_walk {
    dwarf_reader *reader;
    bool          is_unsigned;
} enum_walk;

typedef struct range_walk {
    dwarf_reader *reader;
    uint64_t      counts[MAX_DIMENSIONS];
    uint32_t      count;
} range_walk;

static uint32_t convert(IN OUT dwarf_reader *reader, IN uint64_t offset, IN int depth);

static uint32_t hash_offset(IN uint64_t offset)
{
    offset ^= offset >> 33;
    offset *= 0xff51afd7ed558ccdull;
    offset ^= offset >> 33;
    return (uint32_t)offset;
}

static uint32_t hash_name(IN const char *name, IN uint8_t kind)
{
    uint32_t hash;

    hash = FNV_OFFSET ^ kind;
    for (; *name; name++) {
        hash ^= (uint8_t)*name;
        hash *= FNV_PRIME;
    }
    return hash;
}

static bool grow_type_slots(IN OUT dwarf_reader *reader)
{
    dwarf_type_slot *slots;
    uint32_t         capacity;
    uint32_t         index;
    uint32_t         slot;

    capacity = reader->type_slot_cap ? reader->type_slot_cap * 2 : 4096;
    slots = calloc(capacity, sizeof *slots);
    if (!slots) {
        reader->builder->status = DBG_E_NOMEM;
        return false;
    }
    for (index = 0; index < reader->type_slot_cap; index++) {
        if (!reader->type_slots[index].offset)
            continue;
        slot = hash_offset(reader->type_slots[index].offset) & (capacity - 1);
        while (slots[slot].offset)
            slot = (slot + 1) & (capacity - 1);
        slots[slot] = reader->type_slots[index];
    }
    free(reader->type_slots);
    reader->type_slots = slots;
    reader->type_slot_cap = capacity;
    return true;
}

static bool cached(IN const dwarf_reader *reader, IN uint64_t offset, OUT uint32_t *type)
{
    uint32_t slot;

    if (!reader->type_slot_cap)
        return false;
    slot = hash_offset(offset) & (reader->type_slot_cap - 1);
    while (reader->type_slots[slot].offset) {
        if (reader->type_slots[slot].offset == offset) {
            *type = reader->type_slots[slot].type;
            return true;
        }
        slot = (slot + 1) & (reader->type_slot_cap - 1);
    }
    return false;
}

static void remember(IN OUT dwarf_reader *reader, IN uint64_t offset, IN uint32_t type)
{
    uint32_t slot;

    if ((reader->type_slot_used + 1) * 2 > reader->type_slot_cap && !grow_type_slots(reader))
        return;
    slot = hash_offset(offset) & (reader->type_slot_cap - 1);
    while (reader->type_slots[slot].offset && reader->type_slots[slot].offset != offset)
        slot = (slot + 1) & (reader->type_slot_cap - 1);
    if (!reader->type_slots[slot].offset)
        reader->type_slot_used++;
    reader->type_slots[slot].offset = offset;
    reader->type_slots[slot].type = type;
}

static uint8_t name_kind(IN uint16_t tag)
{
    switch (tag) {
        case DW_TAG_structure_type:
        case DW_TAG_class_type:
            return NAME_STRUCT;
        case DW_TAG_union_type:
            return NAME_UNION;
        case DW_TAG_enumeration_type:
            return NAME_ENUM;
        default:
            return 0;
    }
}

static bool grow_name_slots(IN OUT dwarf_reader *reader)
{
    dwarf_name_slot *slots;
    uint32_t         capacity;
    uint32_t         index;
    uint32_t         slot;

    capacity = reader->name_slot_cap ? reader->name_slot_cap * 2 : 1024;
    slots = calloc(capacity, sizeof *slots);
    if (!slots) {
        reader->builder->status = DBG_E_NOMEM;
        return false;
    }
    for (index = 0; index < reader->name_slot_cap; index++) {
        if (!reader->name_slots[index].name)
            continue;
        slot = hash_name(reader->name_slots[index].name, reader->name_slots[index].kind) &
               (capacity - 1);
        while (slots[slot].name)
            slot = (slot + 1) & (capacity - 1);
        slots[slot] = reader->name_slots[index];
    }
    free(reader->name_slots);
    reader->name_slots = slots;
    reader->name_slot_cap = capacity;
    return true;
}

void dwarf_index_type(IN OUT dwarf_reader *reader, IN const dwarf_die *die)
{
    dwarf_value name;
    dwarf_value value;
    uint32_t    slot;
    uint8_t     kind;

    kind = name_kind(die->abbrev->tag);
    if (!kind || !dwarf_attr(reader, die, DW_AT_name, &name) ||
        name.value_class != DWARF_VALUE_STRING || !*name.text ||
        (dwarf_attr(reader, die, DW_AT_declaration, &value) && value.number) ||
        !dwarf_attr(reader, die, DW_AT_byte_size, &value))
        return;
    if ((reader->name_slot_used + 1) * 2 > reader->name_slot_cap && !grow_name_slots(reader))
        return;
    slot = hash_name(name.text, kind) & (reader->name_slot_cap - 1);
    while (reader->name_slots[slot].name) {
        if (reader->name_slots[slot].kind == kind && !strcmp(reader->name_slots[slot].name, name.text))
            return;
        slot = (slot + 1) & (reader->name_slot_cap - 1);
    }
    reader->name_slots[slot].name = name.text;
    reader->name_slots[slot].kind = kind;
    reader->name_slots[slot].offset = die->offset;
    reader->name_slot_used++;
}

static uint64_t find_definition(IN const dwarf_reader *reader, IN const char *name, IN uint8_t kind)
{
    uint32_t slot;

    if (!reader->name_slot_cap)
        return 0;
    slot = hash_name(name, kind) & (reader->name_slot_cap - 1);
    while (reader->name_slots[slot].name) {
        if (reader->name_slots[slot].kind == kind && !strcmp(reader->name_slots[slot].name, name))
            return reader->name_slots[slot].offset;
        slot = (slot + 1) & (reader->name_slot_cap - 1);
    }
    return 0;
}

static const build_type *built(IN const dwarf_reader *reader, IN uint32_t type)
{
    return &reader->builder->types[type];
}

static uint32_t text(IN OUT dwarf_reader *reader, OPT_IN const char *name)
{
    if (!name)
        return 0;
    return symbuild_string(reader->builder, name, strlen(name));
}

static const char *die_name(IN const dwarf_reader *reader, IN const dwarf_die *die)
{
    dwarf_value value;

    if (dwarf_attr(reader, die, DW_AT_name, &value) && value.value_class == DWARF_VALUE_STRING)
        return value.text;
    return NULL;
}

static bool die_number(IN const dwarf_reader *reader, IN const dwarf_die *die, IN uint16_t name,
                       OUT uint64_t *number)
{
    dwarf_value value;

    if (!dwarf_attr(reader, die, name, &value) ||
        (value.value_class != DWARF_VALUE_CONSTANT && value.value_class != DWARF_VALUE_SIGNED))
        return false;
    *number = value.number;
    return true;
}

static bool is_declaration(IN const dwarf_reader *reader, IN const dwarf_die *die)
{
    dwarf_value value;

    return dwarf_attr(reader, die, DW_AT_declaration, &value) && value.number;
}

static uint32_t void_type(IN OUT dwarf_reader *reader)
{
    build_type type;

    if (reader->void_type)
        return reader->void_type;
    memset(&type, 0, sizeof type);
    type.kind = SYM_TYPE_VOID;
    type.name = text(reader, "void");
    reader->void_type = symbuild_type(reader->builder, &type);
    return reader->void_type;
}

static uint32_t target_type(IN OUT dwarf_reader *reader, IN const dwarf_die *die, IN int depth)
{
    dwarf_value value;

    if (!dwarf_attr(reader, die, DW_AT_type, &value))
        return void_type(reader);
    if (value.value_class != DWARF_VALUE_REFERENCE)
        return 0;
    return convert(reader, value.number, depth + 1);
}

static uint32_t base_type(IN OUT dwarf_reader *reader, IN const dwarf_die *die)
{
    build_type type;
    uint64_t   encoding;
    uint64_t   size;

    memset(&type, 0, sizeof type);
    encoding = 0;
    size = 0;
    die_number(reader, die, DW_AT_encoding, &encoding);
    die_number(reader, die, DW_AT_byte_size, &size);
    type.size = (uint32_t)size;
    type.name = text(reader, die_name(reader, die));
    switch (encoding) {
        case DW_ATE_boolean:
            type.kind = SYM_TYPE_BOOL;
            break;
        case DW_ATE_float:
            type.kind = SYM_TYPE_FLOAT;
            break;
        case DW_ATE_signed:
            type.kind = SYM_TYPE_INT;
            break;
        case DW_ATE_signed_char:
            type.kind = SYM_TYPE_INT;
            type.flags = SYM_TYPE_CHAR;
            break;
        case DW_ATE_unsigned:
        case DW_ATE_address:
            type.kind = SYM_TYPE_UINT;
            break;
        case DW_ATE_unsigned_char:
            type.kind = SYM_TYPE_UINT;
            type.flags = SYM_TYPE_CHAR;
            break;
        case DW_ATE_UTF:
            type.kind = SYM_TYPE_UINT;
            type.flags = size <= 2 ? SYM_TYPE_CHAR : 0;
            break;
        default:
            type.kind = SYM_TYPE_NONE;
            break;
    }
    return symbuild_type(reader->builder, &type);
}

static uint32_t pointer_type(IN OUT dwarf_reader *reader, IN const dwarf_die *die, IN int depth)
{
    build_type type;
    uint64_t   size;

    memset(&type, 0, sizeof type);
    size = die->unit->addr_size;
    die_number(reader, die, DW_AT_byte_size, &size);
    type.kind = SYM_TYPE_POINTER;
    type.size = (uint32_t)size;
    type.target = target_type(reader, die, depth);
    return symbuild_type(reader->builder, &type);
}

static uint32_t qualified_type(IN OUT dwarf_reader *reader, IN const dwarf_die *die, IN int depth)
{
    build_type type;
    uint32_t   target;

    target = target_type(reader, die, depth);
    if (!target)
        return 0;
    type = *built(reader, target);
    if (type.kind == SYM_TYPE_STRUCT || type.kind == SYM_TYPE_UNION ||
        type.kind == SYM_TYPE_ENUM || type.kind == SYM_TYPE_NONE)
        return target;
    if (die->abbrev->tag == DW_TAG_const_type)
        type.flags |= SYM_TYPE_CONST;
    else
        type.flags |= SYM_TYPE_VOLATILE;
    return symbuild_type(reader->builder, &type);
}

static uint32_t typedef_type(IN OUT dwarf_reader *reader, IN const dwarf_die *die, IN int depth)
{
    build_type type;

    memset(&type, 0, sizeof type);
    type.kind = SYM_TYPE_TYPEDEF;
    type.name = text(reader, die_name(reader, die));
    type.target = target_type(reader, die, depth);
    type.size = type.target ? built(reader, type.target)->size : 0;
    return symbuild_type(reader->builder, &type);
}

static void add_enumerator(IN void *user, IN const dwarf_die *die, IN const dwarf_parent *parents,
                           IN uint32_t depth)
{
    enum_walk  *walk;
    build_enum  value;
    dwarf_value constant;

    (void)parents;
    (void)depth;
    walk = user;
    if (die->abbrev->tag != DW_TAG_enumerator ||
        !dwarf_attr(walk->reader, die, DW_AT_const_value, &constant))
        return;
    value.name = text(walk->reader, die_name(walk->reader, die));
    value.value = walk->is_unsigned ? (int64_t)constant.number : constant.signed_number;
    symbuild_enum(walk->reader->builder, &value);
}

static uint32_t enum_type(IN OUT dwarf_reader *reader, IN const dwarf_die *die,
                          IN OUT build_type *type, IN int depth)
{
    enum_walk   walk;
    dwarf_value underlying;
    uint64_t    size;

    size = 0;
    if (dwarf_attr(reader, die, DW_AT_type, &underlying))
        type->target = target_type(reader, die, depth);
    if (die_number(reader, die, DW_AT_byte_size, &size))
        type->size = (uint32_t)size;
    if (!type->size && type->target)
        type->size = built(reader, type->target)->size;
    if (!type->size)
        type->size = 4;
    walk.reader = reader;
    walk.is_unsigned = type->target && built(reader, type->target)->kind == SYM_TYPE_UINT;
    type->first_member = reader->builder->enum_count;
    dwarf_children(reader, die, add_enumerator, &walk);
    type->member_count = reader->builder->enum_count - type->first_member;
    return symbuild_type(reader->builder, type);
}

static void queue_pending(IN OUT dwarf_reader *reader, IN uint64_t offset, IN uint32_t type)
{
    dwarf_pending *grown;
    uint32_t       capacity;

    if (reader->pending_count == reader->pending_cap) {
        capacity = reader->pending_cap ? reader->pending_cap * 2 : 256;
        grown = realloc(reader->pending, capacity * sizeof *grown);
        if (!grown) {
            reader->builder->status = DBG_E_NOMEM;
            return;
        }
        reader->pending = grown;
        reader->pending_cap = capacity;
    }
    reader->pending[reader->pending_count].offset = offset;
    reader->pending[reader->pending_count].type = type;
    reader->pending_count++;
}

static uint32_t aggregate_type(IN OUT dwarf_reader *reader, IN const dwarf_die *die, IN int depth)
{
    build_type  type;
    const char *name;
    uint64_t    definition;
    uint64_t    size;
    uint32_t    result;
    uint8_t     kind;

    memset(&type, 0, sizeof type);
    kind = name_kind(die->abbrev->tag);
    type.kind = kind == NAME_ENUM ? SYM_TYPE_ENUM : kind == NAME_UNION ? SYM_TYPE_UNION
                                                                       : SYM_TYPE_STRUCT;
    name = die_name(reader, die);
    type.name = text(reader, name);
    if (is_declaration(reader, die)) {
        definition = name ? find_definition(reader, name, kind) : 0;
        if (definition && definition != die->offset) {
            result = convert(reader, definition, depth + 1);
            if (result)
                return result;
        }
        type.flags = SYM_TYPE_FORWARD;
        return symbuild_type(reader->builder, &type);
    }
    if (kind == NAME_ENUM)
        return enum_type(reader, die, &type, depth);
    size = 0;
    die_number(reader, die, DW_AT_byte_size, &size);
    type.size = (uint32_t)size;
    result = symbuild_type(reader->builder, &type);
    if (result)
        queue_pending(reader, die->offset, result);
    return result;
}

static void add_range(IN void *user, IN const dwarf_die *die, IN const dwarf_parent *parents,
                      IN uint32_t depth)
{
    range_walk *walk;
    uint64_t    count;
    uint64_t    lower;
    uint64_t    upper;

    (void)parents;
    (void)depth;
    walk = user;
    if (die->abbrev->tag != DW_TAG_subrange_type || walk->count == MAX_DIMENSIONS)
        return;
    lower = 0;
    count = 0;
    if (!die_number(walk->reader, die, DW_AT_count, &count) &&
        die_number(walk->reader, die, DW_AT_upper_bound, &upper)) {
        die_number(walk->reader, die, DW_AT_lower_bound, &lower);
        count = upper >= lower ? upper - lower + 1 : 0;
    }
    walk->counts[walk->count++] = count;
}

static uint32_t array_type(IN OUT dwarf_reader *reader, IN const dwarf_die *die, IN int depth)
{
    range_walk walk;
    build_type type;
    uint64_t   size;
    uint32_t   element;
    uint32_t   dimension;

    element = target_type(reader, die, depth);
    if (!element)
        return 0;
    memset(&walk, 0, sizeof walk);
    walk.reader = reader;
    dwarf_children(reader, die, add_range, &walk);
    if (!walk.count)
        walk.count = 1;
    for (dimension = walk.count; dimension > 0 && element; dimension--) {
        memset(&type, 0, sizeof type);
        type.kind = SYM_TYPE_ARRAY;
        type.target = element;
        if (walk.counts[dimension - 1] <= UINT32_MAX) {
            type.count = (uint32_t)walk.counts[dimension - 1];
            size = (uint64_t)type.count * built(reader, element)->size;
            type.size = size <= UINT32_MAX ? (uint32_t)size : 0;
        }
        element = symbuild_type(reader->builder, &type);
    }
    return element;
}

static void note_varargs(IN void *user, IN const dwarf_die *die, IN const dwarf_parent *parents,
                         IN uint32_t depth)
{
    (void)parents;
    (void)depth;
    if (die->abbrev->tag == DW_TAG_unspecified_params)
        *(bool *)user = true;
}

static uint32_t function_type(IN OUT dwarf_reader *reader, IN const dwarf_die *die, IN int depth)
{
    build_type type;
    bool       varargs;

    memset(&type, 0, sizeof type);
    varargs = false;
    dwarf_children(reader, die, note_varargs, &varargs);
    type.kind = SYM_TYPE_FUNCTION;
    type.flags = varargs ? SYM_TYPE_VARARGS : 0;
    type.target = target_type(reader, die, depth);
    return symbuild_type(reader->builder, &type);
}

static uint32_t convert(IN OUT dwarf_reader *reader, IN uint64_t offset, IN int depth)
{
    dwarf_die die;
    uint32_t  result;

    if (reader->builder->status != DBG_OK)
        return 0;
    if (cached(reader, offset, &result))
        return result;
    if (depth > TYPE_DEPTH || !dwarf_die_at(reader, offset, &die) || !die.abbrev)
        return 0;
    switch (die.abbrev->tag) {
        case DW_TAG_base_type:
            result = base_type(reader, &die);
            break;
        case DW_TAG_pointer_type:
        case DW_TAG_reference_type:
        case DW_TAG_rvalue_ref_type:
        case DW_TAG_ptr_to_member_type:
            result = pointer_type(reader, &die, depth);
            break;
        case DW_TAG_const_type:
        case DW_TAG_volatile_type:
            result = qualified_type(reader, &die, depth);
            break;
        case DW_TAG_restrict_type:
        case DW_TAG_atomic_type:
            result = target_type(reader, &die, depth);
            break;
        case DW_TAG_typedef:
            result = typedef_type(reader, &die, depth);
            break;
        case DW_TAG_structure_type:
        case DW_TAG_class_type:
        case DW_TAG_union_type:
        case DW_TAG_enumeration_type:
            result = aggregate_type(reader, &die, depth);
            break;
        case DW_TAG_array_type:
            result = array_type(reader, &die, depth);
            break;
        case DW_TAG_subroutine_type:
            result = function_type(reader, &die, depth);
            break;
        case DW_TAG_unspecified_type:
            result = void_type(reader);
            break;
        default:
            result = 0;
            break;
    }
    remember(reader, offset, result);
    return result;
}

uint32_t dwarf_type(IN OUT dwarf_reader *reader, IN uint64_t offset)
{
    return convert(reader, offset, 0);
}

uint32_t dwarf_die_type(IN OUT dwarf_reader *reader, IN const dwarf_die *die)
{
    dwarf_die   current;
    dwarf_value value;
    uint32_t    hop;

    current = *die;
    for (hop = 0; hop < MAX_TYPE_HOPS; hop++) {
        if (dwarf_attr(reader, &current, DW_AT_type, &value))
            return value.value_class == DWARF_VALUE_REFERENCE ? convert(reader, value.number, 0)
                                                              : 0;
        if (!dwarf_attr(reader, &current, DW_AT_specification, &value) &&
            !dwarf_attr(reader, &current, DW_AT_abstract_origin, &value))
            return 0;
        if (value.value_class != DWARF_VALUE_REFERENCE ||
            !dwarf_die_at(reader, value.number, &current) || !current.abbrev)
            return 0;
    }
    return 0;
}

static bool member_offset(IN const dwarf_reader *reader, IN const dwarf_die *die,
                          OUT uint64_t *offset)
{
    dwarf_value  value;
    dwarf_cursor cursor;

    *offset = 0;
    if (!dwarf_attr(reader, die, DW_AT_data_member_location, &value))
        return true;
    if (value.value_class == DWARF_VALUE_CONSTANT || value.value_class == DWARF_VALUE_SIGNED) {
        *offset = value.number;
        return true;
    }
    if (value.value_class != DWARF_VALUE_BLOCK || !value.block_len ||
        value.block[0] != DW_OP_plus_uconst)
        return false;
    memset(&cursor, 0, sizeof cursor);
    cursor.data = value.block;
    cursor.size = value.block_len;
    cursor.pos = 1;
    *offset = dwarf_uleb(&cursor);
    return !cursor.failed;
}

static bool aggregate_die(IN const dwarf_reader *reader, IN const dwarf_die *die,
                          OUT dwarf_die *aggregate)
{
    dwarf_value value;
    uint32_t    hop;

    *aggregate = *die;
    for (hop = 0; hop < MAX_TYPE_HOPS; hop++) {
        if (!dwarf_attr(reader, aggregate, DW_AT_type, &value) ||
            value.value_class != DWARF_VALUE_REFERENCE ||
            !dwarf_die_at(reader, value.number, aggregate) || !aggregate->abbrev)
            return false;
        switch (aggregate->abbrev->tag) {
            case DW_TAG_structure_type:
            case DW_TAG_class_type:
            case DW_TAG_union_type:
                return !is_declaration(reader, aggregate);
            case DW_TAG_typedef:
            case DW_TAG_const_type:
            case DW_TAG_volatile_type:
                continue;
            default:
                return false;
        }
    }
    return false;
}

static void add_member(IN void *user, IN const dwarf_die *die, IN const dwarf_parent *parents,
                       IN uint32_t depth)
{
    member_walk  *walk;
    member_walk   inner;
    build_member  member;
    dwarf_die     aggregate;
    const char   *name;
    uint64_t      offset;
    uint64_t      storage;
    uint64_t      bit_size;
    uint64_t      bit_offset;
    uint64_t      bit_position;

    (void)parents;
    (void)depth;
    walk = user;
    if (die->abbrev->tag != DW_TAG_member || !member_offset(walk->reader, die, &offset))
        return;
    name = die_name(walk->reader, die);
    if (!name || !*name) {
        if (walk->depth < FLATTEN_DEPTH && aggregate_die(walk->reader, die, &aggregate)) {
            inner.reader = walk->reader;
            inner.base = walk->base + offset;
            inner.depth = walk->depth + 1;
            dwarf_children(walk->reader, &aggregate, add_member, &inner);
        }
        return;
    }
    memset(&member, 0, sizeof member);
    member.name = text(walk->reader, name);
    member.type = dwarf_die_type(walk->reader, die);
    if (die_number(walk->reader, die, DW_AT_bit_size, &bit_size) && bit_size && bit_size < 64) {
        storage = 0;
        if (!die_number(walk->reader, die, DW_AT_byte_size, &storage) && member.type)
            storage = built(walk->reader, member.type)->size;
        if (!storage || storage > 8)
            storage = 8;
        if (die_number(walk->reader, die, DW_AT_data_bit_offset, &bit_position)) {
            offset = bit_position / (storage * 8) * storage;
            bit_offset = bit_position - offset * 8;
        } else if (die_number(walk->reader, die, DW_AT_bit_offset, &bit_position) &&
                   bit_position + bit_size <= storage * 8) {
            bit_offset = storage * 8 - bit_position - bit_size;
        } else {
            bit_offset = 0;
        }
        member.bit_size = (uint16_t)bit_size;
        member.bit_offset = (uint16_t)bit_offset;
    }
    member.offset = walk->base + offset;
    symbuild_member(walk->reader->builder, &member);
}

void dwarf_types_finish(IN OUT dwarf_reader *reader)
{
    dwarf_pending entry;
    dwarf_die     die;
    member_walk   walk;
    uint32_t      done;
    uint32_t      first;

    for (done = 0; done < reader->pending_count && reader->builder->status == DBG_OK; done++) {
        entry = reader->pending[done];
        if (!dwarf_die_at(reader, entry.offset, &die) || !die.abbrev)
            continue;
        first = reader->builder->member_count;
        walk.reader = reader;
        walk.base = 0;
        walk.depth = 0;
        dwarf_children(reader, &die, add_member, &walk);
        if (reader->builder->status != DBG_OK)
            return;
        reader->builder->types[entry.type].first_member = first;
        reader->builder->types[entry.type].member_count = reader->builder->member_count - first;
    }
    reader->pending_count = 0;
}

void dwarf_types_free(IN OUT dwarf_reader *reader)
{
    free(reader->type_slots);
    free(reader->name_slots);
    free(reader->pending);
    reader->type_slots = NULL;
    reader->name_slots = NULL;
    reader->pending = NULL;
    reader->type_slot_cap = 0;
    reader->name_slot_cap = 0;
    reader->pending_cap = 0;
}
