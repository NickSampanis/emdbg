#include "dwarf.h"

#include <stdlib.h>
#include <string.h>

#define DWARF_MAX_NAME_HOPS   8u
#define DWARF_RLE_END         0x00u
#define DWARF_RLE_BASEX       0x01u
#define DWARF_RLE_STARTX_ENDX 0x02u
#define DWARF_RLE_STARTX_LEN  0x03u
#define DWARF_RLE_OFFSET_PAIR 0x04u
#define DWARF_RLE_BASE        0x05u
#define DWARF_RLE_START_END   0x06u
#define DWARF_RLE_START_LEN   0x07u

static const char *const section_names[DWARF_SECTION_COUNT] = {
    ".debug_info",
    ".debug_abbrev",
    ".debug_str",
    ".debug_line_str",
    ".debug_str_offsets",
    ".debug_addr",
    ".debug_rnglists",
    ".debug_ranges",
    ".debug_loclists",
    ".debug_loc",
    ".debug_line",
    ".debug_aranges",
    ".debug_frame",
};

const char *dwarf_section_name(IN dwarf_section_id id)
{
    return id < DWARF_SECTION_COUNT ? section_names[id] : "";
}

void dwarf_cursor_init(OUT dwarf_cursor *cursor, IN const dwarf_reader *reader,
                       IN dwarf_section_id id, IN uint64_t offset)
{
    cursor->data = reader->input->sections[id].data;
    cursor->size = reader->input->sections[id].size;
    cursor->pos = offset;
    cursor->big_endian = reader->input->big_endian;
    cursor->offset_size = 4;
    cursor->addr_size = 8;
    cursor->failed = !cursor->data || offset > cursor->size;
}

static bool take(IN OUT dwarf_cursor *cursor, IN uint64_t len)
{
    if (cursor->failed || cursor->pos > cursor->size || len > cursor->size - cursor->pos) {
        cursor->failed = true;
        return false;
    }
    return true;
}

uint64_t dwarf_uint(IN OUT dwarf_cursor *cursor, IN uint32_t size)
{
    uint64_t value;
    uint32_t index;

    if (size == 0 || size > 8) {
        cursor->failed = true;
        return 0;
    }
    if (!take(cursor, size))
        return 0;
    value = 0;
    for (index = 0; index < size; index++) {
        if (cursor->big_endian)
            value = value << 8 | cursor->data[cursor->pos + index];
        else
            value |= (uint64_t)cursor->data[cursor->pos + index] << (8 * index);
    }
    cursor->pos += size;
    return value;
}

uint8_t dwarf_u8(IN OUT dwarf_cursor *cursor)
{
    return (uint8_t)dwarf_uint(cursor, 1);
}

uint16_t dwarf_u16(IN OUT dwarf_cursor *cursor)
{
    return (uint16_t)dwarf_uint(cursor, 2);
}

uint32_t dwarf_u32(IN OUT dwarf_cursor *cursor)
{
    return (uint32_t)dwarf_uint(cursor, 4);
}

uint64_t dwarf_u64(IN OUT dwarf_cursor *cursor)
{
    return dwarf_uint(cursor, 8);
}

uint64_t dwarf_uleb(IN OUT dwarf_cursor *cursor)
{
    uint64_t value;
    uint32_t shift;
    uint8_t  byte;

    value = 0;
    shift = 0;
    do {
        if (!take(cursor, 1))
            return 0;
        byte = cursor->data[cursor->pos++];
        if (shift < 64)
            value |= (uint64_t)(byte & 0x7f) << shift;
        shift += 7;
    } while (byte & 0x80);
    return value;
}

int64_t dwarf_sleb(IN OUT dwarf_cursor *cursor)
{
    uint64_t value;
    uint32_t shift;
    uint8_t  byte;

    value = 0;
    shift = 0;
    do {
        if (!take(cursor, 1))
            return 0;
        byte = cursor->data[cursor->pos++];
        if (shift < 64)
            value |= (uint64_t)(byte & 0x7f) << shift;
        shift += 7;
    } while (byte & 0x80);
    if (shift < 64 && (byte & 0x40))
        value |= ~(uint64_t)0 << shift;
    return (int64_t)value;
}

uint64_t dwarf_offset(IN OUT dwarf_cursor *cursor)
{
    return dwarf_uint(cursor, cursor->offset_size);
}

uint64_t dwarf_addr(IN OUT dwarf_cursor *cursor)
{
    return dwarf_uint(cursor, cursor->addr_size);
}

const char *dwarf_cstr(IN OUT dwarf_cursor *cursor)
{
    const uint8_t *text;
    const uint8_t *text_end;

    if (!take(cursor, 1))
        return NULL;
    text = cursor->data + cursor->pos;
    text_end = memchr(text, '\0', (size_t)(cursor->size - cursor->pos));
    if (!text_end) {
        cursor->failed = true;
        return NULL;
    }
    cursor->pos += (uint64_t)(text_end - text) + 1;
    return (const char *)text;
}

void dwarf_skip(IN OUT dwarf_cursor *cursor, IN uint64_t len)
{
    if (take(cursor, len))
        cursor->pos += len;
}

uint64_t dwarf_initial_length(IN OUT dwarf_cursor *cursor)
{
    uint64_t length;

    cursor->offset_size = 4;
    length = dwarf_u32(cursor);
    if (length == 0xffffffffu) {
        cursor->offset_size = 8;
        return dwarf_u64(cursor);
    }
    if (length >= 0xfffffff0u)
        cursor->failed = true;
    return length;
}

const char *dwarf_string_at(IN const dwarf_reader *reader, IN dwarf_section_id id,
                            IN uint64_t offset)
{
    const dwarf_bytes *bytes;

    bytes = &reader->input->sections[id];
    if (!bytes->data || offset >= bytes->size ||
        !memchr(bytes->data + offset, '\0', (size_t)(bytes->size - offset)))
        return NULL;
    return (const char *)bytes->data + offset;
}

static void unit_cursor(OUT dwarf_cursor *cursor, IN const dwarf_reader *reader,
                        IN const dwarf_unit *unit, IN dwarf_section_id id, IN uint64_t offset)
{
    dwarf_cursor_init(cursor, reader, id, offset);
    cursor->offset_size = unit->offset_size;
    cursor->addr_size = unit->addr_size;
}

static bool indexed_addr(IN const dwarf_reader *reader, IN const dwarf_unit *unit,
                         IN uint64_t index, OUT uint64_t *addr)
{
    dwarf_cursor cursor;

    unit_cursor(&cursor, reader, unit, DWARF_ADDR, unit->addr_base + index * unit->addr_size);
    *addr = dwarf_addr(&cursor);
    return !cursor.failed;
}

static const char *indexed_string(IN const dwarf_reader *reader, IN const dwarf_unit *unit,
                                  IN uint64_t index)
{
    dwarf_cursor cursor;
    uint64_t     offset;

    unit_cursor(&cursor, reader, unit, DWARF_STR_OFFSETS,
                unit->str_offsets_base + index * unit->offset_size);
    offset = dwarf_offset(&cursor);
    if (cursor.failed)
        return NULL;
    return dwarf_string_at(reader, DWARF_STR, offset);
}

static void read_block(IN OUT dwarf_cursor *cursor, IN uint64_t len, OUT dwarf_value *value)
{
    value->value_class = DWARF_VALUE_BLOCK;
    if (!take(cursor, len))
        return;
    value->block = cursor->data + cursor->pos;
    value->block_len = len;
    cursor->pos += len;
}

static void read_constant(IN OUT dwarf_cursor *cursor, IN uint32_t size, OUT dwarf_value *value)
{
    uint64_t sign;

    value->value_class = DWARF_VALUE_CONSTANT;
    value->number = dwarf_uint(cursor, size);
    sign = (uint64_t)1 << (size * 8 - 1);
    if (size < 8 && (value->number & sign))
        value->signed_number = (int64_t)(value->number | ~((sign << 1) - 1));
    else
        value->signed_number = (int64_t)value->number;
}

static void read_index_addr(IN const dwarf_reader *reader, IN const dwarf_unit *unit,
                            IN uint64_t index, OUT dwarf_value *value)
{
    if (indexed_addr(reader, unit, index, &value->number))
        value->value_class = DWARF_VALUE_ADDRESS;
}

static void read_index_string(IN const dwarf_reader *reader, IN const dwarf_unit *unit,
                              IN uint64_t index, OUT dwarf_value *value)
{
    value->text = indexed_string(reader, unit, index);
    if (value->text)
        value->value_class = DWARF_VALUE_STRING;
}

static void read_section_string(IN const dwarf_reader *reader, IN dwarf_section_id id,
                                IN uint64_t offset, OUT dwarf_value *value)
{
    value->text = dwarf_string_at(reader, id, offset);
    if (value->text)
        value->value_class = DWARF_VALUE_STRING;
}

static void read_reference(IN uint64_t base, IN uint64_t relative, OUT dwarf_value *value)
{
    value->value_class = DWARF_VALUE_REFERENCE;
    value->number = base + relative;
}

bool dwarf_read_form(IN const dwarf_reader *reader, IN const dwarf_unit *unit,
                     IN OUT dwarf_cursor *cursor, IN uint16_t form, IN int64_t implicit_const,
                     OUT dwarf_value *value)
{
    uint64_t number;

    memset(value, 0, sizeof *value);
    value->form = form;
    switch (form) {
        case DW_FORM_addr:
            value->value_class = DWARF_VALUE_ADDRESS;
            value->number = dwarf_addr(cursor);
            break;
        case DW_FORM_addrx:
        case DW_FORM_GNU_addr_index:
            number = dwarf_uleb(cursor);
            read_index_addr(reader, unit, number, value);
            break;
        case DW_FORM_addrx1:
        case DW_FORM_addrx2:
        case DW_FORM_addrx3:
        case DW_FORM_addrx4:
            number = dwarf_uint(cursor, (uint32_t)(form - DW_FORM_addrx1 + 1));
            read_index_addr(reader, unit, number, value);
            break;
        case DW_FORM_data1:
            read_constant(cursor, 1, value);
            break;
        case DW_FORM_data2:
            read_constant(cursor, 2, value);
            break;
        case DW_FORM_data4:
            read_constant(cursor, 4, value);
            break;
        case DW_FORM_data8:
            read_constant(cursor, 8, value);
            break;
        case DW_FORM_data16:
            read_block(cursor, 16, value);
            break;
        case DW_FORM_sdata:
            value->value_class = DWARF_VALUE_SIGNED;
            value->signed_number = dwarf_sleb(cursor);
            value->number = (uint64_t)value->signed_number;
            break;
        case DW_FORM_udata:
            value->value_class = DWARF_VALUE_CONSTANT;
            value->number = dwarf_uleb(cursor);
            value->signed_number = (int64_t)value->number;
            break;
        case DW_FORM_implicit_const:
            value->value_class = DWARF_VALUE_SIGNED;
            value->signed_number = implicit_const;
            value->number = (uint64_t)implicit_const;
            break;
        case DW_FORM_string:
            value->text = dwarf_cstr(cursor);
            if (value->text)
                value->value_class = DWARF_VALUE_STRING;
            break;
        case DW_FORM_strp:
            number = dwarf_offset(cursor);
            read_section_string(reader, DWARF_STR, number, value);
            break;
        case DW_FORM_line_strp:
            number = dwarf_offset(cursor);
            read_section_string(reader, DWARF_LINE_STR, number, value);
            break;
        case DW_FORM_strx:
        case DW_FORM_GNU_str_index:
            number = dwarf_uleb(cursor);
            read_index_string(reader, unit, number, value);
            break;
        case DW_FORM_strx1:
        case DW_FORM_strx2:
        case DW_FORM_strx3:
        case DW_FORM_strx4:
            number = dwarf_uint(cursor, (uint32_t)(form - DW_FORM_strx1 + 1));
            read_index_string(reader, unit, number, value);
            break;
        case DW_FORM_strp_sup:
        case DW_FORM_GNU_strp_alt:
        case DW_FORM_GNU_ref_alt:
            dwarf_offset(cursor);
            break;
        case DW_FORM_ref_sup4:
            dwarf_u32(cursor);
            break;
        case DW_FORM_ref_sup8:
            dwarf_u64(cursor);
            break;
        case DW_FORM_ref1:
            read_reference(unit->offset, dwarf_u8(cursor), value);
            break;
        case DW_FORM_ref2:
            read_reference(unit->offset, dwarf_u16(cursor), value);
            break;
        case DW_FORM_ref4:
            read_reference(unit->offset, dwarf_u32(cursor), value);
            break;
        case DW_FORM_ref8:
            read_reference(unit->offset, dwarf_u64(cursor), value);
            break;
        case DW_FORM_ref_udata:
            read_reference(unit->offset, dwarf_uleb(cursor), value);
            break;
        case DW_FORM_ref_addr:
            number = unit->version <= 2 ? dwarf_addr(cursor) : dwarf_offset(cursor);
            read_reference(0, number, value);
            break;
        case DW_FORM_ref_sig8:
            value->value_class = DWARF_VALUE_SIGNATURE;
            value->number = dwarf_u64(cursor);
            break;
        case DW_FORM_sec_offset:
            value->value_class = DWARF_VALUE_SECTION_OFFSET;
            value->number = dwarf_offset(cursor);
            break;
        case DW_FORM_exprloc:
        case DW_FORM_block:
            number = dwarf_uleb(cursor);
            read_block(cursor, number, value);
            break;
        case DW_FORM_block1:
            number = dwarf_u8(cursor);
            read_block(cursor, number, value);
            break;
        case DW_FORM_block2:
            number = dwarf_u16(cursor);
            read_block(cursor, number, value);
            break;
        case DW_FORM_block4:
            number = dwarf_u32(cursor);
            read_block(cursor, number, value);
            break;
        case DW_FORM_flag:
            value->value_class = DWARF_VALUE_FLAG;
            value->number = dwarf_u8(cursor);
            break;
        case DW_FORM_flag_present:
            value->value_class = DWARF_VALUE_FLAG;
            value->number = 1;
            break;
        case DW_FORM_loclistx:
            value->value_class = DWARF_VALUE_LOCLIST_INDEX;
            value->number = dwarf_uleb(cursor);
            break;
        case DW_FORM_rnglistx:
            value->value_class = DWARF_VALUE_RNGLIST_INDEX;
            value->number = dwarf_uleb(cursor);
            break;
        case DW_FORM_indirect:
            number = dwarf_uleb(cursor);
            if (number == DW_FORM_indirect || number == DW_FORM_implicit_const || number > 0xffff) {
                cursor->failed = true;
                break;
            }
            return dwarf_read_form(reader, unit, cursor, (uint16_t)number, 0, value);
        default:
            cursor->failed = true;
            break;
    }
    if (cursor->failed)
        value->value_class = DWARF_VALUE_NONE;
    return !cursor->failed;
}

static int compare_abbrevs(IN const void *left, IN const void *right)
{
    const dwarf_abbrev *left_abbrev;
    const dwarf_abbrev *right_abbrev;

    left_abbrev = left;
    right_abbrev = right;
    if (left_abbrev->code == right_abbrev->code)
        return 0;
    return left_abbrev->code < right_abbrev->code ? -1 : 1;
}

static bool grow_array(IN OUT void **array, IN OUT uint32_t *cap, IN uint32_t count,
                       IN size_t size)
{
    void    *grown;
    uint32_t capacity;

    if (count < *cap)
        return true;
    capacity = *cap ? *cap * 2 : 64;
    grown = realloc(*array, (size_t)capacity * size);
    if (!grown)
        return false;
    *array = grown;
    *cap = capacity;
    return true;
}

static dbg_status parse_abbrevs(IN const dwarf_reader *reader, IN uint64_t offset,
                                OUT dwarf_abbrev_table *table)
{
    dwarf_cursor     cursor;
    dwarf_abbrev    *abbrev;
    dwarf_attr_spec *spec;
    uint64_t         code;
    uint64_t         name;
    uint64_t         form;
    uint32_t         abbrev_cap;
    uint32_t         spec_cap;

    memset(table, 0, sizeof *table);
    table->offset = offset;
    abbrev_cap = 0;
    spec_cap = 0;
    dwarf_cursor_init(&cursor, reader, DWARF_ABBREV, offset);
    for (;;) {
        code = dwarf_uleb(&cursor);
        if (cursor.failed)
            return DBG_E_BADARG;
        if (!code)
            break;
        if (!grow_array((void **)&table->abbrevs, &abbrev_cap, table->count, sizeof *abbrev))
            return DBG_E_NOMEM;
        abbrev = &table->abbrevs[table->count];
        abbrev->code = code;
        abbrev->tag = (uint16_t)dwarf_uleb(&cursor);
        abbrev->has_children = dwarf_u8(&cursor) != 0;
        abbrev->first_spec = table->spec_count;
        abbrev->spec_count = 0;
        for (;;) {
            name = dwarf_uleb(&cursor);
            form = dwarf_uleb(&cursor);
            if (cursor.failed)
                return DBG_E_BADARG;
            if (!name && !form)
                break;
            if (!grow_array((void **)&table->specs, &spec_cap, table->spec_count, sizeof *spec))
                return DBG_E_NOMEM;
            spec = &table->specs[table->spec_count++];
            spec->name = (uint16_t)name;
            spec->form = (uint16_t)form;
            spec->implicit_const = form == DW_FORM_implicit_const ? dwarf_sleb(&cursor) : 0;
            abbrev->spec_count++;
        }
        table->count++;
    }
    qsort(table->abbrevs, table->count, sizeof *table->abbrevs, compare_abbrevs);
    return DBG_OK;
}

static void free_table(IN OUT dwarf_abbrev_table *table)
{
    free(table->abbrevs);
    free(table->specs);
    table->abbrevs = NULL;
    table->specs = NULL;
}

static dbg_status abbrev_table(IN OUT dwarf_reader *reader, IN uint64_t offset,
                               OUT uint32_t *index)
{
    dwarf_abbrev_table table;
    dbg_status         status;

    for (*index = 0; *index < reader->table_count; (*index)++)
        if (reader->tables[*index].offset == offset)
            return DBG_OK;
    status = parse_abbrevs(reader, offset, &table);
    if (status == DBG_OK && !grow_array((void **)&reader->tables, &reader->table_cap,
                                        reader->table_count, sizeof table))
        status = DBG_E_NOMEM;
    if (status != DBG_OK) {
        free_table(&table);
        return status;
    }
    *index = reader->table_count;
    reader->tables[reader->table_count++] = table;
    return DBG_OK;
}

static const dwarf_abbrev *find_abbrev(IN const dwarf_abbrev_table *table, IN uint64_t code)
{
    uint32_t low;
    uint32_t high;
    uint32_t middle;

    if (code - 1 < table->count && table->abbrevs[code - 1].code == code)
        return &table->abbrevs[code - 1];
    low = 0;
    high = table->count;
    while (low < high) {
        middle = low + (high - low) / 2;
        if (table->abbrevs[middle].code < code)
            low = middle + 1;
        else
            high = middle;
    }
    if (low < table->count && table->abbrevs[low].code == code)
        return &table->abbrevs[low];
    return NULL;
}

bool dwarf_die_read(IN const dwarf_reader *reader, IN const dwarf_unit *unit, IN uint64_t offset,
                    OUT dwarf_die *die)
{
    const dwarf_abbrev_table *table;
    const dwarf_attr_spec    *spec;
    dwarf_cursor              cursor;
    dwarf_value               value;
    uint64_t                  code;
    uint32_t                  index;

    memset(die, 0, sizeof *die);
    if (offset < unit->die_offset || offset >= unit->end)
        return false;
    unit_cursor(&cursor, reader, unit, DWARF_INFO, offset);
    code = dwarf_uleb(&cursor);
    if (cursor.failed)
        return false;
    die->unit = unit;
    die->offset = offset;
    die->attrs = cursor.pos;
    die->next = cursor.pos;
    if (!code)
        return true;
    table = &reader->tables[unit->table];
    die->abbrev = find_abbrev(table, code);
    if (!die->abbrev)
        return false;
    for (index = 0; index < die->abbrev->spec_count; index++) {
        spec = &table->specs[die->abbrev->first_spec + index];
        if (!dwarf_read_form(reader, unit, &cursor, spec->form, spec->implicit_const, &value))
            return false;
    }
    if (cursor.pos > unit->end)
        return false;
    die->next = cursor.pos;
    return true;
}

bool dwarf_die_at(IN const dwarf_reader *reader, IN uint64_t offset, OUT dwarf_die *die)
{
    uint32_t low;
    uint32_t high;
    uint32_t middle;

    low = 0;
    high = reader->unit_count;
    while (low < high) {
        middle = low + (high - low) / 2;
        if (reader->units[middle].offset <= offset)
            low = middle + 1;
        else
            high = middle;
    }
    if (!low)
        return false;
    return dwarf_die_read(reader, &reader->units[low - 1], offset, die);
}

bool dwarf_attr(IN const dwarf_reader *reader, IN const dwarf_die *die, IN uint16_t name,
                OUT dwarf_value *value)
{
    const dwarf_abbrev_table *table;
    const dwarf_attr_spec    *spec;
    dwarf_cursor              cursor;
    uint32_t                  index;

    memset(value, 0, sizeof *value);
    if (!die->abbrev)
        return false;
    table = &reader->tables[die->unit->table];
    unit_cursor(&cursor, reader, die->unit, DWARF_INFO, die->attrs);
    for (index = 0; index < die->abbrev->spec_count; index++) {
        spec = &table->specs[die->abbrev->first_spec + index];
        if (!dwarf_read_form(reader, die->unit, &cursor, spec->form, spec->implicit_const, value))
            return false;
        if (spec->name == name)
            return value->value_class != DWARF_VALUE_NONE;
    }
    memset(value, 0, sizeof *value);
    return false;
}

const char *dwarf_die_name(IN const dwarf_reader *reader, IN const dwarf_die *die)
{
    dwarf_die   current;
    dwarf_value value;
    uint32_t    hop;

    current = *die;
    for (hop = 0; hop < DWARF_MAX_NAME_HOPS; hop++) {
        if (dwarf_attr(reader, &current, DW_AT_name, &value) &&
            value.value_class == DWARF_VALUE_STRING)
            return value.text;
        if (!dwarf_attr(reader, &current, DW_AT_abstract_origin, &value) &&
            !dwarf_attr(reader, &current, DW_AT_specification, &value))
            return NULL;
        if (value.value_class != DWARF_VALUE_REFERENCE ||
            !dwarf_die_at(reader, value.number, &current) || !current.abbrev)
            return NULL;
    }
    return NULL;
}

static bool emit_range(IN uint64_t start, IN uint64_t end, IN dwarf_range_fn fn, IN void *user)
{
    if (end <= start)
        return false;
    fn(user, start, end);
    return true;
}

static bool walk_rnglist(IN const dwarf_reader *reader, IN const dwarf_unit *unit,
                         IN uint64_t offset, IN dwarf_range_fn fn, IN void *user)
{
    dwarf_cursor cursor;
    uint64_t     base;
    uint64_t     start;
    uint64_t     end;
    bool         any;
    uint8_t      kind;

    unit_cursor(&cursor, reader, unit, DWARF_RNGLISTS, offset);
    base = unit->low_pc;
    any = false;
    start = 0;
    end = 0;
    while (!cursor.failed) {
        kind = dwarf_u8(&cursor);
        switch (kind) {
            case DWARF_RLE_END:
                return any;
            case DWARF_RLE_BASEX:
                if (!indexed_addr(reader, unit, dwarf_uleb(&cursor), &base))
                    return any;
                continue;
            case DWARF_RLE_STARTX_ENDX:
                if (!indexed_addr(reader, unit, dwarf_uleb(&cursor), &start) ||
                    !indexed_addr(reader, unit, dwarf_uleb(&cursor), &end))
                    return any;
                break;
            case DWARF_RLE_STARTX_LEN:
                if (!indexed_addr(reader, unit, dwarf_uleb(&cursor), &start))
                    return any;
                end = start + dwarf_uleb(&cursor);
                break;
            case DWARF_RLE_OFFSET_PAIR:
                start = base + dwarf_uleb(&cursor);
                end = base + dwarf_uleb(&cursor);
                break;
            case DWARF_RLE_BASE:
                base = dwarf_addr(&cursor);
                continue;
            case DWARF_RLE_START_END:
                start = dwarf_addr(&cursor);
                end = dwarf_addr(&cursor);
                break;
            case DWARF_RLE_START_LEN:
                start = dwarf_addr(&cursor);
                end = start + dwarf_uleb(&cursor);
                break;
            default:
                return any;
        }
        if (!cursor.failed && emit_range(start, end, fn, user))
            any = true;
    }
    return any;
}

static bool walk_ranges(IN const dwarf_reader *reader, IN const dwarf_unit *unit,
                        IN uint64_t offset, IN dwarf_range_fn fn, IN void *user)
{
    dwarf_cursor cursor;
    uint64_t     base;
    uint64_t     start;
    uint64_t     end;
    uint64_t     all_ones;
    bool         any;

    unit_cursor(&cursor, reader, unit, DWARF_RANGES, offset);
    base = unit->low_pc;
    all_ones = unit->addr_size >= 8 ? UINT64_MAX : ((uint64_t)1 << (unit->addr_size * 8)) - 1;
    any = false;
    while (!cursor.failed) {
        start = dwarf_addr(&cursor);
        end = dwarf_addr(&cursor);
        if (cursor.failed || (!start && !end))
            break;
        if (start == all_ones)
            base = end;
        else if (emit_range(base + start, base + end, fn, user))
            any = true;
    }
    return any;
}

bool dwarf_die_ranges(IN const dwarf_reader *reader, IN const dwarf_die *die,
                      IN dwarf_range_fn fn, IN void *user)
{
    const dwarf_unit *unit;
    dwarf_cursor      cursor;
    dwarf_value       low;
    dwarf_value       high;
    dwarf_value       ranges;
    uint64_t          offset;

    unit = die->unit;
    if (dwarf_attr(reader, die, DW_AT_low_pc, &low) && low.value_class == DWARF_VALUE_ADDRESS) {
        if (!dwarf_attr(reader, die, DW_AT_high_pc, &high))
            return false;
        if (high.value_class == DWARF_VALUE_ADDRESS)
            return emit_range(low.number, high.number, fn, user);
        if (high.value_class == DWARF_VALUE_CONSTANT || high.value_class == DWARF_VALUE_SIGNED)
            return emit_range(low.number, low.number + high.number, fn, user);
        return false;
    }
    if (!dwarf_attr(reader, die, DW_AT_ranges, &ranges))
        return false;
    if (ranges.value_class == DWARF_VALUE_RNGLIST_INDEX) {
        unit_cursor(&cursor, reader, unit, DWARF_RNGLISTS,
                    unit->rnglists_base + ranges.number * unit->offset_size);
        offset = dwarf_offset(&cursor);
        if (cursor.failed)
            return false;
        return walk_rnglist(reader, unit, unit->rnglists_base + offset, fn, user);
    }
    if (ranges.value_class != DWARF_VALUE_SECTION_OFFSET &&
        ranges.value_class != DWARF_VALUE_CONSTANT)
        return false;
    if (unit->version >= 5)
        return walk_rnglist(reader, unit, ranges.number, fn, user);
    return walk_ranges(reader, unit, ranges.number, fn, user);
}

bool dwarf_unit_walk(IN const dwarf_reader *reader, IN const dwarf_unit *unit,
                     IN dwarf_die_fn fn, IN void *user)
{
    dwarf_parent parents[DWARF_MAX_DEPTH];
    dwarf_die    die;
    uint64_t     offset;
    uint32_t     depth;

    depth = 0;
    offset = unit->die_offset;
    while (offset < unit->end) {
        if (!dwarf_die_read(reader, unit, offset, &die))
            return false;
        offset = die.next;
        if (!die.abbrev) {
            if (!depth)
                break;
            depth--;
            continue;
        }
        fn(user, &die, parents, depth < DWARF_MAX_DEPTH ? depth : DWARF_MAX_DEPTH);
        if (!die.abbrev->has_children)
            continue;
        if (depth < DWARF_MAX_DEPTH) {
            parents[depth].tag = die.abbrev->tag;
            parents[depth].offset = die.offset;
        }
        depth++;
    }
    return true;
}

bool dwarf_children(IN const dwarf_reader *reader, IN const dwarf_die *die, IN dwarf_die_fn fn,
                    IN void *user)
{
    dwarf_die child;
    uint64_t  offset;
    uint32_t  depth;

    if (!die->abbrev || !die->abbrev->has_children)
        return true;
    depth = 0;
    offset = die->next;
    while (offset < die->unit->end) {
        if (!dwarf_die_read(reader, die->unit, offset, &child))
            return false;
        offset = child.next;
        if (!child.abbrev) {
            if (!depth)
                return true;
            depth--;
            continue;
        }
        if (!depth)
            fn(user, &child, NULL, 0);
        if (child.abbrev->has_children)
            depth++;
    }
    return true;
}

bool dwarf_indexed_addr(IN const dwarf_reader *reader, IN const dwarf_unit *unit,
                        IN uint64_t index, OUT uint64_t *addr)
{
    return indexed_addr(reader, unit, index, addr);
}

static uint64_t attr_offset(IN const dwarf_reader *reader, IN const dwarf_die *die,
                            IN uint16_t name, IN uint64_t fallback)
{
    dwarf_value value;

    if (!dwarf_attr(reader, die, name, &value) ||
        (value.value_class != DWARF_VALUE_SECTION_OFFSET &&
         value.value_class != DWARF_VALUE_CONSTANT))
        return fallback;
    return value.number;
}

static bool read_unit_root(IN const dwarf_reader *reader, IN OUT dwarf_unit *unit)
{
    dwarf_die   root;
    dwarf_value value;

    if (!dwarf_die_read(reader, unit, unit->die_offset, &root))
        return false;
    if (!root.abbrev)
        return true;
    unit->str_offsets_base = attr_offset(reader, &root, DW_AT_str_offsets_base, 0);
    unit->addr_base = attr_offset(reader, &root, DW_AT_addr_base,
                                  attr_offset(reader, &root, DW_AT_GNU_addr_base, 0));
    unit->rnglists_base = attr_offset(reader, &root, DW_AT_rnglists_base, 0);
    unit->loclists_base = attr_offset(reader, &root, DW_AT_loclists_base, 0);
    if (dwarf_attr(reader, &root, DW_AT_low_pc, &value) && value.value_class == DWARF_VALUE_ADDRESS)
        unit->low_pc = value.number;
    if (dwarf_attr(reader, &root, DW_AT_name, &value) && value.value_class == DWARF_VALUE_STRING)
        unit->name = value.text;
    if (dwarf_attr(reader, &root, DW_AT_comp_dir, &value) &&
        value.value_class == DWARF_VALUE_STRING)
        unit->comp_dir = value.text;
    if (dwarf_attr(reader, &root, DW_AT_stmt_list, &value) &&
        (value.value_class == DWARF_VALUE_SECTION_OFFSET ||
         value.value_class == DWARF_VALUE_CONSTANT)) {
        unit->stmt_list = value.number;
        unit->has_stmt_list = true;
    }
    return true;
}

static dbg_status collect_unit(IN OUT dwarf_reader *reader, IN uint64_t offset, OUT uint64_t *next)
{
    dwarf_cursor cursor;
    dwarf_unit   unit;
    uint64_t     length;
    uint64_t     abbrev_offset;
    dbg_status   status;

    memset(&unit, 0, sizeof unit);
    dwarf_cursor_init(&cursor, reader, DWARF_INFO, offset);
    length = dwarf_initial_length(&cursor);
    if (cursor.failed || length > cursor.size - cursor.pos)
        return DBG_E_BADARG;
    *next = cursor.pos + length;
    unit.offset = offset;
    unit.end = *next;
    unit.offset_size = cursor.offset_size;
    unit.version = dwarf_u16(&cursor);
    if (unit.version < 2 || unit.version > 5) {
        reader->bad_units++;
        return DBG_OK;
    }
    if (unit.version >= 5) {
        unit.unit_type = dwarf_u8(&cursor);
        unit.addr_size = dwarf_u8(&cursor);
        abbrev_offset = dwarf_offset(&cursor);
        if (unit.unit_type == DW_UT_skeleton || unit.unit_type == DW_UT_split_compile)
            dwarf_skip(&cursor, 8);
        else if (unit.unit_type == DW_UT_type || unit.unit_type == DW_UT_split_type)
            dwarf_skip(&cursor, 8u + cursor.offset_size);
    } else {
        unit.unit_type = DW_UT_compile;
        abbrev_offset = dwarf_offset(&cursor);
        unit.addr_size = dwarf_u8(&cursor);
    }
    if (cursor.failed || cursor.pos > unit.end ||
        (unit.addr_size != 2 && unit.addr_size != 4 && unit.addr_size != 8)) {
        reader->bad_units++;
        return DBG_OK;
    }
    if (unit.unit_type != DW_UT_compile && unit.unit_type != DW_UT_partial)
        return DBG_OK;
    unit.die_offset = cursor.pos;
    status = abbrev_table(reader, abbrev_offset, &unit.table);
    if (status == DBG_E_NOMEM)
        return status;
    if (status != DBG_OK || !read_unit_root(reader, &unit)) {
        reader->bad_units++;
        return DBG_OK;
    }
    if (!grow_array((void **)&reader->units, &reader->unit_cap, reader->unit_count, sizeof unit))
        return DBG_E_NOMEM;
    reader->units[reader->unit_count++] = unit;
    return DBG_OK;
}

static bool lines_done(IN const dwarf_reader *reader, IN uint32_t index)
{
    uint32_t earlier;

    for (earlier = 0; earlier < index; earlier++)
        if (reader->units[earlier].has_stmt_list &&
            reader->units[earlier].stmt_list == reader->units[index].stmt_list)
            return true;
    return false;
}

static void free_reader(IN OUT dwarf_reader *reader)
{
    uint32_t index;

    for (index = 0; index < reader->table_count; index++)
        free_table(&reader->tables[index]);
    free(reader->tables);
    free(reader->units);
    free(reader->functions);
    free(reader->call_sites);
    free(reader->inline_dies);
    dwarf_types_free(reader);
}

dbg_status dwarf_parse(IN dbg_ctx *dbg, IN const dwarf_input *input, IN OUT sym_builder *builder)
{
    dwarf_reader reader;
    uint64_t     offset;
    uint64_t     next;
    uint32_t     index;
    dbg_status   status;

    memset(&reader, 0, sizeof reader);
    reader.dbg = dbg;
    reader.input = input;
    reader.builder = builder;
    status = DBG_OK;
    offset = 0;
    while (offset < input->sections[DWARF_INFO].size) {
        status = collect_unit(&reader, offset, &next);
        if (status == DBG_E_NOMEM)
            break;
        if (status != DBG_OK) {
            reader.bad_units++;
            status = DBG_OK;
            break;
        }
        offset = next;
    }
    for (index = 0; status == DBG_OK && index < reader.unit_count; index++) {
        dwarf_unit_functions(&reader, &reader.units[index]);
        if (reader.units[index].has_stmt_list && !lines_done(&reader, index))
            dwarf_unit_lines(&reader, &reader.units[index]);
        dwarf_unit_call_files(&reader, &reader.units[index]);
        reader.call_site_count = 0;
        status = builder->status;
    }
    for (index = 0; status == DBG_OK && index < reader.unit_count; index++) {
        dwarf_unit_globals(&reader, &reader.units[index]);
        status = builder->status;
    }
    if (status == DBG_OK) {
        dwarf_function_locals(&reader);
        status = builder->status;
    }
    if (status == DBG_OK) {
        dwarf_types_finish(&reader);
        status = builder->status;
    }
    if (status == DBG_OK && (reader.bad_units || reader.bad_lines))
        dbg_out(dbg, DBG_OUT_ERROR,
                "%s: skipped %u unreadable compile units and %u unreadable line tables\n",
                input->file, reader.bad_units, reader.bad_lines);
    free_reader(&reader);
    return status;
}
