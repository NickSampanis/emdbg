#include "dwarf.h"

#include <string.h>

#define DW_LLE_end_of_list       0x00u
#define DW_LLE_base_addressx     0x01u
#define DW_LLE_startx_endx       0x02u
#define DW_LLE_startx_length     0x03u
#define DW_LLE_offset_pair       0x04u
#define DW_LLE_default_location  0x05u
#define DW_LLE_base_address      0x06u
#define DW_LLE_start_end         0x07u
#define DW_LLE_start_length      0x08u
#define LOCATION_LIST_MAX        4096u
#define EXPR_MAX_BYTES           512u

static void block_cursor(OUT dwarf_cursor *cursor, IN const dwarf_reader *reader,
                         IN const dwarf_unit *unit, IN const uint8_t *block, IN uint64_t len)
{
    memset(cursor, 0, sizeof *cursor);
    cursor->data = block;
    cursor->size = len;
    cursor->big_endian = reader->input->big_endian;
    cursor->offset_size = unit->offset_size;
    cursor->addr_size = unit->addr_size;
}

static bool read_constant(IN OUT dwarf_cursor *cursor, IN uint8_t op, OUT int64_t *constant)
{
    if (op >= DW_OP_lit0 && op <= DW_OP_lit31) {
        *constant = op - DW_OP_lit0;
        return true;
    }
    switch (op) {
        case DW_OP_const1u:
            *constant = dwarf_u8(cursor);
            return true;
        case DW_OP_const1s:
            *constant = (int8_t)dwarf_u8(cursor);
            return true;
        case DW_OP_const2u:
            *constant = dwarf_u16(cursor);
            return true;
        case DW_OP_const2s:
            *constant = (int16_t)dwarf_u16(cursor);
            return true;
        case DW_OP_const4u:
            *constant = dwarf_u32(cursor);
            return true;
        case DW_OP_const4s:
            *constant = (int32_t)dwarf_u32(cursor);
            return true;
        case DW_OP_const8u:
        case DW_OP_const8s:
            *constant = (int64_t)dwarf_u64(cursor);
            return true;
        case DW_OP_constu:
            *constant = (int64_t)dwarf_uleb(cursor);
            return true;
        case DW_OP_consts:
            *constant = dwarf_sleb(cursor);
            return true;
        default:
            return false;
    }
}

static bool register_location(IN const dwarf_reader *reader, IN uint64_t number, IN uint8_t kind,
                              IN int64_t offset, OUT sym_location *location)
{
    location->reg = dwarf_reg(reader->input->machine, number);
    if (!location->reg)
        return false;
    location->kind = kind;
    location->offset = offset;
    return true;
}

static bool implicit_value(IN OUT dwarf_cursor *cursor, OUT sym_location *location)
{
    uint64_t len;
    uint64_t value;
    uint64_t index;

    len = dwarf_uleb(cursor);
    if (cursor->failed || len > 8 || len > cursor->size - cursor->pos)
        return false;
    value = 0;
    for (index = 0; index < len; index++) {
        if (cursor->big_endian)
            value = value << 8 | cursor->data[cursor->pos + index];
        else
            value |= (uint64_t)cursor->data[cursor->pos + index] << (8 * index);
    }
    cursor->pos += len;
    location->kind = SYM_LOC_VALUE;
    location->offset = (int64_t)value;
    return true;
}

static bool convert_expression(IN const dwarf_reader *reader, IN const dwarf_unit *unit,
                               IN const uint8_t *block, IN uint64_t len,
                               IN const dwarf_frame_base *base, OUT sym_location *location)
{
    dwarf_cursor cursor;
    uint64_t     number;
    uint64_t     addr;
    int64_t      offset;
    uint8_t      op;
    bool         known;

    memset(location, 0, sizeof *location);
    addr = 0;
    if (!len)
        return false;
    block_cursor(&cursor, reader, unit, block, len);
    op = dwarf_u8(&cursor);
    known = true;
    if (op >= DW_OP_reg0 && op <= DW_OP_reg31) {
        known = register_location(reader, op - DW_OP_reg0, SYM_LOC_REGISTER, 0, location);
    } else if (op == DW_OP_regx) {
        known = register_location(reader, dwarf_uleb(&cursor), SYM_LOC_REGISTER, 0, location);
    } else if (op >= DW_OP_breg0 && op <= DW_OP_breg31) {
        known = register_location(reader, op - DW_OP_breg0, SYM_LOC_REG_RELATIVE,
                                  dwarf_sleb(&cursor), location);
    } else if (op == DW_OP_bregx) {
        number = dwarf_uleb(&cursor);
        known = register_location(reader, number, SYM_LOC_REG_RELATIVE, dwarf_sleb(&cursor),
                                  location);
    } else if (op == DW_OP_fbreg) {
        offset = dwarf_sleb(&cursor);
        if (base->kind == FRAME_BASE_CALLER_SP) {
            location->kind = SYM_LOC_CALLER_SP;
            location->offset = offset;
        } else if (base->kind == FRAME_BASE_REG) {
            location->kind = SYM_LOC_REG_RELATIVE;
            location->reg = base->reg;
            location->offset = base->offset + offset;
        } else {
            known = false;
        }
    } else if (op == DW_OP_addr) {
        location->kind = SYM_LOC_ABSOLUTE;
        location->offset = (int64_t)dwarf_addr(&cursor);
    } else if (op == DW_OP_addrx || op == DW_OP_GNU_addr_index) {
        known = dwarf_indexed_addr(reader, unit, dwarf_uleb(&cursor), &addr);
        location->kind = SYM_LOC_ABSOLUTE;
        location->offset = (int64_t)addr;
    } else if (op == DW_OP_implicit_value) {
        known = implicit_value(&cursor, location);
    } else if (read_constant(&cursor, op, &offset)) {
        known = dwarf_u8(&cursor) == DW_OP_stack_value;
        location->kind = SYM_LOC_VALUE;
        location->offset = offset;
    } else {
        known = false;
    }
    if (cursor.pos + 1 == cursor.size && cursor.data[cursor.pos] == DW_OP_GNU_uninit)
        cursor.pos++;
    if (!known || cursor.failed || cursor.pos != cursor.size) {
        memset(location, 0, sizeof *location);
        return false;
    }
    return true;
}

void dwarf_frame_base_of(IN const dwarf_reader *reader, IN const dwarf_die *die,
                         OUT dwarf_frame_base *base)
{
    dwarf_value  value;
    dwarf_cursor cursor;
    uint8_t      op;

    memset(base, 0, sizeof *base);
    if (!dwarf_attr(reader, die, DW_AT_frame_base, &value) ||
        value.value_class != DWARF_VALUE_BLOCK || !value.block_len)
        return;
    block_cursor(&cursor, reader, die->unit, value.block, value.block_len);
    op = dwarf_u8(&cursor);
    if (op == DW_OP_call_frame_cfa) {
        base->kind = FRAME_BASE_CALLER_SP;
    } else if (op >= DW_OP_reg0 && op <= DW_OP_reg31) {
        base->reg = dwarf_reg(reader->input->machine, op - DW_OP_reg0);
        base->kind = FRAME_BASE_REG;
    } else if (op >= DW_OP_breg0 && op <= DW_OP_breg31) {
        base->reg = dwarf_reg(reader->input->machine, op - DW_OP_breg0);
        base->offset = dwarf_sleb(&cursor);
        base->kind = FRAME_BASE_REG;
    } else if (op == DW_OP_regx) {
        base->reg = dwarf_reg(reader->input->machine, dwarf_uleb(&cursor));
        base->kind = FRAME_BASE_REG;
    }
    if (cursor.failed || cursor.pos != cursor.size || (base->kind == FRAME_BASE_REG && !base->reg))
        memset(base, 0, sizeof *base);
}

static uint32_t add_location(IN OUT dwarf_reader *reader, IN const dwarf_unit *unit,
                             IN const uint8_t *block, IN uint64_t len,
                             IN const dwarf_frame_base *base, IN uint64_t start, IN uint64_t end)
{
    sym_location location;
    sym_expr     info;
    uint8_t      prepared[EXPR_MAX_BYTES];
    uint32_t     index;

    if (!convert_expression(reader, unit, block, len, base, &location)) {
        if (len > EXPR_MAX_BYTES || !dwarf_expr_prepare(reader, unit, block, len, prepared))
            return 0;
        memset(&info, 0, sizeof info);
        info.addr_size = unit->addr_size;
        info.frame_kind = base->kind;
        info.big_endian = reader->input->big_endian;
        info.machine = reader->input->machine;
        info.frame_reg = base->reg;
        info.frame_offset = base->offset;
        index = symbuild_expr(reader->builder, prepared, (uint32_t)len, &info);
        if (index == UINT32_MAX)
            return 0;
        memset(&location, 0, sizeof location);
        location.kind = SYM_LOC_EXPR;
        location.offset = index;
    }
    location.start = start;
    location.end = end;
    symbuild_location(reader->builder, &location);
    return reader->builder->status == DBG_OK ? 1 : 0;
}

static uint32_t walk_loclist(IN OUT dwarf_reader *reader, IN const dwarf_unit *unit,
                             IN uint64_t offset, IN const dwarf_frame_base *base)
{
    dwarf_cursor cursor;
    uint64_t     list_base;
    uint64_t     start;
    uint64_t     end;
    uint64_t     len;
    uint32_t     added;
    uint32_t     entries;
    uint8_t      kind;
    bool         ranged;

    dwarf_cursor_init(&cursor, reader, DWARF_LOCLISTS, offset);
    cursor.offset_size = unit->offset_size;
    cursor.addr_size = unit->addr_size;
    list_base = unit->low_pc;
    added = 0;
    for (entries = 0; entries < LOCATION_LIST_MAX && !cursor.failed; entries++) {
        kind = dwarf_u8(&cursor);
        ranged = true;
        start = 0;
        end = 0;
        switch (kind) {
            case DW_LLE_end_of_list:
                return added;
            case DW_LLE_base_addressx:
                if (!dwarf_indexed_addr(reader, unit, dwarf_uleb(&cursor), &list_base))
                    return added;
                continue;
            case DW_LLE_base_address:
                list_base = dwarf_addr(&cursor);
                continue;
            case DW_LLE_startx_endx:
                if (!dwarf_indexed_addr(reader, unit, dwarf_uleb(&cursor), &start) ||
                    !dwarf_indexed_addr(reader, unit, dwarf_uleb(&cursor), &end))
                    return added;
                break;
            case DW_LLE_startx_length:
                if (!dwarf_indexed_addr(reader, unit, dwarf_uleb(&cursor), &start))
                    return added;
                end = start + dwarf_uleb(&cursor);
                break;
            case DW_LLE_offset_pair:
                start = list_base + dwarf_uleb(&cursor);
                end = list_base + dwarf_uleb(&cursor);
                break;
            case DW_LLE_default_location:
                ranged = false;
                break;
            case DW_LLE_start_end:
                start = dwarf_addr(&cursor);
                end = dwarf_addr(&cursor);
                break;
            case DW_LLE_start_length:
                start = dwarf_addr(&cursor);
                end = start + dwarf_uleb(&cursor);
                break;
            default:
                return added;
        }
        len = dwarf_uleb(&cursor);
        if (cursor.failed || len > cursor.size - cursor.pos)
            return added;
        if (!ranged || end > start)
            added += add_location(reader, unit, cursor.data + cursor.pos, len, base, start, end);
        cursor.pos += len;
    }
    return added;
}

static uint32_t walk_legacy_loc(IN OUT dwarf_reader *reader, IN const dwarf_unit *unit,
                                IN uint64_t offset, IN const dwarf_frame_base *base)
{
    dwarf_cursor cursor;
    uint64_t     list_base;
    uint64_t     start;
    uint64_t     end;
    uint64_t     len;
    uint64_t     all_ones;
    uint32_t     added;
    uint32_t     entries;

    dwarf_cursor_init(&cursor, reader, DWARF_LOC, offset);
    cursor.addr_size = unit->addr_size;
    all_ones = unit->addr_size >= 8 ? UINT64_MAX : ((uint64_t)1 << (unit->addr_size * 8)) - 1;
    list_base = unit->low_pc;
    added = 0;
    for (entries = 0; entries < LOCATION_LIST_MAX && !cursor.failed; entries++) {
        start = dwarf_addr(&cursor);
        end = dwarf_addr(&cursor);
        if (cursor.failed || (!start && !end))
            break;
        if (start == all_ones) {
            list_base = end;
            continue;
        }
        len = dwarf_u16(&cursor);
        if (cursor.failed || len > cursor.size - cursor.pos)
            break;
        if (end > start)
            added += add_location(reader, unit, cursor.data + cursor.pos, len, base,
                                  list_base + start, list_base + end);
        cursor.pos += len;
    }
    return added;
}

uint32_t dwarf_var_locations(IN OUT dwarf_reader *reader, IN const dwarf_die *die,
                             IN const dwarf_frame_base *base)
{
    const dwarf_unit *unit;
    dwarf_cursor      cursor;
    dwarf_value       value;
    sym_location      location;
    uint64_t          offset;

    unit = die->unit;
    if (!dwarf_attr(reader, die, DW_AT_location, &value)) {
        if (!dwarf_attr(reader, die, DW_AT_const_value, &value) ||
            (value.value_class != DWARF_VALUE_CONSTANT && value.value_class != DWARF_VALUE_SIGNED))
            return 0;
        memset(&location, 0, sizeof location);
        location.kind = SYM_LOC_VALUE;
        location.offset = value.signed_number;
        symbuild_location(reader->builder, &location);
        return reader->builder->status == DBG_OK ? 1 : 0;
    }
    if (value.value_class == DWARF_VALUE_BLOCK)
        return add_location(reader, unit, value.block, value.block_len, base, 0, 0);
    if (value.value_class == DWARF_VALUE_LOCLIST_INDEX) {
        dwarf_cursor_init(&cursor, reader, DWARF_LOCLISTS,
                          unit->loclists_base + value.number * unit->offset_size);
        cursor.offset_size = unit->offset_size;
        offset = dwarf_offset(&cursor);
        if (cursor.failed)
            return 0;
        return walk_loclist(reader, unit, unit->loclists_base + offset, base);
    }
    if (value.value_class != DWARF_VALUE_SECTION_OFFSET && value.value_class != DWARF_VALUE_CONSTANT)
        return 0;
    if (unit->version >= 5)
        return walk_loclist(reader, unit, value.number, base);
    return walk_legacy_loc(reader, unit, value.number, base);
}
