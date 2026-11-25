#include "dwarf.h"

#include <stdlib.h>
#include <string.h>

#define CFI_DEBUG_FRAME        0u
#define CFI_EH_FRAME           1u
#define CFI_REGS               48u
#define CFI_STATE_DEPTH        8u
#define CFI_MAX_STEPS          100000u

#define CFI_RULE_SAME          0u
#define CFI_RULE_UNDEFINED     1u
#define CFI_RULE_OFFSET        2u
#define CFI_RULE_OTHER         3u

#define DW_CFA_advance_loc     0x40u
#define DW_CFA_offset          0x80u
#define DW_CFA_restore         0xc0u
#define DW_CFA_nop             0x00u
#define DW_CFA_set_loc         0x01u
#define DW_CFA_advance_loc1    0x02u
#define DW_CFA_advance_loc2    0x03u
#define DW_CFA_advance_loc4    0x04u
#define DW_CFA_offset_extended 0x05u
#define DW_CFA_restore_ext     0x06u
#define DW_CFA_undefined       0x07u
#define DW_CFA_same_value      0x08u
#define DW_CFA_register        0x09u
#define DW_CFA_remember_state  0x0au
#define DW_CFA_restore_state   0x0bu
#define DW_CFA_def_cfa         0x0cu
#define DW_CFA_def_cfa_reg     0x0du
#define DW_CFA_def_cfa_offset  0x0eu
#define DW_CFA_def_cfa_expr    0x0fu
#define DW_CFA_expression      0x10u
#define DW_CFA_offset_ext_sf   0x11u
#define DW_CFA_def_cfa_sf      0x12u
#define DW_CFA_def_cfa_off_sf  0x13u
#define DW_CFA_val_offset      0x14u
#define DW_CFA_val_offset_sf   0x15u
#define DW_CFA_val_expression  0x16u
#define DW_CFA_GNU_args_size   0x2eu
#define DW_CFA_GNU_neg_off_ext 0x2fu

#define DW_EH_PE_omit          0xffu
#define DW_EH_PE_absptr        0x00u
#define DW_EH_PE_uleb128       0x01u
#define DW_EH_PE_udata2        0x02u
#define DW_EH_PE_udata4        0x03u
#define DW_EH_PE_udata8        0x04u
#define DW_EH_PE_sleb128       0x09u
#define DW_EH_PE_sdata2        0x0au
#define DW_EH_PE_sdata4        0x0bu
#define DW_EH_PE_sdata8        0x0cu
#define DW_EH_PE_pcrel         0x10u
#define DW_EH_PE_indirect      0x80u

typedef struct cfi_cie {
    uint64_t code_align;
    int64_t  data_align;
    uint64_t ra_column;
    uint64_t instructions;
    uint64_t end;
    uint8_t  fde_encoding;
    uint8_t  addr_size;
    bool     augmentation_data;
} cfi_cie;

typedef struct cfi_row {
    uint64_t caller_sp_reg;
    int64_t  caller_sp_offset;
    bool     caller_sp_expression;
    uint8_t  kind[CFI_REGS];
    int64_t  value[CFI_REGS];
} cfi_row;

typedef struct cfi_state {
    const cfi_table *table;
    const cfi_cie   *cie;
    uint8_t          section;
    cfi_row          row;
    cfi_row          initial;
    cfi_row          stack[CFI_STATE_DEPTH];
    uint32_t         depth;
    uint64_t         loc;
    uint64_t         target;
} cfi_state;

static void open_cursor(OUT dwarf_cursor *cursor, IN const cfi_table *table, IN uint8_t section,
                        IN uint64_t offset)
{
    memset(cursor, 0, sizeof *cursor);
    cursor->data = table->data[section];
    cursor->size = table->size[section];
    cursor->pos = offset;
    cursor->big_endian = table->big_endian;
    cursor->offset_size = 4;
    cursor->addr_size = table->addr_size;
    cursor->failed = !cursor->data || offset > cursor->size;
}

static uint64_t read_encoded(IN OUT dwarf_cursor *cursor, IN const cfi_table *table,
                             IN uint8_t section, IN uint8_t encoding, IN bool apply)
{
    uint64_t field;
    uint64_t value;

    if (encoding == DW_EH_PE_omit)
        return 0;
    field = table->vaddr[section] + cursor->pos;
    switch (encoding & 0x0f) {
        case DW_EH_PE_absptr:
            value = dwarf_addr(cursor);
            break;
        case DW_EH_PE_uleb128:
            value = dwarf_uleb(cursor);
            break;
        case DW_EH_PE_udata2:
            value = dwarf_u16(cursor);
            break;
        case DW_EH_PE_udata4:
            value = dwarf_u32(cursor);
            break;
        case DW_EH_PE_udata8:
            value = dwarf_u64(cursor);
            break;
        case DW_EH_PE_sleb128:
            value = (uint64_t)dwarf_sleb(cursor);
            break;
        case DW_EH_PE_sdata2:
            value = (uint64_t)(int64_t)(int16_t)dwarf_u16(cursor);
            break;
        case DW_EH_PE_sdata4:
            value = (uint64_t)(int64_t)(int32_t)dwarf_u32(cursor);
            break;
        case DW_EH_PE_sdata8:
            value = dwarf_u64(cursor);
            break;
        default:
            cursor->failed = true;
            return 0;
    }
    if (encoding & DW_EH_PE_indirect) {
        cursor->failed = true;
        return 0;
    }
    if (apply && (encoding & 0x70) == DW_EH_PE_pcrel)
        value += field;
    if (table->addr_size == 4)
        value &= 0xffffffffu;
    return value;
}

static bool parse_augmentation(IN OUT dwarf_cursor *cursor, IN const cfi_table *table,
                               IN uint8_t section, IN const char *augmentation,
                               IN OUT cfi_cie *cie)
{
    const char *letter;
    uint64_t    len;
    uint64_t    end;
    uint8_t     encoding;

    if (!strcmp(augmentation, "eh")) {
        dwarf_addr(cursor);
        return !cursor->failed;
    }
    if (augmentation[0] != 'z')
        return !augmentation[0];
    cie->augmentation_data = true;
    len = dwarf_uleb(cursor);
    end = cursor->pos + len;
    for (letter = augmentation + 1; *letter && !cursor->failed; letter++) {
        switch (*letter) {
            case 'R':
                cie->fde_encoding = dwarf_u8(cursor);
                break;
            case 'P':
                encoding = dwarf_u8(cursor);
                read_encoded(cursor, table, section, (uint8_t)(encoding & ~DW_EH_PE_indirect),
                             false);
                break;
            case 'L':
                dwarf_u8(cursor);
                break;
            default:
                break;
        }
    }
    if (cursor->failed || end > cursor->size)
        return false;
    cursor->pos = end;
    return true;
}

static bool parse_cie(IN const cfi_table *table, IN uint8_t section, IN uint64_t offset,
                      OUT cfi_cie *cie)
{
    dwarf_cursor cursor;
    const char  *augmentation;
    uint64_t     length;
    uint8_t      version;

    memset(cie, 0, sizeof *cie);
    cie->addr_size = table->addr_size;
    cie->fde_encoding = DW_EH_PE_absptr;
    open_cursor(&cursor, table, section, offset);
    length = dwarf_initial_length(&cursor);
    if (cursor.failed || length > cursor.size - cursor.pos)
        return false;
    cie->end = cursor.pos + length;
    dwarf_offset(&cursor);
    version = dwarf_u8(&cursor);
    augmentation = dwarf_cstr(&cursor);
    if (!augmentation || version < 1 || version > 4)
        return false;
    if (version >= 4) {
        cie->addr_size = dwarf_u8(&cursor);
        dwarf_u8(&cursor);
        cursor.addr_size = cie->addr_size;
    }
    cie->code_align = dwarf_uleb(&cursor);
    cie->data_align = dwarf_sleb(&cursor);
    cie->ra_column = version == 1 ? dwarf_u8(&cursor) : dwarf_uleb(&cursor);
    if (!parse_augmentation(&cursor, table, section, augmentation, cie))
        return false;
    cie->instructions = cursor.pos;
    return !cursor.failed && cie->instructions <= cie->end;
}

static bool grow_fdes(IN OUT cfi_table *table, IN OUT uint32_t *cap)
{
    cfi_fde *grown;
    uint32_t capacity;

    if (table->fde_count < *cap)
        return true;
    capacity = *cap ? *cap * 2 : 256;
    grown = realloc(table->fdes, (size_t)capacity * sizeof *grown);
    if (!grown)
        return false;
    table->fdes = grown;
    *cap = capacity;
    return true;
}

static dbg_status index_section(IN OUT cfi_table *table, IN uint8_t section, IN OUT uint32_t *cap)
{
    dwarf_cursor cursor;
    cfi_cie      cie;
    cfi_fde     *fde;
    uint64_t     entry;
    uint64_t     length;
    uint64_t     end;
    uint64_t     id_pos;
    uint64_t     id;
    uint64_t     cie_offset;
    uint64_t     cached_cie;
    uint64_t     range;
    bool         is_cie;

    cached_cie = UINT64_MAX;
    entry = 0;
    while (entry + 4 <= table->size[section]) {
        open_cursor(&cursor, table, section, entry);
        length = dwarf_initial_length(&cursor);
        if (cursor.failed || length > cursor.size - cursor.pos)
            break;
        end = cursor.pos + length;
        if (!length) {
            if (section == CFI_EH_FRAME)
                break;
            entry = end;
            continue;
        }
        id_pos = cursor.pos;
        id = dwarf_offset(&cursor);
        if (section == CFI_EH_FRAME)
            is_cie = id == 0;
        else
            is_cie = cursor.offset_size == 8 ? id == UINT64_MAX : id == 0xffffffffu;
        entry = end;
        if (is_cie || cursor.failed)
            continue;
        cie_offset = section == CFI_EH_FRAME ? id_pos - id : id;
        if (cie_offset != cached_cie) {
            if (!parse_cie(table, section, cie_offset, &cie))
                continue;
            cached_cie = cie_offset;
        }
        cursor.addr_size = cie.addr_size;
        if (!grow_fdes(table, cap))
            return DBG_E_NOMEM;
        fde = &table->fdes[table->fde_count];
        if (section == CFI_EH_FRAME) {
            fde->start = read_encoded(&cursor, table, section, cie.fde_encoding, true);
            range = read_encoded(&cursor, table, section, (uint8_t)(cie.fde_encoding & 0x0f),
                                 false);
        } else {
            fde->start = dwarf_addr(&cursor);
            range = dwarf_addr(&cursor);
        }
        if (cie.augmentation_data)
            dwarf_skip(&cursor, dwarf_uleb(&cursor));
        if (cursor.failed || cursor.pos > end || !range || !fde->start)
            continue;
        fde->end = fde->start + range;
        fde->cie = cie_offset;
        fde->instructions = cursor.pos;
        fde->entry_end = end;
        fde->section = section;
        table->fde_count++;
    }
    return DBG_OK;
}

static int compare_fdes(IN const void *left, IN const void *right)
{
    const cfi_fde *left_fde;
    const cfi_fde *right_fde;

    left_fde = left;
    right_fde = right;
    if (left_fde->start != right_fde->start)
        return left_fde->start < right_fde->start ? -1 : 1;
    if (left_fde->section != right_fde->section)
        return left_fde->section < right_fde->section ? -1 : 1;
    return 0;
}

static bool copy_section(OUT uint8_t **copy, IN const uint8_t *data, IN uint64_t size)
{
    *copy = NULL;
    if (!data || !size)
        return true;
    *copy = malloc((size_t)size);
    if (!*copy)
        return false;
    memcpy(*copy, data, (size_t)size);
    return true;
}

dbg_status cfi_build(IN const cfi_source *source, OUT cfi_table **table)
{
    cfi_table *built;
    uint32_t   cap;
    uint32_t   index;
    uint32_t   kept;
    dbg_status status;

    *table = NULL;
    if (!source->debug_frame_size && !source->eh_frame_size)
        return DBG_OK;
    built = calloc(1, sizeof *built);
    if (!built)
        return DBG_E_NOMEM;
    built->big_endian = source->big_endian;
    built->addr_size = source->addr_size;
    built->machine = source->machine;
    built->vaddr[CFI_EH_FRAME] = source->eh_frame_vaddr;
    built->size[CFI_DEBUG_FRAME] = source->debug_frame_size;
    built->size[CFI_EH_FRAME] = source->eh_frame_size;
    if (!copy_section(&built->data[CFI_DEBUG_FRAME], source->debug_frame,
                      source->debug_frame_size) ||
        !copy_section(&built->data[CFI_EH_FRAME], source->eh_frame, source->eh_frame_size)) {
        cfi_free(built);
        return DBG_E_NOMEM;
    }
    cap = 0;
    status = index_section(built, CFI_DEBUG_FRAME, &cap);
    if (status == DBG_OK)
        status = index_section(built, CFI_EH_FRAME, &cap);
    if (status != DBG_OK || !built->fde_count) {
        cfi_free(built);
        return status;
    }
    qsort(built->fdes, built->fde_count, sizeof *built->fdes, compare_fdes);
    kept = 0;
    for (index = 0; index < built->fde_count; index++)
        if (!kept || built->fdes[kept - 1].start != built->fdes[index].start)
            built->fdes[kept++] = built->fdes[index];
    built->fde_count = kept;
    *table = built;
    return DBG_OK;
}

void cfi_free(IN OUT struct cfi_table *table)
{
    if (!table)
        return;
    free(table->data[CFI_DEBUG_FRAME]);
    free(table->data[CFI_EH_FRAME]);
    free(table->fdes);
    free(table);
}

static const cfi_fde *find_fde(IN const cfi_table *table, IN uint64_t addr)
{
    uint32_t low;
    uint32_t high;
    uint32_t middle;

    low = 0;
    high = table->fde_count;
    while (low < high) {
        middle = low + (high - low) / 2;
        if (table->fdes[middle].start <= addr)
            low = middle + 1;
        else
            high = middle;
    }
    if (!low || addr >= table->fdes[low - 1].end)
        return NULL;
    return &table->fdes[low - 1];
}

static void set_rule(IN OUT cfi_row *row, IN uint64_t reg, IN uint8_t kind, IN int64_t value)
{
    if (reg >= CFI_REGS)
        return;
    row->kind[reg] = kind;
    row->value[reg] = value;
}

static bool advance(IN OUT cfi_state *state, IN uint64_t delta)
{
    uint64_t next;

    next = state->loc + delta * state->cie->code_align;
    if (next > state->target)
        return false;
    state->loc = next;
    return true;
}

static bool run_extended(IN OUT cfi_state *state, IN OUT dwarf_cursor *cursor, IN uint8_t op)
{
    uint64_t reg;
    uint64_t value;

    switch (op) {
        case DW_CFA_nop:
            return true;
        case DW_CFA_GNU_args_size:
            dwarf_uleb(cursor);
            return true;
        case DW_CFA_set_loc:
            value = state->section == CFI_EH_FRAME
                        ? read_encoded(cursor, state->table, state->section,
                                       state->cie->fde_encoding, true)
                        : dwarf_addr(cursor);
            if (value > state->target)
                return false;
            state->loc = value;
            return true;
        case DW_CFA_advance_loc1:
            return advance(state, dwarf_u8(cursor));
        case DW_CFA_advance_loc2:
            return advance(state, dwarf_u16(cursor));
        case DW_CFA_advance_loc4:
            return advance(state, dwarf_u32(cursor));
        case DW_CFA_offset_extended:
            reg = dwarf_uleb(cursor);
            set_rule(&state->row, reg, CFI_RULE_OFFSET,
                     (int64_t)dwarf_uleb(cursor) * state->cie->data_align);
            return true;
        case DW_CFA_offset_ext_sf:
            reg = dwarf_uleb(cursor);
            set_rule(&state->row, reg, CFI_RULE_OFFSET, dwarf_sleb(cursor) * state->cie->data_align);
            return true;
        case DW_CFA_GNU_neg_off_ext:
            reg = dwarf_uleb(cursor);
            set_rule(&state->row, reg, CFI_RULE_OFFSET,
                     -(int64_t)dwarf_uleb(cursor) * state->cie->data_align);
            return true;
        case DW_CFA_restore_ext:
            reg = dwarf_uleb(cursor);
            if (reg < CFI_REGS)
                set_rule(&state->row, reg, state->initial.kind[reg], state->initial.value[reg]);
            return true;
        case DW_CFA_undefined:
            set_rule(&state->row, dwarf_uleb(cursor), CFI_RULE_UNDEFINED, 0);
            return true;
        case DW_CFA_same_value:
            set_rule(&state->row, dwarf_uleb(cursor), CFI_RULE_SAME, 0);
            return true;
        case DW_CFA_register:
            reg = dwarf_uleb(cursor);
            dwarf_uleb(cursor);
            set_rule(&state->row, reg, CFI_RULE_OTHER, 0);
            return true;
        case DW_CFA_remember_state:
            if (state->depth < CFI_STATE_DEPTH)
                state->stack[state->depth++] = state->row;
            return true;
        case DW_CFA_restore_state:
            if (state->depth)
                state->row = state->stack[--state->depth];
            return true;
        case DW_CFA_def_cfa:
            state->row.caller_sp_reg = dwarf_uleb(cursor);
            state->row.caller_sp_offset = (int64_t)dwarf_uleb(cursor);
            state->row.caller_sp_expression = false;
            return true;
        case DW_CFA_def_cfa_sf:
            state->row.caller_sp_reg = dwarf_uleb(cursor);
            state->row.caller_sp_offset = dwarf_sleb(cursor) * state->cie->data_align;
            state->row.caller_sp_expression = false;
            return true;
        case DW_CFA_def_cfa_reg:
            state->row.caller_sp_reg = dwarf_uleb(cursor);
            state->row.caller_sp_expression = false;
            return true;
        case DW_CFA_def_cfa_offset:
            state->row.caller_sp_offset = (int64_t)dwarf_uleb(cursor);
            return true;
        case DW_CFA_def_cfa_off_sf:
            state->row.caller_sp_offset = dwarf_sleb(cursor) * state->cie->data_align;
            return true;
        case DW_CFA_def_cfa_expr:
            dwarf_skip(cursor, dwarf_uleb(cursor));
            state->row.caller_sp_expression = true;
            return true;
        case DW_CFA_expression:
        case DW_CFA_val_expression:
            reg = dwarf_uleb(cursor);
            dwarf_skip(cursor, dwarf_uleb(cursor));
            set_rule(&state->row, reg, CFI_RULE_OTHER, 0);
            return true;
        case DW_CFA_val_offset:
            reg = dwarf_uleb(cursor);
            dwarf_uleb(cursor);
            set_rule(&state->row, reg, CFI_RULE_OTHER, 0);
            return true;
        case DW_CFA_val_offset_sf:
            reg = dwarf_uleb(cursor);
            dwarf_sleb(cursor);
            set_rule(&state->row, reg, CFI_RULE_OTHER, 0);
            return true;
        default:
            cursor->failed = true;
            return false;
    }
}

static bool run_program(IN OUT cfi_state *state, IN uint64_t start, IN uint64_t end)
{
    dwarf_cursor cursor;
    uint32_t     steps;
    uint8_t      op;
    uint64_t     reg;

    open_cursor(&cursor, state->table, state->section, start);
    cursor.addr_size = state->cie->addr_size;
    for (steps = 0; steps < CFI_MAX_STEPS && cursor.pos < end && !cursor.failed; steps++) {
        op = dwarf_u8(&cursor);
        switch (op & 0xc0) {
            case DW_CFA_advance_loc:
                if (!advance(state, op & 0x3f))
                    return true;
                continue;
            case DW_CFA_offset:
                set_rule(&state->row, op & 0x3f, CFI_RULE_OFFSET,
                         (int64_t)dwarf_uleb(&cursor) * state->cie->data_align);
                continue;
            case DW_CFA_restore:
                reg = op & 0x3f;
                if (reg < CFI_REGS)
                    set_rule(&state->row, reg, state->initial.kind[reg],
                             state->initial.value[reg]);
                continue;
            default:
                if (!run_extended(state, &cursor, op))
                    return !cursor.failed;
                continue;
        }
    }
    return !cursor.failed;
}

bool frame_cfi_unwind(IN const sym_module *module, IN uint64_t lookup, OUT unwind_result *rule,
                      OUT bool *covered)
{
    const cfi_table *table;
    const cfi_fde   *fde;
    cfi_state       *state;
    cfi_cie          cie;
    uint64_t         reg;
    int              base;
    int              gpr;
    bool             ok;

    *covered = false;
    table = module->cfi;
    if (!table)
        return false;
    fde = find_fde(table, lookup - module->bias);
    if (!fde || !parse_cie(table, fde->section, fde->cie, &cie))
        return false;
    *covered = true;
    state = calloc(1, sizeof *state);
    if (!state)
        return false;
    state->table = table;
    state->cie = &cie;
    state->section = fde->section;
    state->loc = UINT64_MAX;
    state->target = UINT64_MAX;
    ok = run_program(state, cie.instructions, cie.end);
    state->initial = state->row;
    state->loc = fde->start;
    state->target = lookup - module->bias;
    ok = ok && run_program(state, fde->instructions, fde->entry_end);
    memset(rule, 0, sizeof *rule);
    base = dwarf_gpr(table->machine, state->row.caller_sp_reg);
    if (!ok || state->row.caller_sp_expression || base < 0 ||
        (cie.ra_column < CFI_REGS && state->row.kind[cie.ra_column] == CFI_RULE_UNDEFINED)) {
        free(state);
        return false;
    }
    rule->base = (uint8_t)base;
    rule->offset = state->row.caller_sp_offset;
    for (reg = 0; reg < CFI_REGS && rule->save_count < UNWIND_MAX_SAVES; reg++) {
        gpr = dwarf_gpr(table->machine, reg);
        if (gpr < 0 || state->row.kind[reg] != CFI_RULE_OFFSET)
            continue;
        rule->saves[rule->save_count].reg = (uint8_t)gpr;
        rule->saves[rule->save_count].base = (uint8_t)base;
        rule->saves[rule->save_count].offset = state->row.caller_sp_offset + state->row.value[reg];
        rule->save_count++;
    }
    free(state);
    return true;
}
