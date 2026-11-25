#include "dwarf.h"

#include <string.h>

#define EXPR_STACK        64u
#define EXPR_STEPS        10000u
#define EXPR_PIECE_BYTES  8u

#define DW_OP_deref       0x06u
#define DW_OP_dup         0x12u
#define DW_OP_drop        0x13u
#define DW_OP_over        0x14u
#define DW_OP_pick        0x15u
#define DW_OP_swap        0x16u
#define DW_OP_rot         0x17u
#define DW_OP_abs         0x19u
#define DW_OP_and         0x1au
#define DW_OP_div         0x1bu
#define DW_OP_minus       0x1cu
#define DW_OP_mod         0x1du
#define DW_OP_mul         0x1eu
#define DW_OP_neg         0x1fu
#define DW_OP_not         0x20u
#define DW_OP_or          0x21u
#define DW_OP_plus        0x22u
#define DW_OP_shl         0x24u
#define DW_OP_shr         0x25u
#define DW_OP_shra        0x26u
#define DW_OP_xor         0x27u
#define DW_OP_bra         0x28u
#define DW_OP_eq          0x29u
#define DW_OP_ge          0x2au
#define DW_OP_gt          0x2bu
#define DW_OP_le          0x2cu
#define DW_OP_lt          0x2du
#define DW_OP_ne          0x2eu
#define DW_OP_skip        0x2fu
#define DW_OP_piece       0x93u
#define DW_OP_deref_size  0x94u
#define DW_OP_nop         0x96u
#define DW_OP_bit_piece   0x9du
#define DW_OP_convert     0xa8u
#define DW_OP_reinterpret 0xa9u
#define OP_CAST           0xe0u
#define CAST_SIGNED       0x80u

typedef struct expr_machine {
    const sym_expr       *expr;
    const sym_expr_env   *env;
    dwarf_cursor          cursor;
    uint64_t              stack[EXPR_STACK];
    uint32_t              depth;
    const struct reg_def *location_reg;
    bool                  stack_value;
    bool                  implicit;
    uint64_t              implicit_bits;
    uint8_t               pieces[EXPR_PIECE_BYTES];
    uint32_t              piece_len;
    bool                  has_pieces;
    const char           *problem;
} expr_machine;

static bool fail(IN OUT expr_machine *machine, IN const char *problem)
{
    if (!machine->problem)
        machine->problem = problem;
    return false;
}

static bool push(IN OUT expr_machine *machine, IN uint64_t value)
{
    if (machine->depth == EXPR_STACK)
        return fail(machine, "its location expression is too deep");
    machine->stack[machine->depth++] = value;
    return true;
}

static bool pop(IN OUT expr_machine *machine, OUT uint64_t *value)
{
    if (!machine->depth)
        return fail(machine, "its location expression is malformed");
    *value = machine->stack[--machine->depth];
    return true;
}

static bool read_register(IN OUT expr_machine *machine, IN uint64_t number, OUT uint64_t *value)
{
    const struct reg_def *reg;

    reg = dwarf_reg(machine->expr->machine, number);
    if (!reg)
        return fail(machine, "it uses a register the debugger does not know");
    if (!machine->env->reg(machine->env->user, reg, value))
        return fail(machine, "its register is unknown in a caller frame");
    return true;
}

static bool read_memory(IN OUT expr_machine *machine, IN uint64_t addr, IN uint32_t size,
                        OUT uint64_t *value)
{
    uint8_t  bytes[8];
    uint32_t index;

    if (!size || size > 8)
        return fail(machine, "its location expression is malformed");
    if (!machine->env->read(machine->env->user, addr, bytes, size))
        return fail(machine, "memory it depends on cannot be read");
    *value = 0;
    for (index = 0; index < size; index++) {
        if (machine->expr->big_endian)
            *value = *value << 8 | bytes[index];
        else
            *value |= (uint64_t)bytes[index] << (8 * index);
    }
    return true;
}

static bool frame_base(IN OUT expr_machine *machine, OUT uint64_t *base)
{
    if (machine->expr->frame_kind == FRAME_BASE_CALLER_SP) {
        if (!machine->env->caller_sp(machine->env->user, base))
            return fail(machine, "the frame of this function is unknown");
        return true;
    }
    if (machine->expr->frame_kind == FRAME_BASE_REG && machine->expr->frame_reg) {
        if (!machine->env->reg(machine->env->user, machine->expr->frame_reg, base))
            return fail(machine, "its register is unknown in a caller frame");
        *base += (uint64_t)machine->expr->frame_offset;
        return true;
    }
    return fail(machine, "the frame base of this function is not supported");
}

static bool current_value(IN OUT expr_machine *machine, IN uint32_t size, OUT uint64_t *value)
{
    if (machine->location_reg) {
        if (!machine->env->reg(machine->env->user, machine->location_reg, value))
            return fail(machine, "in a register, unknown in a caller frame");
        return true;
    }
    if (machine->implicit) {
        *value = machine->implicit_bits;
        return true;
    }
    if (!machine->depth)
        return fail(machine, "part of it is optimized out");
    if (machine->stack_value) {
        *value = machine->stack[machine->depth - 1];
        return true;
    }
    return read_memory(machine, machine->stack[machine->depth - 1], size, value);
}

static bool add_piece(IN OUT expr_machine *machine, IN uint64_t size)
{
    uint64_t value;
    uint32_t index;

    if (!size || machine->piece_len + size > EXPR_PIECE_BYTES)
        return fail(machine, "it is split into pieces too large to show");
    if (!current_value(machine, (uint32_t)size, &value))
        return false;
    for (index = 0; index < size; index++)
        machine->pieces[machine->piece_len + index] = (uint8_t)(value >> (8 * index));
    machine->piece_len += (uint32_t)size;
    machine->has_pieces = true;
    machine->depth = 0;
    machine->location_reg = NULL;
    machine->stack_value = false;
    machine->implicit = false;
    return true;
}

static bool binary(IN OUT expr_machine *machine, IN uint8_t op)
{
    uint64_t right;
    uint64_t left;
    uint64_t result;

    if (!pop(machine, &right) || !pop(machine, &left))
        return false;
    switch (op) {
        case DW_OP_and:
            result = left & right;
            break;
        case DW_OP_div:
            if (!right)
                return fail(machine, "its location expression divides by zero");
            result = (uint64_t)((int64_t)left / (int64_t)right);
            break;
        case DW_OP_minus:
            result = left - right;
            break;
        case DW_OP_mod:
            if (!right)
                return fail(machine, "its location expression divides by zero");
            result = left % right;
            break;
        case DW_OP_mul:
            result = left * right;
            break;
        case DW_OP_or:
            result = left | right;
            break;
        case DW_OP_plus:
            result = left + right;
            break;
        case DW_OP_shl:
            result = right < 64 ? left << right : 0;
            break;
        case DW_OP_shr:
            result = right < 64 ? left >> right : 0;
            break;
        case DW_OP_shra:
            result = (uint64_t)((int64_t)left >> (right < 63 ? right : 63));
            break;
        case DW_OP_xor:
            result = left ^ right;
            break;
        case DW_OP_eq:
            result = left == right;
            break;
        case DW_OP_ge:
            result = (int64_t)left >= (int64_t)right;
            break;
        case DW_OP_gt:
            result = (int64_t)left > (int64_t)right;
            break;
        case DW_OP_le:
            result = (int64_t)left <= (int64_t)right;
            break;
        case DW_OP_lt:
            result = (int64_t)left < (int64_t)right;
            break;
        default:
            result = left != right;
            break;
    }
    return push(machine, result);
}

static bool branch(IN OUT expr_machine *machine, IN bool taken)
{
    int16_t  offset;
    uint64_t target;

    offset = (int16_t)dwarf_u16(&machine->cursor);
    if (!taken)
        return true;
    target = machine->cursor.pos + (uint64_t)(int64_t)offset;
    if (target > machine->cursor.size)
        return fail(machine, "its location expression is malformed");
    machine->cursor.pos = target;
    return true;
}

static bool stack_op(IN OUT expr_machine *machine, IN uint8_t op)
{
    uint64_t first;
    uint64_t second;
    uint64_t third;
    uint8_t  index;

    switch (op) {
        case DW_OP_dup:
            return machine->depth ? push(machine, machine->stack[machine->depth - 1])
                                  : fail(machine, "its location expression is malformed");
        case DW_OP_drop:
            return pop(machine, &first);
        case DW_OP_over:
            return machine->depth >= 2 ? push(machine, machine->stack[machine->depth - 2])
                                       : fail(machine, "its location expression is malformed");
        case DW_OP_pick:
            index = dwarf_u8(&machine->cursor);
            return index < machine->depth
                       ? push(machine, machine->stack[machine->depth - 1 - index])
                       : fail(machine, "its location expression is malformed");
        case DW_OP_swap:
            if (!pop(machine, &first) || !pop(machine, &second))
                return false;
            return push(machine, first) && push(machine, second);
        default:
            if (!pop(machine, &first) || !pop(machine, &second) || !pop(machine, &third))
                return false;
            return push(machine, first) && push(machine, third) && push(machine, second);
    }
}

static bool constant(IN OUT expr_machine *machine, IN uint8_t op)
{
    switch (op) {
        case DW_OP_const1u:
            return push(machine, dwarf_u8(&machine->cursor));
        case DW_OP_const1s:
            return push(machine, (uint64_t)(int64_t)(int8_t)dwarf_u8(&machine->cursor));
        case DW_OP_const2u:
            return push(machine, dwarf_u16(&machine->cursor));
        case DW_OP_const2s:
            return push(machine, (uint64_t)(int64_t)(int16_t)dwarf_u16(&machine->cursor));
        case DW_OP_const4u:
            return push(machine, dwarf_u32(&machine->cursor));
        case DW_OP_const4s:
            return push(machine, (uint64_t)(int64_t)(int32_t)dwarf_u32(&machine->cursor));
        case DW_OP_const8u:
        case DW_OP_const8s:
            return push(machine, dwarf_u64(&machine->cursor));
        case DW_OP_constu:
            return push(machine, dwarf_uleb(&machine->cursor));
        default:
            return push(machine, (uint64_t)dwarf_sleb(&machine->cursor));
    }
}

static bool implicit_value(IN OUT expr_machine *machine)
{
    uint64_t len;
    uint64_t index;

    len = dwarf_uleb(&machine->cursor);
    if (machine->cursor.failed || len > 8 || len > machine->cursor.size - machine->cursor.pos)
        return fail(machine, "it is a constant too large to show");
    machine->implicit_bits = 0;
    for (index = 0; index < len; index++)
        machine->implicit_bits |= (uint64_t)machine->cursor.data[machine->cursor.pos + index]
                                  << (8 * index);
    machine->cursor.pos += len;
    machine->implicit = true;
    return true;
}

static uint64_t cast(IN uint64_t value, IN uint8_t info)
{
    uint32_t bits;

    bits = (info & ~CAST_SIGNED) * 8u;
    if (!bits || bits >= 64)
        return value;
    value &= (1ull << bits) - 1;
    if ((info & CAST_SIGNED) && (value & (1ull << (bits - 1))))
        value |= ~((1ull << bits) - 1);
    return value;
}

static bool step(IN OUT expr_machine *machine, IN uint8_t op)
{
    uint64_t value;
    uint64_t other;
    uint64_t number;

    if (op >= DW_OP_lit0 && op <= DW_OP_lit31)
        return push(machine, op - DW_OP_lit0);
    if (op >= DW_OP_reg0 && op <= DW_OP_reg31) {
        machine->location_reg = dwarf_reg(machine->expr->machine, op - DW_OP_reg0);
        return machine->location_reg ? true
                                     : fail(machine, "it uses a register the debugger does not know");
    }
    if (op >= DW_OP_breg0 && op <= DW_OP_breg31)
        return read_register(machine, op - DW_OP_breg0, &value) &&
               push(machine, value + (uint64_t)dwarf_sleb(&machine->cursor));
    if (op >= DW_OP_const1u && op <= DW_OP_consts)
        return constant(machine, op);
    if ((op >= DW_OP_dup && op <= DW_OP_rot) && op != 0x18u)
        return stack_op(machine, op);
    if ((op >= DW_OP_and && op <= DW_OP_xor && op != DW_OP_neg && op != DW_OP_not &&
         op != DW_OP_plus_uconst) ||
        (op >= DW_OP_eq && op <= DW_OP_ne))
        return binary(machine, op);
    switch (op) {
        case DW_OP_regx:
            machine->location_reg = dwarf_reg(machine->expr->machine, dwarf_uleb(&machine->cursor));
            return machine->location_reg ? true
                                         : fail(machine, "it uses a register the debugger does not know");
        case DW_OP_bregx:
            number = dwarf_uleb(&machine->cursor);
            return read_register(machine, number, &value) &&
                   push(machine, value + (uint64_t)dwarf_sleb(&machine->cursor));
        case DW_OP_fbreg:
            return frame_base(machine, &value) &&
                   push(machine, value + (uint64_t)dwarf_sleb(&machine->cursor));
        case DW_OP_call_frame_cfa:
            if (!machine->env->caller_sp(machine->env->user, &value))
                return fail(machine, "the frame of this function is unknown");
            return push(machine, value);
        case DW_OP_addr:
            return push(machine, dwarf_addr(&machine->cursor) + machine->env->bias);
        case DW_OP_deref:
            return pop(machine, &value) &&
                   read_memory(machine, value, machine->expr->addr_size, &other) &&
                   push(machine, other);
        case DW_OP_deref_size:
            number = dwarf_u8(&machine->cursor);
            return pop(machine, &value) && read_memory(machine, value, (uint32_t)number, &other) &&
                   push(machine, other);
        case DW_OP_abs:
            return pop(machine, &value) &&
                   push(machine, (int64_t)value < 0 ? (uint64_t)-(int64_t)value : value);
        case DW_OP_neg:
            return pop(machine, &value) && push(machine, (uint64_t)-(int64_t)value);
        case DW_OP_not:
            return pop(machine, &value) && push(machine, ~value);
        case DW_OP_plus_uconst:
            return pop(machine, &value) && push(machine, value + dwarf_uleb(&machine->cursor));
        case DW_OP_skip:
            return branch(machine, true);
        case DW_OP_bra:
            return pop(machine, &value) && branch(machine, value != 0);
        case DW_OP_nop:
        case DW_OP_GNU_uninit:
            return true;
        case DW_OP_stack_value:
            machine->stack_value = true;
            return true;
        case DW_OP_implicit_value:
            return implicit_value(machine);
        case DW_OP_piece:
            return add_piece(machine, dwarf_uleb(&machine->cursor));
        case DW_OP_bit_piece:
            number = dwarf_uleb(&machine->cursor);
            value = dwarf_uleb(&machine->cursor);
            if (number % 8 || value)
                return fail(machine, "it is split into bit pieces");
            return add_piece(machine, number / 8);
        case OP_CAST:
            number = dwarf_u8(&machine->cursor);
            return pop(machine, &value) && push(machine, cast(value, (uint8_t)number));
        default:
            return fail(machine, "its location uses an unsupported DWARF operation");
    }
}

const char *sym_expr_eval(IN const sym_module *module, IN const sym_expr *expr,
                          IN const sym_expr_env *env, OUT sym_expr_result *result)
{
    expr_machine machine;
    uint32_t     steps;
    uint32_t     index;

    memset(&machine, 0, sizeof machine);
    memset(result, 0, sizeof *result);
    machine.expr = expr;
    machine.env = env;
    machine.cursor.data = module->expr_bytes + expr->offset;
    machine.cursor.size = expr->len;
    machine.cursor.big_endian = expr->big_endian;
    machine.cursor.addr_size = expr->addr_size;
    for (steps = 0; machine.cursor.pos < machine.cursor.size; steps++) {
        if (steps == EXPR_STEPS)
            return "its location expression does not finish";
        if (!step(&machine, dwarf_u8(&machine.cursor)))
            return machine.problem ? machine.problem : "its location expression is malformed";
        if (machine.cursor.failed)
            return "its location expression is malformed";
    }
    if (machine.has_pieces) {
        result->kind = SYM_EXPR_VALUE;
        for (index = 0; index < machine.piece_len; index++)
            result->bits |= (uint64_t)machine.pieces[index] << (8 * index);
        return NULL;
    }
    if (machine.location_reg || machine.implicit || machine.stack_value) {
        result->kind = SYM_EXPR_VALUE;
        if (!current_value(&machine, expr->addr_size, &result->bits))
            return machine.problem;
        return NULL;
    }
    if (!machine.depth)
        return "not available at this address";
    result->kind = SYM_EXPR_MEMORY;
    result->addr = machine.stack[machine.depth - 1];
    return NULL;
}

static bool skip_operands(IN OUT dwarf_cursor *cursor, IN uint8_t op)
{
    if ((op >= DW_OP_lit0 && op <= DW_OP_reg31) || (op >= DW_OP_dup && op <= DW_OP_xor) ||
        (op >= DW_OP_eq && op <= DW_OP_ne) || op == DW_OP_deref || op == DW_OP_nop ||
        op == DW_OP_call_frame_cfa || op == DW_OP_stack_value || op == DW_OP_GNU_uninit) {
        if (op == DW_OP_pick)
            dwarf_u8(cursor);
        else if (op == DW_OP_plus_uconst)
            dwarf_uleb(cursor);
        return op != 0x18u;
    }
    if (op >= DW_OP_breg0 && op <= DW_OP_breg31) {
        dwarf_sleb(cursor);
        return true;
    }
    switch (op) {
        case DW_OP_addr:
            dwarf_addr(cursor);
            return true;
        case DW_OP_const1u:
        case DW_OP_const1s:
        case DW_OP_deref_size:
            dwarf_u8(cursor);
            return true;
        case DW_OP_const2u:
        case DW_OP_const2s:
        case DW_OP_skip:
        case DW_OP_bra:
            dwarf_u16(cursor);
            return true;
        case DW_OP_const4u:
        case DW_OP_const4s:
            dwarf_u32(cursor);
            return true;
        case DW_OP_const8u:
        case DW_OP_const8s:
            dwarf_u64(cursor);
            return true;
        case DW_OP_constu:
        case DW_OP_regx:
        case DW_OP_piece:
        case DW_OP_convert:
        case DW_OP_reinterpret:
            dwarf_uleb(cursor);
            return true;
        case DW_OP_consts:
        case DW_OP_fbreg:
            dwarf_sleb(cursor);
            return true;
        case DW_OP_bregx:
            dwarf_uleb(cursor);
            dwarf_sleb(cursor);
            return true;
        case DW_OP_bit_piece:
            dwarf_uleb(cursor);
            dwarf_uleb(cursor);
            return true;
        case DW_OP_implicit_value:
            dwarf_skip(cursor, dwarf_uleb(cursor));
            return true;
        default:
            return false;
    }
}

static bool cast_info(IN const dwarf_reader *reader, IN const dwarf_unit *unit,
                      IN uint64_t type_offset, OUT uint8_t *info)
{
    dwarf_die   die;
    dwarf_value value;
    uint64_t    size;
    bool        is_signed;

    if (!type_offset) {
        *info = unit->addr_size;
        return true;
    }
    if (!dwarf_die_at(reader, unit->offset + type_offset, &die) || !die.abbrev ||
        die.abbrev->tag != DW_TAG_base_type ||
        !dwarf_attr(reader, &die, DW_AT_byte_size, &value))
        return false;
    size = value.number;
    is_signed = dwarf_attr(reader, &die, DW_AT_encoding, &value) &&
                (value.number == DW_ATE_signed || value.number == DW_ATE_signed_char);
    if (!size || size > 8)
        return false;
    *info = (uint8_t)(size | (is_signed ? CAST_SIGNED : 0));
    return true;
}

bool dwarf_expr_prepare(IN const dwarf_reader *reader, IN const dwarf_unit *unit,
                        IN const uint8_t *code, IN uint64_t len, OUT uint8_t *copy)
{
    dwarf_cursor cursor;
    uint64_t     start;
    uint64_t     index;
    uint8_t      op;
    uint8_t      info;

    memset(&cursor, 0, sizeof cursor);
    cursor.data = code;
    cursor.size = len;
    cursor.big_endian = reader->input->big_endian;
    cursor.addr_size = unit->addr_size;
    memcpy(copy, code, (size_t)len);
    while (cursor.pos < cursor.size && !cursor.failed) {
        start = cursor.pos;
        op = dwarf_u8(&cursor);
        if (op == DW_OP_convert || op == DW_OP_reinterpret) {
            if (!cast_info(reader, unit, dwarf_uleb(&cursor), &info) || cursor.failed)
                return false;
            copy[start] = OP_CAST;
            copy[start + 1] = info;
            for (index = start + 2; index < cursor.pos; index++)
                copy[index] = DW_OP_nop;
            continue;
        }
        if (!skip_operands(&cursor, op))
            return false;
    }
    return len && !cursor.failed;
}
