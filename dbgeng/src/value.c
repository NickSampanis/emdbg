#include "cmd.h"
#include "disasm.h"

#include <ctype.h>
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define VALUE_TEXT          256
#define TYPE_TEXT           128
#define NAME_TEXT           128
#define MAX_TYPE_DEPTH      16
#define MAX_ARRAY_DIMENSIONS 8
#define MAX_ELEMENTS_SHOWN  16
#define MAX_STRING_PREVIEW  64
#define MAX_CHILD_ELEMENTS  64
#define EXPR_TEXT           256
#define MAX_DT_DEPTH        8
#define NONVOLATILE_GPRS    0xf0e8u
#define SYSV_NONVOLATILE    0xf028u
#define HOME_SPILL_READ     24u

typedef enum value_kind {
    VALUE_MEMORY,
    VALUE_IMMEDIATE,
} value_kind;

typedef struct frame {
    sym_module     *module;
    const sym_func *func;
    uint64_t        pc;
    uint64_t        lookup;
    uint64_t        rva;
    uint64_t        sp;
    uint64_t        caller_sp;
    bool            have_caller_sp;
    bool            stopped;
    bool            exact;
    bool            is_inline;
    uint32_t        owner;
    uint64_t        regs[UNWIND_GPRS];
    uint16_t        known;
    uint32_t        save_count;
    unwind_save     saves[UNWIND_MAX_SAVES];
} frame;

typedef struct value {
    const sym_module *module;
    uint32_t          type;
    uint8_t           kind;
    bool              address_of;
    uint16_t          bit_offset;
    uint16_t          bit_size;
    uint64_t          addr;
    uint64_t          bits;
} value;

typedef struct dx_parser {
    dbg_ctx     *dbg;
    cmd_args    *args;
    const frame *frame;
} dx_parser;

static const sym_type no_type;

static const sym_type *type_at(OPT_IN const sym_module *module, IN uint32_t index)
{
    if (!module || !module->types || index >= module->pub.type_count)
        return &no_type;
    return &module->types[index];
}

static uint32_t strip_typedefs(IN const sym_module *module, IN uint32_t index)
{
    int depth;

    for (depth = 0; depth < MAX_TYPE_DEPTH; depth++) {
        if (type_at(module, index)->kind != SYM_TYPE_TYPEDEF)
            break;
        index = type_at(module, index)->target;
    }
    return index;
}

static const sym_type *real_type(IN const sym_module *module, IN uint32_t index)
{
    return type_at(module, strip_typedefs(module, index));
}

static uint64_t type_size(IN const sym_module *module, IN uint32_t index, IN int depth)
{
    const sym_type *type;

    type = real_type(module, index);
    if (type->size || depth > MAX_TYPE_DEPTH)
        return type->size;
    if (type->kind == SYM_TYPE_ARRAY)
        return (uint64_t)type->count * type_size(module, type->target, depth + 1);
    return 0;
}

static uint64_t value_size(IN const value *val)
{
    if (val->address_of || !val->type)
        return 8;
    return type_size(val->module, val->type, 0);
}

static void type_name(IN const sym_module *module, IN uint32_t index, OUT char *buf, IN size_t cap,
                      IN int depth);

static void array_name(IN const sym_module *module, IN const sym_type *type, OUT char *buf,
                       IN size_t cap, IN int depth)
{
    uint32_t counts[MAX_ARRAY_DIMENSIONS];
    uint32_t dimensions;
    uint32_t dimension;
    size_t   len;

    dimensions = 0;
    while (type->kind == SYM_TYPE_ARRAY && dimensions < MAX_ARRAY_DIMENSIONS) {
        counts[dimensions++] = type->count;
        if (type_at(module, type->target)->kind != SYM_TYPE_ARRAY)
            break;
        type = type_at(module, type->target);
    }
    type_name(module, type->target, buf, cap, depth + 1);
    len = strlen(buf);
    for (dimension = 0; dimension < dimensions && len < cap; dimension++)
        len += (size_t)snprintf(buf + len, cap - len, "[%u]", counts[dimension]);
}

static void type_name(IN const sym_module *module, IN uint32_t index, OUT char *buf, IN size_t cap,
                      IN int depth)
{
    const sym_type *type;
    char            inner[TYPE_TEXT];

    type = type_at(module, index);
    if (type->name && *type->name) {
        snprintf(buf, cap, "%s%s", type->flags & SYM_TYPE_CONST ? "const " : "", type->name);
        return;
    }
    if (depth > MAX_TYPE_DEPTH) {
        snprintf(buf, cap, "...");
        return;
    }
    switch (type->kind) {
        case SYM_TYPE_POINTER:
            type_name(module, type->target, inner, sizeof inner, depth + 1);
            snprintf(buf, cap, "%s *", inner);
            return;
        case SYM_TYPE_ARRAY:
            array_name(module, type, buf, cap, depth);
            return;
        case SYM_TYPE_STRUCT:
            snprintf(buf, cap, "struct <anonymous>");
            return;
        case SYM_TYPE_UNION:
            snprintf(buf, cap, "union <anonymous>");
            return;
        case SYM_TYPE_ENUM:
            snprintf(buf, cap, "enum <anonymous>");
            return;
        case SYM_TYPE_FUNCTION:
            snprintf(buf, cap, "function");
            return;
        case SYM_TYPE_VOID:
            snprintf(buf, cap, "void");
            return;
        case SYM_TYPE_BOOL:
            snprintf(buf, cap, "bool");
            return;
        case SYM_TYPE_INT:
            snprintf(buf, cap, "int%u_t", type->size * 8);
            return;
        case SYM_TYPE_UINT:
            snprintf(buf, cap, "uint%u_t", type->size * 8);
            return;
        case SYM_TYPE_FLOAT:
            snprintf(buf, cap, type->size == 4 ? "float" : "double");
            return;
        default:
            snprintf(buf, cap, index ? "?" : "uint64_t");
            return;
    }
}

static void type_by_value(IN const value *val, OUT char *buf, IN size_t cap)
{
    char inner[TYPE_TEXT];

    if (!val->address_of) {
        type_name(val->module, val->type, buf, cap, 0);
        return;
    }
    type_name(val->module, val->type, inner, sizeof inner, 0);
    snprintf(buf, cap, "%s *", inner);
}

static dbg_status read_virtual(IN OUT dbg_ctx *dbg, IN uint64_t addr, OUT void *buf,
                               IN uint32_t len)
{
    uint32_t   done;
    dbg_status status;

    done = 0;
    status = dbg_read_mem(dbg, EM_SPACE_VIRT, addr, buf, len, &done);
    if (done == len)
        return DBG_OK;
    return status == DBG_OK ? DBG_E_FAULT : status;
}

static dbg_status value_load(IN OUT dbg_ctx *dbg, IN const value *val, OUT uint64_t *loaded)
{
    uint8_t    bytes[8];
    uint64_t   size;
    uint64_t   raw;
    uint32_t   index;
    dbg_status status;

    raw = 0;
    if (val->kind == VALUE_IMMEDIATE) {
        *loaded = val->bits;
        return DBG_OK;
    }
    size = value_size(val);
    if (size == 0 || size > 8)
        return DBG_E_BADARG;
    status = read_virtual(dbg, val->addr, bytes, (uint32_t)size);
    if (status != DBG_OK)
        return status;
    for (index = 0; index < size; index++)
        raw |= (uint64_t)bytes[index] << (index * 8);
    if (val->bit_size && val->bit_size < 64)
        raw = (raw >> val->bit_offset) & ((1ull << val->bit_size) - 1);
    *loaded = raw;
    return DBG_OK;
}

static int64_t sign_extend(IN uint64_t raw, IN uint32_t bits)
{
    if (bits == 0 || bits >= 64)
        return (int64_t)raw;
    if (raw & (1ull << (bits - 1)))
        return (int64_t)(raw | ~((1ull << bits) - 1));
    return (int64_t)raw;
}

static bool char_like(IN const sym_module *module, IN uint32_t index)
{
    const sym_type *type;

    type = real_type(module, index);
    return (type->flags & SYM_TYPE_CHAR) && (type->size == 1 || type->size == 2);
}

static void append_string(IN OUT dbg_ctx *dbg, IN const sym_module *module, IN uint32_t char_type,
                          IN uint64_t addr, IN uint32_t limit, IN OUT char *buf, IN size_t cap)
{
    uint8_t  bytes[MAX_STRING_PREVIEW * 2];
    char     text[MAX_STRING_PREVIEW + 1];
    uint32_t width;
    uint32_t count;
    uint32_t index;
    uint32_t ch;
    size_t   len;

    width = real_type(module, char_type)->size;
    count = limit < MAX_STRING_PREVIEW ? limit : MAX_STRING_PREVIEW;
    if (!addr || !count || read_virtual(dbg, addr, bytes, count * width) != DBG_OK)
        return;
    for (index = 0; index < count; index++) {
        ch = width == 2 ? (uint32_t)(bytes[index * 2] | bytes[index * 2 + 1] << 8) : bytes[index];
        if (!ch)
            break;
        text[index] = ch < 0x80 && isprint((int)ch) ? (char)ch : '.';
    }
    text[index] = '\0';
    len = strlen(buf);
    snprintf(buf + len, cap - len, " \"%s%s\"", width == 2 ? "L" : "", text);
}

static void format_number(IN const sym_type *type, IN uint64_t raw, IN uint32_t bits, OUT char *buf,
                          IN size_t cap)
{
    int64_t signed_value;

    if (type->kind == SYM_TYPE_INT) {
        signed_value = sign_extend(raw, bits);
        if (signed_value >= 0 && signed_value < 10)
            snprintf(buf, cap, "%" PRId64, signed_value);
        else
            snprintf(buf, cap, "%" PRId64 " (0x%" PRIx64 ")", signed_value, raw);
    } else if (raw < 10) {
        snprintf(buf, cap, "%" PRIu64, raw);
    } else {
        snprintf(buf, cap, "%" PRIu64 " (0x%" PRIx64 ")", raw, raw);
    }
}

static void format_enum(IN const sym_module *module, IN const sym_type *type, IN uint64_t raw,
                        OUT char *buf, IN size_t cap)
{
    const sym_enumerator *enumerator;
    int64_t               number;
    uint32_t              index;

    number = sign_extend(raw, type->size * 8);
    for (index = 0; index < type->member_count; index++) {
        enumerator = &module->enumerators[type->first_member + index];
        if (enumerator->value == number) {
            snprintf(buf, cap, "%s (%" PRId64 ")", enumerator->name, number);
            return;
        }
    }
    snprintf(buf, cap, "%" PRId64, number);
}

static void format_pointer(IN OUT dbg_ctx *dbg, IN const sym_module *module, IN uint32_t target,
                           IN uint64_t pointer, OUT char *buf, IN size_t cap)
{
    char   symbol[160];
    size_t len;

    snprintf(buf, cap, "0x%016" PRIx64, pointer);
    if (dbg_sym_format(dbg, pointer, symbol, sizeof symbol)) {
        len = strlen(buf);
        snprintf(buf + len, cap - len, " %s", symbol);
    }
    if (char_like(module, target))
        append_string(dbg, module, target, pointer, MAX_STRING_PREVIEW, buf, cap);
}

static void format_by_type(IN OUT dbg_ctx *dbg, IN const value *val, OUT char *buf, IN size_t cap)
{
    const sym_type *type;
    uint64_t        raw;
    float           single;
    double          wide;
    uint32_t        bits;

    if (val->address_of) {
        format_pointer(dbg, val->module, val->type, val->bits, buf, cap);
        return;
    }
    type = real_type(val->module, val->type);
    if (type->kind == SYM_TYPE_STRUCT || type->kind == SYM_TYPE_UNION) {
        snprintf(buf, cap, "{...}");
        return;
    }
    if (type->kind == SYM_TYPE_ARRAY) {
        snprintf(buf, cap, "[%u]", type->count);
        if (val->kind == VALUE_MEMORY && char_like(val->module, type->target))
            append_string(dbg, val->module, type->target, val->addr, type->count, buf, cap);
        return;
    }
    if (type->kind == SYM_TYPE_FUNCTION || type->kind == SYM_TYPE_VOID) {
        snprintf(buf, cap, val->kind == VALUE_MEMORY ? "at 0x%016" PRIx64 : "-", val->addr);
        return;
    }
    if (value_load(dbg, val, &raw) != DBG_OK) {
        if (val->kind == VALUE_MEMORY)
            snprintf(buf, cap, "<memory not accessible at 0x%016" PRIx64 ">", val->addr);
        else
            snprintf(buf, cap, "<unavailable>");
        return;
    }
    bits = val->bit_size ? val->bit_size : (uint32_t)value_size(val) * 8;
    switch (type->kind) {
        case SYM_TYPE_BOOL:
            snprintf(buf, cap, raw ? "true" : "false");
            return;
        case SYM_TYPE_FLOAT:
            if (type->size == 4) {
                memcpy(&single, &raw, sizeof single);
                snprintf(buf, cap, "%g", (double)single);
            } else {
                memcpy(&wide, &raw, sizeof wide);
                snprintf(buf, cap, "%g", wide);
            }
            return;
        case SYM_TYPE_ENUM:
            format_enum(val->module, type, raw, buf, cap);
            return;
        case SYM_TYPE_POINTER:
            format_pointer(dbg, val->module, type->target, raw, buf, cap);
            return;
        case SYM_TYPE_INT:
        case SYM_TYPE_UINT:
            format_number(type, raw, bits, buf, cap);
            if ((type->flags & SYM_TYPE_CHAR) && raw >= 0x20 && raw < 0x7f) {
                bits = (uint32_t)strlen(buf);
                snprintf(buf + bits, cap - bits, " '%c'", (char)raw);
            }
            return;
        default:
            snprintf(buf, cap, "0x%016" PRIx64, raw);
            return;
    }
}

static bool frame_gpr(IN const frame *frame_info, IN uint8_t index, OUT uint64_t *reg_value)
{
    if (index >= UNWIND_GPRS || !(frame_info->known & (1u << index)))
        return false;
    *reg_value = frame_info->regs[index];
    return true;
}

static bool frame_reg(IN dbg_ctx *dbg, IN const frame *frame_info, IN const reg_def *reg,
                      OUT uint64_t *reg_value)
{
    uint8_t shift;
    uint8_t size;
    int     index;

    index = unwind_gpr(reg->name, &shift, &size);
    if (index < 0) {
        if (!frame_info->exact)
            return false;
        *reg_value = reg_get(&dbg->regs, reg);
        return true;
    }
    if (!frame_gpr(frame_info, (uint8_t)index, reg_value))
        return false;
    *reg_value >>= shift;
    if (size < 8)
        *reg_value &= (1ull << (size * 8)) - 1;
    return true;
}

EM_STATIC_ASSERT(offsetof(em_x86_core, rsp) == UNWIND_GPR_SP * 8 &&
                 offsetof(em_x86_core, r15) == (UNWIND_GPRS - 1) * 8,
                 "em_x86_core starts with the GPRs in unwind order");

static void target_get_gprs(IN const dbg_ctx *dbg, OUT uint64_t *regs, OUT uint16_t *known)
{
    memcpy(regs, &dbg->regs.core, UNWIND_GPRS * sizeof *regs);
    regs[UNWIND_GPR_SP] = dbg_stack_pointer(dbg);
    *known = 0xffff;
    if (dbg->space == DBG_SPACE_GUEST && !dbg->guest.gprs_valid)
        *known = 1u << UNWIND_GPR_SP;
}

static const sym_caller_sp *frame_find_caller_sp(IN const frame *frame_info)
{
    const sym_caller_sp *entry;
    const sym_caller_sp *best;
    uint32_t             index;

    best = NULL;
    if (!frame_info->func)
        return NULL;
    for (index = 0; index < frame_info->func->caller_sp_count; index++) {
        entry = &frame_info->module->caller_sps[frame_info->func->first_caller_sp + index];
        if (entry->start > frame_info->rva || !entry->reg)
            continue;
        if (!best || entry->start >= best->start)
            best = entry;
    }
    return best;
}

/* sets up the frame_info and finds caller_sp  either by calling 
* frame_find_caller_sp(reaching out in our module->caller_sps records)
* or by calling frame_unwind(4 section/symbol based lookup methods).
*/
static void frame_setup(IN OUT dbg_ctx *dbg, OUT frame *frame_info, IN uint64_t pc,
                        IN const uint64_t *regs, IN uint16_t known, IN bool caller)
{
    const sym_caller_sp *entry;
    unwind_result        result;
    uint64_t             base;
    bool                 unwound;

    memset(frame_info, 0, sizeof *frame_info);
    frame_info->stopped = true;
    frame_info->exact = !caller;
    frame_info->pc = pc;
    frame_info->lookup = caller ? pc - 1 : pc;
    memcpy(frame_info->regs, regs, sizeof frame_info->regs);
    frame_info->known = known;
    frame_info->sp = regs[UNWIND_GPR_SP];
    frame_info->module = sym_module_at(dbg, frame_info->lookup);
    if (frame_info->module) {
        frame_info->rva = frame_info->lookup - frame_info->module->bias;
        frame_info->func = sym_func_in(frame_info->module, frame_info->lookup);
    }
    unwound = frame_unwind(dbg, frame_info->pc, frame_info->lookup, &result);
    if (unwound) {
        frame_info->save_count = result.save_count;
        memcpy(frame_info->saves, result.saves, sizeof frame_info->saves);
    }
    entry = frame_find_caller_sp(frame_info);
    if (entry && frame_reg(dbg, frame_info, entry->reg, &base)) {
        frame_info->caller_sp = base + (uint64_t)entry->offset;
        frame_info->have_caller_sp = true;
        return;
    }
    if (!unwound || !frame_gpr(frame_info, result.base, &base))
        return;
    frame_info->caller_sp = base + (uint64_t)result.offset;
    frame_info->have_caller_sp = true;
}

static void frame_top(IN OUT dbg_ctx *dbg, OUT frame *frame_info)
{
    uint64_t regs[UNWIND_GPRS];
    uint16_t known;

    target_get_gprs(dbg, regs, &known);
    frame_setup(dbg, frame_info, dbg_pc(dbg), regs, known, false);
    if (frame_info->module)
        frame_info->owner = SYM_VAR_OWNER(sym_inline_level(frame_info->module, frame_info->lookup,
                                                           step_inline_skip(dbg)));
}

typedef struct unwinder {
    uint64_t  pc;
    uint64_t  regs[UNWIND_GPRS];
    uint16_t  known;
    uint32_t  number;
    uint32_t  physical;
    uint32_t  pointer_size;
    bool      done;
    bool      have_physical;
    uint32_t  inline_depth;
    uint32_t  inline_level;
    frame     physical_frame;
    dbg_frame physical_stack_frame;
} unwinder;

static void unwind_start(IN dbg_ctx *dbg, IN OUT unwinder *walk)
{
    walk->pc = dbg_pc(dbg);
    target_get_gprs(dbg, walk->regs, &walk->known);
    walk->number = 0;
    walk->physical = 0;
    walk->pointer_size = dbg->mode == DBG_MODE_LONG64 ? 8u : 4u;
    walk->done = false;
    walk->have_physical = false;
    walk->inline_depth = 0;
    walk->inline_level = 0;
}

static void caller_registers(IN OUT dbg_ctx *dbg, IN const frame *callee, IN OUT unwinder *walk)
{
    const unwind_save *save;
    uint64_t           base;
    uint64_t           value;
    uint32_t           index;
    uint16_t           nonvolatile;

    memcpy(walk->regs, callee->regs, sizeof walk->regs);
    nonvolatile = callee->module && callee->module->sysv_abi ? SYSV_NONVOLATILE : NONVOLATILE_GPRS;
    walk->known = callee->known & nonvolatile;
    walk->regs[UNWIND_GPR_SP] = callee->caller_sp;
    walk->known |= 1u << UNWIND_GPR_SP;
    for (index = 0; index < callee->save_count; index++) {
        save = &callee->saves[index];
        if (save->reg == UNWIND_GPR_SP || save->reg >= UNWIND_GPRS)
            continue;
        value = 0;
        if (frame_gpr(callee, save->base, &base) &&
            read_virtual(dbg, base + (uint64_t)save->offset, &value, walk->pointer_size) ==
                DBG_OK) {
            walk->regs[save->reg] = value;
            walk->known |= 1u << save->reg;
        } else {
            walk->known &= ~(1u << save->reg);
        }
    }
}

static bool physical_step(IN OUT dbg_ctx *dbg, IN OUT unwinder *walk, OUT frame *frame_info,
                          OUT dbg_frame *stack_frame)
{
    uint64_t return_addr;

    if (walk->done)
        return false;
    frame_setup(dbg, frame_info, walk->pc, walk->regs, walk->known, walk->physical > 0);
    memset(stack_frame, 0, sizeof *stack_frame);
    stack_frame->is_caller = walk->physical > 0;
    stack_frame->pc = walk->pc;
    stack_frame->sp = frame_info->sp;
    stack_frame->caller_sp = frame_info->caller_sp;
    stack_frame->have_caller_sp = frame_info->have_caller_sp;
    return_addr = 0;
    if (frame_info->have_caller_sp &&
        read_virtual(dbg, frame_info->caller_sp - walk->pointer_size, &return_addr,
                     walk->pointer_size) == DBG_OK && return_addr) {
        stack_frame->return_addr = return_addr;
        stack_frame->have_return = true;
    }
    if (!stack_frame->have_return || frame_info->caller_sp <= frame_info->sp) {
        walk->done = true;
    } else {
        caller_registers(dbg, frame_info, walk);
        walk->pc = return_addr;
    }
    walk->physical++;
    return true;
}

static bool unwind_step(IN OUT dbg_ctx *dbg, IN OUT unwinder *walk, OUT frame *frame_info,
                        OUT dbg_frame *stack_frame)
{
    if (!walk->have_physical || walk->inline_level > walk->inline_depth) {
        if (!physical_step(dbg, walk, &walk->physical_frame, &walk->physical_stack_frame))
            return false;
        walk->have_physical = true;
        walk->inline_depth = walk->physical_frame.module
                                 ? sym_inline_depth(walk->physical_frame.module,
                                                    walk->physical_frame.lookup)
                                 : 0;
        walk->inline_level = walk->physical == 1 ? step_inline_skip(dbg) : 0;
        if (walk->inline_level > walk->inline_depth)
            walk->inline_level = walk->inline_depth;
    }
    *frame_info = walk->physical_frame;
    *stack_frame = walk->physical_stack_frame;
    frame_info->is_inline = walk->inline_level < walk->inline_depth;
    if (frame_info->module)
        frame_info->owner = SYM_VAR_OWNER(sym_inline_level(frame_info->module, frame_info->lookup,
                                                           walk->inline_level));
    stack_frame->is_inline = frame_info->is_inline;
    stack_frame->inline_level = walk->inline_level;
    stack_frame->number = walk->number;
    walk->inline_level++;
    walk->number++;
    return true;
}

static bool frame_number(IN OUT dbg_ctx *dbg, IN uint32_t number, OUT frame *frame_info,
                         OPT_OUT dbg_frame *stack_frame)
{
    unwinder  walk;
    dbg_frame scratch;

    if (!stack_frame)
        stack_frame = &scratch;
    unwind_start(dbg, &walk);
    while (unwind_step(dbg, &walk, frame_info, stack_frame))
        if (stack_frame->number == number)
            return true;
    return false;
}

static void selected_frame(IN OUT dbg_ctx *dbg, OUT frame *frame_info)
{
    memset(frame_info, 0, sizeof *frame_info);
    if (!dbg_cpu_stopped(dbg, dbg->cpu) || !dbg_regs(dbg))
        return;
    if (dbg->frame_index && frame_number(dbg, dbg->frame_index, frame_info, NULL))
        return;
    dbg->frame_index = 0;
    frame_top(dbg, frame_info);
}

bool sym_frame_caller_sp(IN OUT dbg_ctx *dbg, OUT uint64_t *caller_sp)
{
    frame frame_info;

    if (!dbg_cpu_stopped(dbg, dbg->cpu) || !dbg_regs(dbg))
        return false;
    frame_top(dbg, &frame_info);
    if (!frame_info.have_caller_sp)
        return false;
    *caller_sp = frame_info.caller_sp;
    return true;
}

dbg_status dbg_set_frame(IN OUT dbg_ctx *dbg, IN uint32_t number)
{
    frame frame_info;

    if (!dbg_cpu_stopped(dbg, dbg->cpu) || !dbg_regs(dbg))
        return DBG_E_RUNNING;
    if (!frame_number(dbg, number, &frame_info, NULL))
        return DBG_E_BADARG;
    dbg->frame_index = number;
    return DBG_OK;
}

uint32_t dbg_get_frame(IN const dbg_ctx *dbg)
{
    return dbg->frame_index;
}

dbg_status dbg_frame_info(IN OUT dbg_ctx *dbg, OUT dbg_frame *stack_frame)
{
    frame frame_info;

    if (!dbg_cpu_stopped(dbg, dbg->cpu) || !dbg_regs(dbg))
        return DBG_E_RUNNING;
    if (frame_number(dbg, dbg->frame_index, &frame_info, stack_frame))
        return DBG_OK;
    dbg->frame_index = 0;
    return frame_number(dbg, 0, &frame_info, stack_frame) ? DBG_OK : DBG_E_BADARG;
}

static const sym_location *location_at(IN const sym_module *module, IN const sym_var *var,
                                       IN uint64_t rva)
{
    const sym_location *location;
    const sym_location *fallback;
    uint32_t            index;

    fallback = NULL;
    for (index = 0; index < var->loc_count; index++) {
        location = &module->locations[var->first_loc + index];
        if (!location->start && !location->end) {
            if (!fallback)
                fallback = location;
        } else if (rva >= location->start && rva < location->end) {
            return location;
        }
    }
    return fallback;
}

static bool in_scope(IN const sym_var *var, IN uint64_t rva)
{
    return (!var->scope_start && !var->scope_end) ||
           (rva >= var->scope_start && rva < var->scope_end);
}

typedef struct expr_frame {
    dbg_ctx     *dbg;
    const frame *frame_info;
} expr_frame;

static bool expr_reg(IN void *user, IN const reg_def *reg, OUT uint64_t *reg_value)
{
    expr_frame *context;

    context = user;
    return frame_reg(context->dbg, context->frame_info, reg, reg_value);
}

static bool expr_caller_sp(IN void *user, OUT uint64_t *caller_sp)
{
    expr_frame *context;

    context = user;
    if (!context->frame_info->have_caller_sp)
        return false;
    *caller_sp = context->frame_info->caller_sp;
    return true;
}

static bool expr_read(IN void *user, IN uint64_t addr, OUT void *buf, IN uint32_t len)
{
    expr_frame *context;

    context = user;
    return read_virtual(context->dbg, addr, buf, len) == DBG_OK;
}

static const char *expr_value(IN dbg_ctx *dbg, IN const frame *frame_info,
                              IN const sym_module *module, IN const sym_location *location,
                              OUT value *result)
{
    expr_frame      context;
    sym_expr_env    env;
    sym_expr_result evaluated;
    const char     *problem;
    uint64_t        size;

    if (!frame_info->stopped)
        return "registers are not available while the target runs";
    if (location->offset < 0 || (uint64_t)location->offset >= module->expr_count)
        return "not available at this address";
    context.dbg = dbg;
    context.frame_info = frame_info;
    env.user = &context;
    env.reg = expr_reg;
    env.caller_sp = expr_caller_sp;
    env.read = expr_read;
    env.bias = module->bias;
    problem = sym_expr_eval(module, &module->exprs[location->offset], &env, &evaluated);
    if (problem)
        return problem;
    if (evaluated.kind == SYM_EXPR_MEMORY) {
        result->kind = VALUE_MEMORY;
        result->addr = evaluated.addr;
        return NULL;
    }
    result->kind = VALUE_IMMEDIATE;
    result->bits = evaluated.bits;
    size = value_size(result);
    if (size && size < 8)
        result->bits &= (1ull << (size * 8)) - 1;
    return NULL;
}

static const char *var_value(IN dbg_ctx *dbg, IN const frame *frame_info,
                             IN const sym_module *module, IN const sym_var *var, OUT value *result)
{
    const sym_location *location;
    uint64_t            size;

    memset(result, 0, sizeof *result);
    result->module = module;
    result->type = var->type;
    location = location_at(module, var, frame_info->rva);
    if (!location || location->kind == SYM_LOC_NONE)
        return "not available at this address";
    switch (location->kind) {
        case SYM_LOC_ABSOLUTE:
            result->kind = VALUE_MEMORY;
            result->addr = module->bias + (uint64_t)location->offset;
            return NULL;
        case SYM_LOC_CALLER_SP:
            if (!frame_info->have_caller_sp)
                return "the frame of this function is unknown";
            result->kind = VALUE_MEMORY;
            result->addr = frame_info->caller_sp + (uint64_t)location->offset;
            return NULL;
        case SYM_LOC_REG_RELATIVE:
            if (!frame_info->stopped)
                return "registers are not available while the target runs";
            if (!frame_reg(dbg, frame_info, location->reg, &result->addr))
                return "its register is unknown in a caller frame";
            result->kind = VALUE_MEMORY;
            result->addr += (uint64_t)location->offset;
            return NULL;
        case SYM_LOC_REGISTER:
            if (!frame_info->stopped)
                return "registers are not available while the target runs";
            if (!frame_reg(dbg, frame_info, location->reg, &result->bits))
                return "in a register, unknown in a caller frame";
            result->kind = VALUE_IMMEDIATE;
            size = value_size(result);
            if (size && size < 8)
                result->bits &= (1ull << (size * 8)) - 1;
            return NULL;
        case SYM_LOC_VALUE:
            result->kind = VALUE_IMMEDIATE;
            result->bits = (uint64_t)location->offset;
            return NULL;
        case SYM_LOC_EXPR:
            return expr_value(dbg, frame_info, module, location, result);
    }
    return "not available at this address";
}

static bool name_matches(IN const char *name, IN const char *text, IN size_t len)
{
    return strlen(name) == len && !memcmp(name, text, len);
}

static const sym_var *find_global(IN const sym_module *module, IN const char *name, IN size_t len)
{
    const sym_var *var;
    uint32_t       low;
    uint32_t       high;
    uint32_t       middle;
    int            order;

    low = 0;
    high = module->globals_by_name ? module->pub.global_count : 0;
    while (low < high) {
        middle = low + (high - low) / 2;
        var = module->globals_by_name[middle];
        order = strncmp(var->name, name, len);
        if (!order)
            order = var->name[len] ? 1 : 0;
        if (!order)
            return var;
        if (order < 0)
            low = middle + 1;
        else
            high = middle;
    }
    return NULL;
}

static bool module_matches(IN const sym_module *module, IN const char *name, IN size_t len)
{
    size_t index;

    if (strlen(module->name) != len)
        return false;
    for (index = 0; index < len; index++)
        if (tolower((unsigned char)module->name[index]) != tolower((unsigned char)name[index]))
            return false;
    return true;
}

static dbg_status lookup(IN OUT dx_parser *parser, IN const char *name, IN size_t len,
                         OUT value *result)
{
    const sym_module *module;
    const sym_var    *var;
    const reg_def    *reg;
    const char       *bang;
    const char       *problem;
    uint32_t          index;
    int               module_index;

    var = NULL;
    module = NULL;
    bang = memchr(name, '!', len);
    if (!bang && parser->frame->func) {
        for (index = 0; index < parser->frame->func->var_count && !var; index++) {
            var = &parser->frame->module->vars[parser->frame->func->first_var + index];
            if (var->owner != parser->frame->owner || !in_scope(var, parser->frame->rva) ||
                !name_matches(var->name, name, len))
                var = NULL;
        }
        module = parser->frame->module;
    }
    if (!var && !bang && parser->frame->module) {
        module = parser->frame->module;
        var = find_global(module, name, len);
    }
    for (module_index = 0; !var && module_index < parser->dbg->module_count; module_index++) {
        module = &parser->dbg->modules[module_index];
        if (bang && !module_matches(module, name, (size_t)(bang - name)))
            continue;
        var = bang ? find_global(module, bang + 1, (size_t)(name + len - bang - 1))
                   : find_global(module, name, len);
    }
    if (var) {
        problem = var_value(parser->dbg, parser->frame, module, var, result);
        if (problem)
            return cmd_fail(parser->args, name, "'%.*s': %s", (int)len, name, problem);
        return DBG_OK;
    }
    reg = bang ? NULL : reg_find(name, len);
    if (reg && parser->frame->stopped) {
        memset(result, 0, sizeof *result);
        result->kind = VALUE_IMMEDIATE;
        if (!frame_reg(parser->dbg, parser->frame, reg, &result->bits))
            return cmd_fail(parser->args, name, "'%.*s' is not known in this frame", (int)len,
                            name);
        return DBG_OK;
    }
    return cmd_fail(parser->args, name, "unknown variable '%.*s'", (int)len, name);
}

static bool is_ident_start(IN char ch)
{
    return isalpha((unsigned char)ch) || ch == '_';
}

static bool is_ident_char(IN char ch)
{
    return isalnum((unsigned char)ch) || ch == '_';
}

static dbg_status parse_index(IN OUT dx_parser *parser, OUT uint64_t *element_index)
{
    const char *start;
    char       *end;

    cmd_skip_ws(parser->args);
    start = parser->args->cursor;
    if (!isdigit((unsigned char)*start))
        return cmd_fail(parser->args, NULL, "expected an index");
    *element_index = strtoull(start, &end,
                              start[0] == '0' && (start[1] == 'x' || start[1] == 'X') ? 16 : 10);
    parser->args->cursor = end;
    cmd_skip_ws(parser->args);
    if (*parser->args->cursor != ']')
        return cmd_fail(parser->args, NULL, "expected ']'");
    parser->args->cursor++;
    return DBG_OK;
}

static dbg_status deref(IN OUT dx_parser *parser, IN const char *at, IN const value *val,
                        OUT value *pointed)
{
    const sym_type *type;
    uint64_t        pointer;

    memset(pointed, 0, sizeof *pointed);
    pointed->module = val->module;
    pointed->kind = VALUE_MEMORY;
    if (val->address_of) {
        pointed->type = val->type;
        pointed->addr = val->bits;
        return DBG_OK;
    }
    type = real_type(val->module, val->type);
    if (type->kind != SYM_TYPE_POINTER)
        return cmd_fail(parser->args, at, "not a pointer");
    if (value_load(parser->dbg, val, &pointer) != DBG_OK)
        return cmd_fail(parser->args, at, "cannot read the pointer");
    if (!pointer)
        return cmd_fail(parser->args, at, "NULL pointer");
    pointed->type = type->target;
    pointed->addr = pointer;
    return DBG_OK;
}

static dbg_status member(IN OUT dx_parser *parser, IN const char *at, IN const value *val,
                         IN const char *name, IN size_t len, OUT value *field_value)
{
    const sym_type   *type;
    const sym_member *field;
    uint32_t          index;

    type = real_type(val->module, val->type);
    if (val->address_of || type->kind == SYM_TYPE_POINTER)
        return cmd_fail(parser->args, at, "this is a pointer; use ->");
    if (type->kind != SYM_TYPE_STRUCT && type->kind != SYM_TYPE_UNION)
        return cmd_fail(parser->args, at, "not a struct or union");
    if (type->flags & SYM_TYPE_FORWARD)
        return cmd_fail(parser->args, at, "incomplete type (only declared)");
    if (val->kind != VALUE_MEMORY)
        return cmd_fail(parser->args, at, "the value is in a register; its members are not");
    for (index = 0; index < type->member_count; index++) {
        field = &val->module->members[type->first_member + index];
        if (!name_matches(field->name, name, len))
            continue;
        memset(field_value, 0, sizeof *field_value);
        field_value->module = val->module;
        field_value->kind = VALUE_MEMORY;
        field_value->type = field->type;
        field_value->addr = val->addr + field->offset;
        field_value->bit_offset = field->bit_offset;
        field_value->bit_size = field->bit_size;
        return DBG_OK;
    }
    return cmd_fail(parser->args, name, "no member '%.*s'", (int)len, name);
}

static dbg_status element(IN OUT dx_parser *parser, IN const char *at, IN const value *val,
                          IN uint64_t index, OUT value *item)
{
    const sym_type *type;
    uint64_t        base;
    uint64_t        size;
    uint32_t        target;

    type = real_type(val->module, val->type);
    if (val->address_of) {
        target = val->type;
        base = val->bits;
    } else if (type->kind == SYM_TYPE_ARRAY && val->kind == VALUE_MEMORY) {
        target = type->target;
        base = val->addr;
    } else if (type->kind == SYM_TYPE_POINTER) {
        target = type->target;
        if (value_load(parser->dbg, val, &base) != DBG_OK)
            return cmd_fail(parser->args, at, "cannot read the pointer");
    } else {
        return cmd_fail(parser->args, at, "not an array or pointer");
    }
    size = type_size(val->module, target, 0);
    if (!size)
        return cmd_fail(parser->args, at, "the element size is unknown");
    memset(item, 0, sizeof *item);
    item->module = val->module;
    item->kind = VALUE_MEMORY;
    item->type = target;
    item->addr = base + index * size;
    return DBG_OK;
}

static dbg_status parse_unary(IN OUT dx_parser *parser, OUT value *result);

static dbg_status parse_primary(IN OUT dx_parser *parser, OUT value *result)
{
    const char *start;
    const char *next;
    dbg_status  status;

    cmd_skip_ws(parser->args);
    start = parser->args->cursor;
    if (*start == '(') {
        parser->args->cursor++;
        status = parse_unary(parser, result);
        if (status != DBG_OK)
            return status;
        cmd_skip_ws(parser->args);
        if (*parser->args->cursor != ')')
            return cmd_fail(parser->args, NULL, "expected ')'");
        parser->args->cursor++;
        return DBG_OK;
    }
    if (!is_ident_start(*start))
        return cmd_fail(parser->args, NULL, "expected a variable name");
    next = start;
    while (is_ident_char(*next) || (*next == '-' && next[1] != '>') || *next == '.')
        next++;
    if (*next == '!' && is_ident_start(next[1])) {
        parser->args->cursor = next + 1;
        while (is_ident_char(*parser->args->cursor))
            parser->args->cursor++;
    } else {
        while (is_ident_char(*parser->args->cursor))
            parser->args->cursor++;
    }
    return lookup(parser, start, (size_t)(parser->args->cursor - start), result);
}

static dbg_status parse_postfix(IN OUT dx_parser *parser, OUT value *result)
{
    value       inner;
    const char *at;
    const char *name;
    uint64_t    index;
    bool        arrow;
    dbg_status  status;

    status = parse_primary(parser, result);
    while (status == DBG_OK) {
        cmd_skip_ws(parser->args);
        at = parser->args->cursor;
        arrow = at[0] == '-' && at[1] == '>';
        if (*at == '[') {
            parser->args->cursor++;
            status = parse_index(parser, &index);
            if (status == DBG_OK)
                status = element(parser, at, result, index, &inner);
        } else if (*at == '.' || arrow) {
            parser->args->cursor += arrow ? 2 : 1;
            cmd_skip_ws(parser->args);
            name = parser->args->cursor;
            while (is_ident_char(*parser->args->cursor))
                parser->args->cursor++;
            if (parser->args->cursor == name)
                return cmd_fail(parser->args, NULL, "expected a member name");
            status = arrow ? deref(parser, at, result, &inner) : DBG_OK;
            if (status == DBG_OK && arrow)
                *result = inner;
            if (status == DBG_OK)
                status = member(parser, at, result, name, (size_t)(parser->args->cursor - name),
                                &inner);
        } else {
            break;
        }
        if (status == DBG_OK)
            *result = inner;
    }
    return status;
}

static dbg_status parse_unary(IN OUT dx_parser *parser, OUT value *result)
{
    value       inner;
    const char *at;
    dbg_status  status;

    cmd_skip_ws(parser->args);
    at = parser->args->cursor;
    if (*at != '*' && *at != '&')
        return parse_postfix(parser, result);
    parser->args->cursor++;
    status = parse_unary(parser, &inner);
    if (status != DBG_OK)
        return status;
    if (*at == '*')
        return deref(parser, at, &inner, result);
    if (inner.kind != VALUE_MEMORY || inner.bit_size || inner.address_of)
        return cmd_fail(parser->args, at, "has no address");
    memset(result, 0, sizeof *result);
    result->module = inner.module;
    result->type = inner.type;
    result->kind = VALUE_IMMEDIATE;
    result->address_of = true;
    result->bits = inner.addr;
    return DBG_OK;
}

static dbg_status evaluate_expression(IN OUT dbg_ctx *dbg, IN const frame *context,
                                      IN OUT cmd_args *args, OUT value *result)
{
    dx_parser  parser;
    dbg_status status;

    parser.dbg = dbg;
    parser.args = args;
    parser.frame = context;
    status = parse_unary(&parser, result);
    if (status == DBG_OK && !cmd_at_end(args))
        status = cmd_fail(args, NULL, "unexpected '%s'", args->cursor);
    return status;
}

static void member_value(IN const value *val, IN const sym_member *field, OUT value *field_value)
{
    memset(field_value, 0, sizeof *field_value);
    field_value->module = val->module;
    field_value->kind = VALUE_MEMORY;
    field_value->type = field->type;
    field_value->addr = val->addr + field->offset;
    field_value->bit_offset = field->bit_offset;
    field_value->bit_size = field->bit_size;
}

static void element_value(IN const value *val, IN uint32_t target, IN uint64_t size,
                          IN uint32_t index, OUT value *item)
{
    memset(item, 0, sizeof *item);
    item->module = val->module;
    item->kind = VALUE_MEMORY;
    item->type = target;
    item->addr = val->addr + index * size;
}

static dbg_status pointee(IN OUT dbg_ctx *dbg, IN const value *val, OUT value *pointed)
{
    const sym_type *type;
    uint64_t        pointer;

    memset(pointed, 0, sizeof *pointed);
    pointed->module = val->module;
    pointed->kind = VALUE_MEMORY;
    if (val->address_of) {
        pointed->type = val->type;
        pointed->addr = val->bits;
        return DBG_OK;
    }
    type = real_type(val->module, val->type);
    if (type->kind != SYM_TYPE_POINTER)
        return DBG_E_BADARG;
    if (value_load(dbg, val, &pointer) != DBG_OK)
        return DBG_E_FAULT;
    if (!pointer)
        return DBG_E_FAULT;
    pointed->type = type->target;
    pointed->addr = pointer;
    return DBG_OK;
}

static bool value_expandable(IN const value *val)
{
    const sym_type *type;
    const sym_type *target;

    type = real_type(val->module, val->type);
    if (val->address_of)
        return type->kind != SYM_TYPE_VOID && type->kind != SYM_TYPE_FUNCTION;
    switch (type->kind) {
        case SYM_TYPE_STRUCT:
        case SYM_TYPE_UNION:
            return val->kind == VALUE_MEMORY && !(type->flags & SYM_TYPE_FORWARD) &&
                   type->member_count;
        case SYM_TYPE_ARRAY:
            return val->kind == VALUE_MEMORY && type->count;
        case SYM_TYPE_POINTER:
            target = real_type(val->module, type->target);
            return target->kind != SYM_TYPE_VOID && target->kind != SYM_TYPE_FUNCTION &&
                   target->kind != SYM_TYPE_NONE;
        default:
            return false;
    }
}

static void print_members(IN OUT dbg_ctx *dbg, IN const value *val, IN const sym_type *type)
{
    const sym_member *field;
    value             child;
    char              text[VALUE_TEXT];
    char              type_text[TYPE_TEXT];
    uint32_t          index;

    for (index = 0; index < type->member_count; index++) {
        field = &val->module->members[type->first_member + index];
        member_value(val, field, &child);
        format_by_type(dbg, &child, text, sizeof text);
        type_name(val->module, field->type, type_text, sizeof type_text, 0);
        dbg_out(dbg, DBG_OUT_NORMAL, "    %-24s : %-28s %s\n", field->name, text, type_text);
    }
}

static void print_elements(IN OUT dbg_ctx *dbg, IN const value *val, IN const sym_type *type)
{
    value    child;
    char     text[VALUE_TEXT];
    uint64_t size;
    uint32_t index;

    size = type_size(val->module, type->target, 0);
    for (index = 0; index < type->count && index < MAX_ELEMENTS_SHOWN && size; index++) {
        element_value(val, type->target, size, index, &child);
        format_by_type(dbg, &child, text, sizeof text);
        dbg_out(dbg, DBG_OUT_NORMAL, "    [%u] : %s\n", index, text);
    }
    if (type->count > MAX_ELEMENTS_SHOWN)
        dbg_out(dbg, DBG_OUT_NORMAL, "    ... %u more\n", type->count - MAX_ELEMENTS_SHOWN);
}

static void print_children(IN OUT dbg_ctx *dbg, IN const value *val)
{
    const sym_type *type;
    value           target;

    type = real_type(val->module, val->type);
    if (val->address_of || type->kind == SYM_TYPE_POINTER) {
        if (pointee(dbg, val, &target) != DBG_OK)
            return;
        type = real_type(target.module, target.type);
        if (type->kind == SYM_TYPE_STRUCT || type->kind == SYM_TYPE_UNION)
            print_members(dbg, &target, type);
        return;
    }
    if ((type->kind == SYM_TYPE_STRUCT || type->kind == SYM_TYPE_UNION) &&
        val->kind == VALUE_MEMORY)
        print_members(dbg, val, type);
    else if (type->kind == SYM_TYPE_ARRAY && val->kind == VALUE_MEMORY)
        print_elements(dbg, val, type);
}



dbg_status value_dx(IN OUT dbg_ctx *dbg, IN OUT cmd_args *args)
{
    frame      frame_info;
    value      val;
    char       text[VALUE_TEXT];
    char       type_text[TYPE_TEXT];
    dbg_status status;

    if (cmd_at_end(args))
        return cmd_fail(args, NULL, "expected an expression, like ctx->Field");
    selected_frame(dbg, &frame_info);
    status = evaluate_expression(dbg, &frame_info, args, &val);
    if (status != DBG_OK)
        return status;
    type_by_value(&val, type_text, sizeof type_text);
    format_by_type(dbg, &val, text, sizeof text);
    if (val.kind == VALUE_MEMORY)
        dbg_out(dbg, DBG_OUT_NORMAL, "(%s) %s  @ 0x%016" PRIx64 "\n", type_text, text, val.addr);
    else
        dbg_out(dbg, DBG_OUT_NORMAL, "(%s) %s\n", type_text, text);
    print_children(dbg, &val);
    return DBG_OK;
}

static bool find_type(IN const sym_module *module, IN const char *name, IN size_t len,
                      OUT uint32_t *found, OUT bool *complete)
{
    const sym_type *type;
    uint32_t        index;
    bool            have;

    have = false;
    *complete = false;
    for (index = 0; module->types && index < module->pub.type_count; index++) {
        type = &module->types[index];
        if (!type->name || !name_matches(type->name, name, len))
            continue;
        if (!(real_type(module, index)->flags & SYM_TYPE_FORWARD)) {
            *found = index;
            *complete = true;
            return true;
        }
        if (!have)
            *found = index;
        have = true;
    }
    return have;
}

static bool lookup_type(IN dbg_ctx *dbg, IN const frame *frame_info, IN const char *name,
                        IN size_t len, OUT const sym_module **module, OUT uint32_t *index)
{
    const sym_module *candidate;
    const char       *bang;
    const char       *type_text;
    size_t            type_len;
    uint32_t          found;
    int               module_index;
    bool              complete;
    bool              have;

    have = false;
    bang = memchr(name, '!', len);
    type_text = bang ? bang + 1 : name;
    type_len = bang ? (size_t)(name + len - bang - 1) : len;
    if (!bang && frame_info->module &&
        find_type(frame_info->module, type_text, type_len, &found, &complete)) {
        *module = frame_info->module;
        *index = found;
        have = true;
        if (complete)
            return true;
    }
    for (module_index = 0; module_index < dbg->module_count; module_index++) {
        candidate = &dbg->modules[module_index];
        if (bang && !module_matches(candidate, name, (size_t)(bang - name)))
            continue;
        if (!find_type(candidate, type_text, type_len, &found, &complete))
            continue;
        if (complete || !have) {
            *module = candidate;
            *index = found;
        }
        have = true;
        if (complete)
            return true;
    }
    return have;
}

static void print_dt_members(IN OUT dbg_ctx *dbg, IN const sym_module *module,
                             IN const sym_type *type, OPT_IN const value *val, IN int depth,
                             IN int max_depth)
{
    const sym_member *field;
    const sym_type   *field_type;
    value             child;
    char              text[VALUE_TEXT];
    char              type_text[TYPE_TEXT];
    char              bits_text[32];
    uint32_t          index;

    for (index = 0; index < type->member_count; index++) {
        field = &module->members[type->first_member + index];
        type_name(module, field->type, type_text, sizeof type_text, 0);
        bits_text[0] = '\0';
        if (field->bit_size)
            snprintf(bits_text, sizeof bits_text, " Pos %u, %u Bit%s", field->bit_offset,
                     field->bit_size, field->bit_size == 1 ? "" : "s");
        if (val) {
            member_value(val, field, &child);
            format_by_type(dbg, &child, text, sizeof text);
            dbg_out(dbg, DBG_OUT_NORMAL, "%*s+0x%03" PRIx64 " %-24s : %-28s %s%s\n",
                    depth * 3 + 3, "", field->offset, field->name ? field->name : "", text,
                    type_text, bits_text);
        } else {
            dbg_out(dbg, DBG_OUT_NORMAL, "%*s+0x%03" PRIx64 " %-24s : %s%s\n", depth * 3 + 3, "",
                    field->offset, field->name ? field->name : "", type_text, bits_text);
        }
        field_type = real_type(module, field->type);
        if (depth + 1 < max_depth &&
            (field_type->kind == SYM_TYPE_STRUCT || field_type->kind == SYM_TYPE_UNION) &&
            !(field_type->flags & SYM_TYPE_FORWARD))
            print_dt_members(dbg, module, field_type, val ? &child : NULL, depth + 1, max_depth);
    }
}

static bool skip_keyword(IN OUT cmd_args *args, IN const char *keyword)
{
    size_t len;

    len = strlen(keyword);
    if (strncmp(args->cursor, keyword, len) ||
        (args->cursor[len] != ' ' && args->cursor[len] != '\t'))
        return false;
    args->cursor += len;
    cmd_skip_ws(args);
    return true;
}

dbg_status value_dt(IN OUT dbg_ctx *dbg, IN OUT cmd_args *args)
{
    const sym_module *module;
    const sym_type   *type;
    frame             frame_info;
    value             val;
    const char       *name;
    char             *number_end;
    char              text[VALUE_TEXT];
    char              type_text[TYPE_TEXT];
    char              real_text[TYPE_TEXT];
    size_t            len;
    uint64_t          addr;
    uint32_t          index;
    int               max_depth;
    bool              have_addr;
    dbg_status        status;

    module = NULL;
    index = 0;
    addr = 0;
    max_depth = 1;
    have_addr = false;
    cmd_skip_ws(args);
    if (args->cursor[0] == '-' && (args->cursor[1] == 'r' || args->cursor[1] == 'R')) {
        args->cursor += 2;
        max_depth = MAX_DT_DEPTH;
        if (isdigit((unsigned char)*args->cursor)) {
            max_depth = (int)strtoul(args->cursor, &number_end, 10) + 1;
            args->cursor = number_end;
            if (max_depth > MAX_DT_DEPTH)
                max_depth = MAX_DT_DEPTH;
        }
        cmd_skip_ws(args);
    }
    if (!skip_keyword(args, "struct") && !skip_keyword(args, "union"))
        skip_keyword(args, "enum");
    name = args->cursor;
    while (*args->cursor && *args->cursor != ' ' && *args->cursor != '\t')
        args->cursor++;
    len = (size_t)(args->cursor - name);
    if (!len)
        return cmd_fail(args, NULL, "expected a type name, like _EFI_LOCK");
    if (!cmd_at_end(args)) {
        status = expr_eval(dbg, args, &addr);
        if (status != DBG_OK)
            return status;
        if (!cmd_at_end(args))
            return cmd_fail(args, NULL, "unexpected '%s'", args->cursor);
        have_addr = true;
    }
    if (have_addr && dbg_get_state(dbg) == DBG_STATE_DISCONNECTED)
        return cmd_fail(args, NULL, "not connected");

    selected_frame(dbg, &frame_info);
    if (!lookup_type(dbg, &frame_info, name, len, &module, &index))
        return cmd_fail(args, name, "unknown type '%.*s'", (int)len, name);
    type = real_type(module, index);
    if (type->flags & SYM_TYPE_FORWARD)
        return cmd_fail(args, name, "'%.*s' is only declared in %s, not defined", (int)len, name,
                        module->name);

    if (!have_addr) {
        type_name(module, index, type_text, sizeof type_text, 0);
        type_name(module, strip_typedefs(module, index), real_text, sizeof real_text, 0);
        if (strcmp(type_text, real_text))
            dbg_out(dbg, DBG_OUT_NORMAL, "%s!%s (%s), size 0x%" PRIx64 "\n", module->name,
                    type_text, real_text, type_size(module, index, 0));
        else
            dbg_out(dbg, DBG_OUT_NORMAL, "%s!%s, size 0x%" PRIx64 "\n", module->name, type_text,
                    type_size(module, index, 0));
        if (type->kind == SYM_TYPE_STRUCT || type->kind == SYM_TYPE_UNION)
            print_dt_members(dbg, module, type, NULL, 0, max_depth);
        return DBG_OK;
    }

    memset(&val, 0, sizeof val);
    val.module = module;
    val.type = index;
    val.kind = VALUE_MEMORY;
    val.addr = addr;
    type_by_value(&val, type_text, sizeof type_text);
    format_by_type(dbg, &val, text, sizeof text);
    dbg_out(dbg, DBG_OUT_NORMAL, "(%s) %s  @ 0x%016" PRIx64 "\n", type_text, text, addr);
    if (type->kind == SYM_TYPE_STRUCT || type->kind == SYM_TYPE_UNION)
        print_dt_members(dbg, module, type, &val, 0, max_depth);
    else if (type->kind == SYM_TYPE_ARRAY)
        print_elements(dbg, &val, type);
    return DBG_OK;
}

static dbg_status frame_vars(IN OUT dbg_ctx *dbg, IN const frame *frame_info, IN bool params_only,
                             IN dbg_local_fn fn, IN void *user)
{
    const sym_var *var;
    value          val;
    dbg_local      local;
    const char    *problem;
    char           text[VALUE_TEXT];
    char           type_text[TYPE_TEXT];
    uint32_t       index;

    if (!frame_info->func)
        return DBG_E_BADARG;
    for (index = 0; index < frame_info->func->var_count; index++) {
        var = &frame_info->module->vars[frame_info->func->first_var + index];
        if (var->owner != frame_info->owner || !in_scope(var, frame_info->rva))
            continue;
        if (params_only && !(var->flags & SYM_VAR_PARAM))
            continue;
        problem = var_value(dbg, frame_info, frame_info->module, var, &val);
        if (problem)
            snprintf(text, sizeof text, "<%s>", problem);
        else
            format_by_type(dbg, &val, text, sizeof text);
        type_name(frame_info->module, var->type, type_text, sizeof type_text, 0);
        local.expandable = !problem && value_expandable(&val);
        local.is_param = (var->flags & SYM_VAR_PARAM) != 0;
        local.name = var->name;
        local.type = type_text;
        local.value = text;
        fn(user, &local);
    }
    return DBG_OK;
}

dbg_status dbg_locals(IN OUT dbg_ctx *dbg, IN dbg_local_fn fn, IN void *user)
{
    frame frame_info;

    selected_frame(dbg, &frame_info);
    if (!frame_info.stopped)
        return DBG_E_RUNNING;
    return frame_vars(dbg, &frame_info, false, fn, user);
}

dbg_status dbg_frame_params(IN OUT dbg_ctx *dbg, IN const dbg_frame *stack_frame,
                            IN dbg_local_fn fn, IN void *user)
{
    frame frame_info;

    if (!dbg_cpu_stopped(dbg, dbg->cpu) || !dbg_regs(dbg))
        return DBG_E_RUNNING;
    if (!frame_number(dbg, stack_frame->number, &frame_info, NULL))
        return DBG_E_BADARG;
    return frame_vars(dbg, &frame_info, true, fn, user);
}

static void frame_home_args(IN OUT dbg_ctx *dbg, IN const frame *frame_info,
                            IN OUT dbg_frame_regs *frame_regs)
{
    static const uint8_t home_gprs[DISASM_HOME_SLOTS] = { 1, 2, 8, 9 };
    dbg_frame_reg       *reg;
    uint8_t              code[HOME_SPILL_READ];
    uint64_t             start;
    uint64_t             slot_value;
    uint32_t             done;
    uint32_t             index;
    uint8_t              spilled;

    if (dbg->mode != DBG_MODE_LONG64 || !frame_info->have_caller_sp ||
        (frame_info->module && frame_info->module->sysv_abi))
        return;
    if (!unwind_function_start(dbg, frame_info->lookup, &start)) {
        if (!frame_info->func)
            return;
        start = frame_info->func->start;
    }
    if (frame_info->lookup < start)
        return;
    done = 0;
    dbg_read_mem(dbg, EM_SPACE_VIRT, start, code, sizeof code, &done);
    spilled = disasm_home_spills(code, done, (uint32_t)(frame_info->pc - start));
    for (index = 0; index < DISASM_HOME_SLOTS && frame_regs->count < DBG_FRAME_REGS_MAX; index++) {
        if (!(spilled & (1u << index)) ||
            read_virtual(dbg, frame_info->caller_sp + index * 8, &slot_value, 8) != DBG_OK)
            continue;
        reg = &frame_regs->regs[frame_regs->count++];
        reg->name = unwind_gpr_name(home_gprs[index]);
        reg->value = slot_value;
        reg->at_entry = true;
    }
}

dbg_status dbg_get_frame_regs(IN OUT dbg_ctx *dbg, OUT dbg_frame_regs *frame_regs)
{
    static const uint8_t order[UNWIND_GPRS] = { 4, 5, 3, 6, 7, 12, 13, 14, 15, 0, 1, 2, 8, 9, 10, 11 };
    frame                frame_info;
    dbg_frame_reg       *reg;
    uint32_t             index;

    memset(frame_regs, 0, sizeof *frame_regs);
    selected_frame(dbg, &frame_info);
    if (!frame_info.stopped)
        return DBG_E_RUNNING;
    frame_regs->number = dbg->frame_index;
    frame_regs->pc = frame_info.pc;
    for (index = 0; index < UNWIND_GPRS; index++) {
        if (!(frame_info.known & (1u << order[index])))
            continue;
        reg = &frame_regs->regs[frame_regs->count++];
        reg->name = unwind_gpr_name(order[index]);
        reg->value = frame_info.regs[order[index]];
    }
    frame_home_args(dbg, &frame_info, frame_regs);
    return DBG_OK;
}

dbg_status dbg_stack_walk(IN OUT dbg_ctx *dbg, IN uint32_t max_frames, IN dbg_frame_fn fn,
                          IN void *user)
{
    unwinder  walk;
    frame     frame_info;
    dbg_frame stack_frame;

    if (!dbg_cpu_stopped(dbg, dbg->cpu) || !dbg_regs(dbg))
        return DBG_E_RUNNING;
    unwind_start(dbg, &walk);
    while (walk.number < max_frames && unwind_step(dbg, &walk, &frame_info, &stack_frame))
        if (!fn(user, &stack_frame))
            break;
    return DBG_OK;
}

static void print_local(IN void *user, IN const dbg_local *local)
{
    dbg_out((dbg_ctx *)user, DBG_OUT_NORMAL, "  %-5s %-24s %-20s = %s\n",
            local->is_param ? "param" : "local", local->type, local->name, local->value);
}

dbg_status value_dv(IN OUT dbg_ctx *dbg)
{
    char       name[NAME_TEXT];
    dbg_status status;

    status = dbg_locals(dbg, print_local, dbg);
    if (status == DBG_E_BADARG) {
        if (!dbg_sym_format(dbg, dbg_pc(dbg), name, sizeof name))
            snprintf(name, sizeof name, "%016" PRIx64, dbg_pc(dbg));
        dbg_out(dbg, DBG_OUT_NORMAL, "no function symbols at %s\n", name);
        return DBG_OK;
    }
    return status;
}

static dbg_status evaluate_text(IN OUT dbg_ctx *dbg, IN const char *expr, OUT value *val,
                                OUT char *error, IN size_t error_cap)
{
    frame      frame_info;
    cmd_args   args;
    dbg_status status;

    args.line = expr;
    args.cursor = expr;
    args.err_at = NULL;
    args.err[0] = '\0';
    args.cpus = NULL;
    args.reported = false;
    selected_frame(dbg, &frame_info);
    status = evaluate_expression(dbg, &frame_info, &args, val);
    if (status != DBG_OK)
        snprintf(error, error_cap, "%s", args.err[0] ? args.err : dbg_status_str(status));
    return status;
}

dbg_status dbg_eval(IN OUT dbg_ctx *dbg, IN const char *expr, OUT dbg_eval_result *result)
{
    value      val;
    dbg_status status;

    memset(result, 0, sizeof *result);
    status = evaluate_text(dbg, expr, &val, result->value, sizeof result->value);
    if (status != DBG_OK)
        return status;
    type_by_value(&val, result->type, sizeof result->type);
    format_by_type(dbg, &val, result->value, sizeof result->value);
    result->expandable = value_expandable(&val);
    return DBG_OK;
}

static void emit_child(IN OUT dbg_ctx *dbg, IN const value *child, IN const char *name,
                       IN const char *expr, IN dbg_eval_child_fn fn, IN void *user)
{
    dbg_eval_child  entry;
    dbg_eval_result result;

    type_by_value(child, result.type, sizeof result.type);
    format_by_type(dbg, child, result.value, sizeof result.value);
    result.expandable = value_expandable(child);
    entry.name = name;
    entry.expr = expr;
    entry.result = &result;
    fn(user, &entry);
}

static void emit_members(IN OUT dbg_ctx *dbg, IN const value *val, IN const char *base,
                         IN const char *access, IN dbg_eval_child_fn fn, IN void *user)
{
    const sym_type   *type;
    const sym_member *field;
    value             child;
    char              expr[EXPR_TEXT];
    uint32_t          index;

    type = real_type(val->module, val->type);
    for (index = 0; index < type->member_count; index++) {
        field = &val->module->members[type->first_member + index];
        member_value(val, field, &child);
        snprintf(expr, sizeof expr, "%s%s%s", base, access, field->name);
        emit_child(dbg, &child, field->name, expr, fn, user);
    }
}

static void emit_elements(IN OUT dbg_ctx *dbg, IN const value *val, IN const char *base,
                          IN dbg_eval_child_fn fn, IN void *user)
{
    const sym_type *type;
    value           child;
    char            name[NAME_TEXT];
    char            expr[EXPR_TEXT];
    uint64_t        size;
    uint32_t        index;

    type = real_type(val->module, val->type);
    size = type_size(val->module, type->target, 0);
    for (index = 0; index < type->count && index < MAX_CHILD_ELEMENTS && size; index++) {
        element_value(val, type->target, size, index, &child);
        snprintf(name, sizeof name, "[%u]", index);
        snprintf(expr, sizeof expr, "%s[%u]", base, index);
        emit_child(dbg, &child, name, expr, fn, user);
    }
}

dbg_status dbg_eval_children(IN OUT dbg_ctx *dbg, IN const char *expr, IN dbg_eval_child_fn fn,
                             IN void *user)
{
    const sym_type *type;
    value           val;
    value           target;
    char            base[EXPR_TEXT];
    char            child_expr[EXPR_TEXT];
    char            error[VALUE_TEXT];
    dbg_status      status;

    status = evaluate_text(dbg, expr, &val, error, sizeof error);
    if (status != DBG_OK)
        return status;
    if (expr[0] == '*' || expr[0] == '&')
        snprintf(base, sizeof base, "(%s)", expr);
    else
        snprintf(base, sizeof base, "%s", expr);
    type = real_type(val.module, val.type);
    if (val.address_of || type->kind == SYM_TYPE_POINTER) {
        status = pointee(dbg, &val, &target);
        if (status != DBG_OK)
            return status;
        type = real_type(target.module, target.type);
        if (type->kind == SYM_TYPE_STRUCT || type->kind == SYM_TYPE_UNION) {
            emit_members(dbg, &target, base, "->", fn, user);
        } else {
            snprintf(child_expr, sizeof child_expr, "*%s", base);
            emit_child(dbg, &target, "*", child_expr, fn, user);
        }
        return DBG_OK;
    }
    if ((type->kind == SYM_TYPE_STRUCT || type->kind == SYM_TYPE_UNION) &&
        val.kind == VALUE_MEMORY)
        emit_members(dbg, &val, base, ".", fn, user);
    else if (type->kind == SYM_TYPE_ARRAY && val.kind == VALUE_MEMORY)
        emit_elements(dbg, &val, base, fn, user);
    return DBG_OK;
}
