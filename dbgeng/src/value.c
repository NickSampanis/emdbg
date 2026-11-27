#include "cmd.h"
#include "disasm.h"

#include <ctype.h>
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define VALUE_TEXT          DBG_VALUE_TEXT
#define TYPE_TEXT           128
#define NAME_TEXT           128
#define MAX_TYPE_DEPTH      16
#define MAX_ARRAY_DIMENSIONS 8
#define MAX_ELEMENTS_SHOWN  16
#define MAX_STRING_PREVIEW  256
#define PREVIEW_PAGE        0x1000u
#define GLOB_TEXT_MAX       1024u
#define MAX_CHILD_ELEMENTS  64
#define EXPR_TEXT           256
#define MAX_DT_DEPTH        8
#define NONVOLATILE_GPRS    0xf0e8u
#define SYSV_NONVOLATILE    0xf028u
#define HOME_SPILL_READ     24u
#define MAX_ARG_INDEX       32u
#define MAX_PARSE_DEPTH     64u
#define MAX_LITERAL         256u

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
    uint32_t     depth;
} dx_parser;

static const sym_type no_type;

enum {
    BUILTIN_NONE,
    BUILTIN_BOOL,
    BUILTIN_INT64,
    BUILTIN_UINT64,
};

#define BUILTIN_TYPE(type_kind, type_flags, type_size, type_name) \
    { .kind = type_kind, .flags = type_flags, .size = type_size, .name = type_name }

static sym_type builtin_types[] = {
    BUILTIN_TYPE(SYM_TYPE_NONE, 0, 0, ""),
    BUILTIN_TYPE(SYM_TYPE_BOOL, 0, 1, "bool"),
    BUILTIN_TYPE(SYM_TYPE_INT, 0, 8, "int64_t"),
    BUILTIN_TYPE(SYM_TYPE_UINT, 0, 8, "uint64_t"),
    BUILTIN_TYPE(SYM_TYPE_INT, 0, 4, "int32_t"),
    BUILTIN_TYPE(SYM_TYPE_UINT, 0, 4, "uint32_t"),
    BUILTIN_TYPE(SYM_TYPE_INT, 0, 2, "int16_t"),
    BUILTIN_TYPE(SYM_TYPE_UINT, 0, 2, "uint16_t"),
    BUILTIN_TYPE(SYM_TYPE_INT, 0, 1, "int8_t"),
    BUILTIN_TYPE(SYM_TYPE_UINT, 0, 1, "uint8_t"),
    BUILTIN_TYPE(SYM_TYPE_INT, SYM_TYPE_CHAR, 1, "char"),
    BUILTIN_TYPE(SYM_TYPE_INT, SYM_TYPE_CHAR, 1, "signed char"),
    BUILTIN_TYPE(SYM_TYPE_UINT, SYM_TYPE_CHAR, 1, "unsigned char"),
    BUILTIN_TYPE(SYM_TYPE_UINT, SYM_TYPE_CHAR, 2, "wchar_t"),
    BUILTIN_TYPE(SYM_TYPE_UINT, SYM_TYPE_CHAR, 2, "char16_t"),
    BUILTIN_TYPE(SYM_TYPE_INT, 0, 2, "short"),
    BUILTIN_TYPE(SYM_TYPE_UINT, 0, 2, "unsigned short"),
    BUILTIN_TYPE(SYM_TYPE_INT, 0, 4, "int"),
    BUILTIN_TYPE(SYM_TYPE_UINT, 0, 4, "unsigned int"),
    BUILTIN_TYPE(SYM_TYPE_UINT, 0, 4, "unsigned"),
    BUILTIN_TYPE(SYM_TYPE_INT, 0, 8, "long long"),
    BUILTIN_TYPE(SYM_TYPE_UINT, 0, 8, "unsigned long long"),
    BUILTIN_TYPE(SYM_TYPE_VOID, 0, 0, "void"),
};

static sym_module builtin_module = {
    .pub   = { .name = "builtin",
               .type_count = (uint32_t)(sizeof builtin_types / sizeof builtin_types[0]) },
    .types = builtin_types,
};

static bool builtin_type_find(IN const char *name, IN size_t len, OUT uint32_t *index)
{
    uint32_t candidate;

    for (candidate = 1; candidate < builtin_module.pub.type_count; candidate++) {
        if (strlen(builtin_types[candidate].name) == len &&
            !memcmp(builtin_types[candidate].name, name, len)) {
            *index = candidate;
            return true;
        }
    }
    return false;
}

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
    uint32_t wanted;
    uint32_t got;
    uint32_t chunk;
    uint32_t available;
    uint32_t index;
    uint32_t ch;
    size_t   len;
    bool     terminated;

    width = real_type(module, char_type)->size;
    count = limit < MAX_STRING_PREVIEW ? limit : MAX_STRING_PREVIEW;
    if (!addr || !count)
        return;
    wanted = count * width;
    got = 0;
    while (got < wanted) {
        chunk = PREVIEW_PAGE - (uint32_t)((addr + got) & (PREVIEW_PAGE - 1));
        if (chunk > wanted - got)
            chunk = wanted - got;
        if (read_virtual(dbg, addr + got, bytes + got, chunk) != DBG_OK)
            break;
        got += chunk;
    }
    available = got / width;
    if (!available)
        return;
    terminated = false;
    for (index = 0; index < available; index++) {
        ch = width == 2 ? (uint32_t)(bytes[index * 2] | bytes[index * 2 + 1] << 8) : bytes[index];
        if (!ch) {
            terminated = true;
            break;
        }
        text[index] = ch < 0x80 && isprint((int)ch) ? (char)ch : '.';
    }
    text[index] = '\0';
    len = strlen(buf);
    snprintf(buf + len, cap - len, " \"%s%s\"%s", width == 2 ? "L" : "", text,
             !terminated && index < limit ? "..." : "");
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
        append_string(dbg, module, target, pointer, UINT32_MAX, buf, cap);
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

typedef struct call_conv_def {
    uint8_t     conv;
    const char *name;
    uint8_t     slot_size;
    uint8_t     reg_count;
    uint8_t     shadow_slots;
    const char *regs[6];
} call_conv_def;

static const call_conv_def call_convs[] = {
    { SYM_CC_CDECL,    "cdecl",    4, 0, 0, { NULL } },
    { SYM_CC_STDCALL,  "stdcall",  4, 0, 0, { NULL } },
    { SYM_CC_FASTCALL, "fastcall", 4, 2, 0, { "ecx", "edx" } },
    { SYM_CC_THISCALL, "thiscall", 4, 1, 0, { "ecx" } },
    { SYM_CC_REGPARM3, "regparm3", 4, 3, 0, { "eax", "edx", "ecx" } },
    { SYM_CC_MS_X64,   "ms",       8, 4, 4, { "rcx", "rdx", "r8", "r9" } },
    { SYM_CC_SYSV_X64, "sysv",     8, 6, 0, { "rdi", "rsi", "rdx", "rcx", "r8", "r9" } },
};

static const call_conv_def *call_conv_get(IN uint8_t conv, IN uint32_t slot_size)
{
    size_t index;

    for (index = 0; index < sizeof call_convs / sizeof call_convs[0]; index++)
        if (call_convs[index].conv == conv && call_convs[index].slot_size == slot_size)
            return &call_convs[index];
    return NULL;
}

const char *value_call_conv_name(IN uint8_t conv)
{
    size_t index;

    for (index = 0; index < sizeof call_convs / sizeof call_convs[0]; index++)
        if (call_convs[index].conv == conv)
            return call_convs[index].name;
    return conv == SYM_CC_CUSTOM ? "custom" : "auto";
}

bool value_call_conv_find(IN const char *name, IN size_t len, OUT uint8_t *conv)
{
    size_t index;

    if (name_matches("auto", name, len)) {
        *conv = SYM_CC_UNKNOWN;
        return true;
    }
    for (index = 0; index < sizeof call_convs / sizeof call_convs[0]; index++) {
        if (name_matches(call_convs[index].name, name, len)) {
            *conv = call_convs[index].conv;
            return true;
        }
    }
    return false;
}

static const sym_type *frame_function_type(IN const frame *frame_info)
{
    const sym_type *type;

    if (!frame_info->func || !frame_info->func->type)
        return NULL;
    type = &frame_info->module->types[frame_info->func->type];
    return type->kind == SYM_TYPE_FUNCTION ? type : NULL;
}

static const call_conv_def *arg_call_conv(IN const dbg_ctx *dbg, OPT_IN const sym_module *module,
                                          OPT_IN const sym_type *type, IN uint32_t slot_size)
{
    const call_conv_def *conv;

    conv = NULL;
    if (type && type->call_conv == SYM_CC_CUSTOM)
        return NULL;
    if (type)
        conv = call_conv_get(type->call_conv, slot_size);
    if (!conv && module)
        conv = call_conv_get(module->call_conv_override, slot_size);
    if (!conv)
        conv = call_conv_get(dbg->call_conv_default, slot_size);
    if (!conv && slot_size == 8)
        conv = call_conv_get(module && module->sysv_abi ? SYM_CC_SYSV_X64 : SYM_CC_MS_X64, 8);
    if (!conv)
        conv = call_conv_get(SYM_CC_CDECL, 4);
    return conv;
}

static const char *arg_in_register(IN dbg_ctx *dbg, IN const frame *frame_info,
                                   IN const reg_def *reg, IN bool registers_known,
                                   IN uint32_t slot_size, IN OUT value *result)
{
    uint64_t size;

    if (!reg)
        return "its register is not one the debugger reads";
    if (!registers_known)
        return "passed in a register, known only on the function's first instruction "
               "(use the parameter's name)";
    if (!frame_reg(dbg, frame_info, reg, &result->bits))
        return "its register is not available";
    result->kind = VALUE_IMMEDIATE;
    size = result->type ? value_size(result) : slot_size;
    if (size && size < 8)
        result->bits &= (1ull << (size * 8)) - 1;
    return NULL;
}

static const char *arg_on_stack(IN dbg_ctx *dbg, IN bool have_cfa, IN uint64_t cfa,
                                IN int64_t offset, IN uint32_t slot_size, IN OUT value *result)
{
    uint64_t slot;

    if (!have_cfa)
        return "the frame of this function is unknown";
    if (result->type) {
        result->kind = VALUE_MEMORY;
        result->addr = cfa + (uint64_t)offset;
        return NULL;
    }
    slot = 0;
    if (read_virtual(dbg, cfa + (uint64_t)offset, &slot, slot_size) != DBG_OK)
        return "cannot read its stack slot";
    result->kind = VALUE_IMMEDIATE;
    result->bits = slot;
    return NULL;
}

static const char *arg_value(IN dbg_ctx *dbg, IN const frame *frame_info, IN uint32_t index,
                             OUT value *result)
{
    const sym_module    *module;
    const sym_type      *type;
    const sym_member    *param;
    const sym_location  *location;
    const call_conv_def *conv;
    uint64_t             start;
    uint64_t             cfa;
    uint32_t             slot_size;
    uint32_t             stack_slot;
    bool                 entry_known;
    bool                 at_entry;
    bool                 registers_known;
    bool                 have_cfa;

    memset(result, 0, sizeof *result);
    if (!frame_info->stopped)
        return "registers are not available while the target runs";
    if (frame_info->is_inline)
        return "the selected frame is inlined and has no arguments of its own";
    module = frame_info->module;
    slot_size = dbg->mode == DBG_MODE_LONG64 ? 8u : 4u;

    entry_known = false;
    at_entry = false;
    start = 0;
    if (frame_info->func) {
        entry_known = true;
        start = frame_info->func->start;
    } else {
        entry_known = unwind_function_start(dbg, frame_info->lookup, &start);
    }
    if (entry_known)
        at_entry = frame_info->exact && frame_info->pc == start;
    registers_known = frame_info->exact && (at_entry || !entry_known);
    have_cfa = true;
    if (at_entry || (frame_info->exact && !entry_known && !frame_info->have_caller_sp))
        cfa = frame_info->sp + slot_size;
    else if (frame_info->have_caller_sp)
        cfa = frame_info->caller_sp;
    else
        have_cfa = false;

    type = frame_function_type(frame_info);
    param = NULL;
    if (type && index <= type->member_count)
        param = &module->members[type->first_member + index - 1];
    if (param && param->type) {
        result->module = module;
        result->type = param->type;
    }
    if (param && param->has_entry_loc) {
        location = &module->locations[param->entry_loc];
        if (location->kind == SYM_LOC_REGISTER)
            return arg_in_register(dbg, frame_info, location->reg, registers_known, slot_size,
                                   result);
        if (location->kind == SYM_LOC_CALLER_SP)
            return arg_on_stack(dbg, have_cfa, cfa, location->offset, slot_size, result);
    }

    conv = arg_call_conv(dbg, module, type, slot_size);
    if (!conv)
        return "the function's calling convention is custom and this argument's location is "
               "unknown";
    if (index <= conv->reg_count)
        return arg_in_register(dbg, frame_info,
                               reg_find(conv->regs[index - 1], strlen(conv->regs[index - 1])),
                               registers_known, slot_size, result);
    stack_slot = index - 1 - conv->reg_count + conv->shadow_slots;
    return arg_on_stack(dbg, have_cfa, cfa, (int64_t)stack_slot * slot_size, slot_size, result);
}

static size_t arg_name_len(IN const char *text, OUT uint32_t *index)
{
    size_t len;

    *index = 0;
    if (strncmp(text, "$arg", 4))
        return 0;
    for (len = 4; isdigit((unsigned char)text[len]) && *index <= MAX_ARG_INDEX; len++)
        *index = *index * 10 + (uint32_t)(text[len] - '0');
    if (len == 4 || *index == 0 || *index > MAX_ARG_INDEX || isalnum((unsigned char)text[len]) ||
        text[len] == '_')
        return 0;
    return len;
}

static dbg_status parse_arg(IN OUT cmd_args *args, IN dbg_ctx *dbg, IN const frame *frame_info,
                            OUT value *result)
{
    const char *start;
    const char *problem;
    uint32_t    index;
    size_t      len;

    start = args->cursor;
    len = arg_name_len(start, &index);
    if (!len)
        return cmd_fail(args, start, "expected $arg1 to $arg%u", MAX_ARG_INDEX);
    args->cursor = start + len;
    problem = arg_value(dbg, frame_info, index, result);
    if (problem)
        return cmd_fail(args, start, "'%.*s': %s", (int)len, start, problem);
    return DBG_OK;
}

static bool ret_name(IN const char *text)
{
    return !strncmp(text, "$ret", 4) && !isalnum((unsigned char)text[4]) && text[4] != '_';
}

static uint64_t ret_register(IN const dbg_ctx *dbg)
{
    return dbg->mode == DBG_MODE_LONG64 ? dbg->regs.core.rax : dbg->regs.core.rax & 0xFFFFFFFFull;
}

static void saved_frame(IN OUT dbg_ctx *dbg, IN const bp_ret_frame *saved, OUT frame *frame_info)
{
    frame_setup(dbg, frame_info, saved->pc, saved->regs, saved->known, false);
    if (frame_info->module)
        frame_info->owner = SYM_VAR_OWNER(sym_inline_level(frame_info->module, frame_info->lookup, 0));
}

bool value_return_frame(IN OUT dbg_ctx *dbg, OUT bp_ret_frame *saved, OUT uint64_t *return_addr,
                        OUT char *error, IN size_t error_cap)
{
    frame    frame_info;
    uint64_t start;
    uint64_t caller_sp;
    uint32_t slot_size;
    bool     entry_known;

    memset(saved, 0, sizeof *saved);
    *return_addr = 0;
    if (!dbg_cpu_stopped(dbg, dbg->cpu) || !dbg_regs(dbg)) {
        snprintf(error, error_cap, "registers are not available");
        return false;
    }
    frame_top(dbg, &frame_info);
    slot_size = dbg->mode == DBG_MODE_LONG64 ? 8u : 4u;
    start = 0;
    if (frame_info.func) {
        entry_known = true;
        start = frame_info.func->start;
    } else {
        entry_known = unwind_function_start(dbg, frame_info.lookup, &start);
    }
    if (entry_known && start == frame_info.pc) {
        caller_sp = frame_info.sp + slot_size;
    } else if (frame_info.have_caller_sp) {
        caller_sp = frame_info.caller_sp;
    } else {
        snprintf(error, error_cap, "no frame information at %" PRIx64 " to find the return "
                 "address (break on the function's first instruction, or load its symbols)",
                 frame_info.pc);
        return false;
    }
    if (read_virtual(dbg, caller_sp - slot_size, return_addr, slot_size) != DBG_OK ||
        !*return_addr) {
        snprintf(error, error_cap, "cannot read the return address at %" PRIx64,
                 caller_sp - slot_size);
        return false;
    }
    saved->pc = frame_info.pc;
    saved->caller_sp = caller_sp;
    saved->known = frame_info.known;
    memcpy(saved->regs, frame_info.regs, sizeof saved->regs);
    return true;
}

dbg_status value_arg(IN OUT dbg_ctx *dbg, IN OUT cmd_args *args, OUT uint64_t *number)
{
    frame       frame_info;
    value       result;
    const char *start;
    uint32_t    index;
    dbg_status  status;

    start = args->cursor;
    if (ret_name(start)) {
        if (!dbg_cpu_stopped(dbg, dbg->cpu) || !dbg_regs(dbg))
            return cmd_fail(args, start, "$ret: registers are not available while the target runs");
        args->cursor = start + 4;
        *number = ret_register(dbg);
        return DBG_OK;
    }
    if (!arg_name_len(start, &index))
        return cmd_fail(args, start, "expected $ret, or $arg1 to $arg%u", MAX_ARG_INDEX);
    selected_frame(dbg, &frame_info);
    status = parse_arg(args, dbg, &frame_info, &result);
    if (status != DBG_OK)
        return status;
    status = value_load(dbg, &result, number);
    if (status == DBG_E_BADARG)
        return cmd_fail(args, start, "'%.*s' is not a number (use dx)",
                        (int)(args->cursor - start), start);
    if (status != DBG_OK)
        return cmd_fail(args, start, "'%.*s': cannot read its stack slot at %" PRIx64,
                        (int)(args->cursor - start), start, result.addr);
    return DBG_OK;
}

static bool is_ident_start(IN char ch)
{
    return isalpha((unsigned char)ch) || ch == '_';
}

static bool is_ident_char(IN char ch)
{
    return isalnum((unsigned char)ch) || ch == '_';
}

static void member_value(IN const value *val, IN const sym_member *field, OUT value *field_value);
static dbg_status pointee(IN OUT dbg_ctx *dbg, IN const value *val, OUT value *pointed);
static dbg_status parse_unary(IN OUT dx_parser *parser, OUT value *result);
static dbg_status parse_binary(IN OUT dx_parser *parser, IN uint32_t min_prec, OUT value *result);
static bool lookup_type(IN dbg_ctx *dbg, IN const frame *frame_info, IN const char *name,
                        IN size_t len, OUT const sym_module **module, OUT uint32_t *index);

static void set_number(OUT value *result, IN uint32_t builtin, IN uint64_t bits)
{
    memset(result, 0, sizeof *result);
    result->module = &builtin_module;
    result->type = builtin;
    result->kind = VALUE_IMMEDIATE;
    result->bits = bits;
}

static void set_bool(OUT value *result, IN bool truth)
{
    set_number(result, BUILTIN_BOOL, truth ? 1 : 0);
}

static bool is_pointer(IN const value *val)
{
    return val->address_of || real_type(val->module, val->type)->kind == SYM_TYPE_POINTER;
}

static uint32_t pointer_target(IN const value *val)
{
    return val->address_of ? val->type : real_type(val->module, val->type)->target;
}

static dbg_status value_number(IN OUT dx_parser *parser, IN const char *at, IN const value *val,
                               OUT uint64_t *number, OUT bool *is_signed)
{
    const sym_type *type;
    uint64_t        raw;
    uint32_t        bits;

    *is_signed = false;
    if (val->address_of) {
        *number = val->bits;
        return DBG_OK;
    }
    type = real_type(val->module, val->type);
    switch (type->kind) {
        case SYM_TYPE_STRUCT:
        case SYM_TYPE_UNION:
            return cmd_fail(parser->args, at, "a %s is not a number",
                            type->kind == SYM_TYPE_STRUCT ? "struct" : "union");
        case SYM_TYPE_ARRAY:
        case SYM_TYPE_FUNCTION:
            if (val->kind != VALUE_MEMORY)
                return cmd_fail(parser->args, at, "has no address");
            *number = val->addr;
            return DBG_OK;
        case SYM_TYPE_FLOAT:
            return cmd_fail(parser->args, at, "floating point values are not supported here");
        case SYM_TYPE_VOID:
            return cmd_fail(parser->args, at, "a void value is not a number");
        default:
            break;
    }
    if (value_load(parser->dbg, val, &raw) != DBG_OK) {
        if (val->kind == VALUE_MEMORY)
            return cmd_fail(parser->args, at, "cannot read memory at 0x%" PRIx64, val->addr);
        return cmd_fail(parser->args, at, "the value is unavailable");
    }
    if (type->kind == SYM_TYPE_INT || type->kind == SYM_TYPE_ENUM) {
        bits = val->bit_size ? val->bit_size : (uint32_t)value_size(val) * 8;
        raw = (uint64_t)sign_extend(raw, bits);
        *is_signed = true;
    }
    *number = raw;
    return DBG_OK;
}

static dbg_status value_truth(IN OUT dx_parser *parser, IN const char *at, IN const value *val,
                              OUT bool *truth)
{
    uint64_t   number;
    bool       is_signed;
    dbg_status status;

    status = value_number(parser, at, val, &number, &is_signed);
    *truth = number != 0;
    return status;
}

static dbg_status parse_index(IN OUT dx_parser *parser, OUT uint64_t *element_index)
{
    value       index_value;
    const char *start;
    bool        is_signed;
    dbg_status  status;

    cmd_skip_ws(parser->args);
    start = parser->args->cursor;
    status = parse_binary(parser, 1, &index_value);
    if (status == DBG_OK)
        status = value_number(parser, start, &index_value, element_index, &is_signed);
    if (status != DBG_OK)
        return status;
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

typedef struct dx_literal {
    uint8_t  width;
    uint32_t count;
    uint8_t  bytes[MAX_LITERAL * 2];
    uint8_t  wild[MAX_LITERAL];
    bool     has_wild;
} dx_literal;

static int hex_digit(IN char ch)
{
    if (ch >= '0' && ch <= '9')
        return ch - '0';
    if (ch >= 'a' && ch <= 'f')
        return ch - 'a' + 10;
    if (ch >= 'A' && ch <= 'F')
        return ch - 'A' + 10;
    return -1;
}

static const char *utf8_decode(IN const char *text, OUT uint32_t *code_point)
{
    const uint8_t *bytes;
    uint32_t       extra;
    uint32_t       index;

    bytes = (const uint8_t *)text;
    if (bytes[0] >= 0xF0 && bytes[0] < 0xF8) {
        extra = 3;
        *code_point = bytes[0] & 0x07u;
    } else if (bytes[0] >= 0xE0) {
        extra = 2;
        *code_point = bytes[0] & 0x0Fu;
    } else if (bytes[0] >= 0xC0) {
        extra = 1;
        *code_point = bytes[0] & 0x1Fu;
    } else {
        return NULL;
    }
    for (index = 1; index <= extra; index++) {
        if ((bytes[index] & 0xC0) != 0x80)
            return NULL;
        *code_point = *code_point << 6 | (bytes[index] & 0x3Fu);
    }
    return text + extra + 1;
}

static bool literal_put(IN OUT dx_literal *literal, IN uint32_t unit)
{
    if (literal->count >= MAX_LITERAL)
        return false;
    if (literal->width == 1) {
        literal->bytes[literal->count++] = (uint8_t)unit;
        return true;
    }
    literal->bytes[literal->count * 2] = (uint8_t)unit;
    literal->bytes[literal->count * 2 + 1] = (uint8_t)(unit >> 8);
    literal->count++;
    return true;
}

static dbg_status parse_literal(IN OUT cmd_args *args, OUT dx_literal *literal)
{
    const char *open;
    const char *at;
    const char *next;
    uint32_t    code_point;
    uint32_t    digits;
    int         digit;
    char        quote;
    char        wild;
    bool        stored;

    memset(literal, 0, sizeof *literal);
    cmd_skip_ws(args);
    open = args->cursor;
    at = open;
    literal->width = 1;
    if (at[0] == 'L' && (at[1] == '"' || at[1] == '\'')) {
        literal->width = 2;
        at++;
    }
    if (*at != '"' && *at != '\'')
        return cmd_fail(args, open, "expected a string literal, like \"name\", 'name' or "
                        "L\"name\"");
    quote = *at++;
    while (*at && *at != quote) {
        wild = '\0';
        if (*at == '\\') {
            at++;
            switch (*at) {
                case 'n':  code_point = '\n'; at++; break;
                case 't':  code_point = '\t'; at++; break;
                case 'r':  code_point = '\r'; at++; break;
                case '0':  code_point = 0;    at++; break;
                case '\\':
                case '"':
                case '\'':
                case '*':
                case '?':  code_point = (uint8_t)*at; at++; break;
                case 'x':
                    at++;
                    code_point = 0;
                    for (digits = 0; digits < literal->width * 2u && hex_digit(*at) >= 0; digits++) {
                        digit = hex_digit(*at++);
                        code_point = code_point << 4 | (uint32_t)digit;
                    }
                    if (!digits)
                        return cmd_fail(args, at, "expected hex digits after \\x");
                    break;
                default:
                    return cmd_fail(args, at, "unknown escape '\\%c'", *at ? *at : ' ');
            }
        } else if (literal->width == 2 && (uint8_t)*at >= 0x80) {
            next = utf8_decode(at, &code_point);
            if (!next)
                return cmd_fail(args, at, "the string is not valid UTF-8");
            at = next;
        } else {
            if (*at == '*' || *at == '?')
                wild = *at;
            code_point = (uint8_t)*at++;
        }
        if (literal->width == 2 && code_point > 0xFFFF)
            stored = literal_put(literal, 0xD800 + ((code_point - 0x10000) >> 10)) &&
                     literal_put(literal, 0xDC00 + ((code_point - 0x10000) & 0x3FF));
        else
            stored = literal_put(literal, code_point);
        if (!stored)
            return cmd_fail(args, open, "the string is longer than %u characters", MAX_LITERAL);
        if (wild) {
            literal->wild[literal->count - 1] = (uint8_t)wild;
            literal->has_wild = true;
        }
    }
    if (*at != quote)
        return cmd_fail(args, open, "the string has no closing %c", quote);
    args->cursor = at + 1;
    return DBG_OK;
}

static const sym_member *find_member(IN const sym_module *module, IN const sym_type *type,
                                     IN const char *name)
{
    uint32_t index;

    for (index = 0; index < type->member_count; index++)
        if (!strcmp(module->members[type->first_member + index].name, name))
            return &module->members[type->first_member + index];
    return NULL;
}

static dbg_status check_char_width(IN OUT dx_parser *parser, IN const char *at,
                                   IN const sym_module *module, IN uint32_t char_type,
                                   IN const dx_literal *literal)
{
    uint32_t width;

    if (!char_like(module, char_type))
        return DBG_OK;
    width = real_type(module, char_type)->size;
    if (width == literal->width)
        return DBG_OK;
    if (width == 2)
        return cmd_fail(parser->args, at, "this is a wide string: compare it with L\"...\"");
    return cmd_fail(parser->args, at, "this is a narrow string: compare it without the L");
}

static uint32_t literal_unit(IN const dx_literal *literal, IN uint32_t index)
{
    if (literal->width == 1)
        return literal->bytes[index];
    return (uint32_t)(literal->bytes[index * 2] | literal->bytes[index * 2 + 1] << 8);
}

static uint32_t fold_unit(IN uint32_t unit)
{
    return unit >= 'A' && unit <= 'Z' ? unit + ('a' - 'A') : unit;
}

static bool units_equal(IN uint32_t left, IN uint32_t right)
{
    return fold_unit(left) == fold_unit(right);
}

static bool compare_memory(IN OUT dbg_ctx *dbg, IN uint64_t addr, IN const dx_literal *literal,
                           IN bool terminated)
{
    uint8_t  bytes[(MAX_LITERAL + 1) * 2];
    uint32_t size;
    uint32_t index;
    uint32_t unit;

    if (!addr)
        return false;
    size = (literal->count + (terminated ? 1u : 0u)) * literal->width;
    if (size && read_virtual(dbg, addr, bytes, size) != DBG_OK)
        return false;
    for (index = 0; index * literal->width < size; index++) {
        unit = literal->width == 2 ? (uint32_t)(bytes[index * 2] | bytes[index * 2 + 1] << 8)
                                   : bytes[index];
        if (index == literal->count ? unit != 0 : !units_equal(unit, literal_unit(literal, index)))
            return false;
    }
    return true;
}

static bool read_units(IN OUT dbg_ctx *dbg, IN uint64_t addr, IN uint32_t width,
                       IN uint32_t max_units, IN bool stop_at_nul, IN bool need_nul,
                       OUT uint16_t *units, OUT uint32_t *count)
{
    uint8_t  bytes[PREVIEW_PAGE];
    uint64_t at;
    uint32_t chunk;
    uint32_t index;
    uint32_t unit;

    *count = 0;
    if (!addr)
        return false;
    at = addr;
    while (*count < max_units) {
        chunk = PREVIEW_PAGE - (uint32_t)(at & (PREVIEW_PAGE - 1));
        if (chunk > (max_units - *count) * width)
            chunk = (max_units - *count) * width;
        chunk -= chunk % width;
        if (!chunk)
            chunk = width;
        if (read_virtual(dbg, at, bytes, chunk) != DBG_OK)
            return false;
        for (index = 0; index + width <= chunk; index += width) {
            unit = width == 2 ? (uint32_t)(bytes[index] | bytes[index + 1] << 8) : bytes[index];
            if (stop_at_nul && !unit)
                return true;
            units[(*count)++] = (uint16_t)unit;
        }
        at += chunk;
    }
    return !need_nul;
}

static bool glob_match(IN const dx_literal *pattern, IN const uint16_t *text, IN uint32_t text_len)
{
    uint32_t pattern_at;
    uint32_t text_at;
    uint32_t star_at;
    uint32_t star_text;

    pattern_at = 0;
    text_at = 0;
    star_at = UINT32_MAX;
    star_text = 0;
    while (text_at < text_len) {
        if (pattern_at < pattern->count && pattern->wild[pattern_at] == '*') {
            star_at = pattern_at++;
            star_text = text_at;
        } else if (pattern_at < pattern->count &&
                   (pattern->wild[pattern_at] == '?' ||
                    units_equal(literal_unit(pattern, pattern_at), text[text_at]))) {
            pattern_at++;
            text_at++;
        } else if (star_at != UINT32_MAX) {
            pattern_at = star_at + 1;
            text_at = ++star_text;
        } else {
            return false;
        }
    }
    while (pattern_at < pattern->count && pattern->wild[pattern_at] == '*')
        pattern_at++;
    return pattern_at == pattern->count;
}

static bool glob_memory(IN OUT dbg_ctx *dbg, IN uint64_t addr, IN const dx_literal *pattern,
                        IN uint32_t max_units, IN bool stop_at_nul, IN bool need_nul)
{
    uint16_t units[GLOB_TEXT_MAX];
    uint32_t count;

    if (max_units > GLOB_TEXT_MAX)
        return false;
    if (!read_units(dbg, addr, pattern->width, max_units, stop_at_nul, need_nul, units, &count))
        return false;
    return glob_match(pattern, units, count);
}

static bool load_quiet(IN OUT dbg_ctx *dbg, IN const value *val, OUT uint64_t *number)
{
    if (val->address_of) {
        *number = val->bits;
        return true;
    }
    return value_load(dbg, val, number) == DBG_OK;
}

static dbg_status string_matches(IN OUT dx_parser *parser, IN const char *at,
                                 IN const value *subject, IN const dx_literal *literal,
                                 OUT bool *matched)
{
    const sym_type   *type;
    const sym_type   *target_type;
    const sym_member *length_field;
    const sym_member *buffer_field;
    value             target;
    value             field;
    uint64_t          addr;
    uint64_t          length;
    dbg_status        status;

    *matched = false;
    target = *subject;
    type = real_type(target.module, target.type);
    if (is_pointer(&target)) {
        target_type = real_type(target.module, pointer_target(&target));
        if (target_type->kind == SYM_TYPE_STRUCT || target_type->kind == SYM_TYPE_UNION) {
            if (pointee(parser->dbg, subject, &target) != DBG_OK)
                return DBG_OK;
            type = target_type;
        }
    }
    if ((type->kind == SYM_TYPE_STRUCT || type->kind == SYM_TYPE_UNION) && !target.address_of) {
        length_field = find_member(target.module, type, "Length");
        buffer_field = find_member(target.module, type, "Buffer");
        if (!length_field || !buffer_field || target.kind != VALUE_MEMORY)
            return cmd_fail(parser->args, at, "streq takes a char or wchar_t pointer or array, "
                            "or a string struct with Length and Buffer (UNICODE_STRING)");
        member_value(&target, buffer_field, &field);
        if (!is_pointer(&field))
            return cmd_fail(parser->args, at, "its Buffer is not a pointer");
        status = check_char_width(parser, at, field.module, pointer_target(&field), literal);
        if (status != DBG_OK || !load_quiet(parser->dbg, &field, &addr))
            return status;
        member_value(&target, length_field, &field);
        if (!load_quiet(parser->dbg, &field, &length))
            return DBG_OK;
        if (literal->has_wild)
            *matched = length % literal->width == 0 && length / literal->width <= GLOB_TEXT_MAX &&
                       glob_memory(parser->dbg, addr, literal,
                                   (uint32_t)(length / literal->width), false, false);
        else if (length == (uint64_t)literal->count * literal->width)
            *matched = compare_memory(parser->dbg, addr, literal, false);
        return DBG_OK;
    }
    if (type->kind == SYM_TYPE_ARRAY && !target.address_of) {
        if (target.kind != VALUE_MEMORY)
            return cmd_fail(parser->args, at, "the array is not in memory");
        status = check_char_width(parser, at, target.module, type->target, literal);
        if (status != DBG_OK)
            return status;
        if (literal->has_wild)
            *matched = glob_memory(parser->dbg, target.addr, literal,
                                   type->count && type->count < GLOB_TEXT_MAX ? type->count
                                                                              : GLOB_TEXT_MAX,
                                   true, !type->count || type->count > GLOB_TEXT_MAX);
        else if (!type->count || type->count >= literal->count)
            *matched = compare_memory(parser->dbg, target.addr, literal,
                                      !type->count || type->count > literal->count);
        return DBG_OK;
    }
    if (is_pointer(&target)) {
        status = check_char_width(parser, at, target.module, pointer_target(&target), literal);
        if (status != DBG_OK)
            return status;
    } else if (type->kind != SYM_TYPE_INT && type->kind != SYM_TYPE_UINT &&
               type->kind != SYM_TYPE_NONE) {
        return cmd_fail(parser->args, at, "streq takes a string pointer, array or struct");
    }
    if (!load_quiet(parser->dbg, &target, &addr))
        return DBG_OK;
    if (literal->has_wild)
        *matched = glob_memory(parser->dbg, addr, literal, GLOB_TEXT_MAX, true, true);
    else
        *matched = compare_memory(parser->dbg, addr, literal, true);
    return DBG_OK;
}

static dbg_status call_streq(IN OUT dx_parser *parser, OUT value *result)
{
    value       subject;
    dx_literal  literal;
    const char *subject_at;
    bool        matched;
    dbg_status  status;

    cmd_skip_ws(parser->args);
    subject_at = parser->args->cursor;
    status = parse_binary(parser, 1, &subject);
    if (status != DBG_OK)
        return status;
    cmd_skip_ws(parser->args);
    if (*parser->args->cursor != ',')
        return cmd_fail(parser->args, NULL, "expected ',' and a string: streq(expr, \"text\")");
    parser->args->cursor++;
    status = parse_literal(parser->args, &literal);
    if (status != DBG_OK)
        return status;
    cmd_skip_ws(parser->args);
    if (*parser->args->cursor != ')')
        return cmd_fail(parser->args, NULL, "expected ')'");
    parser->args->cursor++;
    status = string_matches(parser, subject_at, &subject, &literal, &matched);
    if (status == DBG_OK)
        set_bool(result, matched);
    return status;
}

static dbg_status call_times(IN OUT dx_parser *parser, IN const char *at, OUT value *result)
{
    const em_stopped *stop;
    uint32_t          bp_id;
    int               index;

    cmd_skip_ws(parser->args);
    if (*parser->args->cursor != ')')
        return cmd_fail(parser->args, NULL, "times() takes no arguments");
    parser->args->cursor++;
    if (parser->dbg->eval_return) {
        set_number(result, BUILTIN_NONE, parser->dbg->eval_return->call);
        return DBG_OK;
    }
    stop = &parser->dbg->last_stop;
    bp_id = parser->dbg->eval_bp_id;
    if (!bp_id && dbg_cpu_stopped(parser->dbg, parser->dbg->cpu) &&
        (stop->reason == EM_STOP_BREAKPOINT || stop->reason == EM_STOP_WATCH))
        bp_id = stop->bp_id;
    for (index = 0; bp_id && index < parser->dbg->bp_count; index++) {
        if (parser->dbg->bps[index].pub.id == bp_id) {
            set_number(result, BUILTIN_NONE, parser->dbg->bps[index].pub.hits);
            return DBG_OK;
        }
    }
    return cmd_fail(parser->args, at, "times() is only known while stopped at a breakpoint");
}

static dbg_status parse_call(IN OUT dx_parser *parser, IN const char *name, IN size_t len,
                             OUT value *result)
{
    if (name_matches("streq", name, len))
        return call_streq(parser, result);
    if (name_matches("times", name, len))
        return call_times(parser, name, result);
    return cmd_fail(parser->args, name, "unknown function '%.*s' (streq and times are built in)",
                    (int)len, name);
}

static uint64_t ret_struct_limit(IN const dbg_ctx *dbg, IN const sym_module *module,
                                 IN uint64_t size)
{
    if (dbg->mode != DBG_MODE_LONG64)
        return 8;
    if (module && module->sysv_abi)
        return 16;
    return size == 1 || size == 2 || size == 4 || size == 8 ? 8 : 0;
}

static dbg_status parse_ret(IN OUT dx_parser *parser, OUT value *result)
{
    const sym_type *function;
    const sym_type *returned;
    dbg_ctx        *dbg;
    const char     *start;
    uint64_t        raw;

    dbg = parser->dbg;
    start = parser->args->cursor;
    parser->args->cursor = start + 4;
    if (!dbg_cpu_stopped(dbg, dbg->cpu) || !dbg_regs(dbg))
        return cmd_fail(parser->args, start,
                        "$ret: registers are not available while the target runs");
    raw = ret_register(dbg);
    set_number(result, BUILTIN_UINT64, raw);
    function = dbg->eval_return && parser->frame ? frame_function_type(parser->frame) : NULL;
    if (!function || !function->target)
        return DBG_OK;
    returned = real_type(parser->frame->module, function->target);
    switch (returned->kind) {
        case SYM_TYPE_VOID:
            return cmd_fail(parser->args, start, "$ret: the function returns void");
        case SYM_TYPE_FLOAT:
            return cmd_fail(parser->args, start,
                            "$ret: the function returns a floating-point value (in xmm0)");
        case SYM_TYPE_STRUCT:
        case SYM_TYPE_UNION:
            if (returned->size <= ret_struct_limit(dbg, parser->frame->module, returned->size))
                return DBG_OK;
            memset(result, 0, sizeof *result);
            result->module = parser->frame->module;
            result->type = function->target;
            result->kind = VALUE_MEMORY;
            result->addr = raw;
            return DBG_OK;
        case SYM_TYPE_INT:
        case SYM_TYPE_UINT:
        case SYM_TYPE_BOOL:
        case SYM_TYPE_ENUM:
        case SYM_TYPE_POINTER:
            if (returned->size == 8 && dbg->mode != DBG_MODE_LONG64)
                raw |= (dbg->regs.core.rdx & 0xFFFFFFFFull) << 32;
            else if (returned->size && returned->size < 8)
                raw &= (1ull << (returned->size * 8)) - 1;
            memset(result, 0, sizeof *result);
            result->module = parser->frame->module;
            result->type = function->target;
            result->kind = VALUE_IMMEDIATE;
            result->bits = raw;
            return DBG_OK;
        default:
            return DBG_OK;
    }
}

static dbg_status parse_number_literal(IN OUT dx_parser *parser, OUT value *result)
{
    const char *start;
    char       *end;
    uint64_t    number;
    bool        hex;

    start = parser->args->cursor;
    hex = start[0] == '0' && (start[1] == 'x' || start[1] == 'X');
    if (hex && hex_digit(start[2]) < 0)
        return cmd_fail(parser->args, start, "bad number (decimal, or hex with 0x)");
    number = strtoull(hex ? start + 2 : start, &end, hex ? 16 : 10);
    if (is_ident_char(*end))
        return cmd_fail(parser->args, start, "bad number (decimal, or hex with 0x)");
    parser->args->cursor = end;
    set_number(result, number > INT64_MAX ? BUILTIN_NONE : BUILTIN_INT64, number);
    return DBG_OK;
}

static dbg_status parse_primary(IN OUT dx_parser *parser, OUT value *result)
{
    const char *start;
    const char *next;
    const char *paren;
    dbg_status  status;

    cmd_skip_ws(parser->args);
    start = parser->args->cursor;
    if (*start == '(') {
        parser->args->cursor++;
        status = parse_binary(parser, 1, result);
        if (status != DBG_OK)
            return status;
        cmd_skip_ws(parser->args);
        if (*parser->args->cursor != ')')
            return cmd_fail(parser->args, NULL, "expected ')'");
        parser->args->cursor++;
        return DBG_OK;
    }
    if (ret_name(start))
        return parse_ret(parser, result);
    if (*start == '$')
        return parse_arg(parser->args, parser->dbg, parser->frame, result);
    if (isdigit((unsigned char)*start))
        return parse_number_literal(parser, result);
    if (!is_ident_start(*start))
        return cmd_fail(parser->args, NULL, "expected a variable name");
    next = start;
    while (is_ident_char(*next))
        next++;
    paren = next;
    while (*paren == ' ' || *paren == '\t')
        paren++;
    if (*paren == '(') {
        parser->args->cursor = paren + 1;
        return parse_call(parser, start, (size_t)(next - start), result);
    }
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

typedef struct dx_cast {
    const sym_module *module;
    uint32_t          type;
    uint32_t          stars;
    char              name[NAME_TEXT];
} dx_cast;

static bool word_is(IN const char *word, IN size_t len, IN const char *keyword)
{
    return strlen(keyword) == len && !memcmp(word, keyword, len);
}

static dbg_status parse_cast(IN OUT dx_parser *parser, OUT dx_cast *cast, OUT bool *is_cast)
{
    const char *open;
    const char *at;
    const char *word;
    size_t      word_len;
    size_t      name_len;
    bool        tagged;

    *is_cast = false;
    memset(cast, 0, sizeof *cast);
    open = parser->args->cursor;
    at = open + 1;
    name_len = 0;
    tagged = false;
    for (;;) {
        while (*at == ' ' || *at == '\t')
            at++;
        if (!is_ident_start(*at))
            break;
        word = at;
        while (is_ident_char(*at) || *at == '.' || (*at == '-' && at[1] != '>') ||
               (*at == '!' && is_ident_start(at[1])))
            at++;
        word_len = (size_t)(at - word);
        if (word_is(word, word_len, "const") || word_is(word, word_len, "volatile"))
            continue;
        if (word_is(word, word_len, "struct") || word_is(word, word_len, "union") ||
            word_is(word, word_len, "enum") || word_is(word, word_len, "class")) {
            tagged = true;
            continue;
        }
        if (name_len + word_len + 2 > sizeof cast->name)
            return DBG_OK;
        if (name_len)
            cast->name[name_len++] = ' ';
        memcpy(cast->name + name_len, word, word_len);
        name_len += word_len;
    }
    while (*at == '*' || *at == ' ' || *at == '\t') {
        if (*at == '*')
            cast->stars++;
        at++;
    }
    if (*at != ')' || !name_len)
        return DBG_OK;
    cast->name[name_len] = '\0';
    if (lookup_type(parser->dbg, parser->frame, cast->name, name_len, &cast->module, &cast->type)) {
        *is_cast = true;
    } else if (builtin_type_find(cast->name, name_len, &cast->type)) {
        cast->module = &builtin_module;
        *is_cast = true;
    } else if (tagged || cast->stars) {
        return cmd_fail(parser->args, open + 1, "unknown type '%s'", cast->name);
    }
    if (*is_cast)
        parser->args->cursor = at + 1;
    return DBG_OK;
}

static bool find_pointer_type(IN const sym_module *module, IN uint32_t target, OUT uint32_t *found)
{
    uint32_t index;
    uint32_t wanted;

    wanted = strip_typedefs(module, target);
    for (index = 1; module->types && index < module->pub.type_count; index++) {
        if (module->types[index].kind == SYM_TYPE_POINTER &&
            strip_typedefs(module, module->types[index].target) == wanted) {
            *found = index;
            return true;
        }
    }
    return false;
}

static dbg_status apply_cast(IN OUT dx_parser *parser, IN const char *at, IN const dx_cast *cast,
                             IN const value *operand, OUT value *result)
{
    const sym_type *type;
    uint64_t        number;
    uint64_t        size;
    uint32_t        base;
    uint32_t        level;
    bool            is_signed;
    dbg_status      status;

    if (cast->stars) {
        status = value_number(parser, at, operand, &number, &is_signed);
        if (status != DBG_OK)
            return status;
        base = cast->type;
        for (level = 1; level < cast->stars; level++)
            if (!find_pointer_type(cast->module, base, &base))
                return cmd_fail(parser->args, at, "the symbols have no pointer type for '%s' "
                                "to build %u levels of pointer", cast->name, cast->stars);
        memset(result, 0, sizeof *result);
        result->module = cast->module;
        result->type = base;
        result->kind = VALUE_IMMEDIATE;
        result->address_of = true;
        result->bits = number;
        return DBG_OK;
    }
    type = real_type(cast->module, cast->type);
    switch (type->kind) {
        case SYM_TYPE_STRUCT:
        case SYM_TYPE_UNION:
        case SYM_TYPE_ARRAY:
            if (operand->kind != VALUE_MEMORY || operand->address_of)
                return cmd_fail(parser->args, at, "only memory can be read as '%s'; to read it "
                                "at an address cast to a pointer: (%s *)", cast->name, cast->name);
            *result = *operand;
            result->module = cast->module;
            result->type = cast->type;
            result->bit_offset = 0;
            result->bit_size = 0;
            return DBG_OK;
        case SYM_TYPE_FLOAT:
        case SYM_TYPE_VOID:
        case SYM_TYPE_FUNCTION:
            return cmd_fail(parser->args, at, "cannot cast to '%s'", cast->name);
        default:
            break;
    }
    status = value_number(parser, at, operand, &number, &is_signed);
    if (status != DBG_OK)
        return status;
    size = type_size(cast->module, cast->type, 0);
    if (type->kind == SYM_TYPE_BOOL)
        number = number != 0;
    else if (size && size < 8)
        number &= (1ull << (size * 8)) - 1;
    memset(result, 0, sizeof *result);
    result->module = cast->module;
    result->type = cast->type;
    result->kind = VALUE_IMMEDIATE;
    result->bits = number;
    return DBG_OK;
}

static dbg_status parse_unary_inner(IN OUT dx_parser *parser, OUT value *result)
{
    value       inner;
    dx_cast     cast;
    const char *at;
    uint64_t    number;
    bool        is_signed;
    bool        is_cast;
    bool        truth;
    dbg_status  status;

    cmd_skip_ws(parser->args);
    at = parser->args->cursor;
    if (*at == '(') {
        status = parse_cast(parser, &cast, &is_cast);
        if (status != DBG_OK)
            return status;
        if (is_cast) {
            status = parse_unary(parser, &inner);
            if (status != DBG_OK)
                return status;
            return apply_cast(parser, at, &cast, &inner, result);
        }
    }
    if (*at != '*' && *at != '&' && *at != '-' && *at != '~' && *at != '!')
        return parse_postfix(parser, result);
    parser->args->cursor++;
    status = parse_unary(parser, &inner);
    if (status != DBG_OK)
        return status;
    switch (*at) {
        case '*':
            return deref(parser, at, &inner, result);
        case '-':
        case '~':
            status = value_number(parser, at + 1, &inner, &number, &is_signed);
            if (status != DBG_OK)
                return status;
            if (*at == '-')
                set_number(result, BUILTIN_INT64, 0 - number);
            else
                set_number(result, is_signed ? BUILTIN_INT64 : BUILTIN_NONE, ~number);
            return DBG_OK;
        case '!':
            status = value_truth(parser, at + 1, &inner, &truth);
            if (status == DBG_OK)
                set_bool(result, !truth);
            return status;
        default:
            break;
    }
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

static dbg_status parse_unary(IN OUT dx_parser *parser, OUT value *result)
{
    dbg_status status;

    if (parser->depth >= MAX_PARSE_DEPTH)
        return cmd_fail(parser->args, NULL, "the expression nests too deeply");
    parser->depth++;
    status = parse_unary_inner(parser, result);
    parser->depth--;
    return status;
}

typedef enum dx_op {
    DX_OP_LOR,
    DX_OP_LAND,
    DX_OP_BOR,
    DX_OP_BXOR,
    DX_OP_BAND,
    DX_OP_EQ,
    DX_OP_NE,
    DX_OP_LT,
    DX_OP_LE,
    DX_OP_GT,
    DX_OP_GE,
    DX_OP_SHL,
    DX_OP_SHR,
    DX_OP_ADD,
    DX_OP_SUB,
    DX_OP_MUL,
    DX_OP_DIV,
    DX_OP_MOD,
} dx_op;

typedef struct dx_op_def {
    const char *text;
    uint8_t     op;
    uint8_t     prec;
} dx_op_def;

static const dx_op_def dx_ops[] = {
    { "||", DX_OP_LOR, 1 },  { "&&", DX_OP_LAND, 2 }, { "==", DX_OP_EQ, 6 },
    { "!=", DX_OP_NE, 6 },   { "<=", DX_OP_LE, 7 },   { ">=", DX_OP_GE, 7 },
    { "<<", DX_OP_SHL, 8 },  { ">>", DX_OP_SHR, 8 },  { "|", DX_OP_BOR, 3 },
    { "^", DX_OP_BXOR, 4 },  { "&", DX_OP_BAND, 5 },  { "<", DX_OP_LT, 7 },
    { ">", DX_OP_GT, 7 },    { "+", DX_OP_ADD, 9 },   { "-", DX_OP_SUB, 9 },
    { "*", DX_OP_MUL, 10 },  { "/", DX_OP_DIV, 10 },  { "%", DX_OP_MOD, 10 },
};

static const dx_op_def *peek_op(IN const char *text)
{
    size_t index;

    for (index = 0; index < sizeof dx_ops / sizeof dx_ops[0]; index++)
        if (!strncmp(text, dx_ops[index].text, strlen(dx_ops[index].text)))
            return &dx_ops[index];
    return NULL;
}

static void skip_operand(IN OUT cmd_args *args, IN bool stop_at_and)
{
    const char *at;
    uint32_t    depth;
    char        quote;

    depth = 0;
    at = args->cursor;
    while (*at) {
        if (*at == '"' || *at == '\'') {
            quote = *at++;
            while (*at && *at != quote) {
                if (*at == '\\' && at[1])
                    at++;
                at++;
            }
            if (*at)
                at++;
            continue;
        }
        if (*at == '(' || *at == '[') {
            depth++;
        } else if (*at == ')' || *at == ']') {
            if (!depth)
                break;
            depth--;
        } else if (!depth && (*at == ',' || (at[0] == '|' && at[1] == '|') ||
                              (stop_at_and && at[0] == '&' && at[1] == '&'))) {
            break;
        }
        at++;
    }
    args->cursor = at;
}

static dbg_status apply_binary(IN OUT dx_parser *parser, IN const char *at, IN const char *left_at,
                               IN const char *right_at, IN uint8_t op, IN OUT value *left,
                               IN const value *right)
{
    uint64_t   left_number;
    uint64_t   right_number;
    uint64_t   size;
    uint64_t   number;
    bool       left_signed;
    bool       right_signed;
    bool       both_signed;
    dbg_status status;

    status = value_number(parser, left_at, left, &left_number, &left_signed);
    if (status == DBG_OK)
        status = value_number(parser, right_at, right, &right_number, &right_signed);
    if (status != DBG_OK)
        return status;
    if ((op == DX_OP_ADD || op == DX_OP_SUB) && is_pointer(left) && !is_pointer(right)) {
        size = type_size(left->module, pointer_target(left), 0);
        if (!size)
            return cmd_fail(parser->args, at, "the size of what the pointer points to is unknown");
        number = op == DX_OP_ADD ? left_number + right_number * size
                                 : left_number - right_number * size;
        left->kind = VALUE_IMMEDIATE;
        left->bits = number;
        left->bit_offset = 0;
        left->bit_size = 0;
        return DBG_OK;
    }
    both_signed = left_signed && right_signed;
    switch (op) {
        case DX_OP_BOR:  number = left_number | right_number; break;
        case DX_OP_BXOR: number = left_number ^ right_number; break;
        case DX_OP_BAND: number = left_number & right_number; break;
        case DX_OP_SHL:  number = left_number << (right_number & 63); break;
        case DX_OP_SHR:
            number = both_signed ? (uint64_t)((int64_t)left_number >> (right_number & 63))
                                 : left_number >> (right_number & 63);
            break;
        case DX_OP_ADD:  number = left_number + right_number; break;
        case DX_OP_SUB:  number = left_number - right_number; break;
        case DX_OP_MUL:  number = left_number * right_number; break;
        case DX_OP_DIV:
        case DX_OP_MOD:
            if (!right_number)
                return cmd_fail(parser->args, at, "division by zero");
            if (both_signed && right_number == UINT64_MAX)
                number = op == DX_OP_DIV ? 0 - left_number : 0;
            else if (both_signed)
                number = op == DX_OP_DIV
                             ? (uint64_t)((int64_t)left_number / (int64_t)right_number)
                             : (uint64_t)((int64_t)left_number % (int64_t)right_number);
            else
                number = op == DX_OP_DIV ? left_number / right_number : left_number % right_number;
            break;
        case DX_OP_EQ:
            set_bool(left, left_number == right_number);
            return DBG_OK;
        case DX_OP_NE:
            set_bool(left, left_number != right_number);
            return DBG_OK;
        case DX_OP_LT:
            set_bool(left, both_signed ? (int64_t)left_number < (int64_t)right_number
                                       : left_number < right_number);
            return DBG_OK;
        case DX_OP_LE:
            set_bool(left, both_signed ? (int64_t)left_number <= (int64_t)right_number
                                       : left_number <= right_number);
            return DBG_OK;
        case DX_OP_GT:
            set_bool(left, both_signed ? (int64_t)left_number > (int64_t)right_number
                                       : left_number > right_number);
            return DBG_OK;
        case DX_OP_GE:
            set_bool(left, both_signed ? (int64_t)left_number >= (int64_t)right_number
                                       : left_number >= right_number);
            return DBG_OK;
        default:
            return cmd_fail(parser->args, at, "unsupported operator");
    }
    set_number(left, both_signed ? BUILTIN_INT64 : BUILTIN_NONE, number);
    return DBG_OK;
}

static dbg_status apply_logical(IN OUT dx_parser *parser, IN const char *left_at,
                                IN const dx_op_def *op, IN OUT value *result)
{
    value       right;
    const char *right_at;
    bool        truth;
    dbg_status  status;

    status = value_truth(parser, left_at, result, &truth);
    if (status != DBG_OK)
        return status;
    if ((op->op == DX_OP_LOR) == truth) {
        skip_operand(parser->args, op->op == DX_OP_LAND);
        set_bool(result, truth);
        return DBG_OK;
    }
    cmd_skip_ws(parser->args);
    right_at = parser->args->cursor;
    status = parse_binary(parser, op->prec + 1u, &right);
    if (status == DBG_OK)
        status = value_truth(parser, right_at, &right, &truth);
    if (status == DBG_OK)
        set_bool(result, truth);
    return status;
}

static dbg_status parse_binary(IN OUT dx_parser *parser, IN uint32_t min_prec, OUT value *result)
{
    const dx_op_def *op;
    value            right;
    const char      *at;
    const char      *left_at;
    const char      *right_at;
    dbg_status       status;

    cmd_skip_ws(parser->args);
    left_at = parser->args->cursor;
    status = parse_unary(parser, result);
    while (status == DBG_OK) {
        cmd_skip_ws(parser->args);
        at = parser->args->cursor;
        op = peek_op(at);
        if (!op || op->prec < min_prec)
            break;
        parser->args->cursor += strlen(op->text);
        if (op->op == DX_OP_LOR || op->op == DX_OP_LAND) {
            status = apply_logical(parser, left_at, op, result);
            continue;
        }
        cmd_skip_ws(parser->args);
        right_at = parser->args->cursor;
        status = parse_binary(parser, op->prec + 1u, &right);
        if (status == DBG_OK)
            status = apply_binary(parser, at, left_at, right_at, op->op, result, &right);
    }
    return status;
}

static dbg_status evaluate_expression(IN OUT dbg_ctx *dbg, IN const frame *context,
                                      IN OUT cmd_args *args, OUT value *result)
{
    dx_parser  parser;
    dbg_status status;

    parser.dbg = dbg;
    parser.args = args;
    parser.frame = context;
    parser.depth = 0;
    status = parse_binary(&parser, 1, result);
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
    if (dbg->eval_return)
        saved_frame(dbg, dbg->eval_return, &frame_info);
    else
        selected_frame(dbg, &frame_info);
    status = evaluate_expression(dbg, &frame_info, &args, val);
    if (status != DBG_OK)
        snprintf(error, error_cap, "%s", args.err[0] ? args.err : dbg_status_str(status));
    return status;
}

bool value_uses_ret(IN const char *expr)
{
    const char *at;
    char        quote;

    for (at = expr; *at; at++) {
        if (*at == '"' || *at == '\'') {
            quote = *at;
            for (at++; *at && *at != quote; at++)
                if (*at == '\\' && at[1])
                    at++;
            if (!*at)
                return false;
            continue;
        }
        if (ret_name(at) && (at == expr || !is_ident_char(at[-1])))
            return true;
    }
    return false;
}

dbg_status value_condition(IN OUT dbg_ctx *dbg, IN const char *expr, OUT bool *truth,
                           OUT char *error, IN size_t error_cap)
{
    dx_parser  parser;
    cmd_args   args;
    value      val;
    dbg_status status;

    *truth = false;
    status = evaluate_text(dbg, expr, &val, error, error_cap);
    if (status != DBG_OK)
        return status;
    memset(&args, 0, sizeof args);
    args.line = expr;
    args.cursor = expr;
    memset(&parser, 0, sizeof parser);
    parser.dbg = dbg;
    parser.args = &args;
    status = value_truth(&parser, expr, &val, truth);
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
