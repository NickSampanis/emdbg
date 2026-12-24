#include "cmd.h"
#include "xlate.h"

#include <ctype.h>
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#define MAX_LINE        1024
#define BP_CONDITION_MAX MAX_LINE
#define MAX_DUMP_BYTES  0x100000u
#define MAX_EDIT_VALUES 256
#define MAX_SYMBOL_LINES 500
#define MAX_FIND_MATCHES 64
#define DEEP_FIND_LEN    0x40u

enum { PATH_SYMBOL, PATH_SOURCE, PATH_EXECUTABLE };

enum {
    STEP_INTO,
    STEP_OVER,
    STEP_OUT,
    STEP_LINE_INTO,
    STEP_LINE_OVER,
    STEP_TO_CALL,
    STEP_TO_BRANCH,
};

enum { STACK_PLAIN, STACK_CALLS, STACK_VERBOSE };

#define MAX_STACK_FRAMES 0x100

static const char *const path_kinds[] = { "symbol", "source", "executable" };

enum {
    CMD_TARGET     = 1 << 0,
    CMD_STOPPED    = 1 << 1,
    CMD_REPEAT     = 1 << 2,
    CMD_RUN        = 1 << 3,
    CMD_CPU_FILTER = 1 << 4,
    CMD_VM         = 1 << 5,
    CMD_HOST       = 1 << 6,
    CMD_PC_DEFAULT = 1 << 7,
};

/* Which address space a command works on: with no prefix the one the processor executes
 * in, so every command means the guest at a guest stop. */
typedef enum cmd_space_mode {
    CMD_SPACE_AUTO,
    CMD_SPACE_GUEST,
    CMD_SPACE_HOST,
} cmd_space_mode;

typedef dbg_status (*cmd_fn)(IN dbg_ctx *dbg, IN cmd_args *args, IN uintptr_t arg);

static dbg_status exec_command(IN OUT dbg_ctx *dbg, IN const char *line, IN const char *cmd,
                               OPT_IN const dbg_cpu_set *cpus);

typedef struct cmd_def {
    const char *name;
    cmd_fn      fn;
    uintptr_t   arg;
    unsigned    flags;
    const char *usage;
    const char *help;
} cmd_def;

static dbg_status run_def(IN OUT dbg_ctx *dbg, IN OUT cmd_args *args, IN const cmd_def *def,
                          IN cmd_space_mode mode);

typedef struct find_choice {
    char     file[DBG_FIND_PATH];
    uint64_t base;
    int      candidates;
    bool     chosen;
} find_choice;

static dbg_status find_image(IN OUT dbg_ctx *dbg, IN uint64_t addr, OPT_OUT find_choice *choice);
static dbg_status eval_word(IN OUT dbg_ctx *dbg, IN OUT cmd_args *args, OUT uint64_t *number);

enum { FMT_HEX, FMT_ASCII, FMT_UNICODE };
#define MEM_ARG(width, fmt, phys)  ((uintptr_t)(width) | ((uintptr_t)(fmt) << 8) | ((uintptr_t)(phys) << 16))
#define ARG_WIDTH(arg)             ((unsigned)((arg) & 0xFF))
#define ARG_FMT(arg)               ((unsigned)(((arg) >> 8) & 0xFF))
#define ARG_SPACE(arg)             ((uint8_t)(((arg) >> 16) & 1) ? EM_SPACE_PHYS : EM_SPACE_VIRT)

static dbg_status arg_end(IN OUT cmd_args *args)
{
    if (!cmd_at_end(args))
        return cmd_fail(args, NULL, "unexpected '%s'", args->cursor);
    return DBG_OK;
}

static dbg_status arg_range(IN OUT dbg_ctx *dbg, IN OUT cmd_args *args, IN unsigned width,
                            OUT uint64_t *addr, OUT uint64_t *count)
{
    const char *end_at;
    uint64_t    end;
    dbg_status  status;

    status = expr_eval(dbg, args, addr);
    if (status != DBG_OK)
        return status;
    if (cmd_at_end(args))
        return DBG_OK;
    if (*args->cursor == 'l' || *args->cursor == 'L') {
        args->cursor++;
        return expr_eval(dbg, args, count);
    }
    end_at = args->cursor;
    status = expr_eval(dbg, args, &end);
    if (status != DBG_OK)
        return status;
    if (end < *addr)
        return cmd_fail(args, end_at, "end address is below the start address");
    *count = (end - *addr) / width + 1;
    return DBG_OK;
}

static size_t arg_word(IN OUT cmd_args *args, OUT char *buf, IN size_t cap)
{
    size_t len;

    len = 0;
    cmd_skip_ws(args);
    while (*args->cursor && *args->cursor != ' ' && *args->cursor != '\t') {
        if (len + 1 < cap)
            buf[len++] = *args->cursor;
        args->cursor++;
    }
    buf[len] = '\0';
    return len;
}

static dbg_status arg_path(IN OUT cmd_args *args, OUT char *buf, IN size_t cap)
{
    const char *start;
    size_t      len;
    bool        quoted;

    len = 0;
    cmd_skip_ws(args);
    start = args->cursor;
    quoted = *args->cursor == '"';
    if (quoted)
        args->cursor++;
    while (*args->cursor && (quoted ? *args->cursor != '"'
                                    : *args->cursor != ' ' && *args->cursor != '\t')) {
        if (len + 1 >= cap)
            return cmd_fail(args, start, "path too long");
        buf[len++] = *args->cursor++;
    }
    if (quoted) {
        if (*args->cursor != '"')
            return cmd_fail(args, start, "missing closing quote");
        args->cursor++;
    }
    buf[len] = '\0';
    return DBG_OK;
}

static void hex64(OUT char *buf, IN size_t cap, IN uint64_t value)
{
    snprintf(buf, cap, "%08" PRIx32 "`%08" PRIx32, (uint32_t)(value >> 32), (uint32_t)value);
}

/* Walk the set to return number of cpus in it */
static uint16_t dbg_cpu_set_get_count(IN dbg_ctx *dbg, IN const dbg_cpu_set *set, OPT_OUT uint16_t *last)
{
    uint16_t total;
    uint16_t count;
    uint16_t cpu;

    total = dbg_cpu_count(dbg);
    count = 0;
    for (cpu = 0; cpu < total && cpu < DBG_MAX_CPUS; cpu++) {
        if (!dbg_cpu_set_has(set, cpu))
            continue;
        count++;
        if (last)
            *last = cpu;
    }
    return count;
}

static const char *cpu_unreadable(IN dbg_ctx *dbg, IN uint16_t cpu)
{
    if (dbg_cpu_held(dbg, cpu))
        return "held, but this target cannot read held processors while others run";
    return "running";
}

static uint16_t held_list(IN dbg_ctx *dbg, OUT char *list, IN size_t size)
{
    uint16_t count;
    uint16_t cpu;
    size_t   len;

    count = 0;
    len = 0;
    list[0] = '\0';
    for (cpu = 0; cpu < dbg_cpu_count(dbg); cpu++) {
        if (!dbg_cpu_held(dbg, cpu))
            continue;
        if (len + 8 < size)
            len += (size_t)snprintf(list + len, size - len, " %x", cpu);
        count++;
    }
    return count;
}

static dbg_status cmd_go(IN OUT dbg_ctx *dbg, IN OUT cmd_args *args, IN uintptr_t arg)
{
    dbg_status status;
    uint16_t   held;
    char       list[128];

    (void)arg;
    if (args->cpus)
        return cmd_fail(args, NULL, "g runs every processor that is not held (~<n> hold)");
    status = arg_end(args);
    if (status != DBG_OK)
        return status;
    held = held_list(dbg, list, sizeof list);
    if (held && held == dbg_cpu_count(dbg))
        return cmd_fail(args, NULL, "every processor is held (~* unhold)");
    if (held)
        dbg_out(dbg, DBG_OUT_NORMAL, "held, staying where they are:%s\n", list);
    return dbg_continue(dbg);
}

enum {
    BACK_STEP,
    BACK_CONTINUE,
};

static dbg_status cmd_back(IN OUT dbg_ctx *dbg, IN OUT cmd_args *args, IN uintptr_t arg)
{
    dbg_status status;
    uint16_t   cpu;
    uint16_t   held;
    char       list[128];

    if (args->cpus && arg == BACK_CONTINUE)
        return cmd_fail(args, NULL, "g- moves every processor back");
    status = arg_end(args);
    if (status != DBG_OK)
        return status;
    if (!dbg_target_has_reverse(dbg))
        return cmd_fail(args, NULL, "the target cannot go back: start QEMU in replay mode "
                        "(-icount ...,rr=replay)");
    cpu = dbg_current_cpu(dbg);
    if (args->cpus && dbg_cpu_set_get_count(dbg, args->cpus, &cpu) > 1)
        return cmd_fail(args, NULL, "t- steps one processor back: use ~<n>");
    held = held_list(dbg, list, sizeof list);
    if (held)
        return cmd_fail(args, NULL, "going back moves every processor, but some are held:%s "
                        "(~* unhold)", list);
    status = dbg_set_cpu(dbg, cpu);
    if (status != DBG_OK)
        return status;
    return arg == BACK_STEP ? dbg_step_back(dbg) : dbg_continue_back(dbg);
}

static dbg_status cmd_hold(IN OUT dbg_ctx *dbg, IN OUT cmd_args *args, IN uintptr_t arg)
{
    const dbg_cpu_set *cpus;
    dbg_cpu_set        current;
    dbg_status         status;
    uint16_t           cpu;
    char               list[128];

    status = arg_end(args);
    if (status != DBG_OK)
        return status;
    if (dbg_get_state(dbg) != DBG_STATE_STOPPED)
        return cmd_fail(args, NULL, "the target is running (use pause)");
    if (arg && !dbg_target_has_run_set(dbg))
        return cmd_fail(args, NULL, "the target cannot run only some of its processors");
    cpus = args->cpus;
    if (!cpus) {
        dbg_cpu_set_none(&current);
        dbg_cpu_set_add(&current, dbg_current_cpu(dbg));
        cpus = &current;
    }
    for (cpu = 0; cpu < dbg_cpu_count(dbg); cpu++) {
        if (!dbg_cpu_set_has(cpus, cpu))
            continue;
        status = arg ? dbg_cpu_hold(dbg, cpu) : dbg_cpu_unhold(dbg, cpu);
        if (status != DBG_OK)
            return status;
    }
    if (held_list(dbg, list, sizeof list))
        dbg_out(dbg, DBG_OUT_NORMAL, "held:%s\n", list);
    else
        dbg_out(dbg, DBG_OUT_NORMAL, "no processor is held\n");
    return DBG_OK;
}

static void print_insn(IN dbg_ctx *dbg, IN const dbg_insn *insn)
{
    dbg_symbol symbol;
    char       addr_text[24];
    char       bytes[32];
    char       target_name[160];
    uint32_t   index;
    size_t     pos;

    pos = 0;
    bytes[0] = '\0';
    if (dbg_sym_name(dbg, insn->addr, &symbol) && symbol.function && symbol.offset == 0)
        dbg_out(dbg, DBG_OUT_NORMAL, "%s!%s:\n", symbol.module, symbol.function);
    hex64(addr_text, sizeof addr_text, insn->addr);
    for (index = 0; index < insn->len && pos + 3 < sizeof bytes; index++)
        pos += (size_t)snprintf(bytes + pos, sizeof bytes - pos, "%02x", insn->bytes[index]);
    if (insn->has_target && dbg_sym_format(dbg, insn->target, target_name, sizeof target_name))
        dbg_out(dbg, DBG_OUT_NORMAL, "%s %-16s %s (%s)\n", addr_text, bytes, insn->text,
                target_name);
    else
        dbg_out(dbg, DBG_OUT_NORMAL, "%s %-16s %s\n", addr_text, bytes, insn->text);
}

static void print_location(IN OUT dbg_ctx *dbg)
{
    dbg_insn   insn;
    dbg_source source;
    uint32_t   count;
    uint8_t    saved_space;
    char       addr_text[24];

    count = 0;
    if (!dbg_cpu_stopped(dbg, dbg_current_cpu(dbg)))
        return;
    saved_space = dbg->space;
    dbg->space = (uint8_t)dbg_exec_space(dbg);
    if (dbg_source_at(dbg, dbg_pc(dbg), &source))
        dbg_out(dbg, DBG_OUT_NORMAL, "%s(%u)\n", source.file, source.line);
    if (dbg_disasm(dbg, dbg_pc(dbg), &insn, 1, &count) == DBG_OK && count == 1) {
        print_insn(dbg, &insn);
    } else {
        hex64(addr_text, sizeof addr_text, dbg_pc(dbg));
        dbg_out(dbg, DBG_OUT_NORMAL, "%s ??\n", addr_text);
    }
    dbg->space = saved_space;
}

static dbg_status step_by_kind(IN OUT dbg_ctx *dbg, IN uintptr_t kind)
{
    switch (kind) {
        case STEP_OUT:
            return dbg_step_out(dbg);
        case STEP_OVER:
            return dbg_get_source_step(dbg) ? dbg_step_line(dbg, false) : dbg_step_over(dbg);
        case STEP_LINE_INTO:
            return dbg_step_line(dbg, true);
        case STEP_LINE_OVER:
            return dbg_step_line(dbg, false);
        case STEP_TO_CALL:
            return dbg_step_to_call(dbg);
        case STEP_TO_BRANCH:
            return dbg_step_to_branch(dbg);
        default:
            return dbg_get_source_step(dbg) ? dbg_step_line(dbg, true) : dbg_step(dbg);
    }
}

static bool is_single_step(IN dbg_ctx *dbg, IN uintptr_t kind)
{
    return kind == STEP_INTO && !dbg_get_source_step(dbg);
}

static void step_pending(IN dbg_ctx *dbg, IN uint16_t cpu, IN uintptr_t kind)
{
    dbg_out(dbg, DBG_OUT_NORMAL,
            "CPU %x has not finished the step yet%s: the target runs until it does\n", cpu,
            is_single_step(dbg, kind) ? " (a halted processor waits for an interrupt)" : "");
}

static dbg_status cmd_step(IN OUT dbg_ctx *dbg, IN OUT cmd_args *args, IN uintptr_t arg)
{
    dbg_status status;
    uint16_t   cpu;

    status = arg_end(args);
    if (status != DBG_OK)
        return status;
    cpu = dbg_current_cpu(dbg);
    if (args->cpus && dbg_cpu_set_get_count(dbg, args->cpus, &cpu) > 1)
        return cmd_fail(args, NULL, "a step runs one processor: use ~<n>");
    if (dbg_get_state(dbg) != DBG_STATE_STOPPED)
        return cmd_fail(args, NULL, "the target is running (use pause)");
    if (dbg_cpu_held(dbg, cpu))
        return cmd_fail(args, NULL, "CPU %x is held (~%x unhold)", cpu, cpu);
    status = dbg_set_cpu(dbg, cpu);
    if (status != DBG_OK)
        return status;
    status = step_by_kind(dbg, arg);
    if (status != DBG_OK)
        return status;
    if (dbg_get_state(dbg) == DBG_STATE_RUNNING) {
        step_pending(dbg, cpu, arg);
        return DBG_OK;
    }
    print_location(dbg);
    return DBG_OK;
}

static dbg_status cmd_wake(IN OUT dbg_ctx *dbg, IN OUT cmd_args *args, IN uintptr_t arg)
{
    dbg_status status;
    uint16_t   cpu;

    (void)arg;
    status = arg_end(args);
    if (status != DBG_OK)
        return status;
    cpu = dbg_current_cpu(dbg);
    if (args->cpus && dbg_cpu_set_get_count(dbg, args->cpus, &cpu) > 1)
        return cmd_fail(args, NULL, "wake waits for one processor: use ~<n>");
    if (dbg_get_state(dbg) != DBG_STATE_STOPPED)
        return cmd_fail(args, NULL, "the target is running (use pause)");
    if (dbg_cpu_held(dbg, cpu))
        return cmd_fail(args, NULL, "CPU %x is held (~%x unhold)", cpu, cpu);
    if (!dbg_target_has_continue_step(dbg))
        return cmd_fail(args, NULL, "the target cannot step one processor while the others run");
    return dbg_continue_wake(dbg, cpu);
}

static dbg_status cmd_source_mode(IN OUT dbg_ctx *dbg, IN OUT cmd_args *args, IN uintptr_t arg)
{
    dbg_status status;

    status = arg_end(args);
    if (status != DBG_OK)
        return status;
    dbg_set_source_step(dbg, arg != 0);
    dbg_out(dbg, DBG_OUT_NORMAL, "t and p now step by %s\n",
            arg ? "source line" : "instruction");
    return DBG_OK;
}

static dbg_status cmd_vm_step_mode(IN OUT dbg_ctx *dbg, IN OUT cmd_args *args, IN uintptr_t arg)
{
    const char *word;
    size_t      len;
    dbg_status  status;

    (void)arg;
    cmd_skip_ws(args);
    word = args->cursor;
    len = 0;
    while (isalpha((unsigned char)word[len]))
        len++;
    if (len) {
        if (len == 6 && !strncmp(word, "follow", len))
            dbg_set_vm_follow(dbg, true);
        else if (len == 4 && !strncmp(word, "stay", len))
            dbg_set_vm_follow(dbg, false);
        else
            return cmd_fail(args, word, "expected stay or follow");
        args->cursor += len;
    }
    status = arg_end(args);
    if (status != DBG_OK)
        return status;
    if (dbg_get_vm_follow(dbg))
        dbg_out(dbg, DBG_OUT_NORMAL,
                "steps follow the cpu: vmlaunch / vmresume step into the guest, a guest step "
                "that exits stops at the host rip\n");
    else
        dbg_out(dbg, DBG_OUT_NORMAL,
                "steps stay in their space: vmlaunch / vmresume run to the VM exit at the host "
                "rip, a guest step that exits runs to the guest's next instruction\n");
    return DBG_OK;
}

static void print_source_link(IN OUT dbg_ctx *dbg, IN uint64_t addr, IN bool first)
{
    dbg_source source;
    dbg_symbol symbol;
    char       name[160];

    if (!first && (!dbg_sym_name(dbg, addr, &symbol) || !symbol.function || symbol.offset))
        return;
    if (!dbg_source_at(dbg, addr, &source))
        return;
    if (!dbg_sym_format(dbg, addr, name, sizeof name))
        hex64(name, sizeof name, addr);
    dbg_out(dbg, DBG_OUT_SOURCE_LINK, "%s [%s @ %u]:\n", name, source.file, source.line);
}

static dbg_status arg_unasm(IN OUT dbg_ctx *dbg, IN OUT cmd_args *args, IN bool have_last,
                            IN uint64_t last, OUT uint64_t *addr, OUT uint64_t *count)
{
    dbg_status status;

    *count = 8;
    if (cmd_at_end(args)) {
        if (have_last)
            *addr = last;
        else if (dbg_cpu_stopped(dbg, dbg_current_cpu(dbg)) && space_regs(dbg))
            *addr = space_pc(dbg);
        else
            return cmd_fail(args, NULL, "expected an address");
    } else {
        status = expr_eval(dbg, args, addr);
        if (status != DBG_OK)
            return status;
        if (!cmd_at_end(args)) {
            if (*args->cursor != 'l' && *args->cursor != 'L')
                return cmd_fail(args, NULL, "expected L<count>");
            args->cursor++;
            status = expr_eval(dbg, args, count);
            if (status != DBG_OK)
                return status;
        }
        status = arg_end(args);
        if (status != DBG_OK)
            return status;
    }
    if (*count == 0 || *count > 4096)
        return cmd_fail(args, NULL, "count must be 1 to 0x1000 instructions");
    return DBG_OK;
}

static dbg_status cmd_unasm_back(IN OUT dbg_ctx *dbg, IN OUT cmd_args *args, IN uintptr_t arg)
{
    dbg_insn  *insns;
    uint64_t   addr;
    uint64_t   count;
    uint32_t   decoded;
    uint32_t   index;
    bool       exact;
    dbg_status status;

    (void)arg;
    status = arg_unasm(dbg, args, dbg->have_prev_unasm && dbg->unasm_space == dbg->space,
                       dbg->prev_unasm, &addr, &count);
    if (status != DBG_OK)
        return status;
    insns = malloc((size_t)count * sizeof *insns);
    if (!insns)
        return DBG_E_NOMEM;
    status = dbg_disasm_back(dbg, addr, insns, (uint32_t)count, &decoded, &exact);
    if (status == DBG_OK && !decoded)
        status = cmd_fail(args, NULL, "cannot find the instructions before %" PRIx64, addr);
    if (status != DBG_OK) {
        free(insns);
        return status;
    }
    if (!exact)
        dbg_out(dbg, DBG_OUT_NORMAL,
                "no symbols or unwind data here: the first instructions are a best guess\n");
    for (index = 0; index < decoded; index++) {
        print_source_link(dbg, insns[index].addr, index == 0);
        print_insn(dbg, &insns[index]);
    }
    dbg->prev_unasm = insns[0].addr;
    dbg->have_prev_unasm = true;
    dbg->unasm_space = dbg->space;
    free(insns);
    return DBG_OK;
}

static dbg_status cmd_unasm(IN OUT dbg_ctx *dbg, IN OUT cmd_args *args, IN uintptr_t arg)
{
    dbg_insn   insns[32];
    uint64_t   addr;
    uint64_t   count;
    uint32_t   decoded;
    uint32_t   index;
    uint32_t   want;
    bool       first;
    dbg_status status;
   
    (void)arg;
    first = true;
    status = arg_unasm(dbg, args, dbg->have_next_unasm && dbg->unasm_space == dbg->space,
                       dbg->next_unasm, &addr, &count);
    if (status != DBG_OK)
        return status;

    while (count) {
        want = count < 32 ? (uint32_t)count : 32;
        status = dbg_disasm(dbg, addr, insns, want, &decoded);
        if (status != DBG_OK)
            return status;
        for (index = 0; index < decoded; index++) {
            print_source_link(dbg, insns[index].addr, first);
            print_insn(dbg, &insns[index]);
            first = false;
        }
        if (decoded == 0)
            break;
        addr = insns[decoded - 1].addr + insns[decoded - 1].len;
        count -= decoded;
        if (decoded < want)
            break;
    }
    dbg->next_unasm = addr;
    dbg->have_next_unasm = true;
    dbg->unasm_space = dbg->space;
    return DBG_OK;
}

static const char *bp_type_name(IN uint8_t type)
{
    switch (type) {
        case EM_BP_EXEC:
            return "exec";
        case EM_BP_WRITE:
            return "write";
        case EM_BP_READ:
            return "read";
    }
    return "access";
}

static const dbg_bp *bp_with_id(IN dbg_ctx *dbg, IN uint32_t id)
{
    int index;

    for (index = 0; index < dbg_bp_count(dbg); index++)
        if (dbg_bp_get(dbg, index)->id == id)
            return dbg_bp_get(dbg, index);
    return NULL;
}

static void cpu_note(IN uint16_t cpu, OUT char *buf, IN size_t cap)
{
    if (cpu == EM_CPU_ALL)
        buf[0] = '\0';
    else
        snprintf(buf, cap, " (CPU %x only)", cpu);
}

static void space_note(IN const dbg_bp *bp, OUT char *buf, IN size_t cap)
{
    const char *pending;

    pending = dbg_bp_pending(bp);
    if (bp->space == DBG_SPACE_GUEST && pending)
        snprintf(buf, cap, " guest, pending: %s", pending);
    else if (bp->space == DBG_SPACE_GUEST)
        snprintf(buf, cap, " guest");
    else if (bp->space == DBG_SPACE_ANY && pending)
        snprintf(buf, cap, " host and guest, pending: %s", pending);
    else if (bp->space == DBG_SPACE_ANY)
        snprintf(buf, cap, " host and guest");
    else if (pending)
        snprintf(buf, cap, " pending: %s", pending);
    else
        buf[0] = '\0';
}

static void print_bp_added(IN dbg_ctx *dbg, IN uint32_t id)
{
    const dbg_bp *bp;
    char          addr_text[24];
    char          note[80];
    size_t        len;

    bp = bp_with_id(dbg, id);
    if (!bp)
        return;
    hex64(addr_text, sizeof addr_text, bp->addr);
    space_note(bp, note, sizeof note);
    len = strlen(note);
    cpu_note(bp->cpu, note + len, sizeof note - len);
    if (bp->type == EM_BP_EXEC)
        dbg_out(dbg, DBG_OUT_NORMAL, "Breakpoint %u at %s [%s]%s%s%s%s\n", id, addr_text,
                dbg_bp_where(dbg, id), note, bp->condition ? "  if " : "",
                bp->condition ? bp->condition : "", bp->on_return ? "  (on return)" : "");
    else
        dbg_out(dbg, DBG_OUT_NORMAL, "Breakpoint %u at %s, %s %u byte(s) [%s]%s%s%s\n", id,
                addr_text, bp_type_name(bp->type), bp->len, dbg_bp_where(dbg, id), note,
                bp->condition ? "  if " : "", bp->condition ? bp->condition : "");
}

static dbg_status arg_condition(IN OUT cmd_args *args, OUT char *buf, IN size_t cap,
                                OUT bool *given)
{
    const char *open;
    const char *close;
    size_t      len;

    *given = false;
    buf[0] = '\0';
    cmd_skip_ws(args);
    if (*args->cursor != '"')
        return DBG_OK;
    open = args->cursor;
    close = strchr(open + 1, '"');
    if (!close)
        return cmd_fail(args, open, "the condition has no closing '\"' (write strings in "
                        "it as 'text')");
    len = (size_t)(close - open - 1);
    if (len >= cap)
        return cmd_fail(args, open, "the condition is longer than %u characters",
                        (unsigned)(cap - 1));
    memcpy(buf, open + 1, len);
    buf[len] = '\0';
    args->cursor = close + 1;
    *given = true;
    return arg_end(args);
}

/* Checks if the breakpoint is for one core or for all of them */
static dbg_status bp_cpu_from_args(IN dbg_ctx *dbg, IN OUT cmd_args *args, OUT uint16_t *cpu)
{
    uint16_t only;
    uint16_t arg_count;

    *cpu = EM_CPU_ALL;
    only = 0;
    if (!args->cpus || args->cpus->all)
        return DBG_OK;
    arg_count = dbg_cpu_set_get_count(dbg, args->cpus, &only);
    if (arg_count == dbg_cpu_count(dbg))
        return DBG_OK;
    if (arg_count != 1)
        return cmd_fail(args, NULL, "a breakpoint stops one processor or all of them "
                        "(~<n> or ~*)");
    *cpu = only;
    return DBG_OK;
}

/* Adds a bp to one core or all of them, if bp exists replace the core owner */
static dbg_status add_bp(IN OUT dbg_ctx *dbg, IN OUT cmd_args *args, IN uint8_t type,
                         IN uint64_t addr, IN uint8_t len, IN const char *condition,
                         IN bool condition_given)
{
    const dbg_bp *bp;
    bp_entry     *existing;
    uint16_t      cpu;
    uint32_t      id;
    dbg_status    status;

    if (condition_given && type != EM_BP_EXEC && value_uses_ret(condition))
        return cmd_fail(args, NULL, "$ret works only on execution breakpoints (bp, ba e)");
    status = bp_cpu_from_args(dbg, args, &cpu);
    if (status != DBG_OK)
        return status;
    existing = bp_find(dbg, addr, type);
    if (existing && args->cpus) {
        id = existing->pub.id;
        status = dbg_bp_enable(dbg, id, true);
        if (status == DBG_OK)
            status = dbg_bp_set_cpu(dbg, id, cpu);
        if (status == DBG_OK && cpu == EM_CPU_ALL)
            dbg_out(dbg, DBG_OUT_NORMAL, "Breakpoint %u now stops every processor\n", id);
        else if (status == DBG_OK)
            dbg_out(dbg, DBG_OUT_NORMAL, "Breakpoint %u now stops only CPU %x\n", id, cpu);
        if (status == DBG_OK && condition_given)
            status = dbg_bp_set_condition(dbg, id, condition);
        bp = status == DBG_OK && condition_given ? bp_with_id(dbg, id) : NULL;
        if (bp)
            dbg_out(dbg, DBG_OUT_NORMAL, "Breakpoint %u %s%s%s\n", id,
                    bp->condition ? "stops if " : "stops every time",
                    bp->condition ? bp->condition : "",
                    bp->on_return ? " when the call returns" : "");
        return status;
    }
    status = dbg_bp_add_cpu(dbg, type, addr, len, cpu, &id);
    if (status == DBG_OK && condition_given)
        status = dbg_bp_set_condition(dbg, id, condition);
    if (status == DBG_OK)
        print_bp_added(dbg, id);
    return status;
}

static dbg_status cmd_bp(IN OUT dbg_ctx *dbg, IN OUT cmd_args *args, IN uintptr_t arg)
{
    char       condition[BP_CONDITION_MAX];
    uint64_t   addr;
    bool       condition_given;
    dbg_status status;

    (void)arg;
    if (cmd_at_end(args))
        return cmd_fail(args, NULL, "expected an address");
    status = expr_eval(dbg, args, &addr);
    if (status == DBG_OK)
        status = arg_condition(args, condition, sizeof condition, &condition_given);
    if (status == DBG_OK)
        status = arg_end(args);
    if (status != DBG_OK)
        return status;
    return add_bp(dbg, args, EM_BP_EXEC, addr, 1, condition, condition_given);
}

static dbg_status cmd_ba(IN OUT dbg_ctx *dbg, IN OUT cmd_args *args, IN uintptr_t arg)
{
    const char *size_at;
    char        condition[BP_CONDITION_MAX];
    uint64_t    size;
    uint64_t    addr;
    uint8_t     type;
    bool        condition_given;
    dbg_status  status;

    (void)arg;
    cmd_skip_ws(args);
    switch (tolower((unsigned char)*args->cursor)) {
        case 'e':
            type = EM_BP_EXEC;
            break;
        case 'w':
            type = EM_BP_WRITE;
            break;
        case 'r':
            type = EM_BP_READ;
            break;
        case 'a':
            type = EM_BP_ACCESS;
            break;
        default:
            return cmd_fail(args, NULL, "expected e, r, w or a");
    }
    args->cursor++;
    /*
    if (*args->cursor != ' ' && *args->cursor != '\t')
        return cmd_fail(args, NULL, "expected a space after the access type");
    */
    cmd_skip_ws(args);
    size_at = args->cursor;
    status = expr_eval(dbg, args, &size);
    if (status != DBG_OK)
        return status;
    if (size != 1 && size != 2 && size != 4 && size != 8)
        return cmd_fail(args, size_at, "size must be 1, 2, 4 or 8");
    if (type == EM_BP_EXEC && size != 1)
        return cmd_fail(args, size_at, "execute breakpoints have size 1");
    if (cmd_at_end(args))
        return cmd_fail(args, NULL, "expected an address");
    status = expr_eval(dbg, args, &addr);
    if (status == DBG_OK)
        status = arg_condition(args, condition, sizeof condition, &condition_given);
    if (status == DBG_OK)
        status = arg_end(args);
    if (status != DBG_OK)
        return status;
    if (addr & (size - 1))
        return cmd_fail(args, NULL, "address must be aligned to the size");
    return add_bp(dbg, args, type, addr, (uint8_t)size, condition, condition_given);
}

static dbg_status cmd_bl(IN dbg_ctx *dbg, IN OUT cmd_args *args, IN uintptr_t arg)
{
    const dbg_bp *bp;
    char          addr_text[24];
    char          note[80];
    char          site[160];
    char          state;
    size_t        len;
    dbg_status    status;
    int           index;

    (void)arg;
    status = arg_end(args);
    if (status != DBG_OK)
        return status;
    if (!dbg_bp_count(dbg))
        dbg_out(dbg, DBG_OUT_NORMAL, "no breakpoints\n");
    for (index = 0; index < dbg_bp_count(dbg); index++) {
        bp = dbg_bp_get(dbg, index);
        hex64(addr_text, sizeof addr_text, bp->addr);
        space_note(bp, note, sizeof note);
        len = strlen(note);
        cpu_note(bp->cpu, note + len, sizeof note - len);
        if (!dbg_sym_format(dbg, bp->addr, site, sizeof site))
            site[0] = '\0';
        state = !bp->enabled ? 'd' : dbg_bp_pending(bp) ? 'p' : 'e';
        dbg_out(dbg, DBG_OUT_NORMAL, " %3u %c %s  %-6s %u  hits %-5u [%s]%s%s%s%s%s%s\n", bp->id,
                state, addr_text, bp_type_name(bp->type), bp->len, bp->hits,
                dbg_bp_where(dbg, bp->id), note, site[0] ? "  " : "", site,
                bp->condition ? "  if " : "", bp->condition ? bp->condition : "",
                bp->on_return ? "  (on return)" : "");
    }
    return DBG_OK;
}

static int bp_exists(IN const dbg_ctx *dbg, IN uint32_t id)
{
    int index;

    for (index = 0; index < dbg_bp_count(dbg); index++)
        if (dbg_bp_get(dbg, index)->id == id)
            return 1;
    return 0;
}

static void print_still_pending(IN dbg_ctx *dbg, IN uint32_t id)
{
    const dbg_bp *bp;
    const char   *pending;

    bp = bp_with_id(dbg, id);
    pending = bp ? dbg_bp_pending(bp) : NULL;
    if (pending)
        dbg_out(dbg, DBG_OUT_NORMAL, "Breakpoint %u still pending: %s\n", id, pending);
}

static dbg_status cmd_bc(IN OUT dbg_ctx *dbg, IN OUT cmd_args *args, IN uintptr_t arg)
{
    const char   *start;
    char         *end;
    unsigned long number;
    dbg_status    status;
    dbg_status    last;
    int           index;

    last = DBG_OK;
    if (cmd_at_end(args))
        return cmd_fail(args, NULL, "expected breakpoint numbers or *");
    if (*args->cursor == '*') {
        args->cursor++;
        status = arg_end(args);
        if (status != DBG_OK)
            return status;
        if (arg == 0) {
            while (dbg_bp_count(dbg) && last == DBG_OK)
                last = dbg_bp_remove(dbg, dbg_bp_get(dbg, 0)->id);
        } else {
            for (index = 0; index < dbg_bp_count(dbg); index++) {
                status = dbg_bp_enable(dbg, dbg_bp_get(dbg, index)->id, arg == 2);
                if (status != DBG_OK)
                    last = status;
                else if (arg == 2)
                    print_still_pending(dbg, dbg_bp_get(dbg, index)->id);
            }
        }
        return last;
    }

    for (start = args->cursor; !cmd_at_end(args); ) {
        if (!isdigit((unsigned char)*args->cursor))
            return cmd_fail(args, NULL, "expected a breakpoint number");
        number = strtoul(args->cursor, &end, 10);
        if (!bp_exists(dbg, (uint32_t)number))
            return cmd_fail(args, NULL, "no breakpoint %lu (see bl)", number);
        args->cursor = end;
        if (*args->cursor == ',')
            args->cursor++;
    }
    for (args->cursor = start; !cmd_at_end(args); ) {
        number = strtoul(args->cursor, &end, 10);
        args->cursor = end;
        if (*args->cursor == ',')
            args->cursor++;
        if (arg == 0)
            status = dbg_bp_remove(dbg, (uint32_t)number);
        else
            status = dbg_bp_enable(dbg, (uint32_t)number, arg == 2);
        if (status != DBG_OK) {
            dbg_out(dbg, DBG_OUT_ERROR, "breakpoint %lu: %s\n", number, dbg_status_str(status));
            last = status;
        } else if (arg == 2) {
            print_still_pending(dbg, (uint32_t)number);
        }
    }
    return last;
}

static dbg_status cmd_pause(IN OUT dbg_ctx *dbg, IN OUT cmd_args *args, IN uintptr_t arg)
{
    dbg_status status;

    (void)arg;
    status = arg_end(args);
    if (status != DBG_OK)
        return status;
    if (dbg_get_state(dbg) == DBG_STATE_STOPPED) {
        dbg_out(dbg, DBG_OUT_NORMAL, "target is already stopped\n");
        return DBG_OK;
    }
    status = dbg_pause(dbg);
    if (status == DBG_OK && dbg_get_state(dbg) == DBG_STATE_STOPPED)
        print_location(dbg);
    return status;
}

static const char *cpu_state_name(IN dbg_ctx *dbg, IN uint16_t cpu)
{
    if (dbg_cpu_held(dbg, cpu))
        return "held";
    if (dbg_cpu_runs(dbg, cpu))
        return "running";
    return "stopped";
}

static dbg_status list_cpus(IN OUT dbg_ctx *dbg)
{
    em_x86_regs regs;
    char        site[160];
    char        mark;
    uint16_t    cpu;
    dbg_status  status;

    for (cpu = 0; cpu < dbg_cpu_count(dbg); cpu++) {
        mark = cpu == dbg_current_cpu(dbg) ? '.' : ' ';
        if (!dbg_cpu_stopped(dbg, cpu)) {
            dbg_out(dbg, DBG_OUT_NORMAL, "%c %2x  %-7s%s\n", mark, cpu, cpu_state_name(dbg, cpu),
                    dbg_cpu_held(dbg, cpu) ? "  (not readable while others run)" : "");
            continue;
        }
        status = dbg_cpu_regs(dbg, cpu, &regs);
        if (status != DBG_OK)
            return status;
        if (!dbg_sym_format(dbg, regs.core.rip, site, sizeof site))
            site[0] = '\0';
        dbg_out(dbg, DBG_OUT_NORMAL, "%c %2x  %-7s  rip=%016" PRIx64 " %s\n", mark, cpu,
                cpu_state_name(dbg, cpu), regs.core.rip, site);
    }
    return DBG_OK;
}

static dbg_status cpu_number(IN dbg_ctx *dbg, IN OUT cmd_args *args, OUT uint16_t *cpu)
{
    const char   *number_at;
    char         *number_end;
    unsigned long number;

    number_at = args->cursor;
    number = strtoul(number_at, &number_end, 16);
    if (number_end == number_at)
        return cmd_fail(args, NULL, "expected a processor number");
    if (number >= dbg_cpu_count(dbg) || number >= DBG_MAX_CPUS)
        return cmd_fail(args, number_at, "no processor %lx (the target has %u)", number,
                        dbg_cpu_count(dbg));
    args->cursor = number_end;
    *cpu = (uint16_t)number;
    return DBG_OK;
}

static dbg_status all_but(IN dbg_ctx *dbg, IN OUT cmd_args *args, OUT dbg_cpu_set *set)
{
    uint16_t   skipped;
    uint16_t   cpu;
    dbg_status status;

    skipped = dbg_current_cpu(dbg);
    if (isxdigit((unsigned char)*args->cursor)) {
        status = cpu_number(dbg, args, &skipped);
        if (status != DBG_OK)
            return status;
    }
    dbg_cpu_set_none(set);
    for (cpu = 0; cpu < dbg_cpu_count(dbg) && cpu < DBG_MAX_CPUS; cpu++)
        if (cpu != skipped)
            dbg_cpu_set_add(set, cpu);
    if (dbg_cpu_count(dbg) < 2)
        return cmd_fail(args, NULL, "the target has no other processor");
    return DBG_OK;
}

/* Marks cmd_args->cpus bits for every cpu in the argument */
static dbg_status cpu_list(IN dbg_ctx *dbg, IN OUT cmd_args *args, OUT dbg_cpu_set *set,
                           OUT bool *single)
{
    uint16_t   first;
    uint16_t   last;
    uint16_t   cpu;
    dbg_status status;

    dbg_cpu_set_none(set);
    *single = true;
    for (;;) {
        status = cpu_number(dbg, args, &first);
        if (status != DBG_OK)
            return status;
        last = first;
        if (*args->cursor == '-') {
            args->cursor++;
            *single = false;
            status = cpu_number(dbg, args, &last);
            if (status != DBG_OK)
                return status;
            if (last < first)
                return cmd_fail(args, NULL, "a range goes from the lower processor up");
        }
        for (cpu = first; cpu <= last; cpu++)
            dbg_cpu_set_add(set, cpu);
        if (*args->cursor != ',')
            return DBG_OK;
        args->cursor++;
        *single = false;
    }
}

static dbg_status switch_cpu(IN OUT dbg_ctx *dbg, IN OUT cmd_args *args, IN const dbg_cpu_set *set)
{
    uint16_t   cpu;
    dbg_status status;

    cpu = 0;
    args->cursor++;
    status = arg_end(args);
    if (status != DBG_OK)
        return status;
    dbg_cpu_set_get_count(dbg, set, &cpu);
    if (!dbg_cpu_stopped(dbg, cpu))
        return cmd_fail(args, NULL, "CPU %x is %s (use pause)", cpu, cpu_unreadable(dbg, cpu));
    status = dbg_set_cpu(dbg, cpu);
    if (status == DBG_OK)
        print_location(dbg);
    return status;
}

static dbg_status cmd_cpu(IN OUT dbg_ctx *dbg, IN OUT cmd_args *args, IN uintptr_t arg)
{
    dbg_cpu_set set;
    dbg_status  status;
    bool        single;

    (void)arg;
    if (args->cpus)
        return cmd_fail(args, NULL, "~ cannot follow another ~");
    if (cmd_at_end(args))
        return list_cpus(dbg);
    single = false;
    if (*args->cursor == '*') {
        args->cursor++;
        dbg_cpu_set_all(&set);
        status = DBG_OK;
    } else if (*args->cursor == '!') {
        args->cursor++;
        status = all_but(dbg, args, &set);
    } else {
        status = cpu_list(dbg, args, &set, &single);
    }
    if (status != DBG_OK)
        return status;
    if (single && (*args->cursor == 's' || *args->cursor == 'S') &&
        (!args->cursor[1] || args->cursor[1] == ' ' || args->cursor[1] == '\t'))
        return switch_cpu(dbg, args, &set);
    if (*args->cursor != ' ' && *args->cursor != '\t')
        return cmd_fail(args, NULL, "expected a space and a command after the processors");
    cmd_skip_ws(args);
    if (cmd_at_end(args))
        return cmd_fail(args, NULL, "expected a command after the processors");
    args->reported = true;
    return exec_command(dbg, args->line, args->cursor, &set);
}

static void print_regs(IN dbg_ctx *dbg)
{
    const em_x86_regs *regs;
    const em_x86_core *core;
    uint64_t           flags;

    regs = &dbg->regs;
    core = &regs->core;
    flags = core->rflags;
    dbg_out(dbg, DBG_OUT_NORMAL, "rax=%016" PRIx64 " rbx=%016" PRIx64 " rcx=%016" PRIx64 "\n",
            core->rax, core->rbx, core->rcx);
    dbg_out(dbg, DBG_OUT_NORMAL, "rdx=%016" PRIx64 " rsi=%016" PRIx64 " rdi=%016" PRIx64 "\n",
            core->rdx, core->rsi, core->rdi);
    dbg_out(dbg, DBG_OUT_NORMAL, "rip=%016" PRIx64 " rsp=%016" PRIx64 " rbp=%016" PRIx64 "\n",
            core->rip, core->rsp, core->rbp);
    dbg_out(dbg, DBG_OUT_NORMAL, " r8=%016" PRIx64 "  r9=%016" PRIx64 " r10=%016" PRIx64 "\n",
            core->r8, core->r9, core->r10);
    dbg_out(dbg, DBG_OUT_NORMAL, "r11=%016" PRIx64 " r12=%016" PRIx64 " r13=%016" PRIx64 "\n",
            core->r11, core->r12, core->r13);
    dbg_out(dbg, DBG_OUT_NORMAL, "r14=%016" PRIx64 " r15=%016" PRIx64 "\n", core->r14, core->r15);
    dbg_out(dbg, DBG_OUT_NORMAL, "iopl=%u %s %s %s %s %s %s %s %s\n",
            (unsigned)((flags >> 12) & 3),
            flags & (1u << 11) ? "ov" : "nv", flags & (1u << 10) ? "dn" : "up",
            flags & (1u << 9) ? "ei" : "di",  flags & (1u << 7) ? "ng" : "pl",
            flags & (1u << 6) ? "zr" : "nz",  flags & (1u << 4) ? "ac" : "na",
            flags & (1u << 2) ? "pe" : "po",  flags & (1u << 0) ? "cy" : "nc");
    if (regs->valid & EM_RB_BIT(EM_RB_X86_SEG))
        dbg_out(dbg, DBG_OUT_NORMAL,
                "cs=%04x  ss=%04x  ds=%04x  es=%04x  fs=%04x  gs=%04x             efl=%08" PRIx32 "\n",
                regs->seg.cs.selector, regs->seg.ss.selector, regs->seg.ds.selector,
                regs->seg.es.selector, regs->seg.fs.selector, regs->seg.gs.selector,
                (uint32_t)flags);
    if (dbg->space != DBG_SPACE_GUEST)
        return;
    dbg_out(dbg, DBG_OUT_NORMAL,
            "cr0=%016" PRIx64 " cr3=%016" PRIx64 " cr4=%016" PRIx64 " efer=%" PRIx64 "\n",
            regs->ctrl.cr0, regs->ctrl.cr3, regs->ctrl.cr4, regs->ctrl.efer);
    if (!dbg->guest.gprs_valid)
        dbg_out(dbg, DBG_OUT_NORMAL,
                "the target did not report the guest's general registers: only rip, rsp and "
                "rflags are known\n");
}

static void print_frame_regs(IN dbg_ctx *dbg, IN bool header)
{
    const dbg_frame_reg *reg;
    dbg_frame_regs       frame_regs;
    char                 site[160];
    uint32_t             index;
    uint32_t             column;
    bool                 entry_line;

    if (dbg_get_frame_regs(dbg, &frame_regs) != DBG_OK)
        return;
    if (header) {
        if (!dbg_sym_format(dbg, frame_regs.pc, site, sizeof site))
            snprintf(site, sizeof site, "0x%016" PRIx64, frame_regs.pc);
        dbg_out(dbg, DBG_OUT_NORMAL, "frame %02x %s (registers recovered by the unwinder)\n",
                frame_regs.number, site);
    }
    dbg_out(dbg, DBG_OUT_NORMAL, "rip=%016" PRIx64, frame_regs.pc);
    column = 1;
    for (index = 0; index < frame_regs.count; index++) {
        reg = &frame_regs.regs[index];
        if (reg->at_entry)
            continue;
        dbg_out(dbg, DBG_OUT_NORMAL, "%s%3s=%016" PRIx64, column % 3 ? " " : "\n", reg->name,
                reg->value);
        column++;
    }
    dbg_out(dbg, DBG_OUT_NORMAL, "\n");
    entry_line = false;
    for (index = 0; index < frame_regs.count; index++) {
        reg = &frame_regs.regs[index];
        if (!reg->at_entry)
            continue;
        dbg_out(dbg, DBG_OUT_NORMAL, "%s %s=%016" PRIx64, entry_line ? "" : "at entry:",
                reg->name, reg->value);
        entry_line = true;
    }
    if (entry_line)
        dbg_out(dbg, DBG_OUT_NORMAL, "\n");
}

static dbg_status cmd_reg(IN OUT dbg_ctx *dbg, IN OUT cmd_args *args, IN uintptr_t arg)
{
    const reg_def *reg;
    const char    *name;
    size_t         len;
    uint64_t       value;
    bool           guest;
    dbg_status     status;

    (void)arg;
    /* The guest's registers are read-only: the VMCS keeps them while the processor runs
     * the host, so a write has nowhere to go. A read works in both spaces. */
    guest = dbg->space == DBG_SPACE_GUEST;
    if (cmd_at_end(args)) {
        if (!guest && dbg_get_frame(dbg))
            print_frame_regs(dbg, true);
        else
            print_regs(dbg);
        return DBG_OK;
    }
    if (*args->cursor == '@')
        args->cursor++;
    name = args->cursor;
    while (isalnum((unsigned char)*args->cursor))
        args->cursor++;
    len = (size_t)(args->cursor - name);
    reg = reg_find(name, len);
    if (!reg)
        return cmd_fail(args, name, "unknown register '%.*s'", (int)len, name);
    if (!(dbg->regs.valid & EM_RB_BIT(reg->block)))
        return cmd_fail(args, name, "register '%s' is not available on this target", reg->name);

    if (cmd_at_end(args)) {
        dbg_out(dbg, DBG_OUT_NORMAL, "%s=%0*" PRIx64 "\n", reg->name, reg->size * 2,
                reg_get(&dbg->regs, reg));
        return DBG_OK;
    }
    if (guest)
        return cmd_fail(args, NULL, "the guest's registers cannot be changed");
    if (*args->cursor != '=')
        return cmd_fail(args, NULL, "expected '='");
    args->cursor++;
    status = expr_eval(dbg, args, &value);
    if (status != DBG_OK)
        return status;
    status = arg_end(args);
    if (status != DBG_OK)
        return status;
    reg_set(&dbg->regs, reg, value);
    return dbg_put_regs(dbg, reg->block);
}

static void dump_hex(IN dbg_ctx *dbg, IN uint64_t addr, IN const uint8_t *buf, IN uint32_t len,
                     IN uint32_t valid, IN unsigned width)
{
    char     line[160];
    char     addr_text[24];
    uint32_t offset;
    uint32_t index;
    uint32_t byte_index;
    uint64_t value;
    size_t   pos;
    char     separator;

    for (offset = 0; offset < len; offset += 16) {
        hex64(addr_text, sizeof addr_text, addr + offset);
        pos = (size_t)snprintf(line, sizeof line, "%s ", addr_text);
        for (index = offset; index < offset + 16 && index < len; index += width) {
            separator = (width == 1 && index == offset + 8) ? '-' : ' ';
            if (index + width <= valid) {
                value = 0;
                for (byte_index = 0; byte_index < width; byte_index++)
                    value |= (uint64_t)buf[index + byte_index] << (byte_index * 8);
                pos += (size_t)snprintf(line + pos, sizeof line - pos, "%c%0*" PRIx64, separator,
                                        (int)width * 2, value);
            } else {
                pos += (size_t)snprintf(line + pos, sizeof line - pos, "%c%.*s", separator,
                                        (int)width * 2, "????????????????");
            }
        }
        if (width == 1) {
            while (pos < 19 + 16 * 3 + 1)
                line[pos++] = ' ';
            for (index = offset; index < offset + 16 && index < len; index++)
                line[pos++] = index < valid && isprint(buf[index]) ? (char)buf[index] : '.';
            line[pos] = '\0';
        }
        dbg_out(dbg, DBG_OUT_NORMAL, "%s\n", line);
    }
}

static void dump_string(IN dbg_ctx *dbg, IN uint64_t addr, IN const uint8_t *buf, IN uint32_t valid,
                        IN unsigned width)
{
    char     text[512];
    char     addr_text[24];
    uint32_t index;
    size_t   len;
    unsigned ch;

    len = 0;
    for (index = 0; index + width <= valid && len < sizeof text - 1; index += width) {
        ch = width == 2 ? (unsigned)(buf[index] | (buf[index + 1] << 8)) : buf[index];
        if (!ch)
            break;
        text[len++] = ch < 0x80 && isprint((int)ch) ? (char)ch : '.';
    }
    text[len] = '\0';
    hex64(addr_text, sizeof addr_text, addr);
    dbg_out(dbg, DBG_OUT_NORMAL, "%s  \"%s\"\n", addr_text, text);
}

static dbg_status cmd_dump(IN OUT dbg_ctx *dbg, IN OUT cmd_args *args, IN uintptr_t arg)
{
    const em_x86_regs *regs;
    unsigned           width;
    unsigned           fmt;
    uint64_t           addr;
    uint64_t           count;
    uint64_t           bytes;
    uint32_t           done;
    uint8_t           *buf;
    dbg_status         status;

    width = ARG_WIDTH(arg);
    fmt = ARG_FMT(arg);
    done = 0;
    count = fmt == FMT_HEX ? 0x80 / width : 0x100 / width;
    if (!cmd_at_end(args)) {
        status = arg_range(dbg, args, width, &addr, &count);
        if (status != DBG_OK)
            return status;
        status = arg_end(args);
        if (status != DBG_OK)
            return status;
    } else if (dbg->have_next_dump && dbg->dump_space == dbg->space) {
        addr = dbg->next_dump;
    } else if ((regs = space_regs(dbg)) != NULL && (regs->valid & EM_RB_BIT(EM_RB_X86_CORE))) {
        addr = space_pc(dbg);
    } else {
        return cmd_fail(args, NULL, "expected an address");
    }

    bytes = count * width;
    if (count == 0 || bytes / width != count || bytes > MAX_DUMP_BYTES)
        return cmd_fail(args, NULL, "range must be 1 to 0x%x bytes", MAX_DUMP_BYTES);
    buf = malloc((size_t)bytes);
    if (!buf)
        return DBG_E_NOMEM;

    status = dbg_read_mem(dbg, ARG_SPACE(arg), addr, buf, (uint32_t)bytes, &done);
    if (done || status == DBG_OK) {
        if (fmt == FMT_HEX)
            dump_hex(dbg, addr, buf, (uint32_t)bytes, done, width);
        else
            dump_string(dbg, addr, buf, done, width);
        status = DBG_OK;
    }
    free(buf);
    dbg->next_dump = addr + bytes;
    dbg->have_next_dump = true;
    dbg->dump_space = dbg->space;
    return status;
}

static dbg_status cmd_edit(IN OUT dbg_ctx *dbg, IN OUT cmd_args *args, IN uintptr_t arg)
{
    unsigned   width;
    uint8_t    buf[MAX_EDIT_VALUES * 8];
    uint64_t   addr;
    uint64_t   value;
    uint32_t   values;
    uint32_t   done;
    dbg_status status;

    width = ARG_WIDTH(arg);
    values = 0;
    status = expr_eval(dbg, args, &addr);
    if (status != DBG_OK)
        return status;
    if (cmd_at_end(args))
        return cmd_fail(args, NULL, "expected a value to write");
    while (!cmd_at_end(args)) {
        if (values == MAX_EDIT_VALUES)
            return cmd_fail(args, NULL, "at most %d values per command", MAX_EDIT_VALUES);
        status = expr_eval(dbg, args, &value);
        if (status != DBG_OK)
            return status;
        memcpy(buf + values * width, &value, width);
        values++;
    }
    status = dbg_write_mem(dbg, ARG_SPACE(arg), addr, buf, values * width, &done);
    if (status != DBG_OK && done)
        dbg_out(dbg, DBG_OUT_ERROR, "wrote %u of %u bytes\n", done, values * width);
    return status;
}

static dbg_status cmd_eval(IN OUT dbg_ctx *dbg, IN OUT cmd_args *args, IN uintptr_t arg)
{
    char       hex_text[24];
    uint64_t   value;
    dbg_status status;

    (void)arg;
    status = expr_eval(dbg, args, &value);
    if (status == DBG_OK)
        status = arg_end(args);
    if (status != DBG_OK)
        return status;
    hex64(hex_text, sizeof hex_text, value);
    dbg_out(dbg, DBG_OUT_NORMAL, "Evaluate expression: %" PRIu64 " = %s\n", value, hex_text);
    return DBG_OK;
}

#define IDT_CR0_PE    (1ull << 0)
#define IDT_EFER_LMA  (1ull << 10)

static uint16_t idt_u16(IN const uint8_t *at)
{
    return (uint16_t)(at[0] | at[1] << 8);
}

static const char *idt_gate_type(IN uint8_t type, IN bool long_mode)
{
    if (long_mode)
        return type == 0xE ? "int" : type == 0xF ? "trap" : "bad";
    switch (type) {
        case 0x5: return "task";
        case 0x6: return "int16";
        case 0x7: return "trap16";
        case 0xE: return "int32";
        case 0xF: return "trap32";
    }
    return "bad";
}

/* Architectural exceptions; real mode shares only 0-7 (8 and up are BIOS/IRQ vectors). */
static const char *idt_exception(IN uint32_t vector, IN bool real_mode)
{
    static const char *const names[32] = {
        "#DE", "#DB", "NMI", "#BP", "#OF", "#BR", "#UD", "#NM",
        "#DF", "CSO", "#TS", "#NP", "#SS", "#GP", "#PF", "",
        "#MF", "#AC", "#MC", "#XM", "#VE", "#CP", "",    "",
        "",    "",    "",    "",    "#HV", "#VC", "#SX", "",
    };

    if (vector >= (real_mode ? 8u : 32u))
        return "";
    return names[vector];
}

/* One row: the columns so far in line, then the handler and its symbol, as one output line. */
static void idt_row(IN dbg_ctx *dbg, IN const char *line, IN uint64_t handler)
{
    char addr_text[24];
    char symbol[192];

    hex64(addr_text, sizeof addr_text, handler);
    if (!dbg_sym_format(dbg, handler, symbol, sizeof symbol))
        symbol[0] = '\0';
    dbg_out(dbg, DBG_OUT_NORMAL, "%s%-17s  %s\n", line, addr_text, symbol);
}

/*
 * !idt [vector]: the interrupt table in the format the cpu uses now, chosen from CR0.PE and
 * EFER.LMA (so 32-bit code under long mode still gets 16-byte gates): the real-mode IVT of
 * seg:off pairs, 8-byte protected-mode gates, or 16-byte long-mode gates. Handlers are named
 * when their module's symbols are loaded; protected-mode handlers assume a flat code segment.
 */
static dbg_status cmd_idt(IN OUT dbg_ctx *dbg, IN OUT cmd_args *args, IN uintptr_t arg)
{
    const em_x86_regs *regs;
    const uint8_t     *gate;
    uint8_t            table[256 * 16];
    char               base_text[24];
    char               line[96];
    uint64_t           vector;
    uint64_t           base;
    uint64_t           handler;
    uint32_t           entry_size;
    uint32_t           count;
    uint32_t           first;
    uint32_t           last;
    uint32_t           done;
    uint32_t           index;
    uint16_t           selector;
    uint8_t            attr;
    uint8_t            type;
    bool               one;
    bool               real_mode;
    bool               long_mode;
    dbg_status         status;

    (void)arg;
    one = !cmd_at_end(args);
    vector = 0;
    if (one) {
        status = expr_eval(dbg, args, &vector);
        if (status == DBG_OK)
            status = arg_end(args);
        if (status != DBG_OK)
            return status;
        if (vector > 0xff)
            return cmd_fail(args, NULL, "vectors are 0-ff");
    }
    regs = dbg_regs(dbg);
    if (!regs || (regs->valid & (EM_RB_BIT(EM_RB_X86_SEG) | EM_RB_BIT(EM_RB_X86_CTRL))) !=
                 (EM_RB_BIT(EM_RB_X86_SEG) | EM_RB_BIT(EM_RB_X86_CTRL))) {
        status = dbg_fetch_regs(dbg, EM_RB_BIT(EM_RB_X86_SEG) | EM_RB_BIT(EM_RB_X86_CTRL));
        if (status != DBG_OK)
            return status;
        regs = &dbg->regs;
    }

    real_mode = !(regs->ctrl.cr0 & IDT_CR0_PE);
    long_mode = !real_mode && (regs->ctrl.efer & IDT_EFER_LMA);
    entry_size = real_mode ? 4 : long_mode ? 16 : 8;
    base = regs->seg.idtr.base;
    count = ((uint32_t)regs->seg.idtr.limit + 1) / entry_size;
    if (count > 256)
        count = 256;
    hex64(base_text, sizeof base_text, base);
    dbg_out(dbg, DBG_OUT_NORMAL, "%s  base %s  limit %04x  %u vectors\n",
            real_mode ? "real-mode IVT" : long_mode ? "long-mode IDT" : "protected-mode IDT",
            base_text, regs->seg.idtr.limit, count);
    if (one && vector >= count) {
        dbg_out(dbg, DBG_OUT_NORMAL, "vector %02x is past the limit\n", (unsigned)vector);
        return DBG_OK;
    }
    if (!count)
        return DBG_OK;
    first = one ? (uint32_t)vector : 0;
    last = one ? (uint32_t)vector : count - 1;

    done = 0;
    status = dbg_read_mem(dbg, EM_SPACE_VIRT, base + (uint64_t)first * entry_size, table,
                          (last - first + 1) * entry_size, &done);
    if (status != DBG_OK && status != DBG_E_FAULT)
        return status;

    /* Each row is built whole: every dbg_out call is its own output line. */
    if (real_mode)
        dbg_out(dbg, DBG_OUT_NORMAL, "%-4s%-6s%-11s%-19s%s\n",
                "vec", "exc", "seg:off", "handler", "symbol");
    else if (long_mode)
        dbg_out(dbg, DBG_OUT_NORMAL, "%-4s%-6s%-8s%-6s%-5s%-5s%-19s%s\n",
                "vec", "exc", "type", "sel", "dpl", "ist", "handler", "symbol");
    else
        dbg_out(dbg, DBG_OUT_NORMAL, "%-4s%-6s%-8s%-6s%-5s%-19s%s\n",
                "vec", "exc", "type", "sel", "dpl", "handler", "symbol");
    for (index = first; index <= last; index++) {
        if ((index - first + 1) * entry_size > done) {
            dbg_out(dbg, DBG_OUT_ERROR, "%02x  cannot read the table from here on\n", index);
            break;
        }
        gate = table + (index - first) * entry_size;
        if (real_mode) {
            selector = idt_u16(gate + 2);
            if (!one && !selector && !idt_u16(gate))
                continue;
            snprintf(line, sizeof line, "%02x  %-4s  %04x:%04x  ", index,
                     idt_exception(index, true), selector, idt_u16(gate));
            idt_row(dbg, line, (uint64_t)selector * 16 + idt_u16(gate));
            continue;
        }

        selector = idt_u16(gate + 2);
        attr = gate[5];
        type = attr & 0xF;
        if (!(attr & 0x80)) {
            if (one)
                dbg_out(dbg, DBG_OUT_NORMAL, "%02x  %-4s  not present\n", index,
                        idt_exception(index, false));
            continue;
        }
        if (long_mode)
            snprintf(line, sizeof line, "%02x  %-4s  %-6s  %04x  %-3u  %-3u  ", index,
                     idt_exception(index, false), idt_gate_type(type, true), selector,
                     (attr >> 5) & 3, gate[4] & 7);
        else
            snprintf(line, sizeof line, "%02x  %-4s  %-6s  %04x  %-3u  ", index,
                     idt_exception(index, false), idt_gate_type(type, false), selector,
                     (attr >> 5) & 3);
        if (!long_mode && type == 0x5) {
            dbg_out(dbg, DBG_OUT_NORMAL, "%s(task gate: the TSS is selector %04x)\n", line,
                    selector);
            continue;
        }
        handler = idt_u16(gate);
        if (long_mode || type == 0xE || type == 0xF)
            handler |= (uint32_t)idt_u16(gate + 6) << 16;
        if (long_mode)
            handler |= (uint64_t)(gate[8] | gate[9] << 8 | gate[10] << 16 |
                                  (uint32_t)gate[11] << 24) << 32;
        idt_row(dbg, line, handler);
    }
    return DBG_OK;
}

static const char *page_size_name(IN uint64_t page_size)
{
    switch (page_size) {
        case 0x1000ull:
            return "4K";
        case 0x200000ull:
            return "2M";
        case 0x400000ull:
            return "4M";
        case 0x40000000ull:
            return "1G";
    }
    return "?";
}

static void pte_bits(OUT char *buf, IN size_t cap, IN const xlate_entry *entry,
                     IN xlate_mode mode, IN bool leaf, IN bool large)
{
    uint64_t value;

    value = entry->value;
    if (!(value & 1)) {
        snprintf(buf, cap, "not present");
        return;
    }
    if (mode == XLATE_MODE_PAE && entry->level == XLATE_LEVEL_PDPT) {
        snprintf(buf, cap, "P");
        return;
    }
    snprintf(buf, cap, "P %s %s%s%s%s%s%s", (value & 2) ? "RW" : "RO", (value & 4) ? "U" : "K",
             (value & 0x20) ? " A" : "", leaf && (value & 0x40) ? " D" : "",
             leaf && (value & 0x100) ? " G" : "", large ? " PS" : "",
             entry->size == 8 && (value & (1ull << 63)) ? " NX" : "");
}

static void ept_perms_text(OUT char *buf, IN size_t cap, IN uint32_t perms, IN bool mbec)
{
    snprintf(buf, cap, "%c%c%c%s", (perms & XLATE_EPT_R) ? 'R' : '-',
             (perms & XLATE_EPT_W) ? 'W' : '-', (perms & XLATE_EPT_X) ? 'X' : '-',
             mbec ? ((perms & XLATE_EPT_UX) ? "u" : "-") : "");
}

static void ept_entry_bits(OUT char *buf, IN size_t cap, IN uint64_t value, IN bool leaf,
                           IN bool mbec)
{
    char     perms_text[8];
    uint32_t perms;

    perms = 0;
    if (value & 1)
        perms |= XLATE_EPT_R;
    if (value & 2)
        perms |= XLATE_EPT_W;
    if (value & 4)
        perms |= XLATE_EPT_X;
    if (value & (1ull << 10))
        perms |= XLATE_EPT_UX;
    ept_perms_text(perms_text, sizeof perms_text, perms, mbec);
    if (!leaf) {
        snprintf(buf, cap, "%s%s", perms_text, (value & 0x100) ? " A" : "");
        return;
    }
    snprintf(buf, cap, "%s %s%s%s%s", perms_text, xlate_memtype_name((uint8_t)((value >> 3) & 7)),
             (value & 0x40) ? " IPAT" : "", (value & 0x100) ? " A" : "",
             (value & 0x200) ? " D" : "");
}

static void print_eptp(IN dbg_ctx *dbg, IN const char *prefix, IN uint64_t eptp)
{
    char eptp_text[24];

    hex64(eptp_text, sizeof eptp_text, eptp);
    dbg_out(dbg, DBG_OUT_NORMAL, "%septp %s  %u-level %s%s\n", prefix, eptp_text,
            xlate_ept_levels(eptp), xlate_memtype_name((uint8_t)(eptp & 7)),
            (eptp & 0x40) ? " A/D" : "");
}

static void print_ept_walk(IN dbg_ctx *dbg, IN const char *indent, IN const xlate_ept_walk *walk,
                           IN bool mbec)
{
    const xlate_entry *entry;
    char               addr_text[24];
    char               value_text[24];
    char               bits[48];
    uint32_t           index;
    bool               leaf;

    for (index = 0; index < walk->entry_count; index++) {
        entry = &walk->entries[index];
        leaf = index + 1 == walk->entry_count && walk->fault == XLATE_FAULT_NONE;
        hex64(addr_text, sizeof addr_text, entry->entry_addr);
        hex64(value_text, sizeof value_text, entry->value);
        if (walk->fault == XLATE_FAULT_READ && index + 1 == walk->entry_count) {
            dbg_out(dbg, DBG_OUT_NORMAL, "%sEPT %-5s[%03x] @ %s  cannot be read\n", indent,
                    xlate_level_name(entry->level), entry->index, addr_text);
            continue;
        }
        ept_entry_bits(bits, sizeof bits, entry->value, leaf, mbec);
        dbg_out(dbg, DBG_OUT_NORMAL, "%sEPT %-5s[%03x] @ %s = %s  %s%s%s\n", indent,
                xlate_level_name(entry->level), entry->index, addr_text, value_text, bits,
                leaf && walk->page_size > 0x1000 ? " " : "",
                leaf && walk->page_size > 0x1000 ? page_size_name(walk->page_size) : "");
    }
}

static void print_ept_result(IN dbg_ctx *dbg, IN const char *indent, IN const xlate_ept_walk *walk,
                             IN bool mbec)
{
    char gpa_text[24];
    char hpa_text[24];
    char perms_text[8];

    hex64(gpa_text, sizeof gpa_text, walk->gpa);
    if (walk->fault != XLATE_FAULT_NONE) {
        dbg_out(dbg, DBG_OUT_NORMAL, "%s=> gpa %s: %s\n", indent, gpa_text,
                xlate_fault_name(walk->fault));
        return;
    }
    hex64(hpa_text, sizeof hpa_text, walk->hpa);
    ept_perms_text(perms_text, sizeof perms_text, walk->perms, mbec);
    dbg_out(dbg, DBG_OUT_NORMAL, "%s=> gpa %s -> phys %s  %s %s %s\n", indent, gpa_text, hpa_text,
            perms_text, xlate_memtype_name(walk->memtype), page_size_name(walk->page_size));
}

static void print_walk(IN dbg_ctx *dbg, IN const xlate_walk *walk, IN bool mbec)
{
    const xlate_entry *entry;
    char               addr_text[24];
    char               hpa_text[24];
    char               value_text[24];
    char               va_text[24];
    char               perms_text[8];
    char               bits[64];
    uint32_t           index;
    bool               last;
    bool               leaf;

    for (index = 0; index < walk->entry_count; index++) {
        entry = &walk->entries[index];
        last = index + 1 == walk->entry_count;
        leaf = last && walk->fault == XLATE_FAULT_NONE;
        hex64(addr_text, sizeof addr_text, entry->entry_addr);
        hex64(value_text, sizeof value_text, entry->value);
        if (last && walk->fault_index == index && walk->fault != XLATE_FAULT_NONE &&
            walk->fault != XLATE_FAULT_NOT_PRESENT) {
            dbg_out(dbg, DBG_OUT_NORMAL, "%-5s[%03x] @ %s%s  cannot be read: %s\n",
                    xlate_level_name(entry->level), entry->index, walk->ept_used ? "gpa " : "",
                    addr_text, xlate_fault_name(walk->fault));
            if (walk->ept_used)
                print_ept_walk(dbg, "    ", &walk->entry_ept[index], mbec);
            return;
        }
        pte_bits(bits, sizeof bits, entry, walk->mode, leaf, leaf && walk->page_size > 0x1000);
        if (!walk->ept_used) {
            dbg_out(dbg, DBG_OUT_NORMAL, "%-5s[%03x] @ %s = %s  %s\n",
                    xlate_level_name(entry->level), entry->index, addr_text, value_text, bits);
            continue;
        }
        if (walk->entry_hpa[index] == UINT64_MAX) {
            dbg_out(dbg, DBG_OUT_NORMAL, "%-5s[%03x] from the VMCS = %s  %s\n",
                    xlate_level_name(entry->level), entry->index, value_text, bits);
            continue;
        }
        hex64(hpa_text, sizeof hpa_text, walk->entry_hpa[index]);
        ept_perms_text(perms_text, sizeof perms_text, walk->entry_ept[index].perms, mbec);
        dbg_out(dbg, DBG_OUT_NORMAL, "%-5s[%03x] @ gpa %s = %s  %s\n",
                xlate_level_name(entry->level), entry->index, addr_text, value_text, bits);
        dbg_out(dbg, DBG_OUT_NORMAL, "            ept -> phys %s  %s %s\n", hpa_text, perms_text,
                xlate_memtype_name(walk->entry_ept[index].memtype));
    }

    hex64(va_text, sizeof va_text, walk->va);
    if (walk->fault == XLATE_FAULT_NOT_PRESENT) {
        dbg_out(dbg, DBG_OUT_NORMAL, "=> %s: %s at the %s\n", va_text,
                walk->ept_used ? "guest page fault, not present" : "not present",
                xlate_level_name(walk->entries[walk->fault_index].level));
        return;
    }
    if (walk->fault != XLATE_FAULT_NONE) {
        hex64(addr_text, sizeof addr_text, walk->phys);
        dbg_out(dbg, DBG_OUT_NORMAL, "=> %s -> gpa %s: %s\n", va_text, addr_text,
                xlate_fault_name(walk->fault));
        print_ept_walk(dbg, "    ", &walk->final_ept, mbec);
        return;
    }
    hex64(hpa_text, sizeof hpa_text, walk->pa);
    if (!walk->ept_used) {
        dbg_out(dbg, DBG_OUT_NORMAL, "=> phys %s  %s %s%s %s\n", hpa_text,
                (walk->flags & EM_XLATE_WRITABLE) ? "rw" : "ro",
                (walk->flags & EM_XLATE_USER) ? "user" : "kernel",
                (walk->flags & EM_XLATE_NX) ? " nx" : "", page_size_name(walk->page_size));
        return;
    }
    hex64(addr_text, sizeof addr_text, walk->phys);
    ept_perms_text(perms_text, sizeof perms_text, walk->final_ept.perms, mbec);
    dbg_out(dbg, DBG_OUT_NORMAL, "=> gpa %s -> phys %s  %s %s%s %s, ept %s %s %s\n", addr_text,
            hpa_text, (walk->flags & EM_XLATE_WRITABLE) ? "rw" : "ro",
            (walk->flags & EM_XLATE_USER) ? "user" : "kernel",
            (walk->flags & EM_XLATE_NX) ? " nx" : "", page_size_name(walk->page_size), perms_text,
            xlate_memtype_name(walk->final_ept.memtype), page_size_name(walk->final_ept.page_size));
}

static dbg_status current_vmx(IN OUT dbg_ctx *dbg, OUT em_x86_vmx *vmx, IN uint32_t need_valid)
{
    dbg_status status;

    status = dbg_vmx_state(dbg, vmx);
    if (status == DBG_E_UNSUPPORTED)
        return DBG_E_NO_VMX_STATE;
    if (status != DBG_OK)
        return status;
    if ((vmx->valid & need_valid) != need_valid)
        return DBG_E_NO_VMCS_FIELDS;
    if (!(vmx->flags & EM_VMX_F_ON))
        return DBG_E_VMX_OFF;
    if (!(vmx->flags & EM_VMX_F_VMCS))
        return DBG_E_NO_VMCS;
    return DBG_OK;
}

static dbg_status host_paging(IN OUT dbg_ctx *dbg, OUT xlate_paging *paging)
{
    em_x86_regs regs;
    em_x86_vmx  vmx;
    uint64_t    efer;
    dbg_status  status;

    if (dbg_vmx_state(dbg, &vmx) == DBG_OK && (vmx.flags & EM_VMX_F_NON_ROOT) &&
        (vmx.valid & EM_VMX_V_HOST)) {
        efer = vmx.host_efer;
        if ((vmx.valid & EM_VMX_V_CTLS) && (vmx.exit_ctls & EM_VMX_EXIT_HOST_64))
            efer |= 1ull << 10;
        xlate_paging_from_regs(vmx.host_cr0, vmx.host_cr3, vmx.host_cr4, efer, paging);
        return DBG_OK;
    }
    status = dbg_cpu_regs(dbg, dbg->cpu, &regs);
    if (status != DBG_OK)
        return status;
    if (!(regs.valid & EM_RB_BIT(EM_RB_X86_CTRL)))
        return DBG_E_UNSUPPORTED;
    xlate_paging_from_regs(regs.ctrl.cr0, regs.ctrl.cr3, regs.ctrl.cr4, regs.ctrl.efer, paging);
    return DBG_OK;
}

static dbg_status cmd_pte(IN OUT dbg_ctx *dbg, IN OUT cmd_args *args, IN uintptr_t arg)
{
    xlate_paging paging;
    xlate_ept    ept;
    xlate_walk  *walk;
    uint64_t     va;
    char         cr3_text[24];
    bool         use_ept;
    bool         guest;
    dbg_status   status;

    status = expr_eval(dbg, args, &va);
    if (status == DBG_OK)
        status = arg_end(args);
    if (status != DBG_OK)
        return status;
    (void)arg;
    use_ept = false;
    memset(&ept, 0, sizeof ept);
    guest = dbg->space == DBG_SPACE_GUEST;
    if (guest) {
        status = guest_prepare(dbg);
        if (status != DBG_OK)
            return status;
        paging = dbg->guest.paging;
        use_ept = dbg->guest.use_ept;
        ept = dbg->guest.ept;
    } else {
        status = host_paging(dbg, &paging);
        if (status == DBG_E_UNSUPPORTED)
            return cmd_fail(args, NULL, "the target does not report the control registers");
        if (status != DBG_OK)
            return status;
    }

    walk = malloc(sizeof *walk);
    if (!walk)
        return DBG_E_NOMEM;
    hex64(cr3_text, sizeof cr3_text, paging.cr3);
    if (paging.mode == XLATE_MODE_OFF)
        dbg_out(dbg, DBG_OUT_NORMAL, "%spaging off", guest ? "guest " : "");
    else
        dbg_out(dbg, DBG_OUT_NORMAL, "%scr3 %s  %s", guest ? "guest " : "", cr3_text,
                xlate_mode_name(paging.mode));
    if (use_ept)
        print_eptp(dbg, "   ", ept.eptp);
    else
        dbg_out(dbg, DBG_OUT_NORMAL, "%s\n", guest ? "   EPT off" : "");
    status = xlate_walk_va(host_phys_read, dbg, &paging, use_ept ? &ept : NULL, va, walk);
    if (status == DBG_OK || status == DBG_E_FAULT) {
        print_walk(dbg, walk, ept.mbec);
        status = DBG_OK;
    }
    free(walk);
    return status;
}

static dbg_status cmd_ept(IN OUT dbg_ctx *dbg, IN OUT cmd_args *args, IN uintptr_t arg)
{
    xlate_ept_walk walk;
    xlate_ept      ept;
    em_x86_vmx     vmx;
    uint64_t       gpa;
    dbg_status     status;

    (void)arg;
    memset(&ept, 0, sizeof ept);
    status = expr_eval(dbg, args, &gpa);
    if (status != DBG_OK)
        return status;
    if (!cmd_at_end(args)) {
        status = expr_eval(dbg, args, &ept.eptp);
        if (status == DBG_OK)
            status = arg_end(args);
        if (status != DBG_OK)
            return status;
    } else {
        status = current_vmx(dbg, &vmx, EM_VMX_V_STATE | EM_VMX_V_CTLS);
        if (status != DBG_OK)
            return status;
        if (!(vmx.flags & EM_VMX_F_EPT))
            return cmd_fail(args, NULL, "EPT is not enabled in cpu %u's current VMCS", dbg->cpu);
        ept.eptp = vmx.eptp;
        ept.mbec = (vmx.proc_ctls2 & EM_VMX_PROC2_MBEC) != 0;
    }
    print_eptp(dbg, "", ept.eptp);
    status = xlate_ept_walk_gpa(host_phys_read, dbg, &ept, gpa, &walk);
    if (status != DBG_OK && status != DBG_E_FAULT)
        return status;
    print_ept_walk(dbg, "", &walk, ept.mbec);
    print_ept_result(dbg, "", &walk, ept.mbec);
    return DBG_OK;
}

static dbg_status cmd_connect(IN OUT dbg_ctx *dbg, IN OUT cmd_args *args, IN uintptr_t arg)
{
    char     host[256];
    char     port_text[16];
    char    *colon;
    unsigned port;

    (void)arg;
    port = 4242;
    if (!arg_word(args, host, sizeof host))
        strcpy(host, "127.0.0.1");
    colon = strrchr(host, ':');
    if (colon && colon == strchr(host, ':')) {
        *colon = '\0';
        port = (unsigned)strtoul(colon + 1, NULL, 10);
    }
    if (arg_word(args, port_text, sizeof port_text))
        port = (unsigned)strtoul(port_text, NULL, 10);
    if (!cmd_at_end(args))
        return cmd_fail(args, NULL, "unexpected '%s'", args->cursor);
    if (port == 0 || port > 65535)
        return cmd_fail(args, NULL, "bad port");
    return dbg_connect(dbg, host, (uint16_t)port);
}

static dbg_status cmd_disconnect(IN OUT dbg_ctx *dbg, IN OUT cmd_args *args, IN uintptr_t arg)
{
    dbg_status status;

    (void)arg;
    status = arg_end(args);
    if (status != DBG_OK)
        return status;
    dbg_disconnect(dbg);
    dbg_out(dbg, DBG_OUT_NORMAL, "disconnected, target left stopped\n");
    return DBG_OK;
}

static dbg_status cmd_detach(IN OUT dbg_ctx *dbg, IN OUT cmd_args *args, IN uintptr_t arg)
{
    dbg_status status;

    (void)arg;
    status = arg_end(args);
    if (status != DBG_OK)
        return status;
    status = dbg_detach(dbg);
    if (status == DBG_E_UNSUPPORTED)
        return cmd_fail(args, NULL, "the target cannot detach; .disconnect leaves it as it is");
    if (status != DBG_OK)
        return status;
    dbg_out(dbg, DBG_OUT_NORMAL, "detached, target running\n");
    return DBG_OK;
}

static dbg_status cmd_monitor(IN OUT dbg_ctx *dbg, IN OUT cmd_args *args, IN uintptr_t arg)
{
    (void)arg;
    if (cmd_at_end(args))
        return cmd_fail(args, NULL, "expected a command for the target");
    return dbg_monitor(dbg, args->cursor);
}

static dbg_status cmd_load_address(IN OUT dbg_ctx *dbg, IN OUT cmd_args *args, IN uintptr_t arg)
{
    find_choice *choice;
    const char  *addr_at;
    uint64_t     addr;
    dbg_status   status;

    (void)arg;
    cmd_skip_ws(args);
    addr_at = args->cursor;
    status = eval_word(dbg, args, &addr);
    if (status != DBG_OK)
        return status;
    if (!dbg_cpu_stopped(dbg, dbg_current_cpu(dbg)))
        return dbg_get_state(dbg) == DBG_STATE_DISCONNECTED ? DBG_E_DISCONNECTED : DBG_E_RUNNING;
    choice = malloc(sizeof *choice);
    if (!choice)
        return DBG_E_NOMEM;
    memset(choice, 0, sizeof *choice);
    status = find_image(dbg, addr, choice);
    if (status == DBG_OK) {
        if (choice->chosen)
            status = dbg_sym_load(dbg, choice->file, choice->base);
        else if (choice->candidates)
            status = cmd_fail(args, addr_at, "%d candidates and none is recommended; run one of "
                              "the load lines above", choice->candidates);
        else
            status = cmd_fail(args, addr_at, "no symbol file found for %" PRIx64, addr);
    }
    free(choice);
    return status;
}

static const cmd_def load_address_def = {
    "load", cmd_load_address, 0, CMD_TARGET | CMD_VM, NULL, NULL
};

static bool is_plain_name(IN const char *text)
{
    const char *cursor;

    for (cursor = text; *cursor; cursor++)
        if (!isalnum((unsigned char)*cursor) && *cursor != '_' && *cursor != '-')
            return false;
    return !reg_find(text, strlen(text));
}

static dbg_status load_name_or_address(IN OUT dbg_ctx *dbg, IN OUT cmd_args *args,
                                       IN const char *word_at, IN const char *word)
{
    dbg_status status;

    if (*word_at == '"' || found_image_named(dbg, word) ||
        (strpbrk(word, "./\\:") && !strchr(word, '!')))
        return dbg_sym_load_found(dbg, word);
    args->cursor = word_at;
    status = run_def(dbg, args, &load_address_def, CMD_SPACE_AUTO);
    if (status == DBG_OK || args->cursor != word_at || !is_plain_name(word))
        return status;
    args->err_at = NULL;
    args->err[0] = '\0';
    return dbg_sym_load_found(dbg, word);
}

static dbg_status cmd_load_syms(IN OUT dbg_ctx *dbg, IN OUT cmd_args *args, IN uintptr_t arg)
{
    char        path[512];
    const char *path_at;
    const char *end_at;
    uint64_t    base;
    uint64_t    end;
    dbg_status  status;

    (void)arg;
    cmd_skip_ws(args);
    path_at = args->cursor;
    /* parse the symbol filename */
    status = arg_path(args, path, sizeof path);
    if (status != DBG_OK)
        return status;
    if (!path[0])
        return cmd_fail(args, path_at, "expected a symbol file");
    if (cmd_at_end(args))
        return load_name_or_address(dbg, args, path_at, path);
    /* parse the base address(can be an expression) */
    status = expr_eval(dbg, args, &base);
    if (status != DBG_OK)
        return status;
    /* if there is no end address, load the symbol at base address without a lookup */
    if (cmd_at_end(args))
        return dbg_sym_load(dbg, path, base);
    end_at = args->cursor;
    /* parse the base end address(can be an expression) */
    status = expr_eval(dbg, args, &end);
    if (status == DBG_OK)
        status = arg_end(args);
    if (status != DBG_OK)
        return status;
    if (end < base)
        return cmd_fail(args, end_at, "end address is below the start address");
    if (!dbg_cpu_stopped(dbg, dbg_current_cpu(dbg)))
        return cmd_fail(args, path_at, "scanning needs a stopped target");
    return dbg_sym_scan(dbg, path, base, end);
}

static bool same_name(IN const char *left, IN const char *right)
{
    while (*left && tolower((unsigned char)*left) == tolower((unsigned char)*right)) {
        left++;
        right++;
    }
    return *left == '\0' && *right == '\0';
}

static bool module_loaded(IN const dbg_ctx *dbg, IN const char *name)
{
    int index;

    for (index = 0; index < dbg_module_count(dbg); index++)
        if (same_name(dbg_module_get(dbg, index)->name, name))
            return true;
    return false;
}

/* unload <module|addr|*>: a name as lm shows it, an address inside the module, or all. */
static dbg_status cmd_unload(IN OUT dbg_ctx *dbg, IN OUT cmd_args *args, IN uintptr_t arg)
{
    const dbg_module *module;
    const char       *arg_at;
    char              word[256];
    uint64_t          addr;
    dbg_status        status;
    int               index;
    int               found;
    bool              named;

    (void)arg;
    named = false;
    cmd_skip_ws(args);
    arg_at = args->cursor;
    if (!arg_word(args, word, sizeof word))
        return cmd_fail(args, NULL, "expected a module name, an address in it, or *");
    if (cmd_at_end(args)) {
        if (!strcmp(word, "*")) {
            if (!dbg_module_count(dbg))
                dbg_out(dbg, DBG_OUT_NORMAL, "no symbols loaded\n");
            while (dbg_module_count(dbg))
                dbg_sym_unload(dbg, dbg_module_count(dbg) - 1);
            return DBG_OK;
        }
        found = -1;
        for (index = 0; index < dbg_module_count(dbg); index++) {
            if (!same_name(dbg_module_get(dbg, index)->name, word))
                continue;
            if (found >= 0)
                return cmd_fail(args, arg_at, "%s is loaded more than once; add the address of "
                                "one: unload %s <addr> (see lm)", word, word);
            found = index;
        }
        if (found >= 0)
            return dbg_sym_unload(dbg, found);
    } else if (module_loaded(dbg, word)) {
        named = true;
        arg_at = args->cursor;
    }

    /* Not a module name: an address (expression) inside one. */
    args->cursor = arg_at;
    status = expr_eval(dbg, args, &addr);
    if (status == DBG_OK)
        status = arg_end(args);
    if (status != DBG_OK)
        return status;
    for (index = 0; index < dbg_module_count(dbg); index++) {
        module = dbg_module_get(dbg, index);
        if (named && !same_name(module->name, word))
            continue;
        if (addr >= module->base && addr < module->end)
            return dbg_sym_unload(dbg, index);
    }
    if (named)
        return cmd_fail(args, arg_at, "%s is not loaded at %" PRIx64 " (see lm)", word, addr);
    return cmd_fail(args, arg_at, "no loaded module at %" PRIx64 " (see lm)", addr);
}

#define CALL_CONV_NAMES "auto, cdecl, stdcall, fastcall, thiscall, regparm3, ms or sysv"

static dbg_status cmd_call_conv(IN OUT dbg_ctx *dbg, IN OUT cmd_args *args, IN uintptr_t arg)
{
    const char *module_at;
    const char *conv_at;
    char        module_name[256];
    char        conv_name[32];
    uint8_t     conv;
    dbg_status  status;
    int         index;
    int         found;

    (void)arg;
    if (cmd_at_end(args)) {
        dbg_out(dbg, DBG_OUT_NORMAL, "default: %s\n",
                value_call_conv_name(dbg->call_conv_default));
        for (index = 0; index < dbg->module_count; index++)
            if (dbg->modules[index].call_conv_override)
                dbg_out(dbg, DBG_OUT_NORMAL, "%s: %s\n", dbg->modules[index].pub.name,
                        value_call_conv_name(dbg->modules[index].call_conv_override));
        return DBG_OK;
    }
    cmd_skip_ws(args);
    module_at = args->cursor;
    arg_word(args, module_name, sizeof module_name);
    if (cmd_at_end(args)) {
        if (!value_call_conv_find(module_name, strlen(module_name), &conv))
            return cmd_fail(args, module_at, "unknown calling convention '%s' (" CALL_CONV_NAMES
                            ")", module_name);
        dbg->call_conv_default = conv;
        return DBG_OK;
    }
    cmd_skip_ws(args);
    conv_at = args->cursor;
    arg_word(args, conv_name, sizeof conv_name);
    status = arg_end(args);
    if (status != DBG_OK)
        return status;
    if (!value_call_conv_find(conv_name, strlen(conv_name), &conv))
        return cmd_fail(args, conv_at, "unknown calling convention '%s' (" CALL_CONV_NAMES ")",
                        conv_name);
    found = 0;
    for (index = 0; index < dbg->module_count; index++) {
        if (!same_name(dbg->modules[index].pub.name, module_name))
            continue;
        dbg->modules[index].call_conv_override = conv;
        found++;
    }
    if (!found)
        return cmd_fail(args, module_at, "no module named '%s' has symbols (see lm)", module_name);
    return DBG_OK;
}

static dbg_status cmd_lm(IN dbg_ctx *dbg, IN OUT cmd_args *args, IN uintptr_t arg)
{
    const dbg_module *module;
    char              base_text[24];
    char              end_text[24];
    dbg_status        status;
    int               index;

    (void)arg;
    status = arg_end(args);
    if (status != DBG_OK)
        return status;
    if (!dbg_module_count(dbg))
        dbg_out(dbg, DBG_OUT_NORMAL, "no symbols loaded (use load)\n");
    for (index = 0; index < dbg_module_count(dbg); index++) {
        module = dbg_module_get(dbg, index);
        hex64(base_text, sizeof base_text, module->base);
        hex64(end_text, sizeof end_text, module->end);
        dbg_out(dbg, DBG_OUT_NORMAL, "%s %s  %-20s %6u functions %7u lines  %s\n", base_text,
                end_text, module->name, module->function_count, module->line_count,
                module->symbol_file);
    }
    return DBG_OK;
}

static void print_inline_chain(IN OUT dbg_ctx *dbg, IN uint64_t addr)
{
    const sym_module *module;
    const sym_inline *site;
    uint32_t          index;
    uint32_t          depth;

    module = sym_module_at(dbg, addr);
    if (!module)
        return;
    depth = 0;
    for (index = sym_inline_at(module, addr); index != SYM_NO_INLINE && depth < module->inline_count;
         index = site->parent, depth++) {
        site = &module->inlines[index];
        if (site->call_file < module->file_count)
            dbg_out(dbg, DBG_OUT_NORMAL, "  inlined %s, called from %s(%u)\n", site->name,
                    module->files[site->call_file].path, site->call_line);
        else
            dbg_out(dbg, DBG_OUT_NORMAL, "  inlined %s\n", site->name);
    }
}

static dbg_status cmd_ln(IN OUT dbg_ctx *dbg, IN OUT cmd_args *args, IN uintptr_t arg)
{
    dbg_source source;
    char       name[160];
    char       addr_text[24];
    uint64_t   addr;
    dbg_status status;

    (void)arg;
    if (cmd_at_end(args)) {
        if (!dbg_cpu_stopped(dbg, dbg_current_cpu(dbg)))
            return cmd_fail(args, NULL, "expected an address");
        addr = dbg_pc(dbg);
    } else {
        status = expr_eval(dbg, args, &addr);
        if (status == DBG_OK)
            status = arg_end(args);
        if (status != DBG_OK)
            return status;
    }
    hex64(addr_text, sizeof addr_text, addr);
    if (!dbg_sym_format(dbg, addr, name, sizeof name)) {
        dbg_out(dbg, DBG_OUT_NORMAL, "%s: no symbol\n", addr_text);
        return DBG_OK;
    }
    dbg_out(dbg, DBG_OUT_NORMAL, "%s %s\n", addr_text, name);
    if (dbg_source_at(dbg, addr, &source))
        dbg_out(dbg, DBG_OUT_NORMAL, "  %s(%u)%s\n", source.file, source.line,
                source.file_found ? "" : " [file not found, see .srcpath]");
    print_inline_chain(dbg, addr);
    return DBG_OK;
}

static const char *file_name(IN const char *path)
{
    const char *cursor;
    const char *name;

    name = path;
    for (cursor = path; *cursor; cursor++)
        if (*cursor == '/' || *cursor == '\\' || *cursor == ':')
            name = cursor + 1;
    return name;
}

/* load takes the path as one argument, so quote a path that has a space in it. */
static void load_path(IN const char *path, OUT char *buf, IN size_t cap)
{
    if (strchr(path, ' '))
        snprintf(buf, cap, "\"%s\"", path);
    else
        snprintf(buf, cap, "%s", path);
}

static void print_find_match(IN dbg_ctx *dbg, IN const dbg_find_match *match, IN const char *note)
{
    char        path[DBG_FIND_PATH + 4];
    const char *name;

    name = file_name(match->file);
    load_path(match->file, path, sizeof path);
    if (match->is_pe)
        dbg_out(dbg, DBG_OUT_NORMAL, "load %s %" PRIx64 "        ; %s offset 0x%" PRIx64
                " rva 0x%x%s%s\n", path, match->base, name, match->offset, match->rva,
                match->aligned ? "" : " (unaligned base)", note);
    else if (match->is_elf)
        dbg_out(dbg, DBG_OUT_NORMAL, "load %s %" PRIx64 "        ; %s offset 0x%" PRIx64
                " vaddr %" PRIx64 ", ELF load bias %" PRIx64 "%s%s\n", path,
                match->base, name, match->offset, match->vaddr, match->base,
                match->aligned ? "" : " (unaligned bias)", note);
    else
        dbg_out(dbg, DBG_OUT_NORMAL, "load %s %" PRIx64 "        ; %s offset 0x%" PRIx64
                " (not a PE image)%s\n", path, match->base, name, match->offset, note);
}

static int recommended_match(IN const dbg_find_match *matches, IN int count, OUT int *aligned)
{
    int best;
    int index;

    *aligned = 0;
    best = -1;
    for (index = 0; index < count; index++) {
        if (matches[index].aligned) {
            (*aligned)++;
            best = index;
        }
    }
    /* one file with an aligned base among several is the one to load. */
    return count < 2 || *aligned != 1 ? -1 : best;
}

static void choose_match(IN const dbg_find_match *matches, IN int count, OUT find_choice *choice)
{
    int aligned;
    int best;

    best = count == 1 ? 0 : recommended_match(matches, count, &aligned);
    choice->candidates = count;
    choice->chosen = best >= 0;
    if (!choice->chosen)
        return;
    snprintf(choice->file, sizeof choice->file, "%s", matches[best].file);
    choice->base = matches[best].base;
}

static void print_find_matches(IN dbg_ctx *dbg, IN const dbg_find_match *matches,
                               IN int count, IN int max)
{
    int shown;
    int aligned;
    int best;
    int pass;
    int index;

    shown = count < max ? count : max;
    best = recommended_match(matches, shown, &aligned);
    for (pass = 0; pass < 2; pass++)
        for (index = 0; index < shown; index++)
            if (matches[index].aligned == (pass == 0))
                print_find_match(dbg, &matches[index], index == best ? " (recommended)" : "");
    if (count > shown)
        dbg_out(dbg, DBG_OUT_NORMAL, "... %d more\n", count - shown);
    if (shown > 1 && best < 0) {
        if (aligned > 1)
            dbg_out(dbg, DBG_OUT_NORMAL, "  %d of the files have an aligned base: load one, then "
                    "check with ln that other addresses in the module give the names you "
                    "expect\n", aligned);
        else
            dbg_out(dbg, DBG_OUT_NORMAL, "  no file has an aligned base: search more bytes with "
                    "find <addr> <ext> L<n> to tell the files apart\n");
    }
}

static dbg_status eval_word(IN OUT dbg_ctx *dbg, IN OUT cmd_args *args, OUT uint64_t *number)
{
    cmd_args   word_args;
    char       word[128];
    size_t     len;
    dbg_status status;

    len = 0;
    cmd_skip_ws(args);
    while (args->cursor[len] && args->cursor[len] != ' ' && args->cursor[len] != '\t')
        len++;
    if (len >= sizeof word)
        return cmd_fail(args, NULL, "address expression too long");
    memcpy(word, args->cursor, len);
    word[len] = '\0';
    word_args.line = word;
    word_args.cursor = word;
    word_args.err_at = NULL;
    word_args.err[0] = '\0';
    word_args.cpus = NULL;
    word_args.reported = false;
    status = expr_eval(dbg, &word_args, number);
    if (status == DBG_OK && !cmd_at_end(&word_args))
        status = cmd_fail(&word_args, NULL, "unexpected '%s'", word_args.cursor);
    if (status != DBG_OK) {
        if (word_args.err[0]) {
            args->err_at = args->cursor + (word_args.err_at - word);
            memcpy(args->err, word_args.err, sizeof args->err);
        }
        return status;
    }
    args->cursor += len;
    return DBG_OK;
}

static const char *image_format_name(IN dbg_image_format format)
{
    switch (format) {
        case DBG_IMAGE_PE:
            return "PE";
        case DBG_IMAGE_TE:
            return "TE";
        case DBG_IMAGE_ELF:
            return "ELF";
        case DBG_IMAGE_NONE:
            break;
    }
    return "?";
}

static void describe_image(IN const dbg_image *image, OUT char *detail, IN size_t cap)
{
    size_t   len;
    uint32_t index;

    len = 0;
    detail[0] = '\0';
    if (image->pdb_file[0])
        len += (size_t)snprintf(detail + len, cap - len, ", pdb %s", image->pdb_file);
    if (image->dwarf_file[0] && len < cap)
        len += (size_t)snprintf(detail + len, cap - len, ", dwarf %s", image->dwarf_file);
    if (image->ids_file[0] && len < cap)
        len += (size_t)snprintf(detail + len, cap - len, ", ids %s (fingerprint %016" PRIx64 ")",
                                image->ids_file, image->fingerprint);
    if (image->debug_path[0] && !image->pdb_file[0] && !image->dwarf_file[0] && len < cap)
        len += (size_t)snprintf(detail + len, cap - len, ", debug record %s (not found)",
                                image->debug_path);
    else if (!image->debug_path[0] && image->file[0] && !image->ids_match &&
             strcmp(image->file, image->dwarf_file) && len < cap)
        len += (size_t)snprintf(detail + len, cap - len, ", file %s", image->file);
    if (len >= cap)
        len = cap - 1;
    if (image->build_id_len && len < cap)
        len += (size_t)snprintf(detail + len, cap - len, ", build-id ");
    for (index = 0; index < image->build_id_len && len + 3 < cap; index++)
        len += (size_t)snprintf(detail + len, cap - len, "%02x", image->build_id[index]);
    if (image->header != image->base && len < cap)
        snprintf(detail + len, cap - len, ", header at %" PRIx64, image->header);
}

static dbg_status find_symbol_bytes(IN OUT dbg_ctx *dbg, IN uint64_t addr,
                                    OPT_OUT find_choice *choice)
{
    dbg_find_match *matches;
    int             count;
    int             files;
    dbg_status      status;

    count = 0;
    files = 0;
    matches = malloc(MAX_FIND_MATCHES * sizeof *matches);
    if (!matches)
        return DBG_E_NOMEM;
    dbg_out(dbg, DBG_OUT_NORMAL, "  searching the .elf and .debug files in the symbol and "
            "executable folders for the %u bytes at %" PRIx64 "\n", DEEP_FIND_LEN, addr);
    status = dbg_find_symbols(dbg, addr, DEEP_FIND_LEN, NULL, matches, MAX_FIND_MATCHES, &count,
                              &files);
    if (status == DBG_OK) {
        print_find_matches(dbg, matches, count, MAX_FIND_MATCHES);
        dbg_out(dbg, DBG_OUT_NORMAL, "  %d match%s in %d file%s; find <addr> <ext> searches one "
                "extension, find <addr> <ext> L<n> <dir> one folder\n", count,
                count == 1 ? "" : "es", files, files == 1 ? "" : "s");
        if (choice)
            choose_match(matches, count, choice);
    }
    free(matches);
    return status;
}

static dbg_status find_image(IN OUT dbg_ctx *dbg, IN uint64_t addr, OPT_OUT find_choice *choice)
{
    dbg_image   image;
    char        detail[DBG_FIND_PATH * 4];
    char        path[DBG_FIND_PATH + 4];
    const char *symbols;
    dbg_status  status;

    status = dbg_find_image(dbg, addr, &image);
    if (status != DBG_OK)
        return status;
    if (image.format == DBG_IMAGE_NONE) {
        dbg_out(dbg, DBG_OUT_NORMAL,
                "no image header found from %" PRIx64 " down to %" PRIx64
                " and no .elf/.debug file in the symbol or executable folders is linked at it\n",
                addr, image.lowest);
        return find_symbol_bytes(dbg, addr, choice);
    }
    if (!image.contains) {
        dbg_out(dbg, DBG_OUT_NORMAL,
                "%" PRIx64 " is not inside an image: the %s image at %" PRIx64 " ends at %"
                PRIx64 "\n", addr, image_format_name(image.format), image.base,
                image.base + image.size);
        return find_symbol_bytes(dbg, addr, choice);
    }
    describe_image(&image, detail, sizeof detail);
    symbols = dbg_image_symbol_file(&image);
    if (symbols) {
        load_path(image.load_name, path, sizeof path);
        if (image.linked)
            dbg_out(dbg, DBG_OUT_NORMAL, "load %s %" PRIx64 "        ; ELF linked at its "
                    "addresses, code %" PRIx64 "-%" PRIx64 "%s\n", path, image.bias, image.base,
                    image.base + image.size, detail);
        else
            dbg_out(dbg, DBG_OUT_NORMAL, "load %s %" PRIx64 "        ; %s image %" PRIx64 "-%"
                    PRIx64 "%s\n", path, image.bias, image_format_name(image.format), image.base,
                    image.base + image.size, detail);
        if (choice) {
            snprintf(choice->file, sizeof choice->file, "%s", symbols);
            choice->base = image.bias;
            choice->candidates = 1;
            choice->chosen = true;
        }
        return DBG_OK;
    }
    dbg_out(dbg, DBG_OUT_NORMAL,
            "%s image %" PRIx64 "-%" PRIx64 "%s, with no symbol file of its own%s\n",
            image_format_name(image.format), image.base, image.base + image.size, detail,
            image.name[0] ? "" : " and no debug record or matching file to name it");
    return find_symbol_bytes(dbg, addr, choice);
}

static dbg_status cmd_find_module(IN OUT dbg_ctx *dbg, IN OUT cmd_args *args, IN uintptr_t arg)
{
    dbg_find_match *matches;
    char            extension[32];
    char            dirs[MAX_LINE];
    const char     *extension_at;
    uint64_t        addr;
    uint64_t        len;
    int             count;
    int             files;
    dbg_status      status;

    (void)arg;
    len = 0x40;
    dirs[0] = '\0';
    count = 0;
    files = 0;
    status = eval_word(dbg, args, &addr);
    if (status != DBG_OK)
        return status;
    if (cmd_at_end(args))
        return find_image(dbg, addr, NULL);
    cmd_skip_ws(args);
    extension_at = args->cursor;
    status = arg_path(args, extension, sizeof extension);
    if (status != DBG_OK)
        return status;
    if (!extension[0])
        return cmd_fail(args, extension_at, "expected a file extension, like .efi");
    cmd_skip_ws(args);
    if ((*args->cursor == 'l' || *args->cursor == 'L') &&
        isxdigit((unsigned char)args->cursor[1])) {
        args->cursor++;
        status = expr_eval(dbg, args, &len);
        if (status != DBG_OK)
            return status;
    }
    if (!cmd_at_end(args)) {
        status = arg_path(args, dirs, sizeof dirs);
        if (status == DBG_OK)
            status = arg_end(args);
        if (status != DBG_OK)
            return status;
    }
    if (len == 0 || len > 0x100)
        return cmd_fail(args, NULL, "length must be 1 to 0x100 bytes");

    matches = malloc(MAX_FIND_MATCHES * sizeof *matches);
    if (!matches)
        return DBG_E_NOMEM;
    status = dbg_find(dbg, addr, (uint32_t)len, extension, dirs, matches, MAX_FIND_MATCHES,
                      &count, &files);
    if (status == DBG_OK) {
        print_find_matches(dbg, matches, count, MAX_FIND_MATCHES);
        dbg_out(dbg, DBG_OUT_NORMAL, "%d match%s in %d file%s\n", count, count == 1 ? "" : "es",
                files, files == 1 ? "" : "s");
    }
    free(matches);
    return status;
}

typedef struct stack_listing {
    dbg_ctx *dbg;
    unsigned mode;
    bool     args;
} stack_listing;

static void print_param(IN void *user, IN const dbg_local *local)
{
    dbg_out((dbg_ctx *)user, DBG_OUT_NORMAL, "      %-24s %-20s = %s\n", local->type, local->name,
            local->value);
}

static void home_space(IN OUT dbg_ctx *dbg, IN const dbg_frame *frame, OUT char *buf,
                       IN size_t cap)
{
    uint64_t slots[4];
    char     text[4][24];
    uint32_t done;
    uint32_t index;

    done = 0;
    if (!frame->have_caller_sp ||
        dbg_read_mem(dbg, EM_SPACE_VIRT, frame->caller_sp, slots, sizeof slots, &done) != DBG_OK ||
        done != sizeof slots) {
        snprintf(buf, cap, "%-71s", "(not available)");
        return;
    }
    for (index = 0; index < 4; index++)
        hex64(text[index], sizeof text[index], slots[index]);
    snprintf(buf, cap, "%s %s %s %s", text[0], text[1], text[2], text[3]);
}

static bool print_frame(IN OUT void *user, IN const dbg_frame *frame)
{
    stack_listing *listing;
    char           site[160];
    char           sp_text[24];
    char           return_text[24];
    char           args[96];

    listing = user;
    if (!dbg_frame_format(listing->dbg, frame, site, sizeof site))
        snprintf(site, sizeof site, "0x%016" PRIx64, frame->pc);
    if (listing->mode == STACK_CALLS) {
        dbg_out(listing->dbg, DBG_OUT_NORMAL, "%02x %s\n", frame->number, site);
    } else {
        hex64(sp_text, sizeof sp_text, frame->sp);
        if (frame->have_return)
            hex64(return_text, sizeof return_text, frame->return_addr);
        else
            snprintf(return_text, sizeof return_text, "????????`????????");
        if (listing->args) {
            home_space(listing->dbg, frame, args, sizeof args);
            dbg_out(listing->dbg, DBG_OUT_NORMAL, "%02x %s %s : %s : %s\n", frame->number,
                    sp_text, return_text, args, site);
        } else {
            dbg_out(listing->dbg, DBG_OUT_NORMAL, "%02x %s %s %s\n", frame->number, sp_text,
                    return_text, site);
        }
    }
    if (listing->mode == STACK_VERBOSE)
        dbg_frame_params(listing->dbg, frame, print_param, listing->dbg);
    if (!frame->have_caller_sp && !frame->is_inline)
        dbg_out(listing->dbg, DBG_OUT_NORMAL,
                "   (no unwind information here: load the module's symbols with load)\n");
    return true;
}

static dbg_status cmd_stack(IN OUT dbg_ctx *dbg, IN OUT cmd_args *args, IN uintptr_t arg)
{
    stack_listing listing;
    uint64_t      count;
    dbg_status    status;

    count = MAX_STACK_FRAMES;
    if (!cmd_at_end(args)) {
        status = expr_eval(dbg, args, &count);
        if (status == DBG_OK)
            status = arg_end(args);
        if (status != DBG_OK)
            return status;
        if (count == 0 || count > MAX_STACK_FRAMES)
            return cmd_fail(args, NULL, "frame count must be 1 to 0x%x", MAX_STACK_FRAMES);
    }
    listing.dbg = dbg;
    listing.mode = (unsigned)arg;
    listing.args = arg == STACK_VERBOSE && dbg_get_cpu_mode(dbg) == DBG_MODE_LONG64;
    if (arg == STACK_CALLS)
        dbg_out(dbg, DBG_OUT_NORMAL, " # Call Site\n");
    else if (listing.args)
        dbg_out(dbg, DBG_OUT_NORMAL, " # Child-SP          RetAddr           : Args to Child"
                "                                                           : Call Site\n");
    else
        dbg_out(dbg, DBG_OUT_NORMAL, " # Child-SP          RetAddr           Call Site\n");
    return dbg_stack_walk(dbg, (uint32_t)count, print_frame, &listing);
}

static dbg_status cmd_frame(IN OUT dbg_ctx *dbg, IN OUT cmd_args *args, IN uintptr_t arg)
{
    stack_listing listing;
    dbg_frame     frame;
    uint64_t      number;
    dbg_status    status;
    bool          show_regs;

    (void)arg;
    show_regs = false;
    cmd_skip_ws(args);
    if (args->cursor[0] == '/' && (args->cursor[1] == 'r' || args->cursor[1] == 'R') &&
        (!args->cursor[2] || args->cursor[2] == ' ' || args->cursor[2] == '\t')) {
        show_regs = true;
        args->cursor += 2;
        cmd_skip_ws(args);
    }
    if (!cmd_at_end(args)) {
        status = expr_eval(dbg, args, &number);
        if (status == DBG_OK)
            status = arg_end(args);
        if (status != DBG_OK)
            return status;
        if (number >= MAX_STACK_FRAMES || dbg_set_frame(dbg, (uint32_t)number) != DBG_OK)
            return cmd_fail(args, NULL, "no frame %" PRIx64 " (see k)", number);
    }
    status = dbg_frame_info(dbg, &frame);
    if (status != DBG_OK)
        return status;
    listing.dbg = dbg;
    listing.mode = STACK_PLAIN;
    listing.args = false;
    print_frame(&listing, &frame);
    if (show_regs)
        print_frame_regs(dbg, false);
    return DBG_OK;
}

static const dbg_snap *snap_with_id(IN const dbg_ctx *dbg, IN uint32_t id)
{
    int index;

    for (index = 0; index < dbg_snap_count(dbg); index++)
        if (dbg_snap_get(dbg, index)->id == id)
            return dbg_snap_get(dbg, index);
    return NULL;
}

static dbg_status arg_snapshot(IN const dbg_ctx *dbg, IN OUT cmd_args *args,
                               OUT dbg_snap *snap)
{
    const dbg_snap *found;
    const char     *number_at;
    char           *number_end;
    unsigned long   number;
    dbg_status      status;

    cmd_skip_ws(args);
    number_at = args->cursor;
    if (!isdigit((unsigned char)*args->cursor))
        return cmd_fail(args, NULL, "expected a snapshot number (see snaplist)");
    number = strtoul(args->cursor, &number_end, 10);
    args->cursor = number_end;
    status = arg_end(args);
    if (status != DBG_OK)
        return status;
    found = snap_with_id(dbg, (uint32_t)number);
    if (!found)
        return cmd_fail(args, number_at, "no snapshot %lu (see snaplist)", number);
    *snap = *found;
    return DBG_OK;
}

static dbg_status cmd_save(IN OUT dbg_ctx *dbg, IN OUT cmd_args *args, IN uintptr_t arg)
{
    const dbg_snap *saved;
    char            name[DBG_SNAP_NAME];
    uint32_t        id;
    bool            existed;
    int             index;
    dbg_status      status;

    (void)arg;
    name[0] = '\0';
    if (!cmd_at_end(args)) {
        status = arg_path(args, name, sizeof name);
        if (status != DBG_OK)
            return status;
    }
    existed = false;
    for (index = 0; name[0] && index < dbg_snap_count(dbg); index++)
        existed = existed || !strcmp(dbg_snap_get(dbg, index)->name, name);
    status = dbg_snap_save(dbg, name[0] ? name : NULL, &id);
    if (status == DBG_E_UNSUPPORTED)
        return cmd_fail(args, NULL, "the target cannot save snapshots");
    if (status != DBG_OK)
        return status;
    saved = snap_with_id(dbg, id);
    if (saved)
        dbg_out(dbg, DBG_OUT_NORMAL, "%s snapshot %u '%s' (vm id %s)\n",
                existed ? "updated" : "saved", saved->id, saved->name, saved->vm_id);
    return DBG_OK;
}

static dbg_status cmd_load(IN OUT dbg_ctx *dbg, IN OUT cmd_args *args, IN uintptr_t arg)
{
    dbg_snap   snap;
    dbg_status status;

    (void)arg;
    if (!dbg_target_supports(dbg, EM_CMD_SNAP_LOAD))
        return cmd_fail(args, NULL, "the target cannot load snapshots");
    status = arg_snapshot(dbg, args, &snap);
    if (status != DBG_OK)
        return status;
    dbg_out(dbg, DBG_OUT_NORMAL, "loading snapshot %u '%s' (vm id %s)\n", snap.id, snap.name,
            snap.vm_id);
    status = dbg_snap_load(dbg, snap.id);
    if (status == DBG_E_BADARG)
        return cmd_fail(args, NULL, "snapshot %u is no longer on the target, run snaplist",
                        snap.id);
    return status;
}

static dbg_status cmd_snapdel(IN OUT dbg_ctx *dbg, IN OUT cmd_args *args, IN uintptr_t arg)
{
    dbg_snap   snap;
    dbg_status status;

    (void)arg;
    if (!dbg_target_supports(dbg, EM_CMD_SNAP_DELETE))
        return cmd_fail(args, NULL, "the target cannot delete snapshots");
    status = arg_snapshot(dbg, args, &snap);
    if (status != DBG_OK)
        return status;
    status = dbg_snap_delete(dbg, snap.id);
    if (status == DBG_E_BADARG)
        return cmd_fail(args, NULL, "snapshot %u is no longer on the target, run snaplist",
                        snap.id);
    if (status == DBG_OK)
        dbg_out(dbg, DBG_OUT_NORMAL, "deleted snapshot %u '%s' (vm id %s)\n", snap.id, snap.name,
                snap.vm_id);
    return status;
}

static dbg_status cmd_snapshots(IN OUT dbg_ctx *dbg, IN OUT cmd_args *args, IN uintptr_t arg)
{
    const dbg_snap *snap;
    struct tm      *local;
    time_t          seconds;
    char            saved_at[32];
    int             index;
    dbg_status      status;

    (void)arg;
    if (!dbg_target_supports(dbg, EM_CMD_SNAP_LIST))
        return cmd_fail(args, NULL, "the target cannot list snapshots");
    status = dbg_snap_list(dbg);
    if (status != DBG_OK)
        return status;
    if (!dbg_snap_count(dbg)) {
        dbg_out(dbg, DBG_OUT_NORMAL, "no snapshots\n");
        return DBG_OK;
    }
    dbg_out(dbg, DBG_OUT_NORMAL, "   # %-8s %-19s  %s\n", "vm id", "saved at", "name");
    for (index = 0; index < dbg_snap_count(dbg); index++) {
        snap = dbg_snap_get(dbg, index);
        snprintf(saved_at, sizeof saved_at, "-");
        if (snap->saved_at) {
            seconds = (time_t)snap->saved_at;
            local = localtime(&seconds);
            if (local)
                strftime(saved_at, sizeof saved_at, "%Y-%m-%d %H:%M:%S", local);
        }
        dbg_out(dbg, DBG_OUT_NORMAL, "%4u %-8s %-19s  %s\n", snap->id, snap->vm_id, saved_at,
                snap->name);
    }
    return DBG_OK;
}

static dbg_status cmd_dx(IN OUT dbg_ctx *dbg, IN OUT cmd_args *args, IN uintptr_t arg)
{
    (void)arg;
    return value_dx(dbg, args);
}

static dbg_status cmd_dt(IN OUT dbg_ctx *dbg, IN OUT cmd_args *args, IN uintptr_t arg)
{
    (void)arg;
    return value_dt(dbg, args);
}

static dbg_status cmd_dv(IN OUT dbg_ctx *dbg, IN OUT cmd_args *args, IN uintptr_t arg)
{
    dbg_status status;

    (void)arg;
    status = arg_end(args);
    if (status != DBG_OK)
        return status;
    return value_dv(dbg);
}

typedef struct symbol_listing {
    dbg_ctx *dbg;
    int      printed;
} symbol_listing;

static bool print_symbol(IN OUT void *user, IN const char *module, IN const char *name,
                         IN uint64_t addr)
{
    symbol_listing *listing;
    char            addr_text[24];

    listing = user;
    if (listing->printed >= MAX_SYMBOL_LINES)
        return true;
    hex64(addr_text, sizeof addr_text, addr);
    dbg_out(listing->dbg, DBG_OUT_NORMAL, "%s %s!%s\n", addr_text, module, name);
    listing->printed++;
    return true;
}

static dbg_status cmd_x(IN dbg_ctx *dbg, IN OUT cmd_args *args, IN uintptr_t arg)
{
    symbol_listing listing;
    char           pattern[256];
    const char    *pattern_at;
    int            count;
    dbg_status     status;

    (void)arg;
    cmd_skip_ws(args);
    pattern_at = args->cursor;
    status = arg_path(args, pattern, sizeof pattern);
    if (status == DBG_OK)
        status = arg_end(args);
    if (status != DBG_OK)
        return status;
    if (!pattern[0])
        return cmd_fail(args, pattern_at, "expected a pattern, like module!func*");
    if (!dbg_module_count(dbg)) {
        dbg_out(dbg, DBG_OUT_NORMAL, "no symbols loaded (use load)\n");
        return DBG_OK;
    }
    listing.dbg = dbg;
    listing.printed = 0;
    count = dbg_sym_enum(dbg, pattern, print_symbol, &listing);
    if (count > listing.printed)
        dbg_out(dbg, DBG_OUT_NORMAL, "... %d more, narrow the pattern\n",
                count - listing.printed);
    dbg_out(dbg, DBG_OUT_NORMAL, "%d symbol%s\n", count, count == 1 ? "" : "s");
    return DBG_OK;
}

static dbg_status cmd_path(IN OUT dbg_ctx *dbg, IN OUT cmd_args *args, IN uintptr_t arg)
{
    char        dirs[MAX_LINE];
    const char *kind;
    dbg_status  status;

    kind = path_kinds[arg];
    if (!cmd_at_end(args)) {
        status = arg_path(args, dirs, sizeof dirs);
        if (status == DBG_OK)
            status = arg_end(args);
        if (status != DBG_OK)
            return status;
        if (arg == PATH_SOURCE)
            status = dbg_set_src_path(dbg, dirs);
        else if (arg == PATH_EXECUTABLE)
            status = dbg_set_exe_path(dbg, dirs);
        else
            status = dbg_set_sym_path(dbg, dirs);
        if (status != DBG_OK)
            return status;
    }
    if (arg == PATH_SOURCE)
        dbg_out(dbg, DBG_OUT_NORMAL, "%s path: %s\n", kind, dbg_get_src_path(dbg));
    else if (arg == PATH_EXECUTABLE)
        dbg_out(dbg, DBG_OUT_NORMAL, "%s path: %s\n", kind, dbg_get_exe_path(dbg));
    else
        dbg_out(dbg, DBG_OUT_NORMAL, "%s path: %s\n", kind, dbg_get_sym_path(dbg));
    return DBG_OK;
}

/* jit [address]: the host code the target's JIT made for a guest address. */
static dbg_status cmd_jit(IN OUT dbg_ctx *dbg, IN OUT cmd_args *args, IN uintptr_t arg)
{
    static const char *const kinds[] = { "", "", "stub" };
    dbg_jit_block block;
    dbg_jit_insn *rows;
    char          addr_text[24];
    char          host_text[24];
    char          bytes[32];
    uint64_t      addr;
    uint32_t      count;
    uint32_t      index;
    uint32_t      byte_index;
    size_t        pos;
    dbg_status    status;

    (void)arg;
    if (cmd_at_end(args)) {
        if (!dbg_cpu_stopped(dbg, dbg_current_cpu(dbg)))
            return cmd_fail(args, NULL, "expected an address");
        addr = dbg_pc(dbg);
    } else {
        status = expr_eval(dbg, args, &addr);
        if (status != DBG_OK)
            return status;
        status = arg_end(args);
        if (status != DBG_OK)
            return status;
    }
    if (!dbg_target_supports(dbg, EM_CMD_JIT)) {
        dbg_out(dbg, DBG_OUT_NORMAL, "the target answers no JIT queries\n");
        return DBG_OK;
    }
    rows = (dbg_jit_insn *)malloc(DBG_JIT_MAX_INSNS * sizeof *rows);
    if (!rows)
        return DBG_E_NOMEM;
    count = 0;
    status = dbg_jit_query(dbg, addr, &block, rows, DBG_JIT_MAX_INSNS, &count);
    if (status != DBG_OK) {
        free(rows);
        return status;
    }
    hex64(addr_text, sizeof addr_text, addr);
    if (block.state != EM_JIT_READY) {
        dbg_out(dbg, DBG_OUT_NORMAL, "%s: %s\n", addr_text,
                block.state == EM_JIT_PENDING ? "a translator holds this address" :
                block.state == EM_JIT_STALE ? "the block is gone" : "no host code yet");
        free(rows);
        return DBG_OK;
    }
    hex64(host_text, sizeof host_text, block.host_addr);
    hex64(addr_text, sizeof addr_text, block.guest_addr);
    dbg_out(dbg, DBG_OUT_NORMAL,
            "host %s, %u bytes (%u before the stubs) <- guest %s, %u bytes, %u instructions%s%s\n",
            host_text, block.host_size, block.body_size, addr_text, block.guest_size,
            block.insn_count, block.step ? ", step block" : "",
            block.fresh ? ", translated for this query" : "");
    for (index = 0; index < count; index++) {
        pos = 0;
        bytes[0] = '\0';
        for (byte_index = 0; byte_index < rows[index].insn.len && pos + 3 < sizeof bytes;
             byte_index++)
            pos += (size_t)snprintf(bytes + pos, sizeof bytes - pos, "%02x",
                                    rows[index].insn.bytes[byte_index]);
        hex64(host_text, sizeof host_text, rows[index].insn.addr);
        if (rows[index].first) {
            hex64(addr_text, sizeof addr_text, rows[index].guest_addr);
            dbg_out(dbg, DBG_OUT_NORMAL, "%s:\n", addr_text);
        }
        dbg_out(dbg, DBG_OUT_NORMAL, "  %s %-16s %s %s\n", host_text, bytes,
                rows[index].insn.text, kinds[rows[index].kind]);
    }
    free(rows);
    return DBG_OK;
}

static dbg_status cmd_help(IN dbg_ctx *dbg, IN cmd_args *args, IN uintptr_t arg);

static const cmd_def commands[] = {
    { "g",           cmd_go,         0,                       CMD_STOPPED | CMD_RUN,
      "g",                          "continue" },
    { "wake",        cmd_wake,       0,                       CMD_STOPPED | CMD_RUN,
      "wake",                       "run every processor until this one executes an instruction" },
    { "hold",        cmd_hold,       1,                       CMD_STOPPED | CMD_RUN,
      "hold",                       "keep this processor where it is while the others run" },
    { "unhold",      cmd_hold,       0,                       CMD_STOPPED | CMD_RUN,
      "unhold",                     "let a held processor run again" },
    { "t",           cmd_step,       STEP_INTO,               CMD_STOPPED | CMD_REPEAT | CMD_RUN,
      "t",                          "step into (one instruction)" },
    { "t-",          cmd_back,       BACK_STEP,               CMD_STOPPED | CMD_REPEAT | CMD_RUN,
      "t-",                         "step back one instruction (a target that replays a recording)" },
    { "g-",          cmd_back,       BACK_CONTINUE,           CMD_STOPPED | CMD_RUN,
      "g-",                         "go back to the last breakpoint hit, or to the start of the recording" },
    { "p",           cmd_step,       STEP_OVER,               CMD_STOPPED | CMD_REPEAT | CMD_RUN,
      "p",                          "step over calls, int, syscall, rep" },
    { "gu",          cmd_step,       STEP_OUT,                CMD_STOPPED | CMD_RUN,
      "gu",                         "step out: run to the return address of this function" },
    { "ts",          cmd_step,       STEP_LINE_INTO,          CMD_STOPPED | CMD_REPEAT | CMD_RUN,
      "ts",                         "step into, one source line" },
    { "ps",          cmd_step,       STEP_LINE_OVER,          CMD_STOPPED | CMD_REPEAT | CMD_RUN,
      "ps",                         "step over, one source line" },
    { "pc",          cmd_step,       STEP_TO_CALL,            CMD_STOPPED | CMD_REPEAT | CMD_RUN,
      "pc",                         "run to the next call instruction" },
    { "ph",          cmd_step,       STEP_TO_BRANCH,          CMD_STOPPED | CMD_REPEAT | CMD_RUN,
      "ph",                         "run to the next branch, call or return" },
    { "l+t",         cmd_source_mode, 1,                      0,
      "l+t",                        "t, p, F10 and F11 step by source line" },
    { "l-t",         cmd_source_mode, 0,                      0,
      "l-t",                        "t, p, F10 and F11 step by instruction" },
    { ".vmstep",     cmd_vm_step_mode, 0,                     0,
      ".vmstep [stay|follow]",      "steps across VM entry / exit stay in the host or guest, "
                                    "or follow the cpu" },
    { "jit",         cmd_jit,        0,                       CMD_STOPPED,
      "jit [address]",              "host code the target's JIT made for a guest address" },
    { "u",           cmd_unasm,      0,                       CMD_TARGET | CMD_REPEAT | CMD_VM | CMD_HOST | CMD_PC_DEFAULT,
      "u [addr] [L count]",         "disassemble" },
    { "ub",          cmd_unasm_back, 0,                       CMD_TARGET | CMD_REPEAT | CMD_VM | CMD_HOST | CMD_PC_DEFAULT,
      "ub [addr] [L count]",        "disassemble the instructions before addr (pc); uses "
                                    "symbols / .pdata to find where they start" },
    { "pause",       cmd_pause,      0,                       CMD_TARGET,
      "pause",                      "pause the running target" },
    { "bp",          cmd_bp,         0,                       CMD_CPU_FILTER | CMD_VM | CMD_HOST,
      "bp <addr> [\"cond\"]",        "add an execute breakpoint (~<n> bp: only processor n "
                                    "stops); it stops only when the dx condition is true" },
    { "ba",          cmd_ba,         0,                       CMD_CPU_FILTER,
      "ba <e|r|w|a> <size> <addr> [\"cond\"]", "add a data / hardware breakpoint" },
    { "bl",          cmd_bl,         0,                       0,
      "bl",                         "list breakpoints" },
    { "bc",          cmd_bc,         0,                       0,
      "bc <n...|*>",                "clear breakpoints" },
    { "bd",          cmd_bc,         1,                       0,
      "bd <n...|*>",                "disable breakpoints" },
    { "be",          cmd_bc,         2,                       0,
      "be <n...|*>",                "enable breakpoints" },
    { "r",           cmd_reg,        0,                       CMD_STOPPED | CMD_VM,
      "r [reg[=expr]]",             "show registers (of the .frame frame), or set one" },
    { "db",          cmd_dump,       MEM_ARG(1, FMT_HEX, 0),     CMD_TARGET | CMD_REPEAT | CMD_VM | CMD_HOST,
      "db [range]",                 "dump bytes" },
    { "dw",          cmd_dump,       MEM_ARG(2, FMT_HEX, 0),     CMD_TARGET | CMD_REPEAT | CMD_VM | CMD_HOST,
      "dw [range]",                 "dump words" },
    { "dd",          cmd_dump,       MEM_ARG(4, FMT_HEX, 0),     CMD_TARGET | CMD_REPEAT | CMD_VM | CMD_HOST,
      "dd [range]",                 "dump dwords" },
    { "dq",          cmd_dump,       MEM_ARG(8, FMT_HEX, 0),     CMD_TARGET | CMD_REPEAT | CMD_VM | CMD_HOST,
      "dq [range]",                 "dump qwords" },
    { "da",          cmd_dump,       MEM_ARG(1, FMT_ASCII, 0),   CMD_TARGET | CMD_VM | CMD_HOST,
      "da [range]",                 "dump an ASCII string" },
    { "du",          cmd_dump,       MEM_ARG(2, FMT_UNICODE, 0), CMD_TARGET | CMD_VM | CMD_HOST,
      "du [range]",                 "dump a UTF-16 string" },
    { "!db",         cmd_dump,       MEM_ARG(1, FMT_HEX, 1),     CMD_TARGET | CMD_REPEAT | CMD_VM | CMD_HOST,
      "!db [range]",                "dump bytes at a physical address" },
    { "!dw",         cmd_dump,       MEM_ARG(2, FMT_HEX, 1),     CMD_TARGET | CMD_REPEAT | CMD_VM | CMD_HOST,
      "!dw [range]",                "dump words at a physical address" },
    { "!dd",         cmd_dump,       MEM_ARG(4, FMT_HEX, 1),     CMD_TARGET | CMD_REPEAT | CMD_VM | CMD_HOST,
      "!dd [range]",                "dump dwords at a physical address" },
    { "!dq",         cmd_dump,       MEM_ARG(8, FMT_HEX, 1),     CMD_TARGET | CMD_REPEAT | CMD_VM | CMD_HOST,
      "!dq [range]",                "dump qwords at a physical address" },
    { "eb",          cmd_edit,       MEM_ARG(1, FMT_HEX, 0),     CMD_TARGET | CMD_VM | CMD_HOST,
      "eb <addr> <values>",         "write bytes" },
    { "ew",          cmd_edit,       MEM_ARG(2, FMT_HEX, 0),     CMD_TARGET | CMD_VM | CMD_HOST,
      "ew <addr> <values>",         "write words" },
    { "ed",          cmd_edit,       MEM_ARG(4, FMT_HEX, 0),     CMD_TARGET | CMD_VM | CMD_HOST,
      "ed <addr> <values>",         "write dwords" },
    { "eq",          cmd_edit,       MEM_ARG(8, FMT_HEX, 0),     CMD_TARGET | CMD_VM | CMD_HOST,
      "eq <addr> <values>",         "write qwords" },
    { "!eb",         cmd_edit,       MEM_ARG(1, FMT_HEX, 1),     CMD_TARGET | CMD_VM | CMD_HOST,
      "!eb <addr> <values>",        "write bytes at a physical address" },
    { "!ew",         cmd_edit,       MEM_ARG(2, FMT_HEX, 1),     CMD_TARGET | CMD_VM | CMD_HOST,
      "!ew <addr> <values>",        "write words at a physical address" },
    { "!ed",         cmd_edit,       MEM_ARG(4, FMT_HEX, 1),     CMD_TARGET | CMD_VM | CMD_HOST,
      "!ed <addr> <values>",        "write dwords at a physical address" },
    { "!eq",         cmd_edit,       MEM_ARG(8, FMT_HEX, 1),     CMD_TARGET | CMD_VM | CMD_HOST,
      "!eq <addr> <values>",        "write qwords at a physical address" },
    { "!pte",        cmd_pte,        0,                       CMD_STOPPED | CMD_VM | CMD_HOST,
      "!pte <addr>",                "walk the page tables for a virtual address, every level" },
    { "!ept",        cmd_ept,        0,                       CMD_STOPPED,
      "!ept <gpa> [eptp]",          "walk the EPT (the current VMCS's, or eptp) for a guest-physical address" },
    { "!idt",        cmd_idt,        0,                       CMD_STOPPED,
      "!idt [vector]",              "interrupt table in the cpu's mode, with handler symbols" },
    { "?",           cmd_eval,       0,                       CMD_VM | CMD_HOST,
      "? <expr>",                   "evaluate an expression" },
    { ".connect",    cmd_connect,    0,                       0,
      ".connect [host[:port]]",     "connect to a stub (default 127.0.0.1:4242)" },
    { ".disconnect", cmd_disconnect, 0,                       CMD_TARGET,
      ".disconnect",                "close the connection, leaving the target stopped" },
    { ".detach",     cmd_detach,     0,                       CMD_TARGET,
      ".detach",                    "remove all breakpoints, let the target run and disconnect" },
    { ".monitor",    cmd_monitor,    0,                       CMD_TARGET,
      ".monitor <text>",            "send a target-specific command" },
    { "load",        cmd_load_syms,  0,                       0,
      "load <file> [base|start end] | load <addr>",
                                    "load module symbols at base, find it in a range, or with "
                                    "no address at the base find showed for it; load <addr> runs "
                                    "find and loads the only or the recommended match" },
    { "unload",      cmd_unload,     0,                       0,
      "unload <module [addr]|addr|*>", "unload a module's symbols (by name, an address in it, or "
                                       "all); add addr if the module is loaded more than once" },
    { "lm",          cmd_lm,         0,                       0,
      "lm",                         "list modules with symbols" },
    { ".cc",         cmd_call_conv,  0,                       0,
      ".cc [module] [conv|auto]",   "calling convention $argN assumes, for all code or a module" },
    { "ln",          cmd_ln,         0,                       0,
      "ln [addr]",                  "nearest symbol and source line" },
    { "k",           cmd_stack,      STACK_PLAIN,             CMD_STOPPED | CMD_VM,
      "k [frames]",                 "call stack: Child-SP, return address, call site" },
    { "kc",          cmd_stack,      STACK_CALLS,             CMD_STOPPED | CMD_VM,
      "kc [frames]",                "call stack: call sites only" },
    { "kv",          cmd_stack,      STACK_VERBOSE,           CMD_STOPPED | CMD_VM,
      "kv [frames]",                "call stack with home-space args and parameters" },
    { "~",           cmd_cpu,        0,                       CMD_TARGET,
      "~ | ~<n>s | ~<cpus> <cmd>",  "list, switch, or run a command on: n n-m n,m * ! (others) !n" },
    { ".frame",      cmd_frame,      0,                       CMD_STOPPED,
      ".frame [/r] [n]",            "show or select the frame used by r, dv, dx and Locals" },
    { "dv",          cmd_dv,         0,                       CMD_STOPPED,
      "dv",                         "locals and parameters of the current function" },
    { "dx",          cmd_dx,         0,                       CMD_TARGET,
      "dx <expr>",                  "evaluate a C expression: a.b, p->b, a[n], *p, &a, (T *)x, "
                                    "operators, streq(), times()" },
    { "dt",          cmd_dt,         0,                       0,
      "dt [-r[n]] [module!]type [addr]", "show a type's members, or the memory at addr as that "
                                         "type; -r expands nested structs" },
    { "x",           cmd_x,          0,                       0,
      "x [module!]pattern",         "list symbols matching * and ? (any case)" },
    { "find",        cmd_find_module, 0,                      CMD_TARGET | CMD_VM,
      "find <addr> [<ext> [L<len>] [dir]]", "find the image holding addr (from images folder), or "
                                            "search files for its bytes" },
    { "snapsave",    cmd_save,       0,                       CMD_STOPPED,
      "snapsave [name]",            "save a snapshot; an existing name updates that snapshot" },
    { "snapload",    cmd_load,       0,                       CMD_STOPPED,
      "snapload <n>",               "restore snapshot n (see snaplist)" },
    { "snaplist",    cmd_snapshots,  0,                       CMD_TARGET,
      "snaplist",                   "list the target's snapshots and number them" },
    { "snapdel",     cmd_snapdel,    0,                       CMD_TARGET,
      "snapdel <n>",                "delete snapshot n (see snaplist)" },
    { ".sympath",    cmd_path,       PATH_SYMBOL,             0,
      ".sympath [\"dir;dir\"]",       "show or set the symbol folders" },
    { ".srcpath",    cmd_path,       PATH_SOURCE,             0,
      ".srcpath [\"dir;dir\"]",       "show or set the source folders" },
    { ".exepath",    cmd_path,       PATH_EXECUTABLE,         0,
      ".exepath [\"dir;dir\"]",       "show or set the executable (module) folders" },
    { "help",        cmd_help,       0,                       0,
      "help",                       "this list" },
};

static dbg_status cmd_help(IN dbg_ctx *dbg, IN cmd_args *args, IN uintptr_t arg)
{
    size_t index;

    (void)args;
    (void)arg;
    for (index = 0; index < sizeof commands / sizeof commands[0]; index++)
        dbg_out(dbg, DBG_OUT_NORMAL, "  %-28s %s\n", commands[index].usage, commands[index].help);
    dbg_out(dbg, DBG_OUT_NORMAL,
            "Expressions: numbers are hex (0n10 decimal, 0y101 binary), registers (rax, @eax),\n"
            "  + - * / %% << >> & | ^ == != < > ~ !, poi(addr) by() wo() dwo() qwo(),\n"
            "  symbols as function, module!function or module, $arg1..$arg32 (the arguments\n"
            "  the function was called with; register ones only on its first instruction),\n"
            "  $ret (rax, eax in 32-bit code).\n"
            "dx expressions are C: numbers are decimal (0x hex), casts (T *)x, the operators\n"
            "  of C without assignment, && and || stop early, streq(x, \"text\") or L\"text\"\n"
            "  compares a char or wchar_t string or a UNICODE_STRING, ignoring case (* matches\n"
            "  any run of characters, ? one, \\* and \\? themselves), times() is how often\n"
            "  the breakpoint that stopped the target has been hit.\n"
            "Breakpoint conditions: bp <addr> \"<dx expr>\" stops when it is true. One that uses\n"
            "  $ret is checked when the call returns: $ret is the return value (typed when\n"
            "  symbols give the prototype), while $argN, parameters and times() are as they\n"
            "  were at the call; the target stops at the return address.\n");
    dbg_out(dbg, DBG_OUT_NORMAL,
            "Guest (VMX): a command with no prefix works on the space the processor\n"
            "  executes in, so every command means the guest at a guest stop. Prefix v for\n"
            "  the current guest's virtual addresses and registers (vdb, veb, vu, vub, v?,\n"
            "  vr, vk, vbp, !vpte) and !v for its physical addresses (!vdb, !veb). Prefix h\n"
            "  for the host's memory and breakpoints at a guest stop (hdb, heb, hu, hub, h?,\n"
            "  hbp, !hpte) and !h for its physical addresses (!hdb, !heb). The host's\n"
            "  registers and frames are not in the VMCS, so there is no hr and no hk.\n"
            "Ranges: <addr> L<count> or <start> <end>. ';' separates commands; an empty line\n"
            "  repeats the last step or dump.\n");
    return DBG_OK;
}

static const cmd_def *cmd_find(IN const char *name, IN size_t len)
{
    size_t index;

    for (index = 0; index < sizeof commands / sizeof commands[0]; index++)
        if (strlen(commands[index].name) == len && !strncmp(commands[index].name, name, len))
            return &commands[index];
    return NULL;
}

static const cmd_def *cmd_find_vm(IN const char *name, IN size_t len)
{
    const cmd_def *def;
    char           base[16];

    def = NULL;
    if (len >= 2 && len <= sizeof base && name[0] == 'v') {
        def = cmd_find(name + 1, len - 1);
    } else if (len >= 3 && len <= sizeof base && name[0] == '!' && name[1] == 'v') {
        base[0] = '!';
        memcpy(base + 1, name + 2, len - 2);
        def = cmd_find(base, len - 1);
    }
    return def && (def->flags & CMD_VM) ? def : NULL;
}

static const cmd_def *cmd_find_host(IN const char *name, IN size_t len)
{
    const cmd_def *def;
    char           base[16];

    def = NULL;
    if (len >= 2 && len <= sizeof base && name[0] == 'h') {
        def = cmd_find(name + 1, len - 1);
    } else if (len >= 3 && len <= sizeof base && name[0] == '!' && name[1] == 'h') {
        base[0] = '!';
        memcpy(base + 1, name + 2, len - 2);
        def = cmd_find(base, len - 1);
    }
    return def && (def->flags & CMD_HOST) ? def : NULL;
}

static void report(IN dbg_ctx *dbg, IN const cmd_args *args)
{
    int column;

    column = 2 + (int)(args->err_at - args->line);
    dbg_out(dbg, DBG_OUT_ERROR, "%*s^ %s\n", column, "", args->err);
}

static dbg_status run_def(IN OUT dbg_ctx *dbg, IN OUT cmd_args *args, IN const cmd_def *def,
                          IN cmd_space_mode mode)
{
    guest_overlay *saved;
    uint8_t        saved_space;
    dbg_status     status;

    if (mode == CMD_SPACE_HOST) {
        saved_space = dbg->space;
        dbg->space = DBG_SPACE_HOST;
        status = def->fn(dbg, args, def->arg);
        dbg->space = saved_space;
        return status;
    }
    if (mode == CMD_SPACE_AUTO && (!(def->flags & CMD_VM) || !vmx_non_root(dbg)))
        return def->fn(dbg, args, def->arg);
    status = guest_prepare(dbg);
    if (status != DBG_OK)
        return status;
    saved = malloc(sizeof *saved);
    if (!saved)
        return DBG_E_NOMEM;
    saved_space = dbg->space;
    guest_overlay_begin(dbg, saved);
    dbg->space = DBG_SPACE_GUEST;
    dbg->guest.fault_text[0] = '\0';
    status = def->fn(dbg, args, def->arg);
    dbg->space = saved_space;
    guest_overlay_end(dbg, saved);
    free(saved);
    return status;
}

static dbg_status run_on_cpus(IN OUT dbg_ctx *dbg, IN OUT cmd_args *args, IN const cmd_def *def,
                              IN cmd_space_mode mode)
{
    const char *start;
    uint32_t    stops;
    uint32_t    frame_number;
    uint16_t    original;
    uint16_t    members;
    uint16_t    cpu;
    dbg_status  status;
    dbg_status  last;

    args->reported = true;

    members = dbg_cpu_set_get_count(dbg, args->cpus, NULL);
    original = dbg_current_cpu(dbg);
    frame_number = dbg_get_frame(dbg);
    stops = dbg->stop_count;
    start = args->cursor;
    last = DBG_OK;
    for (cpu = 0; cpu < dbg_cpu_count(dbg) && cpu < DBG_MAX_CPUS; cpu++) {
        if (!dbg_cpu_set_has(args->cpus, cpu))
            continue;
        if (members > 1)
            dbg_out(dbg, DBG_OUT_NORMAL, "CPU %x:\n", cpu);
        if (!dbg_cpu_stopped(dbg, cpu)) {
            dbg_out(dbg, DBG_OUT_ERROR, "%s: CPU %x is %s\n", def->name, cpu,
                    cpu_unreadable(dbg, cpu));
            last = DBG_E_RUNNING;
            continue;
        }
        status = dbg_set_cpu(dbg, cpu);
        if (status == DBG_OK) {
            args->cursor = start;
            args->err_at = NULL;
            args->err[0] = '\0';
            status = run_def(dbg, args, def, mode);
        }
        if (status != DBG_OK) {
            if (args->err[0])
                report(dbg, args);
            else
                dbg_out(dbg, DBG_OUT_ERROR, "%s: %s\n", def->name, dbg_status_str(status));
            last = status;
        }
        if (dbg->stop_count != stops)
            return last;
    }
    if (dbg_cpu_stopped(dbg, original) && dbg_set_cpu(dbg, original) == DBG_OK && frame_number)
        dbg_set_frame(dbg, frame_number);
    return last;
}

static dbg_status exec_command(IN OUT dbg_ctx *dbg, IN const char *line, IN const char *cmd,
                               OPT_IN const dbg_cpu_set *cpus)
{
    const cmd_def *def;
    const char    *name;
    char           lower_name[16];
    const char    *shown;
    cmd_args       args;
    size_t         len;
    size_t         index;
    cmd_space_mode mode;
    dbg_status     status;

    args.line = line;
    args.cursor = cmd;
    args.err_at = NULL;
    args.err[0] = '\0';
    args.cpus = cpus;
    args.reported = false;
    if (cmd_at_end(&args))
        return DBG_OK;

    name = args.cursor;
    if ((*args.cursor == 'v' || *args.cursor == 'V' || *args.cursor == 'h' ||
         *args.cursor == 'H') && args.cursor[1] == '?') {
        args.cursor += 2;
    } else if (*args.cursor == '?' || *args.cursor == '~') {
        args.cursor++;
    } else {
        if (*args.cursor == '!' || *args.cursor == '.')
            args.cursor++;
        while (isalnum((unsigned char)*args.cursor) || *args.cursor == '_')
            args.cursor++;
        if (args.cursor == name + 1 && (name[0] == 't' || name[0] == 'T' || name[0] == 'g' ||
                                        name[0] == 'G') && *args.cursor == '-' &&
            (!args.cursor[1] || args.cursor[1] == ' ' || args.cursor[1] == '\t'))
            args.cursor++;
        if (args.cursor == name + 1 && (name[0] == 'l' || name[0] == 'L') &&
            (*args.cursor == '+' || *args.cursor == '-') && isalpha((unsigned char)args.cursor[1])) {
            args.cursor++;
            while (isalnum((unsigned char)*args.cursor))
                args.cursor++;
        }
    }
    len = (size_t)(args.cursor - name);
    for (index = 0; index < len && index < sizeof lower_name - 1; index++)
        lower_name[index] = (char)tolower((unsigned char)name[index]);
    lower_name[index] = '\0';

    def = len < sizeof lower_name ? cmd_find(lower_name, len) : NULL;
    mode = CMD_SPACE_AUTO;
    if (!def && len < sizeof lower_name) {
        def = cmd_find_vm(lower_name, len);
        if (def)
            mode = CMD_SPACE_GUEST;
    }
    if (!def && len < sizeof lower_name) {
        def = cmd_find_host(lower_name, len);
        if (def)
            mode = CMD_SPACE_HOST;
    }
    shown = mode != CMD_SPACE_AUTO ? lower_name : (def ? def->name : NULL);
    if (!def) {
        cmd_fail(&args, name, "unknown command '%.*s' (try help)", (int)(len ? len : 1), name);
        report(dbg, &args);
        return DBG_E_BADARG;
    }
    if (*args.cursor && *args.cursor != ' ' && *args.cursor != '\t' && def->name[0] != '?' &&
        def->name[0] != '~') {
        cmd_fail(&args, NULL, "expected a space after '%s'", shown);
        report(dbg, &args);
        return DBG_E_BADARG;
    }
    if ((def->flags & (CMD_TARGET | CMD_STOPPED)) &&
        dbg_get_state(dbg) == DBG_STATE_DISCONNECTED) {
        dbg_out(dbg, DBG_OUT_ERROR, "%s: not connected (use .connect)\n", def->name);
        return DBG_E_DISCONNECTED;
    }
    if ((def->flags & CMD_STOPPED) && !cpus && !dbg_cpu_stopped(dbg, dbg_current_cpu(dbg))) {
        if (dbg_cpu_held(dbg, dbg_current_cpu(dbg)))
            dbg_out(dbg, DBG_OUT_ERROR, "%s: CPU %x is %s (use pause)\n", def->name,
                    dbg_current_cpu(dbg), cpu_unreadable(dbg, dbg_current_cpu(dbg)));
        else
            dbg_out(dbg, DBG_OUT_ERROR, "%s: the target is running (use pause)\n", def->name);
        return DBG_E_RUNNING;
    }
    if (cpus && !(def->flags & (CMD_RUN | CMD_CPU_FILTER)) && def->fn != cmd_cpu &&
        !(def->flags & (CMD_TARGET | CMD_STOPPED))) {
        cmd_fail(&args, name, "'%s' does not depend on the processor", def->name);
        report(dbg, &args);
        return DBG_E_BADARG;
    }

    if (mode == CMD_SPACE_HOST && (def->flags & CMD_PC_DEFAULT) && cmd_at_end(&args) &&
        vmx_non_root(dbg)) {
        cmd_fail(&args, NULL,
                 "%s needs an address: the host rip is not in the register view", shown);
        report(dbg, &args);
        return DBG_E_BADARG;
    }
    if (mode == CMD_SPACE_GUEST && !cpus) {
        status = guest_prepare(dbg);
        if (status != DBG_OK) {
            dbg_out(dbg, DBG_OUT_ERROR, "%s: %s\n", shown, dbg_status_str(status));
            return status;
        }
    }
    if (cpus && !(def->flags & (CMD_RUN | CMD_CPU_FILTER)) && def->fn != cmd_cpu)
        status = run_on_cpus(dbg, &args, def, mode);
    else
        status = run_def(dbg, &args, def, mode);
    if (status != DBG_OK && !args.reported) {
        if (args.err[0])
            report(dbg, &args);
        else if (mode != CMD_SPACE_HOST && dbg->guest.fault_text[0])
            dbg_out(dbg, DBG_OUT_ERROR, "%s: %s\n", shown, dbg->guest.fault_text);
        else
            dbg_out(dbg, DBG_OUT_ERROR, "%s: %s\n", shown, dbg_status_str(status));
    }
    if (def->fn != cmd_cpu) {
        snprintf(dbg->repeat_name, sizeof dbg->repeat_name, "%s", shown);
        dbg->repeat = (status == DBG_OK && (def->flags & CMD_REPEAT)) ? dbg->repeat_name : NULL;
    }
    return status;
}

static dbg_status exec_one(IN OUT dbg_ctx *dbg, IN const char *line, IN const char *cmd)
{
    return exec_command(dbg, line, cmd, NULL);
}

static char *find_separator(IN char *cmd)
{
    bool quoted;

    quoted = false;
    for (; *cmd; cmd++) {
        if (*cmd == '"')
            quoted = !quoted;
        else if (*cmd == ';' && !quoted)
            return cmd;
    }
    return NULL;
}

dbg_status dbg_exec(IN OUT dbg_ctx *dbg, IN const char *line)
{
    char       buf[MAX_LINE];
    char      *cmd;
    char      *semicolon;
    size_t     len;
    dbg_status status;

    len = strlen(line);
    status = DBG_OK;
    if (len >= sizeof buf) {
        dbg_out(dbg, DBG_OUT_ERROR, "command line too long (max %d characters)\n", MAX_LINE - 1);
        return DBG_E_BADARG;
    }
    while (len && isspace((unsigned char)line[len - 1]))
        len--;
    memcpy(buf, line, len);
    buf[len] = '\0';

    cmd = buf;
    while (*cmd == ' ' || *cmd == '\t')
        cmd++;
    if (!*cmd) {
        if (!dbg->repeat)
            return DBG_OK;
        strcpy(buf, dbg->repeat);
    }

    dbg_out(dbg, DBG_OUT_ECHO, "> %s\n", buf);
    for (cmd = buf;; cmd = semicolon + 1) {
        semicolon = find_separator(cmd);
        if (semicolon)
            *semicolon = '\0';
        status = exec_one(dbg, buf, cmd);
        if (status != DBG_OK || !semicolon)
            break;
    }
    return status;
}
