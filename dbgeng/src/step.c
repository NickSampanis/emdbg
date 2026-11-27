#include "dbg.h"
#include "disasm.h"

#include <string.h>

#define PLAN_SCAN_INSNS  64u
#define PLAN_MAX_STEPS   100000u

static bool decode_at(IN OUT dbg_ctx *dbg, IN uint64_t addr, OUT dbg_insn *insn)
{
    uint8_t  code[15];
    uint32_t read_len;

    read_len = 0;
    code_read(dbg, addr, code, sizeof code, &read_len);
    if (!read_len)
        return false;
    return disasm_decode(dbg->mode, addr, code, read_len, insn, NULL);
}

static uint64_t scan_ahead(IN OUT dbg_ctx *dbg, IN uint64_t pc)
{
    dbg_insn insn;
    uint64_t addr;
    uint32_t count;

    addr = pc;
    for (count = 0; count < PLAN_SCAN_INSNS; count++) {
        if (dbg->plan.kind == PLAN_LINE && addr >= dbg->plan.line.end)
            return addr;
        if (!decode_at(dbg, addr, &insn) || insn.flow != DBG_FLOW_NONE)
            return addr;
        addr += insn.len;
    }
    return addr;
}

static bool same_line(IN const sym_line_info *left, IN const sym_line_info *right)
{
    return left->module == right->module && left->file == right->file &&
           left->line == right->line;
}

static bool inside_plan_site(IN OUT dbg_ctx *dbg, IN uint64_t pc, IN bool deeper_only)
{
    step_plan        *plan;
    const sym_module *module;
    uint32_t          depth;

    plan = &dbg->plan;
    module = sym_module_at(dbg, pc);
    if (!module || module != plan->inline_module || sym_func_start(dbg, pc) != plan->func_start)
        return false;
    depth = sym_inline_depth(module, pc);
    if (depth < plan->inline_depth || (deeper_only && depth == plan->inline_depth))
        return false;
    return sym_inline_level(module, pc, depth - plan->inline_depth) == plan->inline_site;
}

static void cover_inline_piece(IN OUT dbg_ctx *dbg, IN uint64_t pc)
{
    const sym_inline_range *range;
    dbg_insn                insn;

    range = sym_inline_range_at(dbg->plan.inline_module, pc);
    if (range) {
        dbg->plan.line.start = range->start;
        dbg->plan.line.end = range->end;
    } else if (decode_at(dbg, pc, &insn)) {
        dbg->plan.line.start = pc;
        dbg->plan.line.end = pc + insn.len;
    }
}

uint32_t step_inline_skip_at(IN const dbg_ctx *dbg, IN uint16_t cpu, IN uint64_t pc)
{
    if (!dbg->inline_skip || dbg->inline_skip_generation != dbg->stop_generation ||
        dbg->inline_skip_cpu != cpu || dbg->inline_skip_pc != pc)
        return 0;
    return dbg->inline_skip;
}

uint32_t step_inline_skip(IN const dbg_ctx *dbg)
{
    if (dbg->state != DBG_STATE_STOPPED)
        return 0;
    return step_inline_skip_at(dbg, dbg->cpu, dbg_pc(dbg));
}

static void set_inline_skip(IN OUT dbg_ctx *dbg, IN uint32_t skip)
{
    dbg->inline_skip = skip;
    dbg->inline_skip_generation = dbg->stop_generation;
    dbg->inline_skip_cpu = dbg->cpu;
    dbg->inline_skip_pc = dbg_pc(dbg);
}

static bool entered_new_call(IN OUT dbg_ctx *dbg, IN uint64_t pc)
{
    step_plan        *plan;
    const sym_inline *call;
    uint32_t          depth;
    uint32_t          child;

    plan = &dbg->plan;
    depth = sym_inline_depth(plan->inline_module, pc);
    child = sym_inline_level(plan->inline_module, pc, depth - plan->inline_depth - 1);
    if (child == SYM_NO_INLINE || child == plan->inline_child)
        return false;
    plan->inline_child = child;
    call = &plan->inline_module->inlines[child];
    if (call->call_file == plan->line.file && call->call_line == plan->line.line)
        return false;
    set_inline_skip(dbg, depth - plan->inline_depth);
    return true;
}

static void plan_inline_context(IN OUT dbg_ctx *dbg, IN uint64_t pc, IN uint32_t skip)
{
    step_plan *plan;
    uint32_t   depth;

    plan = &dbg->plan;
    plan->inline_module = sym_module_at(dbg, pc);
    depth = plan->inline_module ? sym_inline_depth(plan->inline_module, pc) : 0;
    if (skip > depth)
        skip = depth;
    plan->inline_site = plan->inline_module ? sym_inline_level(plan->inline_module, pc, skip)
                                            : SYM_NO_INLINE;
    plan->inline_depth = depth - skip;
    plan->inline_child = skip ? sym_inline_level(plan->inline_module, pc, skip - 1)
                              : SYM_NO_INLINE;
    plan->func_start = sym_func_start(dbg, pc);
}

static bool call_site_line(IN OUT dbg_ctx *dbg, IN uint64_t pc, IN uint32_t skip,
                           OUT sym_line_info *line)
{
    const sym_module *module;
    const sym_inline *call;
    uint32_t          site;

    module = sym_module_at(dbg, pc);
    site = module ? sym_inline_level(module, pc, skip - 1) : SYM_NO_INLINE;
    if (site == SYM_NO_INLINE || module->inlines[site].call_file >= module->file_count)
        return false;
    call = &module->inlines[site];
    memset(line, 0, sizeof *line);
    line->module = module;
    line->file = call->call_file;
    line->line = call->call_line;
    return true;
}

static bool line_continues(IN OUT dbg_ctx *dbg, IN uint64_t pc)
{
    step_plan    *plan;
    sym_line_info now;
    dbg_insn      insn;

    plan = &dbg->plan;
    if (pc >= plan->line.start && pc < plan->line.end)
        return true;
    if (plan->leave_inline) {
        if (!inside_plan_site(dbg, pc, false))
            return false;
        cover_inline_piece(dbg, pc);
        return true;
    }
    if (!plan->into && inside_plan_site(dbg, pc, true)) {
        plan->in_gap = false;
        if (entered_new_call(dbg, pc))
            return false;
        cover_inline_piece(dbg, pc);
        return true;
    }
    plan->inline_child = SYM_NO_INLINE;
    if (sym_line_at(dbg, pc, &now)) {
        plan->in_gap = false;
        if (!same_line(&now, &plan->line))
            return false;
        plan->line.start = now.start;
        plan->line.end = now.end;
        return true;
    }
    if (!plan->func_start || sym_func_start(dbg, pc) != plan->func_start ||
        !decode_at(dbg, pc, &insn))
        return false;
    plan->in_gap = true;
    plan->line.start = pc;
    plan->line.end = pc + insn.len;
    return true;
}

static plan_result plan_step(IN OUT dbg_ctx *dbg)
{
    bool       stepped;
    dbg_status status;

    stepped = false;
    dbg->plan.steps++;
    status = bp_step_past(dbg, &stepped);
    if (status == DBG_OK && !stepped)
        status = step_raw(dbg);
    if (status != DBG_OK) {
        dbg->plan.status = status;
        return PLAN_FAILED;
    }
    if (dbg->last_stop.reason != EM_STOP_STEP)
        return PLAN_INTERRUPTED;
    dbg->stop_raw = false;
    return PLAN_LOOP;
}

static plan_result plan_resume(IN OUT dbg_ctx *dbg, IN uint64_t target, IN uint8_t wait,
                               IN uint64_t return_sp)
{
    dbg_status status;
    bool       moved;
    bool       stop_here;

    if (run_solo(dbg))
        status = bp_step_past_current(dbg, &moved, &stop_here);
    else
        status = bp_step_past_all(dbg, &moved, &stop_here);
    if (status == DBG_OK && stop_here)
        return PLAN_INTERRUPTED;
    if (status == DBG_OK && moved) {
        dbg->stop_raw = false;
        if (dbg_pc(dbg) == target)
            return PLAN_LOOP;
    }
    if (status == DBG_OK)
        status = bp_temp_plant(dbg, target);
    if (status == DBG_OK)
        status = resume_raw(dbg);
    if (status != DBG_OK) {
        bp_step_out_abort(dbg);
        dbg->plan.status = status;
        return PLAN_FAILED;
    }
    dbg->plan.wait = wait;
    dbg->plan.target = target;
    dbg->plan.return_sp = return_sp;
    return PLAN_RESUMED;
}

static bool steps_into(IN const step_plan *plan)
{
    return plan->kind == PLAN_LINE && plan->into && !plan->in_gap;
}

/* temporary step based on plan->kind until we hit the expected insn.flow */
static plan_result plan_advance(IN OUT dbg_ctx *dbg)
{
    step_plan  *plan;
    dbg_insn    insn;
    uint64_t    pc;
    uint64_t    target;
    plan_result result;
    bool        known;
    bool        at_start;

    plan = &dbg->plan;
    for (;;) {
        if (plan->steps > PLAN_MAX_STEPS) {
            dbg_out(dbg, DBG_OUT_ERROR, "step: stopped after %u single steps\n", plan->steps);
            return PLAN_FINISHED;
        }
        at_start = plan->skip_first;
        plan->skip_first = false;
        pc = dbg_pc(dbg);
        if (plan->kind == PLAN_LINE && !line_continues(dbg, pc))
            return PLAN_FINISHED;
        known = decode_at(dbg, pc, &insn);
        if (known && insn.flow == DBG_FLOW_NONE) {
            target = scan_ahead(dbg, pc);
            if (target != pc && target != pc + insn.len) {
                result = plan_resume(dbg, target, WAIT_TARGET, 0);
                if (result != PLAN_LOOP)
                    return result;
                continue;
            }
        }
        if (known && !at_start) {
            if (plan->kind == PLAN_TO_BRANCH && insn.flow != DBG_FLOW_NONE)
                return PLAN_FINISHED;
            if (plan->kind == PLAN_TO_CALL && insn.flow == DBG_FLOW_CALL)
                return PLAN_FINISHED;
        }
        if (known && insn.flow == DBG_FLOW_CALL && !steps_into(plan)) {
            result = plan_resume(dbg, pc + insn.len, WAIT_RETURN, dbg_stack_pointer(dbg));
            if (result != PLAN_LOOP)
                return result;
            continue;
        }
        result = plan_step(dbg);
        if (result != PLAN_LOOP)
            return result;
        if (known && insn.flow == DBG_FLOW_CALL)
            return PLAN_FINISHED;
    }
}

static plan_result plan_finish(IN OUT dbg_ctx *dbg, IN plan_result result)
{
    if (result != PLAN_RESUMED) {
        dbg->plan.kind = PLAN_NONE;
        dbg->plan.wait = WAIT_NONE;
    }
    return result;
}

static void step_plan_cancel(IN OUT dbg_ctx *dbg)
{
    dbg->plan.kind = PLAN_NONE;
    dbg->plan.wait = WAIT_NONE;
}

plan_result step_plan_on_stop(IN OUT dbg_ctx *dbg)
{
    step_plan  *plan;
    plan_result result;

    plan = &dbg->plan;
    if (!dbg->temp_hit || plan->wait == WAIT_NONE) {
        step_plan_cancel(dbg);
        return PLAN_FINISHED;
    }
    if (plan->wait == WAIT_RETURN && dbg_stack_pointer(dbg) < plan->return_sp) {
        result = plan_step(dbg);
        if (result == PLAN_LOOP)
            result = plan_resume(dbg, plan->target, WAIT_RETURN, plan->return_sp);
        if (result == PLAN_LOOP) {
            plan->wait = WAIT_NONE;
            result = plan_advance(dbg);
        }
    } else {
        plan->wait = WAIT_NONE;
        result = plan_advance(dbg);
    }
    return plan_finish(dbg, result);
}

static dbg_status plan_start(IN OUT dbg_ctx *dbg)
{
    plan_result result;

    result = plan_finish(dbg, plan_advance(dbg));
    switch (result) {
        case PLAN_RESUMED:
            dbg_emit(dbg, DBG_EV_RUNNING);
            dbg_settle(dbg, DBG_WAIT_STOP_MS);
            return dbg_finish(dbg, DBG_OK);
        case PLAN_FINISHED:
            dbg_emit(dbg, DBG_EV_STOPPED);
            return dbg_finish(dbg, DBG_OK);
        case PLAN_INTERRUPTED:
        case PLAN_LOOP:
            return dbg_finish(dbg, DBG_OK);
        case PLAN_FAILED:
            break;
    }
    return dbg_finish(dbg, dbg->plan.status);
}

static dbg_status plan_begin(IN OUT dbg_ctx *dbg, IN uint8_t kind)
{
    if (dbg->state == DBG_STATE_DISCONNECTED)
        return DBG_E_DISCONNECTED;
    if (dbg->state != DBG_STATE_STOPPED)
        return DBG_E_RUNNING;
    if (dbg_cpu_held(dbg, dbg->cpu))
        return DBG_E_HELD;
    memset(&dbg->plan, 0, sizeof dbg->plan);
    dbg->plan.kind = kind;
    dbg->plan.status = DBG_OK;
    run_solo_begin(dbg);
    return DBG_OK;
}

dbg_status dbg_step_line(IN OUT dbg_ctx *dbg, IN bool into)
{
    sym_line_info line;
    dbg_status    status;
    uint32_t      skip;

    skip = step_inline_skip(dbg);
    status = plan_begin(dbg, PLAN_NONE);
    if (status != DBG_OK)
        return status;
    dbg->inline_skip = 0;
    if (skip && into) {
        set_inline_skip(dbg, skip - 1);
        dbg_emit(dbg, DBG_EV_STOPPED);
        return dbg_finish(dbg, DBG_OK);
    }
    if (skip ? !call_site_line(dbg, dbg_pc(dbg), skip, &line)
             : !sym_line_at(dbg, dbg_pc(dbg), &line))
        return into ? dbg_step(dbg) : dbg_step_over(dbg);
    dbg->plan.kind = PLAN_LINE;
    dbg->plan.into = into;
    dbg->plan.line = line;
    plan_inline_context(dbg, dbg_pc(dbg), skip);
    return plan_start(dbg);
}

dbg_status step_inline_out(IN OUT dbg_ctx *dbg)
{
    dbg_status status;
    uint64_t   pc;
    uint32_t   skip;

    skip = step_inline_skip(dbg);
    status = plan_begin(dbg, PLAN_LINE);
    if (status != DBG_OK)
        return status;
    dbg->inline_skip = 0;
    pc = dbg_pc(dbg);
    plan_inline_context(dbg, pc, skip);
    dbg->plan.leave_inline = true;
    dbg->plan.line.module = dbg->plan.inline_module;
    cover_inline_piece(dbg, pc);
    return plan_start(dbg);
}

dbg_status dbg_step_to_call(IN OUT dbg_ctx *dbg)
{
    dbg_status status;

    status = plan_begin(dbg, PLAN_TO_CALL);
    if (status != DBG_OK)
        return status;
    dbg->plan.skip_first = true;
    return plan_start(dbg);
}

dbg_status dbg_step_to_branch(IN OUT dbg_ctx *dbg)
{
    dbg_status status;

    status = plan_begin(dbg, PLAN_TO_BRANCH);
    if (status != DBG_OK)
        return status;
    dbg->plan.skip_first = true;
    return plan_start(dbg);
}

void dbg_set_source_step(IN OUT dbg_ctx *dbg, IN bool on)
{
    dbg->source_step = on;
}

bool dbg_get_source_step(IN const dbg_ctx *dbg)
{
    return dbg->source_step;
}

void dbg_set_vm_follow(IN OUT dbg_ctx *dbg, IN bool on)
{
    dbg->vm_follow = on;
}

bool dbg_get_vm_follow(IN const dbg_ctx *dbg)
{
    return dbg->vm_follow;
}
