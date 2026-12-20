
# Breakpoints

## Emulator Breakpoints 

Not real breakpoints(memory write 0xcc or debug registers dr), supported by an emulator like qemu.

### Plant
```cpp
static dbg_status bp_plant(IN OUT dbg_ctx *dbg, IN OUT bp_entry *entry)
{
    if (emulator_bp_support(dbg, entry->pub.type))
        status = emulator_plant(dbg, entry);
}

static dbg_status emulator_plant(IN OUT dbg_ctx *dbg, IN OUT bp_entry *entry)
{
    emulator_req(entry, &bp_req);
    link_call(&dbg->link, EM_CMD_BP_SET, &bp_req, sizeof bp_req, NULL, 0, NULL, 0, NULL,
              DBG_CALL_TIMEOUT_MS);
    entry->impl = BP_IMPL_EMULATOR;
}

static void emulator_req(IN const bp_entry *entry, OUT em_bp_req *bp_req)
{
    memset(bp_req, 0, sizeof *bp_req);
    bp_req->addr  = entry->pub.addr;
    bp_req->len   = entry->pub.len;
    bp_req->type  = entry->pub.type;
    bp_req->space = EM_SPACE_VIRT;
    bp_req->cpu   = entry->pub.cpu;
}
```

### Shared Emulator Breakpoints

The stub keys breakpoints by addr, type and cpu only, so a host, guest or temp breakpoint already planted there is reused instead of set again.

```cpp
static dbg_status emulator_plant(IN OUT dbg_ctx *dbg, IN OUT bp_entry *entry)
{
    if (!emulator_bp_exists(dbg, entry))
        link_call(&dbg->link, EM_CMD_BP_SET, &bp_req, sizeof bp_req, ...);
    entry->impl = BP_IMPL_EMULATOR;
}

static bool emulator_bp_exists(IN const dbg_ctx *dbg, IN const bp_entry *entry)
{
    candidates[0] = &dbg->temp_bp;
    candidates[1] = bp_find_space(dbg, entry->pub.addr, entry->pub.type, DBG_SPACE_HOST);
    candidates[2] = bp_find_space(dbg, entry->pub.addr, entry->pub.type, DBG_SPACE_GUEST);
    for (index = 0; index < 3; index++) {
        other = candidates[index];
        if (other && other != entry && other->pub.planted && other->impl == BP_IMPL_EMULATOR &&
            other->pub.addr == entry->pub.addr && other->pub.type == entry->pub.type &&
            other->pub.cpu == entry->pub.cpu)
            return true;
    }
    return false;
}
```

## Software Breakpoints

An exec breakpoint without stub support saves the instruction's first byte and writes 0xCC over it, by host physical address on a VMX target because the virtual mapping can change before it is removed.

```cpp
static dbg_status bp_plant(IN OUT dbg_ctx *dbg, IN OUT bp_entry *entry)
{
    if (entry->pub.type == EM_BP_EXEC)
        status = soft_plant(dbg, entry);
    if (entry->impl == BP_IMPL_SOFT)
        dbg->soft_planted++;
}

static dbg_status soft_plant(IN OUT dbg_ctx *dbg, IN OUT bp_entry *entry)
{
    soft_locate(dbg, entry);
    if (entry->soft_phys) {
        mem_read_raw(dbg, EM_SPACE_PHYS, entry->soft_hpa, &entry->orig, 1, NULL);
        mem_write_raw(dbg, EM_SPACE_PHYS, entry->soft_hpa, &int3, 1, NULL);
    } else {
        mem_read_raw(dbg, EM_SPACE_VIRT, entry->pub.addr, &entry->orig, 1, NULL);
        mem_write_raw(dbg, EM_SPACE_VIRT, entry->pub.addr, &int3, 1, NULL);
    }
    entry->impl = BP_IMPL_SOFT;
}

static dbg_status soft_locate(IN OUT dbg_ctx *dbg, IN OUT bp_entry *entry)
{
    entry->soft_phys = dbg->target.regblocks & EM_RB_BIT(EM_RB_X86_VMX);
    if (entry->soft_phys)
        space_translate(dbg, entry->pub.space, entry->pub.addr, &entry->soft_hpa);
}
```

### Shared Software Breakpoints

A user or temp 0xCC already planted at the same address in the same space is reused: its saved byte is copied, since reading memory now would return the 0xCC.

```cpp
static dbg_status soft_plant(IN OUT dbg_ctx *dbg, IN OUT bp_entry *entry)
{
    shared = soft_shared(dbg, entry);
    if (shared) {
        entry->orig = shared->orig;
        entry->soft_phys = shared->soft_phys;
        entry->soft_hpa = shared->soft_hpa;
    }
    entry->impl = BP_IMPL_SOFT;
}

static bp_entry *soft_shared(IN dbg_ctx *dbg, IN const bp_entry *entry)
{
    user = bp_planted_space(dbg, entry->pub.addr, entry->pub.space);
    if (user && user != entry && user->impl == BP_IMPL_SOFT)
        return user;
    temp = temp_planted_space(dbg, entry->pub.addr, entry->pub.space);
    if (temp && temp != entry && temp->impl == BP_IMPL_SOFT)
        return temp;
    return NULL;
}
```

## Hardware Breakpoints

A data breakpoint without stub watchpoints takes a free debug register DR0-DR3, enabled in DR7, on the current cpu only.

```cpp
static dbg_status dr_plant(IN OUT dbg_ctx *dbg, IN OUT bp_entry *entry)
{
    slot = dr_free_slot(dbg);
    *dr_addr(&dbg->regs, slot) = entry->pub.addr;
    dbg->regs.ctrl.dr7 = (dbg->regs.ctrl.dr7 & ~DR7_SLOT_MASK(slot)) |
                         dr7_bits(slot, entry->pub.type, entry->pub.len);
    regs_put_raw(dbg, EM_RB_X86_CTRL);
    entry->impl = BP_IMPL_DR;
    entry->dr = (uint8_t)slot;
}
```

## Temporary Breakpoint

One internal exec breakpoint, `dbg->temp_bp`, outside the user list, that run-to-target commands (`gu`, step over a call, plans, VM step) plant for the current cpu and remove on the next stop.

### Plant

Skipped when a user or temp breakpoint for this cpu is already at the address, otherwise any old temp is removed and the new one goes through `bp_plant` like any breakpoint.

```cpp
dbg_status bp_temp_plant(IN OUT dbg_ctx *dbg, IN uint64_t addr)
{
    space = (uint8_t)dbg_exec_space(dbg);
    return bp_temp_plant_space(dbg, addr, space, space == DBG_SPACE_GUEST ? space_eptp(dbg) : 0);
}

dbg_status bp_temp_plant_space(IN OUT dbg_ctx *dbg, IN uint64_t addr, IN uint8_t space,
                               IN uint64_t eptp)
{
    existing = bp_planted_space(dbg, addr, space);
    temp = temp_planted_space(dbg, addr, space);
    if ((existing && cpu_self_or_all(existing, dbg->cpu)) ||
        (temp && cpu_self_or_all(temp, dbg->cpu)))
        return DBG_OK;

    bp_unplant(dbg, &dbg->temp_bp);
    memset(&dbg->temp_bp, 0, sizeof dbg->temp_bp);
    dbg->temp_bp.pub.addr = addr;
    dbg->temp_bp.pub.type = EM_BP_EXEC;
    dbg->temp_bp.pub.len = 1;
    dbg->temp_bp.pub.enabled = true;
    dbg->temp_bp.pub.cpu = dbg->cpu;
    dbg->temp_bp.pub.space = space;
    dbg->temp_bp.eptp = eptp;
    return bp_plant(dbg, &dbg->temp_bp);
}
```

### Hit

On a stop the temp is looked up before the user breakpoints and wins when it belongs to the stopping cpu, and its hit is reported as a step, not as a breakpoint.

```cpp
static bp_entry *emulator_hit(IN OUT dbg_ctx *dbg, IN const em_stopped *stop)
{
    if (emulator_covers(&dbg->temp_bp, stop->reason, addr) &&
        cpu_self_or_all(&dbg->temp_bp, stop->cpu) && space_matches(dbg, &dbg->temp_bp))
        return &dbg->temp_bp;
    for (index = 0; index < dbg->bp_count; index++)
        if (emulator_covers(&dbg->bps[index], stop->reason, addr) && ...)
            return &dbg->bps[index];
}

static bp_entry *exec_bp_at(IN OUT dbg_ctx *dbg, IN uint64_t addr, IN uint16_t cpu)
{
    entry = bp_planted_at(dbg, addr);
    temp = temp_planted_at(dbg, addr);
    if (temp && cpu_self_or_all(temp, cpu))
        return temp;
    return entry ? entry : temp;
}

static bp_entry *soft_hit(IN OUT dbg_ctx *dbg, IN const em_stopped *stop)
{
    hit = exec_bp_at(dbg, dbg_pc(dbg) - 1, stop->cpu);
    dbg->regs.core.rip--;
    return hit;
}

bp_stop bp_hit(IN OUT dbg_ctx *dbg)
{
    if (stop->reason == EM_STOP_BREAKPOINT || stop->reason == EM_STOP_WATCH)
        hit = emulator_hit(dbg, stop);
    else if (stop->reason == EM_STOP_EXCEPTION && vector == 3)
        hit = soft_hit(dbg, stop);

    temp_hit = hit == &dbg->temp_bp;
    if (temp_hit) {
        stop->reason = EM_STOP_STEP;
        stop->bp_id = 0;
    }
}
```

### Recursion

A step out saves the stack pointer, and a temp hit deeper in the stack (a recursive call to the same return address) keeps the temp planted, steps past it and resumes.

```cpp
bp_stop bp_hit(IN OUT dbg_ctx *dbg)
{
    if (temp_hit && dbg->step_out_sp && dbg_stack_pointer(dbg) < dbg->step_out_sp)
        return BP_STOP_STEP_OUT;
}

dbg_status bp_step_out_resume(IN OUT dbg_ctx *dbg)
{
    bp_step_past(dbg, &stepped);
    return resume_raw(dbg);
}
```

### Remove

The temp is removed on every reported stop, whoever hit, and when a run-to fails to resume, a new temp replaces it, or all breakpoints are unplanted.

```cpp
bp_stop bp_hit(IN OUT dbg_ctx *dbg)
{
    dbg->step_out_sp = 0;
    bp_unplant(dbg, &dbg->temp_bp);
}

void bp_step_out_abort(IN OUT dbg_ctx *dbg)
{
    dbg->step_out_sp = 0;
    bp_unplant(dbg, &dbg->temp_bp);
}

void bp_unplant_all(IN OUT dbg_ctx *dbg)
{
    for (index = 0; index < dbg->bp_count; index++)
        bp_unplant(dbg, &dbg->bps[index]);
    bp_unplant(dbg, &dbg->temp_bp);
}
```

Unplanting leaves the 0xCC or stub breakpoint in place when a user breakpoint still shares it.

```cpp
static dbg_status emulator_unplant(IN OUT dbg_ctx *dbg, IN const bp_entry *entry)
{
    if (emulator_bp_exists(dbg, entry))
        return DBG_OK;
    return link_call(&dbg->link, EM_CMD_BP_CLEAR, &bp_req, sizeof bp_req, ...);
}

static dbg_status soft_unplant(IN OUT dbg_ctx *dbg, IN const bp_entry *entry)
{
    if (soft_shared(dbg, entry))
        return DBG_OK;
    return mem_write_raw(dbg, EM_SPACE_PHYS, entry->soft_hpa, &entry->orig, 1, NULL);
}
```

# Stepping

`t` is step in and `p` is step over. With source mode on (`l+t`) both step by source line, otherwise by instruction.

```cpp
static dbg_status step_by_kind(IN OUT dbg_ctx *dbg, IN uintptr_t kind)
{
    switch (kind) {
        case STEP_OVER:
            return dbg_get_source_step(dbg) ? dbg_step_line(dbg, false) : dbg_step_over(dbg);
        default:
            return dbg_get_source_step(dbg) ? dbg_step_line(dbg, true) : dbg_step(dbg);
    }
}
```

## Step In

One instruction on the current cpu: the stub steps it, after a breakpoint at pc is lifted for that step so the cpu does not stop on it again.

```cpp
dbg_status dbg_step(IN OUT dbg_ctx *dbg)
{
    vm_step_arm(dbg);
    bp_step_past(dbg, &stepped);
    if (!stepped)
        step_raw(dbg);
}

dbg_status step_raw(IN OUT dbg_ctx *dbg)
{
    step_req.cpu = dbg->cpu;
    link_call(&dbg->link, EM_CMD_STEP, &step_req, sizeof step_req, ...);
    wait_stopped(dbg, DBG_WAIT_STOP_MS);
}

dbg_status bp_step_past(IN OUT dbg_ctx *dbg, OUT bool *stepped)
{
    entry = bp_planted_at(dbg, dbg_pc(dbg));
    temp = temp_planted_at(dbg, dbg_pc(dbg));
    if (!entry && !temp)
        return DBG_OK;
    bp_unplant(dbg, entry);
    bp_unplant(dbg, temp);
    step_raw(dbg);
    *stepped = true;
    bp_plant(dbg, entry);
    bp_plant(dbg, temp);
}
```

### VM Exit During a Step

A guest instruction that exits to the hypervisor stops in root, so the step plants a temp at the guest's next instruction and runs the hypervisor until the guest is back.

```cpp
static void vm_step_arm(IN OUT dbg_ctx *dbg)
{
    if (!vmx_non_root(dbg))
        return;
    dbg->vm_step.active = true;
    dbg->vm_step.eptp = dbg->guest.ept.eptp;
    if (insn.flow == DBG_FLOW_NONE)
        dbg->vm_step.next_pc = pc + insn.len;
}

static bool vm_step_on_stop(IN OUT dbg_ctx *dbg)
{
    bp_temp_plant_space(dbg, step->next_pc, DBG_SPACE_GUEST, step->eptp);
    resume_raw(dbg);
}
```

## Step Over

A call, int, syscall or rep instruction runs to the next instruction through a temp breakpoint, anything else is a step in.

```cpp
dbg_status dbg_step_over(IN OUT dbg_ctx *dbg)
{
    pc = dbg_pc(dbg);
    code_read(dbg, pc, code, sizeof code, &read_len);
    disasm_decode(dbg->mode, pc, code, read_len, &insn, &over);
    if (!over)
        return dbg_step(dbg);
    return run_to(dbg, pc + insn.len, dbg_stack_pointer(dbg));
}
```

### Run To

Steps every cpu off the breakpoint it reported, plants the temp at the target, saves the stack pointer for recursion and continues all cpus.

```cpp
static dbg_status run_to(IN OUT dbg_ctx *dbg, IN uint64_t target, IN uint64_t step_out_sp)
{
    bp_step_past_all(dbg, &moved, &stop_here);
    if (stop_here || (moved && dbg_pc(dbg) == target))
        return DBG_OK;
    bp_temp_plant(dbg, target);
    dbg->step_out_sp = step_out_sp;
    send_continue(dbg, 0, 0);
    dbg_settle(dbg, DBG_WAIT_STOP_MS);
}
```

The temp hit is reported as a step, and a hit deeper in the stack is skipped (see Temporary Breakpoint, Recursion).

## Source Line Stepping

A step plan runs until pc leaves the current source line, single stepping only at control flow and running straight lines through a temp breakpoint.

```cpp
dbg_status dbg_step_line(IN OUT dbg_ctx *dbg, IN bool into)
{
    if (!sym_line_at(dbg, dbg_pc(dbg), &line))
        return into ? dbg_step(dbg) : dbg_step_over(dbg);
    dbg->plan.kind = PLAN_LINE;
    dbg->plan.into = into;
    dbg->plan.line = line;
    return plan_start(dbg);
}

static plan_result plan_advance(IN OUT dbg_ctx *dbg)
{
    for (;;) {
        pc = dbg_pc(dbg);
        if (!line_continues(dbg, pc))
            return PLAN_FINISHED;
        decode_at(dbg, pc, &insn);
        if (insn.flow == DBG_FLOW_NONE) {
            target = scan_ahead(dbg, pc);
            if (target != pc + insn.len)
                return plan_resume(dbg, target, WAIT_TARGET, 0);
        }
        if (insn.flow == DBG_FLOW_CALL && !plan->into)
            return plan_resume(dbg, pc + insn.len, WAIT_RETURN, dbg_stack_pointer(dbg));
        plan_step(dbg);
        if (insn.flow == DBG_FLOW_CALL)
            return PLAN_FINISHED;
    }
}
```

### Straight Lines

The instructions up to the next control flow instruction, or the end of the line, run in one go to a temp breakpoint instead of being stepped one by one.

```cpp
static uint64_t scan_ahead(IN OUT dbg_ctx *dbg, IN uint64_t pc)
{
    for (count = 0; count < PLAN_SCAN_INSNS; count++) {
        if (addr >= dbg->plan.line.end)
            return addr;
        if (!decode_at(dbg, addr, &insn) || insn.flow != DBG_FLOW_NONE)
            return addr;
        addr += insn.len;
    }
}

static plan_result plan_resume(IN OUT dbg_ctx *dbg, IN uint64_t target, IN uint8_t wait,
                               IN uint64_t return_sp)
{
    bp_step_past_current(dbg, &moved, &stop_here);
    bp_temp_plant(dbg, target);
    resume_raw(dbg);
    dbg->plan.wait = wait;
    dbg->plan.target = target;
    dbg->plan.return_sp = return_sp;
    return PLAN_RESUMED;
}
```

### Continue the Plan

When the temp is hit the plan carries on from there, and a return hit deeper in the stack (recursion) is stepped past and resumed.

```cpp
plan_result step_plan_on_stop(IN OUT dbg_ctx *dbg)
{
    if (!dbg->temp_hit || plan->wait == WAIT_NONE)
        return PLAN_FINISHED;
    if (plan->wait == WAIT_RETURN && dbg_stack_pointer(dbg) < plan->return_sp) {
        plan_step(dbg);
        return plan_resume(dbg, plan->target, WAIT_RETURN, plan->return_sp);
    }
    plan->wait = WAIT_NONE;
    return plan_advance(dbg);
}
```

### Line Ends

The line goes on while pc stays in its address range or in another range of the same line, and step over also stays on it through inlined calls of that line.

```cpp
static bool line_continues(IN OUT dbg_ctx *dbg, IN uint64_t pc)
{
    if (pc >= plan->line.start && pc < plan->line.end)
        return true;
    if (!plan->into && inside_plan_site(dbg, pc, true))
        return !entered_new_call(dbg, pc);
    if (sym_line_at(dbg, pc, &now))
        return same_line(&now, &plan->line);
    return sym_func_start(dbg, pc) == plan->func_start;
}
```

## Step Back

`t-` steps back one instruction and `g-` goes back to the last breakpoint hit. Only a target that replays a recording can go back (`EM_FEAT_REVERSE`), for example QEMU with `-icount ...,rr=replay`. The whole machine goes back, so a held cpu refuses the command.

QEMU cannot run backwards. It loads the nearest earlier snapshot and replays forward to the position: one instruction earlier for `t-`, or the last breakpoint or watchpoint hit for `g-`. With no earlier hit, the stop is `EM_STOP_HISTORY_END` at the start of the history. The first debugger that attaches saves the snapshot `start_debugging`, so the history starts there.

The stub finds the last hit without the breakpoint conditions. When the condition of that hit is false, `process_stop` sends `CONTINUE_BACK` again from there, until a hit stops or the history ends.

```cpp
static void process_stop(IN OUT dbg_ctx *dbg)
{
    back = dbg->going_back;
    dbg->going_back = false;
    outcome = bp_hit(dbg);
    if (back && outcome != BP_STOP_REPORT && dbg->last_stop.reason != EM_STOP_STEP) {
        if (send_back(dbg, EM_CMD_CONTINUE_BACK) == DBG_OK)
            return;
    }
}
```
