#include "dbg.h"

#include <stdlib.h>
#include <string.h>

#define INT3 0xCC

#define DR7_SLOT_MASK(slot)  ((3ull << ((slot) * 2)) | (0xFull << (16 + (slot) * 4)))

static const char *const dr_names[] = { "dr0", "dr1", "dr2", "dr3" };

static int lower_bound(IN const dbg_ctx *dbg, IN uint64_t addr)
{
    int low;
    int high;
    int middle;

    low = 0;
    high = dbg->bp_count;
    while (low < high) {
        middle = low + (high - low) / 2;
        if (dbg->bps[middle].pub.addr < addr)
            low = middle + 1;
        else
            high = middle;
    }
    return low;
}

static int index_of(IN const dbg_ctx *dbg, IN uint32_t id)
{
    int index;

    for (index = 0; index < dbg->bp_count; index++)
        if (dbg->bps[index].pub.id == id)
            return index;
    return -1;
}

static bp_entry *bp_by_id(IN dbg_ctx *dbg, IN uint32_t id)
{
    int index;

    index = index_of(dbg, id);
    return index < 0 ? NULL : &dbg->bps[index];
}

/* A breakpoint of the any space belongs to the host and to every guest, so it answers a
 * lookup for either one. */
static bool space_overlaps(IN uint8_t left, IN uint8_t right)
{
    return left == right || left == DBG_SPACE_ANY || right == DBG_SPACE_ANY;
}

/* The space a breakpoint set now belongs to. The command space already says which one the
 * command means: the guest at a guest stop or after the v prefix, the host in root or after
 * the h prefix. While VMX is off there is no host and no guest yet, so the breakpoint
 * belongs to both and stops the hypervisor and every later guest. */
static uint8_t bp_space_now(IN OUT dbg_ctx *dbg)
{
    if (dbg->space == DBG_SPACE_GUEST)
        return DBG_SPACE_GUEST;
    if (!(dbg->target.regblocks & EM_RB_BIT(EM_RB_X86_VMX)) || vmx_on(dbg))
        return DBG_SPACE_HOST;
    return DBG_SPACE_ANY;
}

bp_entry *bp_find_space(IN const dbg_ctx *dbg, IN uint64_t addr, IN uint8_t type, IN uint8_t space)
{
    int index;

    for (index = lower_bound(dbg, addr);
         index < dbg->bp_count && dbg->bps[index].pub.addr == addr; index++)
        if (dbg->bps[index].pub.type == type && space_overlaps(dbg->bps[index].pub.space, space))
            return &dbg->bps[index];
    return NULL;
}

bp_entry *bp_find(IN OUT dbg_ctx *dbg, IN uint64_t addr, IN uint8_t type)
{
    return bp_find_space(dbg, addr, type, bp_space_now(dbg));
}

static bool cpu_self_or_all(IN const bp_entry *entry, IN uint16_t cpu)
{
    return entry->pub.cpu == EM_CPU_ALL || entry->pub.cpu == cpu;
}

static int all_entry_count(IN const dbg_ctx *dbg)
{
    return 1 + BP_RET_SITES + dbg->bp_count;
}

static bp_entry *all_entry(IN const dbg_ctx *dbg, IN int index)
{
    if (index == 0)
        return (bp_entry *)&dbg->temp_bp;
    if (index <= BP_RET_SITES)
        return (bp_entry *)&dbg->ret_sites[index - 1];
    return (bp_entry *)&dbg->bps[index - 1 - BP_RET_SITES];
}

static bool is_ret_site(IN const dbg_ctx *dbg, IN const bp_entry *entry)
{
    return entry >= dbg->ret_sites && entry < dbg->ret_sites + BP_RET_SITES;
}

static bp_entry *site_planted_space(IN dbg_ctx *dbg, IN uint64_t addr, IN uint8_t space)
{
    int index;

    for (index = 0; index < BP_RET_SITES; index++)
        if (dbg->ret_sites[index].pub.planted && dbg->ret_sites[index].pub.addr == addr &&
            space_overlaps(dbg->ret_sites[index].pub.space, space))
            return &dbg->ret_sites[index];
    return NULL;
}

static bp_entry *bp_planted_space(IN const dbg_ctx *dbg, IN uint64_t addr, IN uint8_t space)
{
    bp_entry *entry;

    entry = bp_find_space(dbg, addr, EM_BP_EXEC, space);
    return entry && entry->pub.planted ? entry : NULL;
}

static bp_entry *temp_planted_space(IN dbg_ctx *dbg, IN uint64_t addr, IN uint8_t space)
{
    bp_entry *temp;

    temp = &dbg->temp_bp;
    return temp->pub.planted && temp->pub.addr == addr &&
           space_overlaps(temp->pub.space, space) ? temp : NULL;
}

/* Breakpoints of the space the cpu executes in: the guest's in non-root. */
static bp_entry *bp_planted_at(IN OUT dbg_ctx *dbg, IN uint64_t addr)
{
    return bp_planted_space(dbg, addr, dbg_exec_space(dbg));
}

static bp_entry *temp_planted_at(IN OUT dbg_ctx *dbg, IN uint64_t addr)
{
    return temp_planted_space(dbg, addr, dbg_exec_space(dbg));
}

static bp_entry *site_planted_at(IN OUT dbg_ctx *dbg, IN uint64_t addr)
{
    return site_planted_space(dbg, addr, dbg_exec_space(dbg));
}

/* The breakpoint belongs to where the cpu executes: host breakpoints stop in root (or
 * without VMX), guest ones in non-root, in their VM when they were set with an EPTP. */
static bool space_matches(IN OUT dbg_ctx *dbg, IN const bp_entry *entry)
{
    if (entry->pub.space == DBG_SPACE_ANY)
        return true;
    if (entry->pub.space != dbg_exec_space(dbg))
        return false;
    return entry->pub.space != DBG_SPACE_GUEST || !entry->eptp || space_eptp(dbg) == entry->eptp;
}

static bp_entry *exec_bp_at(IN OUT dbg_ctx *dbg, IN uint64_t addr, IN uint16_t cpu)
{
    bp_entry *entry;
    bp_entry *temp;
    bp_entry *site;

    entry = bp_planted_at(dbg, addr);
    temp = temp_planted_at(dbg, addr);
    if (temp && cpu_self_or_all(temp, cpu))
        return temp;
    if (entry)
        return entry;
    site = site_planted_at(dbg, addr);
    return site ? site : temp;
}

static bool emulator_bp_support(IN const dbg_ctx *dbg, IN uint8_t type)
{
    if (dbg->force_soft_bp || !dbg_target_supports(dbg, EM_CMD_BP_SET))
        return false;
    return type == EM_BP_EXEC || dbg_target_has_hw_watch(dbg);
}

/* Another planted stub breakpoint the stub cannot tell from this one (a host and a guest
 * breakpoint at the same address): they share it. */
static bool emulator_bp_exists(IN const dbg_ctx *dbg, IN const bp_entry *entry)
{
    const bp_entry *other;
    int             index;

    for (index = 0; index < all_entry_count(dbg); index++) {
        other = all_entry(dbg, index);
        if (other != entry && other->pub.planted && other->impl == BP_IMPL_EMULATOR &&
            other->pub.addr == entry->pub.addr && other->pub.type == entry->pub.type &&
            other->pub.cpu == entry->pub.cpu)
            return true;
    }
    return false;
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

static dbg_status emulator_plant(IN OUT dbg_ctx *dbg, IN OUT bp_entry *entry)
{
    em_bp_req  bp_req;
    dbg_status status;

    if (!emulator_bp_exists(dbg, entry)) {
        emulator_req(entry, &bp_req);
        status = link_call(&dbg->link, EM_CMD_BP_SET, &bp_req, sizeof bp_req, NULL, 0, NULL, 0,
                           NULL, DBG_CALL_TIMEOUT_MS);
        if (status != DBG_OK)
            return status;
    }
    entry->impl = BP_IMPL_EMULATOR;
    return DBG_OK;
}

static dbg_status emulator_unplant(IN OUT dbg_ctx *dbg, IN const bp_entry *entry)
{
    em_bp_req bp_req;

    if (emulator_bp_exists(dbg, entry))
        return DBG_OK;
    emulator_req(entry, &bp_req);
    return link_call(&dbg->link, EM_CMD_BP_CLEAR, &bp_req, sizeof bp_req, NULL, 0, NULL, 0, NULL,
                     DBG_CALL_TIMEOUT_MS);
}

/* BP_IMPL_EMULATOR bp types are stored in the emulator, aren't real 0xcc memory writes.
 * There is no need for us to replace the original opcode to continue/step.
*/
static bool emulator_covers(IN const bp_entry *entry, IN uint8_t reason, IN uint64_t addr)
{
    if (!entry->pub.planted || entry->impl != BP_IMPL_EMULATOR)
        return false;
    if (reason == EM_STOP_BREAKPOINT)
        return entry->pub.type == EM_BP_EXEC && entry->pub.addr == addr;
    return entry->pub.type != EM_BP_EXEC && addr >= entry->pub.addr &&
           addr - entry->pub.addr < entry->pub.len;
}

static bp_entry *emulator_hit(IN OUT dbg_ctx *dbg, IN const em_stopped *stop)
{
    bp_entry *foreign;
    uint64_t  addr;
    int       index;

    foreign = NULL;
    addr = stop->reason == EM_STOP_BREAKPOINT ? dbg_pc(dbg) : stop->addr;
    if (emulator_covers(&dbg->temp_bp, stop->reason, addr)) {
        if (cpu_self_or_all(&dbg->temp_bp, stop->cpu) && space_matches(dbg, &dbg->temp_bp))
            return &dbg->temp_bp;
        foreign = &dbg->temp_bp;
    }
    for (index = 0; index < dbg->bp_count; index++) {
        if (!emulator_covers(&dbg->bps[index], stop->reason, addr))
            continue;
        if (cpu_self_or_all(&dbg->bps[index], stop->cpu) && space_matches(dbg, &dbg->bps[index]))
            return &dbg->bps[index];
        if (!foreign)
            foreign = &dbg->bps[index];
    }
    for (index = 0; index < BP_RET_SITES; index++) {
        if (!emulator_covers(&dbg->ret_sites[index], stop->reason, addr))
            continue;
        if (space_matches(dbg, &dbg->ret_sites[index]))
            return &dbg->ret_sites[index];
        if (!foreign)
            foreign = &dbg->ret_sites[index];
    }
    return foreign;
}

/* Soft breakpoints on a VMX target are written by host physical address: the virtual
 * address may be translated by another cr3 (or the EPT) by the time they are removed. */
static dbg_status soft_locate(IN OUT dbg_ctx *dbg, IN OUT bp_entry *entry)
{
    entry->soft_phys = false;
    if (!(dbg->target.regblocks & EM_RB_BIT(EM_RB_X86_VMX)))
        return DBG_OK;
    entry->soft_phys = true;
    return space_translate(dbg, entry->pub.space, entry->pub.addr, &entry->soft_hpa);
}

static bp_entry *soft_shared(IN dbg_ctx *dbg, IN const bp_entry *entry)
{
    bp_entry *other;
    int       index;

    for (index = 0; index < all_entry_count(dbg); index++) {
        other = all_entry(dbg, index);
        if (other != entry && other->pub.planted && other->impl == BP_IMPL_SOFT &&
            other->pub.type == EM_BP_EXEC && other->pub.addr == entry->pub.addr &&
            space_overlaps(other->pub.space, entry->pub.space))
            return other;
    }
    return NULL;
}

static dbg_status soft_plant(IN OUT dbg_ctx *dbg, IN OUT bp_entry *entry)
{
    bp_entry  *shared;
    uint8_t    int3;
    dbg_status status;

    int3 = INT3;
    shared = soft_shared(dbg, entry);
    if (shared) {
        entry->orig = shared->orig;
        entry->soft_phys = shared->soft_phys;
        entry->soft_hpa = shared->soft_hpa;
    } else {
        status = soft_locate(dbg, entry);
        if (status != DBG_OK)
            return status;
        if (entry->soft_phys)
            status = mem_read_raw(dbg, EM_SPACE_PHYS, entry->soft_hpa, &entry->orig, 1, NULL);
        else
            status = mem_read_raw(dbg, EM_SPACE_VIRT, entry->pub.addr, &entry->orig, 1, NULL);
        if (status == DBG_OK && entry->soft_phys)
            status = mem_write_raw(dbg, EM_SPACE_PHYS, entry->soft_hpa, &int3, 1, NULL);
        else if (status == DBG_OK)
            status = mem_write_raw(dbg, EM_SPACE_VIRT, entry->pub.addr, &int3, 1, NULL);
        if (status != DBG_OK)
            return status;
    }
    entry->impl = BP_IMPL_SOFT;
    return DBG_OK;
}

static dbg_status soft_unplant(IN OUT dbg_ctx *dbg, IN const bp_entry *entry)
{
    if (soft_shared(dbg, entry))
        return DBG_OK;
    if (entry->soft_phys)
        return mem_write_raw(dbg, EM_SPACE_PHYS, entry->soft_hpa, &entry->orig, 1, NULL);
    return mem_write_raw(dbg, EM_SPACE_VIRT, entry->pub.addr, &entry->orig, 1, NULL);
}

static bp_entry *soft_hit(IN OUT dbg_ctx *dbg, IN const em_stopped *stop)
{
    bp_entry *hit;

    hit = exec_bp_at(dbg, dbg_pc(dbg) - 1, stop->cpu);
    if (!hit || hit->impl != BP_IMPL_SOFT)
        return NULL;
    dbg->regs.core.rip--;
    regs_put_raw(dbg, EM_RB_X86_CORE);
    return hit;
}

static uint64_t *dr_addr(IN em_x86_regs *regs, IN int slot)
{
    switch (slot) {
        case 0:
            return &regs->ctrl.dr0;
        case 1:
            return &regs->ctrl.dr1;
        case 2:
            return &regs->ctrl.dr2;
        default:
            return &regs->ctrl.dr3;
    }
}

static uint64_t dr7_bits(IN int slot, IN uint8_t type, IN uint8_t len)
{
    uint64_t rw_bits;
    uint64_t len_bits;

    rw_bits = type == EM_BP_EXEC ? 0 : type == EM_BP_WRITE ? 1 : 3;
    len_bits = len == 1 ? 0 : len == 2 ? 1 : len == 8 ? 2 : 3;
    return (1ull << (slot * 2)) | ((rw_bits | (len_bits << 2)) << (16 + slot * 4));
}

static int dr_free_slot(IN const dbg_ctx *dbg)
{
    unsigned used;
    int      index;

    used = 0;
    for (index = 0; index < dbg->bp_count; index++)
        if (dbg->bps[index].pub.planted && dbg->bps[index].impl == BP_IMPL_DR)
            used |= 1u << dbg->bps[index].dr;
    for (index = 0; index < 4; index++)
        if (!(used & (1u << index)))
            return index;
    return -1;
}

static dbg_status dr_plant(IN OUT dbg_ctx *dbg, IN OUT bp_entry *entry)
{
    int        slot;
    dbg_status status;

    if (!dbg_cpu_stopped(dbg, dbg->cpu) || !(dbg->regs.valid & EM_RB_BIT(EM_RB_X86_CTRL)))
        return DBG_E_RUNNING;
    slot = dr_free_slot(dbg);
    if (slot < 0)
        return DBG_E_UNSUPPORTED;
    *dr_addr(&dbg->regs, slot) = entry->pub.addr;
    dbg->regs.ctrl.dr7 = (dbg->regs.ctrl.dr7 & ~DR7_SLOT_MASK(slot)) |
                         dr7_bits(slot, entry->pub.type, entry->pub.len);
    status = regs_put_raw(dbg, EM_RB_X86_CTRL);
    if (status != DBG_OK)
        return status;
    entry->impl = BP_IMPL_DR;
    entry->dr = (uint8_t)slot;
    if (dbg_cpu_count(dbg) > 1)
        dbg_out(dbg, DBG_OUT_ERROR,
                "breakpoint %u: hardware breakpoint set on CPU %x only (the target has no "
                "watchpoint support)\n", entry->pub.id, dbg->cpu);
    return DBG_OK;
}

static dbg_status dr_unplant(IN OUT dbg_ctx *dbg, IN const bp_entry *entry)
{
    *dr_addr(&dbg->regs, entry->dr) = 0;
    dbg->regs.ctrl.dr7 &= ~DR7_SLOT_MASK(entry->dr);
    return regs_put_raw(dbg, EM_RB_X86_CTRL);
}

static bp_entry *dr_hit(IN OUT dbg_ctx *dbg)
{
    bp_entry *hit;
    uint64_t  slots;
    int       index;

    hit = NULL;
    slots = dbg->regs.ctrl.dr6 & 0xF;
    for (index = 0; index < dbg->bp_count && !hit; index++)
        if (dbg->bps[index].pub.planted && dbg->bps[index].impl == BP_IMPL_DR &&
            (slots & (1u << dbg->bps[index].dr)))
            hit = &dbg->bps[index];
    if (slots) {
        dbg->regs.ctrl.dr6 &= ~0xFull;
        regs_put_raw(dbg, EM_RB_X86_CTRL);
    }
    return hit;
}

static bool status_pending(IN dbg_status status)
{
    switch (status) {
        case DBG_E_FAULT:
        case DBG_E_NO_VMX_STATE:
        case DBG_E_NO_VMCS_FIELDS:
        case DBG_E_VMX_OFF:
        case DBG_E_NO_VMCS:
            return true;
        default:
            return false;
    }
}

const char *dbg_bp_pending(IN const dbg_bp *bp)
{
    if (!bp->enabled || bp->planted || !status_pending(bp->plant_status))
        return NULL;
    if (bp->plant_status == DBG_E_FAULT)
        return "address not mapped";
    return "guest not running";
}

static dbg_status bp_plant(IN OUT dbg_ctx *dbg, IN OUT bp_entry *entry)
{
    dbg_status status;

    if (entry->pub.planted)
        return DBG_OK;
    if (!dbg->link.open)
        return DBG_E_DISCONNECTED;

    if (emulator_bp_support(dbg, entry->pub.type))
        status = emulator_plant(dbg, entry);
    else if (entry->pub.type == EM_BP_EXEC)
        status = soft_plant(dbg, entry);
    else
        status = dr_plant(dbg, entry);
    if (status != DBG_E_RUNNING)
        entry->pub.plant_status = status;
    if (status != DBG_OK)
        return status;

    if (entry->impl == BP_IMPL_SOFT)
        dbg->soft_planted++;
    entry->pub.planted = true;
    entry->warned = false;
    return DBG_OK;
}

dbg_status bp_unplant(IN OUT dbg_ctx *dbg, IN OUT bp_entry *entry)
{
    if (!entry->pub.planted)
        return DBG_OK;
    if (entry->impl == BP_IMPL_DR && dbg->link.open && !dbg_cpu_stopped(dbg, dbg->cpu))
        return DBG_E_RUNNING;

    entry->pub.planted = false;
    if (entry->impl == BP_IMPL_SOFT)
        dbg->soft_planted--;
    if (!dbg->link.open)
        return DBG_E_DISCONNECTED;

    switch (entry->impl) {
        case BP_IMPL_EMULATOR:
            return emulator_unplant(dbg, entry);
        case BP_IMPL_SOFT:
            return soft_unplant(dbg, entry);
        case BP_IMPL_DR:
            return dr_unplant(dbg, entry);
    }
    return DBG_OK;
}

/* re-plant all the enabled and not planted bps */
void bp_plant_pending(IN OUT dbg_ctx *dbg)
{
    bp_entry  *entry;
    dbg_status status;
    int        index;

    for (index = 0; index < dbg->bp_count && dbg->link.open; index++) {
        entry = &dbg->bps[index];
        if (!entry->pub.enabled || entry->pub.planted)
            continue;
        status = bp_plant(dbg, entry);
        if (status != DBG_OK && status != DBG_E_RUNNING && !status_pending(status) &&
            !entry->warned) {
            entry->warned = true;
            dbg_out(dbg, DBG_OUT_ERROR, "breakpoint %u at %llx could not be set: %s\n",
                    entry->pub.id, (unsigned long long)entry->pub.addr, dbg_status_str(status));
        }
    }
}

void bp_unplant_all(IN OUT dbg_ctx *dbg)
{
    int index;

    for (index = 0; index < all_entry_count(dbg); index++)
        bp_unplant(dbg, all_entry(dbg, index));
}

void bp_forget_planted(IN OUT dbg_ctx *dbg)
{
    int index;

    for (index = 0; index < dbg->bp_count; index++) {
        dbg->bps[index].pub.planted = false;
        dbg->bps[index].pub.plant_status = DBG_OK;
    }
    dbg->temp_bp.pub.planted = false;
    memset(dbg->ret_sites, 0, sizeof dbg->ret_sites);
    dbg->ret_frame_count = 0;
    dbg->soft_planted = 0;
    dbg->stop_landed = false;
    dbg->step_out_sp = 0;
    dbg->plan.kind = PLAN_NONE;
    dbg_cpu_set_none(&dbg->bps_reported);
}

static bool soft_offset(IN const bp_entry *entry, IN const bp_site *site, IN uint32_t len,
                        OUT uint32_t *offset)
{
    if (!entry->pub.planted || entry->impl != BP_IMPL_SOFT)
        return false;
    if (site->phys && entry->soft_phys) {
        if (entry->soft_hpa < site->hpa || entry->soft_hpa - site->hpa >= len)
            return false;
        *offset = (uint32_t)(entry->soft_hpa - site->hpa);
        return true;
    }
    if (!site->virt || !space_overlaps(entry->pub.space, site->space) ||
        entry->pub.addr < site->addr ||
        entry->pub.addr - site->addr >= len)
        return false;
    *offset = (uint32_t)(entry->pub.addr - site->addr);
    return true;
}

/* hide a real breakpoint by replacing it in buf */
void bp_hide(IN const dbg_ctx *dbg, IN const bp_site *site, IN OUT uint8_t *buf, IN uint32_t len)
{
    uint32_t offset;
    int      index;

    if (!dbg->soft_planted)
        return;
    for (index = 0; index < all_entry_count(dbg); index++)
        if (soft_offset(all_entry(dbg, index), site, len, &offset))
            buf[offset] = all_entry(dbg, index)->orig;
}

void bp_mask_write(IN const dbg_ctx *dbg, IN const bp_site *site, IN OUT uint8_t *buf,
                   IN uint32_t len)
{
    uint32_t offset;
    int      index;

    for (index = 0; index < all_entry_count(dbg); index++)
        if (soft_offset(all_entry(dbg, index), site, len, &offset))
            buf[offset] = INT3;
}

void bp_commit_write(IN OUT dbg_ctx *dbg, IN const bp_site *site, IN const uint8_t *data,
                     IN uint32_t len)
{
    uint32_t offset;
    int      index;

    for (index = 0; index < all_entry_count(dbg); index++)
        if (soft_offset(all_entry(dbg, index), site, len, &offset))
            all_entry(dbg, index)->orig = data[offset];
}

/* plant the temporary bp, unless there is already one */
dbg_status bp_temp_plant(IN OUT dbg_ctx *dbg, IN uint64_t addr)
{
    uint8_t space;

    space = (uint8_t)dbg_exec_space(dbg);
    return bp_temp_plant_space(dbg, addr, space,
                               space == DBG_SPACE_GUEST ? space_eptp(dbg) : 0);
}

dbg_status bp_temp_plant_space(IN OUT dbg_ctx *dbg, IN uint64_t addr, IN uint8_t space,
                               IN uint64_t eptp)
{
    bp_entry *existing;
    bp_entry *temp;
    bool     temp_at_addr;
    bool     existing_at_addr;

    existing = bp_planted_space(dbg, addr, space);
    existing_at_addr = existing && cpu_self_or_all(existing, dbg->cpu);
    temp = temp_planted_space(dbg, addr, space);
    temp_at_addr = temp && cpu_self_or_all(temp, dbg->cpu);
    if (existing_at_addr || temp_at_addr)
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

static bool site_in_use(IN const dbg_ctx *dbg, IN int site)
{
    uint32_t index;

    for (index = 0; index < dbg->ret_frame_count; index++)
        if (dbg->ret_frames[index].site == site)
            return true;
    return false;
}

static void sites_release(IN OUT dbg_ctx *dbg)
{
    int site;

    for (site = 0; site < BP_RET_SITES; site++) {
        if (!dbg->ret_sites[site].pub.enabled || site_in_use(dbg, site))
            continue;
        bp_unplant(dbg, &dbg->ret_sites[site]);
        memset(&dbg->ret_sites[site], 0, sizeof dbg->ret_sites[site]);
    }
}

static void ret_frame_remove(IN OUT dbg_ctx *dbg, IN uint32_t index)
{
    memmove(&dbg->ret_frames[index], &dbg->ret_frames[index + 1],
            (dbg->ret_frame_count - index - 1) * sizeof *dbg->ret_frames);
    dbg->ret_frame_count--;
}

static void bp_ret_drop(IN OUT dbg_ctx *dbg, IN uint32_t bp_id)
{
    uint32_t index;

    index = 0;
    while (index < dbg->ret_frame_count) {
        if (dbg->ret_frames[index].bp_id == bp_id)
            ret_frame_remove(dbg, index);
        else
            index++;
    }
    sites_release(dbg);
}

static int site_get(IN OUT dbg_ctx *dbg, IN uint64_t addr, IN uint8_t space, IN uint64_t eptp)
{
    bp_entry *site;
    int       free_site;
    int       index;

    free_site = -1;
    for (index = 0; index < BP_RET_SITES; index++) {
        site = &dbg->ret_sites[index];
        if (site->pub.enabled && site->pub.addr == addr && site->pub.space == space &&
            site->eptp == eptp)
            return site->pub.planted || bp_plant(dbg, site) == DBG_OK ? index : -1;
        if (!site->pub.enabled && free_site < 0)
            free_site = index;
    }
    if (free_site < 0)
        return -1;
    site = &dbg->ret_sites[free_site];
    memset(site, 0, sizeof *site);
    site->pub.addr = addr;
    site->pub.type = EM_BP_EXEC;
    site->pub.len = 1;
    site->pub.enabled = true;
    site->pub.cpu = EM_CPU_ALL;
    site->pub.space = space;
    site->eptp = eptp;
    if (bp_plant(dbg, site) != DBG_OK) {
        memset(site, 0, sizeof *site);
        return -1;
    }
    return free_site;
}

/* A breakpoint whose condition reads $ret does not stop on the call: it remembers the
 * caller's frame and checks the condition when the call returns there. */
static bool bp_return_setup(IN OUT dbg_ctx *dbg, IN const bp_entry *entry)
{
    bp_ret_frame saved;
    char         error[160];
    uint64_t     return_addr;
    uint8_t      space;
    int          site;

    if (!value_return_frame(dbg, &saved, &return_addr, error, sizeof error)) {
        dbg_out(dbg, DBG_OUT_ERROR, "Breakpoint %u: cannot wait for the return, stopping: %s\n",
                entry->pub.id, error);
        return true;
    }
    if (dbg->ret_frame_count == BP_RET_FRAMES) {
        dbg_out(dbg, DBG_OUT_ERROR, "Breakpoint %u: %u calls wait for their return; forgetting "
                "the oldest\n", entry->pub.id, BP_RET_FRAMES);
        ret_frame_remove(dbg, 0);
        sites_release(dbg);
    }
    space = (uint8_t)dbg_exec_space(dbg);
    site = site_get(dbg, return_addr, space, space == DBG_SPACE_GUEST ? space_eptp(dbg) : 0);
    if (site < 0) {
        dbg_out(dbg, DBG_OUT_ERROR, "Breakpoint %u: cannot set a breakpoint at the return "
                "address %llx, stopping\n", entry->pub.id, (unsigned long long)return_addr);
        return true;
    }
    saved.bp_id = entry->pub.id;
    saved.call = entry->pub.hits;
    saved.site = (uint8_t)site;
    dbg->ret_frames[dbg->ret_frame_count++] = saved;
    return false;
}

static bool ret_frame_matches(IN const bp_ret_frame *saved, IN int site, IN uint64_t sp)
{
    return saved->site == site && saved->caller_sp <= sp && sp - saved->caller_sp <= BP_RET_POP_MAX;
}

/* The cpu is at a return site: each breakpoint with a call returning here (the frame
 * closest to the stack pointer, older ones on that stack were left without a return)
 * checks its condition. */
static bool bp_return_arrived(IN OUT dbg_ctx *dbg, OUT uint32_t *owner)
{
    bp_ret_frame saved;
    bp_entry    *site_entry;
    bp_entry    *entry;
    char         error[160];
    uint64_t     sp;
    uint32_t     index;
    uint32_t     best;
    int          site;
    bool         stop;
    bool         truth;
    dbg_status   status;

    *owner = 0;
    site_entry = site_planted_at(dbg, dbg_pc(dbg));
    if (!site_entry || !space_matches(dbg, site_entry))
        return false;
    site = (int)(site_entry - dbg->ret_sites);
    sp = dbg_stack_pointer(dbg);
    stop = false;
    for (;;) {
        best = UINT32_MAX;
        for (index = 0; index < dbg->ret_frame_count; index++) {
            if (!ret_frame_matches(&dbg->ret_frames[index], site, sp))
                continue;
            if (best == UINT32_MAX || (dbg->ret_frames[index].bp_id == dbg->ret_frames[best].bp_id &&
                                       dbg->ret_frames[index].caller_sp >=
                                           dbg->ret_frames[best].caller_sp))
                best = index;
        }
        if (best == UINT32_MAX)
            break;
        saved = dbg->ret_frames[best];
        index = 0;
        while (index < dbg->ret_frame_count) {
            if (dbg->ret_frames[index].bp_id == saved.bp_id &&
                ret_frame_matches(&dbg->ret_frames[index], site, sp))
                ret_frame_remove(dbg, index);
            else
                index++;
        }
        entry = bp_by_id(dbg, saved.bp_id);
        if (!entry || !entry->pub.enabled || !entry->pub.on_return || !entry->pub.condition)
            continue;
        dbg->eval_bp_id = saved.bp_id;
        dbg->eval_return = &saved;
        status = value_condition(dbg, entry->pub.condition, &truth, error, sizeof error);
        dbg->eval_return = NULL;
        dbg->eval_bp_id = 0;
        if (status != DBG_OK) {
            dbg_out(dbg, DBG_OUT_ERROR, "Breakpoint %u: its condition failed, stopping: %s\n",
                    saved.bp_id, error);
            truth = true;
        }
        if (truth && !stop) {
            stop = true;
            *owner = saved.bp_id;
        }
    }
    sites_release(dbg);
    return stop;
}

static void report_return(IN OUT dbg_ctx *dbg, IN uint32_t owner)
{
    em_stopped *stop;

    stop = &dbg->last_stop;
    stop->reason = EM_STOP_BREAKPOINT;
    stop->bp_id = owner;
    dbg_cpu_set_add(&dbg->bps_reported, stop->cpu);
    dbg_out(dbg, DBG_OUT_NORMAL, "Breakpoint %u hit (returned to %llx)\n", owner,
            (unsigned long long)dbg_pc(dbg));
}

static bool bp_condition_says_stop(IN OUT dbg_ctx *dbg, IN OUT bp_entry *entry)
{
    char       error[160];
    bool       truth;
    dbg_status status;

    entry->pub.hits++;
    if (!entry->pub.condition)
        return true;
    if (entry->pub.on_return)
        return bp_return_setup(dbg, entry);
    dbg->eval_bp_id = entry->pub.id;
    status = value_condition(dbg, entry->pub.condition, &truth, error, sizeof error);
    dbg->eval_bp_id = 0;
    if (status != DBG_OK) {
        dbg_out(dbg, DBG_OUT_ERROR, "Breakpoint %u: its condition failed, stopping: %s\n",
                entry->pub.id, error);
        return true;
    }
    return truth;
}

bp_stop bp_hit(IN OUT dbg_ctx *dbg)
{
    em_stopped *stop;
    bp_entry   *hit;
    uint32_t    owner;
    uint8_t     vector;
    bool        landed;
    bool        temp_hit;
    bool        returned;

    stop = &dbg->last_stop;
    hit = NULL;
    owner = 0;
    vector = (uint8_t)stop->addr;
    landed = dbg->stop_landed;
    dbg->stop_landed = false;

    if (stop->reason == EM_STOP_BREAKPOINT || stop->reason == EM_STOP_WATCH)
        hit = emulator_hit(dbg, stop);
    else if (stop->reason == EM_STOP_EXCEPTION && vector == 3 && dbg->soft_planted)
        hit = soft_hit(dbg, stop);
    else if (stop->reason == EM_STOP_EXCEPTION && vector == 1 &&
             (dbg->regs.valid & EM_RB_BIT(EM_RB_X86_CTRL)))
        hit = dr_hit(dbg);
    else if (landed && stop->reason == EM_STOP_STEP)
        hit = exec_bp_at(dbg, dbg_pc(dbg), stop->cpu);

    if (hit && hit->impl != BP_IMPL_DR &&
        (!cpu_self_or_all(hit, stop->cpu) || !space_matches(dbg, hit))) {
        dbg->temp_hit = false;
        return hit->pub.type == EM_BP_EXEC ? BP_STOP_FOREIGN_EXEC : BP_STOP_FOREIGN_DATA;
    }
    returned = hit && hit->pub.type == EM_BP_EXEC && bp_return_arrived(dbg, &owner);
    if (!returned && hit && is_ret_site(dbg, hit)) {
        dbg->temp_hit = false;
        return BP_STOP_FILTERED_EXEC;
    }
    if (!returned && hit && hit != &dbg->temp_bp && !bp_condition_says_stop(dbg, hit)) {
        dbg->temp_hit = false;
        return hit->pub.type == EM_BP_EXEC ? BP_STOP_FILTERED_EXEC : BP_STOP_FILTERED_DATA;
    }

    temp_hit = !returned && hit && hit == &dbg->temp_bp;
    dbg->temp_hit = temp_hit;
    /* if saved stack pointer isn't the same, don't stop. We are in a recursion */
    if (temp_hit && dbg->step_out_sp && dbg_stack_pointer(dbg) < dbg->step_out_sp)
        return BP_STOP_STEP_OUT;
    dbg->step_out_sp = 0;
    bp_unplant(dbg, &dbg->temp_bp);

    if (returned) {
        report_return(dbg, owner);
    } else if (temp_hit) {
        stop->reason = EM_STOP_STEP;
        stop->bp_id = 0;
    } else if (hit) {
        stop->bp_id = hit->pub.id;
        if (hit->pub.type == EM_BP_EXEC) {
            dbg_cpu_set_add(&dbg->bps_reported, stop->cpu);
            stop->reason = EM_STOP_BREAKPOINT;
            dbg_out(dbg, DBG_OUT_NORMAL, "Breakpoint %u hit\n", hit->pub.id);
        } else {
            stop->reason = EM_STOP_WATCH;
            stop->addr = hit->pub.addr;
            dbg_out(dbg, DBG_OUT_NORMAL, "Breakpoint %u hit (data at %llx)\n", hit->pub.id,
                    (unsigned long long)hit->pub.addr);
        }
    }
    bp_plant_pending(dbg);
    return BP_STOP_REPORT;
}

bool bp_report_landed(IN OUT dbg_ctx *dbg)
{
    em_stopped *stop;
    bp_entry   *entry;

    uint32_t    owner;

    stop = &dbg->last_stop;
    if (bp_return_arrived(dbg, &owner)) {
        report_return(dbg, owner);
        return true;
    }
    entry = bp_planted_at(dbg, dbg_pc(dbg));
    if (!entry || !cpu_self_or_all(entry, stop->cpu) || !bp_condition_says_stop(dbg, entry))
        return false;
    stop->reason = EM_STOP_BREAKPOINT;
    stop->bp_id = entry->pub.id;
    dbg_cpu_set_add(&dbg->bps_reported, stop->cpu);
    dbg_out(dbg, DBG_OUT_NORMAL, "Breakpoint %u hit\n", entry->pub.id);
    return true;
}

dbg_status bp_step_out_resume(IN OUT dbg_ctx *dbg)
{
    bp_entry  *entry;
    bp_entry  *temp;
    bool       stepped;
    dbg_status status;

    status = bp_step_past(dbg, &stepped);
    if (stepped && dbg->last_stop.reason == EM_STOP_STEP) {
        entry = bp_planted_at(dbg, dbg_pc(dbg));
        temp = temp_planted_at(dbg, dbg_pc(dbg));
        if ((entry && cpu_self_or_all(entry, dbg->cpu)) ||
            (temp && cpu_self_or_all(temp, dbg->cpu)) || site_planted_at(dbg, dbg_pc(dbg)))
            dbg->stop_landed = true;
        else
            dbg->stop_raw = false;
    }
    if (status != DBG_OK || dbg->stop_raw)
        return status;
    return resume_raw(dbg);
}

void bp_step_out_abort(IN OUT dbg_ctx *dbg)
{
    dbg->step_out_sp = 0;
    bp_unplant(dbg, &dbg->temp_bp);
}

/* unplants breakpoints at current pc, does a step and replants them afterwards.
* If there are no breakpoints, it does nothing 
*/
dbg_status bp_step_past(IN OUT dbg_ctx *dbg, OUT bool *stepped)
{
    bp_entry  *lifted[3];
    uint64_t   pc;
    int        count;
    int        index;
    dbg_status status;
    dbg_status plant_status;

    *stepped = false;
    /* checks if bps exist at pc */
    pc = dbg_pc(dbg);
    count = 0;
    lifted[count] = bp_planted_at(dbg, pc);
    count += lifted[count] != NULL;
    lifted[count] = temp_planted_at(dbg, pc);
    count += lifted[count] != NULL;
    lifted[count] = site_planted_at(dbg, pc);
    count += lifted[count] != NULL;
    if (!count)
        return DBG_OK;

    /* unplants existing bps and steps */
    status = DBG_OK;
    for (index = 0; index < count && status == DBG_OK; index++)
        status = bp_unplant(dbg, lifted[index]);
    if (status == DBG_OK)
        status = step_raw(dbg);
    *stepped = true;

    /* plants bps */
    for (index = 0; index < count; index++) {
        plant_status = bp_plant(dbg, lifted[index]);
        if (status == DBG_OK)
            status = plant_status;
    }
    return status;
}

/*
* CPU still sitting on a breakpoint we've already seen would hit it again as soon as everything resumes.
* So before dbg_continue, run_to or a plan resumes, each of those CPUs is stepped past its breakpoint.
*/
/* Loop through every bps_reported cpu, stepping if breakpoint is set at its current pc
* if the instruction AFTER the step has a breakpoint too, or the stop reason wasn't the break
* THEN stop_here = true
*/
static dbg_status bp_step_past_reported(IN OUT dbg_ctx *dbg, OUT bool *stop_here)
{
    bp_entry  *entry;
    uint16_t   original;
    uint16_t   cpu;
    bool       stepped;
    dbg_status status;

    *stop_here = false;
    original = dbg->cpu;
    for (cpu = 0; cpu < dbg_cpu_count(dbg); cpu++) {
        if (cpu == original || dbg_cpu_held(dbg, cpu) ||
            !dbg_cpu_set_has(&dbg->bps_reported, cpu))
            continue;
        status = dbg_set_cpu(dbg, cpu);
        if (status == DBG_OK)
            status = bp_step_past(dbg, &stepped);
        if (status != DBG_OK)
            return status;
        if (!stepped)
            continue;
        entry = bp_planted_at(dbg, dbg_pc(dbg));
        if (dbg->last_stop.reason != EM_STOP_STEP ||
            (entry && cpu_self_or_all(entry, dbg->cpu)) || site_planted_at(dbg, dbg_pc(dbg))) {
            dbg->stop_landed = true;
            *stop_here = true;
            return DBG_OK;
        }
        dbg->stop_raw = false;
    }
    if (dbg->cpu == original)
        return DBG_OK;
    return dbg_set_cpu(dbg, original);
}

dbg_status bp_step_past_all(IN OUT dbg_ctx *dbg, OUT bool *moved, OUT bool *stop_here)
{
    dbg_status status;

    *moved = false;
    status = bp_step_past_reported(dbg, stop_here);
    if (status != DBG_OK || *stop_here || dbg_cpu_held(dbg, dbg->cpu))
        return status;
    return bp_step_past_current(dbg, moved, stop_here);
}

dbg_status bp_step_past_current(IN OUT dbg_ctx *dbg, OUT bool *moved, OUT bool *stop_here)
{
    bp_entry  *entry;
    dbg_status status;

    *moved = false;
    *stop_here = false;
    status = bp_step_past(dbg, moved);
    if (status != DBG_OK || !*moved)
        return status;
    entry = bp_planted_at(dbg, dbg_pc(dbg));
    if (dbg->last_stop.reason != EM_STOP_STEP || (entry && cpu_self_or_all(entry, dbg->cpu)) ||
        site_planted_at(dbg, dbg_pc(dbg))) {
        dbg->stop_landed = true;
        *stop_here = true;
    }
    return DBG_OK;
}

dbg_status bp_skip_foreign(IN OUT dbg_ctx *dbg, IN bool exec, OUT bool *resumed)
{
    bp_entry  *entry;
    bp_entry  *temp;
    bool       stepped;
    dbg_status status;

    *resumed = false;
    if (exec) {
        status = bp_step_past(dbg, &stepped);
        if (status != DBG_OK)
            return status;
        if (stepped && dbg->last_stop.reason != EM_STOP_STEP)
            return DBG_OK;
        if (stepped) {
            entry = bp_planted_at(dbg, dbg_pc(dbg));
            temp = temp_planted_at(dbg, dbg_pc(dbg));
            if ((entry && cpu_self_or_all(entry, dbg->cpu)) ||
                (temp && cpu_self_or_all(temp, dbg->cpu)) || site_planted_at(dbg, dbg_pc(dbg))) {
                dbg->stop_landed = true;
                return DBG_OK;
            }
            dbg->stop_raw = false;
        }
    }
    status = resume_raw(dbg);
    *resumed = status == DBG_OK;
    return status;
}

dbg_status dbg_bp_set_cpu(IN OUT dbg_ctx *dbg, IN uint32_t id, IN uint16_t cpu)
{
    bp_entry  *entry;
    bool       planted;
    dbg_status status;

    entry = bp_by_id(dbg, id);
    if (!entry)
        return DBG_E_BADARG;
    if (cpu != EM_CPU_ALL && cpu >= dbg_cpu_count(dbg))
        return DBG_E_BADARG;
    if (entry->pub.cpu == cpu)
        return DBG_OK;
    planted = entry->pub.planted;
    status = bp_unplant(dbg, entry);
    if (status == DBG_E_DISCONNECTED)
        status = DBG_OK;
    if (status != DBG_OK)
        return dbg_finish(dbg, status);
    entry->pub.cpu = cpu;
    if (planted && entry->pub.enabled && dbg->link.open)
        status = bp_plant(dbg, entry);
    return dbg_finish(dbg, status);
}

/* Internal house keeping of the new bp, if we are connected send it to the stub with bp_plant */
dbg_status dbg_bp_add_cpu(IN OUT dbg_ctx *dbg, IN uint8_t type, IN uint64_t addr,
                          IN uint8_t len, IN uint16_t cpu, OPT_OUT uint32_t *id)
{
    bp_entry  *existing;
    bp_entry  *grown;
    bp_entry  *entry;
    int        index;
    int        capacity;
    dbg_status status;

    status = DBG_OK;
    if (type > EM_BP_ACCESS || (cpu != EM_CPU_ALL && cpu >= dbg_cpu_count(dbg)))
        return DBG_E_BADARG;
    if (dbg->space == DBG_SPACE_GUEST && type != EM_BP_EXEC)
        return DBG_E_UNSUPPORTED;
    if (type == EM_BP_EXEC)
        len = 1;
    else if ((len != 1 && len != 2 && len != 4 && len != 8) || (addr & (uint64_t)(len - 1)))
        return DBG_E_BADARG;
    
    existing = bp_find(dbg, addr, type);
    if (existing) {
        if (id)
            *id = existing->pub.id;
        /* setting a bp on one that exists enables it again */
        return dbg_bp_enable(dbg, existing->pub.id, true);
    }

    if (dbg->bp_count == dbg->bp_cap) {
        capacity = dbg->bp_cap ? dbg->bp_cap * 2 : 16;
        grown = realloc(dbg->bps, (size_t)capacity * sizeof *grown);
        if (!grown)
            return DBG_E_NOMEM;
        dbg->bps = grown;
        dbg->bp_cap = capacity;
    }
    index = lower_bound(dbg, addr);
    memmove(&dbg->bps[index + 1], &dbg->bps[index],
            (size_t)(dbg->bp_count - index) * sizeof *dbg->bps);
    entry = &dbg->bps[index];
    memset(entry, 0, sizeof *entry);
    entry->pub.id = ++dbg->next_bp_id;
    entry->pub.addr = addr;
    entry->pub.type = type;
    entry->pub.len = len;
    entry->pub.enabled = true;
    entry->pub.cpu = cpu;
    entry->pub.space = bp_space_now(dbg);
    dbg->bp_count++;
    if (id)
        *id = entry->pub.id;

    if (dbg->link.open) {
        status = bp_plant(dbg, entry);
        if (status == DBG_E_RUNNING ||
            (entry->pub.space == DBG_SPACE_GUEST && status_pending(status)))
            status = DBG_OK;
        if (status != DBG_OK) {
            memmove(&dbg->bps[index], &dbg->bps[index + 1],
                    (size_t)(dbg->bp_count - index - 1) * sizeof *dbg->bps);
            dbg->bp_count--;
        }
    }
    return dbg_finish(dbg, status);
}

dbg_status dbg_bp_remove(IN OUT dbg_ctx *dbg, IN uint32_t id)
{
    int        index;
    dbg_status status;

    index = index_of(dbg, id);
    if (index < 0)
        return DBG_E_BADARG;
    status = bp_unplant(dbg, &dbg->bps[index]);
    if (status == DBG_E_RUNNING)
        return DBG_E_RUNNING;
    bp_ret_drop(dbg, id);
    index = index_of(dbg, id);
    free((char *)dbg->bps[index].pub.condition);
    memmove(&dbg->bps[index], &dbg->bps[index + 1],
            (size_t)(dbg->bp_count - index - 1) * sizeof *dbg->bps);
    dbg->bp_count--;
    return dbg_finish(dbg, status == DBG_E_DISCONNECTED ? DBG_OK : status);
}

dbg_status dbg_bp_enable(IN OUT dbg_ctx *dbg, IN uint32_t id, IN bool enable)
{
    bp_entry  *entry;
    dbg_status status;

    status = DBG_OK;
    entry = bp_by_id(dbg, id);
    if (!entry)
        return DBG_E_BADARG;
    entry->pub.enabled = enable;
    entry->warned = false;
    if (dbg->link.open) {
        status = enable ? bp_plant(dbg, entry) : bp_unplant(dbg, entry);
        if (enable && (status == DBG_E_RUNNING || status_pending(status)))
            status = DBG_OK;
    }
    return dbg_finish(dbg, status);
}

dbg_status dbg_bp_set_condition(IN OUT dbg_ctx *dbg, IN uint32_t id, OPT_IN const char *condition)
{
    bp_entry *entry;
    char     *copy;
    size_t    len;
    bool      on_return;

    entry = bp_by_id(dbg, id);
    if (!entry)
        return DBG_E_BADARG;
    on_return = condition && value_uses_ret(condition);
    if (on_return && entry->pub.type != EM_BP_EXEC)
        return DBG_E_BADARG;
    copy = NULL;
    if (condition && *condition) {
        len = strlen(condition);
        copy = malloc(len + 1);
        if (!copy)
            return DBG_E_NOMEM;
        memcpy(copy, condition, len + 1);
    }
    free((char *)entry->pub.condition);
    entry->pub.condition = copy;
    entry->pub.on_return = on_return;
    bp_ret_drop(dbg, id);
    return DBG_OK;
}

int dbg_bp_count(IN const dbg_ctx *dbg)
{
    return dbg->bp_count;
}

const dbg_bp *dbg_bp_get(IN const dbg_ctx *dbg, IN int index)
{
    return index >= 0 && index < dbg->bp_count ? &dbg->bps[index].pub : NULL;
}

const dbg_bp *dbg_bp_find(IN OUT dbg_ctx *dbg, IN uint64_t addr, IN uint8_t type)
{
    bp_entry *entry;

    entry = bp_find(dbg, addr, type);
    return entry ? &entry->pub : NULL;
}

const char *dbg_bp_where(IN const dbg_ctx *dbg, IN uint32_t id)
{
    int index;

    index = index_of(dbg, id);
    if (index < 0 || !dbg->bps[index].pub.planted)
        return "-";
    switch (dbg->bps[index].impl) {
        case BP_IMPL_EMULATOR:
            return "emulator";
        case BP_IMPL_SOFT:
            return "int3";
        case BP_IMPL_DR:
            return dr_names[dbg->bps[index].dr & 3];
    }
    return "?";
}
