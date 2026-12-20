#include "dbg.h"
#include "disasm.h"

#include <stdarg.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CONNECT_TIMEOUT_MS  3000u

void dbg_out(IN dbg_ctx *dbg, IN dbg_out_kind kind, IN const char *fmt, ...)
{
    char    text[1024];
    va_list arg_list;

    if (!dbg->cb.output)
        return;
    va_start(arg_list, fmt);
    vsnprintf(text, sizeof text, fmt, arg_list);
    va_end(arg_list);
    dbg->cb.output(dbg->cb.user, kind, text);
}

static void emit(IN dbg_ctx *dbg, IN dbg_event_kind kind)
{
    dbg_event event;

    if (!dbg->cb.event)
        return;
    memset(&event, 0, sizeof event);
    event.kind = kind;
    if (kind == DBG_EV_STOPPED) {
        event.cpu    = dbg->last_stop.cpu;
        event.reason = (em_stop_reason)dbg->last_stop.reason;
        event.bp_id  = dbg->last_stop.bp_id;
        event.addr   = dbg->last_stop.addr;
        event.pc     = dbg->regs.core.rip;
    }
    dbg->cb.event(dbg->cb.user, &event);
}

const char *dbg_status_str(IN dbg_status status)
{
    switch (status) {
        case DBG_OK:
            return "ok";
        case DBG_E_NOMEM:
            return "out of memory";
        case DBG_E_CONNECT:
            return "cannot connect";
        case DBG_E_DISCONNECTED:
            return "not connected";
        case DBG_E_PROTOCOL:
            return "protocol error";
        case DBG_E_TIMEOUT:
            return "target did not answer";
        case DBG_E_RUNNING:
            return "target is running";
        case DBG_E_UNSUPPORTED:
            return "not supported by the target";
        case DBG_E_BADARG:
            return "bad argument";
        case DBG_E_FAULT:
            return "memory not accessible";
        case DBG_E_PARTIAL:
            return "memory only partly accessible";
        case DBG_E_HELD:
            return "processor is held";
        case DBG_E_NO_VMX_STATE:
            return "the target does not report VMX state";
        case DBG_E_NO_VMCS_FIELDS:
            return "the target did not report the needed VMCS fields";
        case DBG_E_VMX_OFF:
            return "the cpu is not in VMX operation";
        case DBG_E_NO_VMCS:
            return "the cpu has no current VMCS";
    }
    return "?";
}

static void *block_ptr(IN em_x86_regs *regs, IN uint32_t id)
{
    switch (id) {
        case EM_RB_X86_CORE:
            return &regs->core;
        case EM_RB_X86_SEG:
            return &regs->seg;
        case EM_RB_X86_CTRL:
            return &regs->ctrl;
        case EM_RB_X86_SYS:
            return &regs->sys;
        case EM_RB_X86_FPU:
            return &regs->fpu;
        case EM_RB_X86_VMX:
            return &regs->vmx;
        case EM_RB_X86_GUEST:
            return &regs->guest;
    }
    return NULL;
}

static dbg_status parse_blocks(IN OUT em_x86_regs *regs, IN const uint8_t *payload,
                               IN uint32_t len)
{
    em_rb_hdr block_hdr;
    uint32_t  pos;
    uint32_t  local_size;
    void     *dst;

    pos = 0;
    while (pos + sizeof block_hdr <= len) {
        memcpy(&block_hdr, payload + pos, sizeof block_hdr);
        pos += (uint32_t)sizeof block_hdr;
        if (block_hdr.size > len - pos)
            return DBG_E_PROTOCOL;
        dst        = block_ptr(regs, block_hdr.id);
        local_size = em_x86_rb_size(block_hdr.id);
        if (dst) {
            memset(dst, 0, local_size);
            memcpy(dst, payload + pos, block_hdr.size < local_size ? block_hdr.size : local_size);
            regs->valid |= EM_RB_BIT(block_hdr.id);
        }
        pos += block_hdr.size;
    }
    return pos == len ? DBG_OK : DBG_E_PROTOCOL;
}

static dbg_cpu_mode cpu_mode_of(IN const em_x86_regs *regs, IN dbg_cpu_mode fallback)
{
    if (!(regs->valid & EM_RB_BIT(EM_RB_X86_CTRL)) || !(regs->valid & EM_RB_BIT(EM_RB_X86_SEG)))
        return fallback;
    if (!(regs->ctrl.cr0 & 1))
        return DBG_MODE_REAL16;
    if ((regs->ctrl.efer & (1u << 10)) && EM_SEG_L(regs->seg.cs.attr))
        return DBG_MODE_LONG64;
    return EM_SEG_DB(regs->seg.cs.attr) ? DBG_MODE_PROT32 : DBG_MODE_PROT16;
}

static void process_stop(IN OUT dbg_ctx *dbg);
static void forget_unwind_caches(IN OUT dbg_ctx *dbg);

static void on_stopped(IN OUT dbg_ctx *dbg, IN const uint8_t *payload, IN uint32_t len)
{
    em_stopped stopped;

    if (len < sizeof stopped)
        return;
    memcpy(&stopped, payload, sizeof stopped);
    dbg->stop_count++;
    dbg->regs.valid = 0;
    if (parse_blocks(&dbg->regs, payload + sizeof stopped, len - (uint32_t)sizeof stopped) != DBG_OK)
        dbg_out(dbg, DBG_OUT_ERROR, "malformed register blocks in stop event\n");
    dbg->last_stop = stopped;
    dbg->cpu = stopped.cpu;
    dbg->mode = cpu_mode_of(&dbg->regs, dbg->mode);
    dbg->state = DBG_STATE_STOPPED;
    dbg->stop_raw = true;
}

static void on_output(IN dbg_ctx *dbg, IN const uint8_t *payload, IN uint32_t len)
{
    char     text[1024];
    uint32_t chunk;

    while (len) {
        chunk = len < sizeof text - 1 ? len : (uint32_t)sizeof text - 1;
        memcpy(text, payload, chunk);
        text[chunk] = '\0';
        if (dbg->cb.output)
            dbg->cb.output(dbg->cb.user, DBG_OUT_TARGET, text);
        payload += chunk;
        len -= chunk;
    }
}

static void on_event(IN void *user, IN uint16_t type, IN const uint8_t *payload, IN uint32_t len)
{
    dbg_ctx *dbg;

    dbg = (dbg_ctx *)user;
    switch (type) {
        case EM_EV_STOPPED:
            on_stopped(dbg, payload, len);
            break;
        case EM_EV_OUTPUT:
            on_output(dbg, payload, len);
            break;
        default:
            break;
    }
}

static dbg_status check_link(IN OUT dbg_ctx *dbg, IN dbg_status status)
{
    if (!dbg->link.open) {
        if (dbg->state != DBG_STATE_DISCONNECTED) {
            dbg->state = DBG_STATE_DISCONNECTED;
            dbg->have_target = false;
            dbg->regs.valid = 0;
            dbg->stop_raw = false;
            dbg_cpu_set_none(&dbg->held);
            bp_forget_planted(dbg);
            forget_unwind_caches(dbg);
            snap_forget(dbg);
            dbg_out(dbg, DBG_OUT_ERROR, "connection to the target was lost\n");
            emit(dbg, DBG_EV_DISCONNECTED);
        }
        return status;
    }
    process_stop(dbg);
    return status;
}

dbg_status dbg_finish(IN OUT dbg_ctx *dbg, IN dbg_status status)
{
    return check_link(dbg, status);
}

static dbg_status require_stopped(IN const dbg_ctx *dbg)
{
    if (dbg->state == DBG_STATE_DISCONNECTED)
        return DBG_E_DISCONNECTED;
    if (dbg->state != DBG_STATE_STOPPED)
        return DBG_E_RUNNING;
    return DBG_OK;
}

static dbg_status require_cpu_stopped(IN const dbg_ctx *dbg, IN uint16_t cpu)
{
    if (dbg->state == DBG_STATE_DISCONNECTED)
        return DBG_E_DISCONNECTED;
    if (!dbg_cpu_stopped(dbg, cpu))
        return DBG_E_RUNNING;
    return DBG_OK;
}

static void wait_stopped(IN OUT dbg_ctx *dbg, IN uint32_t timeout_ms)
{
    uint64_t deadline;
    uint64_t now;

    deadline = plat_time_ms() + timeout_ms;
    while (dbg->link.open && dbg->state != DBG_STATE_STOPPED) {
        now = plat_time_ms();
        if (now >= deadline)
            break;
        link_pump(&dbg->link, (uint32_t)(deadline - now));
    }
}

dbg_ctx *dbg_create(OPT_IN const dbg_callbacks *callbacks)
{
    dbg_ctx *dbg;

    if (plat_net_init() != 0)
        return NULL;
    dbg = calloc(1, sizeof *dbg);
    if (!dbg) {
        plat_net_cleanup();
        return NULL;
    }
    dbg->scratch = malloc(LINK_MAX_PAYLOAD + 1);
    if (!dbg->scratch) {
        free(dbg);
        plat_net_cleanup();
        return NULL;
    }
    if (callbacks)
        dbg->cb = *callbacks;
    dbg->state = DBG_STATE_DISCONNECTED;
    dbg->link.sock = PLAT_SOCK_INVALID;
    return dbg;
}

void dbg_destroy(OPT_IN dbg_ctx *dbg)
{
    int index;

    if (!dbg)
        return;
    link_close(&dbg->link);
    for (index = 0; index < dbg->bp_count; index++)
        free((char *)dbg->bps[index].pub.condition);
    free(dbg->bps);
    free(dbg->scratch);
    sym_free_all(dbg);
    forget_unwind_caches(dbg);
    snap_forget(dbg);
    free(dbg);
    plat_net_cleanup();
}

dbg_status dbg_connect(IN OUT dbg_ctx *dbg, IN const char *host, IN uint16_t port)
{
    em_hello_req hello_req;
    uint32_t     reply_len;
    dbg_status   status;

    dbg_disconnect(dbg);
    status = link_open(&dbg->link, host, port, CONNECT_TIMEOUT_MS, on_event, dbg);
    if (status != DBG_OK) {
        dbg_out(dbg, DBG_OUT_ERROR, "cannot connect to %s:%u\n", host, (unsigned)port);
        return status;
    }

    dbg->state = DBG_STATE_RUNNING;
    dbg->stop_raw = false;
    dbg->mode = DBG_MODE_LONG64;
    dbg_cpu_set_none(&dbg->bps_reported);
    dbg_cpu_set_none(&dbg->held);

    hello_req.version = EM_PROTO_VERSION;
    hello_req.max_payload = LINK_MAX_PAYLOAD;
    status = link_call(&dbg->link, EM_CMD_HELLO, &hello_req, sizeof hello_req, NULL, 0,
                       &dbg->target, sizeof dbg->target, &reply_len, DBG_CALL_TIMEOUT_MS);
    if (status == DBG_OK && reply_len < sizeof dbg->target)
        status = DBG_E_PROTOCOL;
    if (status != DBG_OK) {
        dbg_out(dbg, DBG_OUT_ERROR, "handshake with %s:%u failed: %s\n", host, (unsigned)port,
                dbg_status_str(status));
        link_close(&dbg->link);
        dbg->state = DBG_STATE_DISCONNECTED;
        return status;
    }

    dbg->target.target[sizeof dbg->target.target - 1] = '\0';
    dbg->link.peer_max = dbg->target.max_payload < EM_MIN_PAYLOAD ? EM_MIN_PAYLOAD
                       : dbg->target.max_payload > LINK_MAX_PAYLOAD ? LINK_MAX_PAYLOAD
                       : dbg->target.max_payload;
    dbg->have_target = true;

    if (dbg->target.version != EM_PROTO_VERSION)
        dbg_out(dbg, DBG_OUT_ERROR, "warning: target speaks protocol v%u, dbgeng v%u\n",
                dbg->target.version, EM_PROTO_VERSION);
    dbg_out(dbg, DBG_OUT_NORMAL, "connected to '%s' at %s:%u, %u cpu(s)\n", dbg->target.target,
            host, (unsigned)port, dbg->target.cpu_count);
    emit(dbg, DBG_EV_CONNECTED);
    bp_plant_pending(dbg);
    if (dbg_target_supports(dbg, EM_CMD_SNAP_LIST))
        dbg_snap_list(dbg);
    return check_link(dbg, DBG_OK);
}

void dbg_disconnect(IN OUT dbg_ctx *dbg)
{
    bool was_connected;

    was_connected = dbg->state != DBG_STATE_DISCONNECTED;
    if (dbg->link.open)
        bp_unplant_all(dbg);
    link_close(&dbg->link);
    dbg->state = DBG_STATE_DISCONNECTED;
    dbg->have_target = false;
    dbg->regs.valid = 0;
    dbg->stop_raw = false;
    bp_forget_planted(dbg);
    forget_unwind_caches(dbg);
    snap_forget(dbg);
    if (was_connected)
        emit(dbg, DBG_EV_DISCONNECTED);
}

dbg_status dbg_detach(IN OUT dbg_ctx *dbg)
{
    em_empty   empty_req;
    dbg_status status;

    if (dbg->state == DBG_STATE_DISCONNECTED)
        return DBG_E_DISCONNECTED;
    if (!dbg_target_supports(dbg, EM_CMD_DETACH))
        return DBG_E_UNSUPPORTED;
    bp_unplant_all(dbg);
    memset(&empty_req, 0, sizeof empty_req);
    status = link_call(&dbg->link, EM_CMD_DETACH, &empty_req, sizeof empty_req, NULL, 0, NULL, 0,
                       NULL, DBG_CALL_TIMEOUT_MS);
    if (status != DBG_OK)
        return check_link(dbg, status);
    link_close(&dbg->link);
    dbg_disconnect(dbg);
    return DBG_OK;
}

void dbg_poll(IN OUT dbg_ctx *dbg)
{
    if (!dbg->link.open) {
        check_link(dbg, DBG_OK);
        return;
    }
    link_pump(&dbg->link, 0);
    check_link(dbg, DBG_OK);
}

dbg_state dbg_get_state(IN const dbg_ctx *dbg)
{
    return dbg->state;
}

const em_hello_rep *dbg_target(IN const dbg_ctx *dbg)
{
    return dbg->have_target ? &dbg->target : NULL;
}

bool dbg_target_supports(IN const dbg_ctx *dbg, IN em_cmd cmd)
{
    uint32_t id;

    id = (uint32_t)cmd;
    return dbg->have_target && id < EM_CMD_ID_LIMIT &&
           (dbg->target.commands[id / 64] & (1ull << (id % 64))) != 0;
}

uint16_t dbg_current_cpu(IN const dbg_ctx *dbg)
{
    return dbg->cpu;
}

uint16_t dbg_cpu_count(IN const dbg_ctx *dbg)
{
    if (!dbg->have_target || !dbg->target.cpu_count)
        return 1;
    return dbg->target.cpu_count;
}

dbg_status dbg_cpu_regs(IN OUT dbg_ctx *dbg, IN uint16_t cpu, OUT em_x86_regs *regs)
{
    em_regs_req regs_req;
    uint32_t    reply_len;
    dbg_status  status;

    memset(regs, 0, sizeof *regs);
    if (cpu >= dbg_cpu_count(dbg))
        return DBG_E_BADARG;
    status = require_cpu_stopped(dbg, cpu);
    if (status != DBG_OK)
        return status;
    if (cpu == dbg->cpu && (dbg->regs.valid & EM_RB_BIT(EM_RB_X86_CORE))) {
        *regs = dbg->regs;
        return DBG_OK;
    }
    regs_req.cpu = cpu;
    regs_req.reserved = 0;
    regs_req.blocks = EM_RB_STOPPED_SET & dbg->target.regblocks;
    status = link_call(&dbg->link, EM_CMD_GET_REGS, &regs_req, sizeof regs_req, NULL, 0,
                       dbg->scratch, LINK_MAX_PAYLOAD, &reply_len, DBG_CALL_TIMEOUT_MS);
    if (status == DBG_OK)
        status = parse_blocks(regs, dbg->scratch, reply_len);
    return check_link(dbg, status);
}

void dbg_cpu_set_all(OUT dbg_cpu_set *set)
{
    memset(set, 0, sizeof *set);
    set->all = true;
}

void dbg_cpu_set_none(OUT dbg_cpu_set *set)
{
    memset(set, 0, sizeof *set);
}

void dbg_cpu_set_add(IN OUT dbg_cpu_set *set, IN uint16_t cpu)
{
    if (cpu < DBG_MAX_CPUS)
        set->bits[cpu / 8] |= (uint8_t)(1u << (cpu % 8));
}

void dbg_cpu_set_remove(IN OUT dbg_cpu_set *set, IN uint16_t cpu)
{
    if (cpu < DBG_MAX_CPUS)
        set->bits[cpu / 8] &= (uint8_t)~(1u << (cpu % 8));
}

bool dbg_cpu_set_has(IN const dbg_cpu_set *set, IN uint16_t cpu)
{
    if (set->all)
        return true;
    return cpu < DBG_MAX_CPUS && (set->bits[cpu / 8] & (1u << (cpu % 8))) != 0;
}

bool dbg_target_has_run_set(IN const dbg_ctx *dbg)
{
    return dbg->have_target && (dbg->target.features & EM_FEAT_RUN_SET) != 0;
}

bool dbg_target_has_hw_watch(IN const dbg_ctx *dbg)
{
    return dbg->have_target && (dbg->target.features & EM_FEAT_HW_WATCH) != 0;
}

bool dbg_target_has_jit(IN const dbg_ctx *dbg)
{
    return dbg->have_target && (dbg->target.features & EM_FEAT_JIT) != 0;
}

bool dbg_target_has_continue_step(IN const dbg_ctx *dbg)
{
    return dbg->have_target && (dbg->target.features & EM_FEAT_CONTINUE_STEP) != 0;
}

bool dbg_target_has_reverse(IN const dbg_ctx *dbg)
{
    return dbg->have_target && (dbg->target.features & EM_FEAT_REVERSE) != 0;
}

bool dbg_target_has_held_access(IN const dbg_ctx *dbg)
{
    return dbg->have_target && (dbg->target.features & EM_FEAT_HELD_ACCESS) != 0;
}

bool dbg_cpu_held(IN const dbg_ctx *dbg, IN uint16_t cpu)
{
    return cpu < dbg_cpu_count(dbg) && dbg_cpu_set_has(&dbg->held, cpu);
}

bool dbg_cpu_runs(IN const dbg_ctx *dbg, IN uint16_t cpu)
{
    return dbg->state == DBG_STATE_RUNNING && cpu < dbg_cpu_count(dbg) &&
           !dbg_cpu_held(dbg, cpu);
}

bool dbg_cpu_stopped(IN const dbg_ctx *dbg, IN uint16_t cpu)
{
    if (cpu >= dbg_cpu_count(dbg))
        return false;
    if (dbg->state == DBG_STATE_STOPPED)
        return true;
    return dbg->state == DBG_STATE_RUNNING && dbg_cpu_held(dbg, cpu) &&
           dbg_target_has_held_access(dbg);
}

dbg_status dbg_cpu_hold(IN OUT dbg_ctx *dbg, IN uint16_t cpu)
{
    dbg_status status;

    status = require_stopped(dbg);
    if (status != DBG_OK)
        return status;
    if (cpu >= dbg_cpu_count(dbg))
        return DBG_E_BADARG;
    if (!dbg_target_has_run_set(dbg))
        return DBG_E_UNSUPPORTED;
    dbg_cpu_set_add(&dbg->held, cpu);
    return DBG_OK;
}

dbg_status dbg_cpu_unhold(IN OUT dbg_ctx *dbg, IN uint16_t cpu)
{
    dbg_status status;

    status = require_stopped(dbg);
    if (status != DBG_OK)
        return status;
    if (cpu >= dbg_cpu_count(dbg))
        return DBG_E_BADARG;
    dbg_cpu_set_remove(&dbg->held, cpu);
    return DBG_OK;
}

dbg_status dbg_set_cpu(IN OUT dbg_ctx *dbg, IN uint16_t cpu)
{
    uint16_t   previous;
    dbg_status status;

    if (cpu >= dbg_cpu_count(dbg))
        return DBG_E_BADARG;
    status = require_cpu_stopped(dbg, cpu);
    if (status != DBG_OK)
        return status;
    if (cpu == dbg->cpu && (dbg->regs.valid & EM_RB_BIT(EM_RB_X86_CORE)))
        return DBG_OK;
    previous = dbg->cpu;
    dbg->cpu = cpu;
    dbg->regs.valid = 0;
    status = dbg_fetch_regs(dbg, EM_RB_STOPPED_SET & dbg->target.regblocks);
    if (status != DBG_OK) {
        dbg->cpu = previous;
        dbg->regs.valid = 0;
        dbg_fetch_regs(dbg, EM_RB_STOPPED_SET & dbg->target.regblocks);
        return status;
    }
    dbg->mode = cpu_mode_of(&dbg->regs, dbg->mode);
    dbg->frame_index = 0;
    dbg->stop_generation++;
    return DBG_OK;
}

const em_x86_regs *dbg_regs(IN const dbg_ctx *dbg)
{
    if (!dbg_cpu_stopped(dbg, dbg->cpu) || !(dbg->regs.valid & EM_RB_BIT(EM_RB_X86_CORE)))
        return NULL;
    return &dbg->regs;
}

/* Without check_link: the VMX lookups run in the middle of stop handling and stepping, where
 * a pending stop must stay pending until its caller handles it. */
static dbg_status fetch_regs_raw(IN OUT dbg_ctx *dbg, IN uint32_t blocks)
{
    em_regs_req regs_req;
    uint32_t    reply_len;
    dbg_status  status;

    status = require_cpu_stopped(dbg, dbg->cpu);
    if (status != DBG_OK)
        return status;
    regs_req.cpu = dbg->cpu;
    regs_req.reserved = 0;
    regs_req.blocks = blocks;
    status = link_call(&dbg->link, EM_CMD_GET_REGS, &regs_req, sizeof regs_req, NULL, 0,
                       dbg->scratch, LINK_MAX_PAYLOAD, &reply_len, DBG_CALL_TIMEOUT_MS);
    if (status == DBG_OK)
        status = parse_blocks(&dbg->regs, dbg->scratch, reply_len);
    return status;
}

dbg_status dbg_fetch_regs(IN OUT dbg_ctx *dbg, IN uint32_t blocks)
{
    return check_link(dbg, fetch_regs_raw(dbg, blocks));
}

static dbg_status vmx_state_raw(IN OUT dbg_ctx *dbg, OUT em_x86_vmx *vmx)
{
    dbg_status status;

    memset(vmx, 0, sizeof *vmx);
    if (dbg->state == DBG_STATE_DISCONNECTED)
        return DBG_E_DISCONNECTED;
    if (!(dbg->target.regblocks & EM_RB_BIT(EM_RB_X86_VMX)))
        return DBG_E_UNSUPPORTED;
    if (!(dbg->regs.valid & EM_RB_BIT(EM_RB_X86_VMX))) {
        status = fetch_regs_raw(dbg, EM_RB_BIT(EM_RB_X86_VMX));
        if (status != DBG_OK)
            return status;
        if (!(dbg->regs.valid & EM_RB_BIT(EM_RB_X86_VMX)))
            return DBG_E_PROTOCOL;
    }
    *vmx = dbg->regs.vmx;
    return DBG_OK;
}

dbg_status dbg_vmx_state(IN OUT dbg_ctx *dbg, OUT em_x86_vmx *vmx)
{
    return check_link(dbg, vmx_state_raw(dbg, vmx));
}

dbg_status host_phys_read(IN void *user, IN uint64_t pa, OUT void *buf, IN uint32_t len)
{
    uint32_t   done;
    dbg_status status;

    done = 0;
    status = mem_read_raw((dbg_ctx *)user, EM_SPACE_PHYS, pa, buf, len, &done);
    if ((status == DBG_OK || status == DBG_E_PARTIAL) && done != len)
        status = DBG_E_FAULT;
    return status;
}

/* Each space keeps its own .pdata image cache: the one not in use is parked. */
static void park_swap(IN OUT dbg_ctx *dbg)
{
    pdata_park current;

    if (!dbg->parked) {
        dbg->parked = calloc(1, sizeof *dbg->parked);
        if (!dbg->parked)
            return;
    }
    current.pdata = dbg->pdata;
    current.pdata_count = dbg->pdata_count;
    memcpy(current.no_image, dbg->no_image, sizeof current.no_image);
    current.no_image_count = dbg->no_image_count;
    current.no_image_generation = dbg->no_image_generation;
    dbg->pdata = dbg->parked->pdata;
    dbg->pdata_count = dbg->parked->pdata_count;
    memcpy(dbg->no_image, dbg->parked->no_image, sizeof dbg->no_image);
    dbg->no_image_count = dbg->parked->no_image_count;
    dbg->no_image_generation = dbg->parked->no_image_generation;
    *dbg->parked = current;
}

static void forget_unwind_caches(IN OUT dbg_ctx *dbg)
{
    unwind_forget(dbg);
    if (!dbg->parked)
        return;
    park_swap(dbg);
    unwind_forget(dbg);
    park_swap(dbg);
    free(dbg->parked);
    dbg->parked = NULL;
}

void dbg_set_space(IN OUT dbg_ctx *dbg, IN dbg_space space)
{
    if (dbg->space == (uint8_t)space)
        return;
    park_swap(dbg);
    if (dbg->parked)
        dbg->space = (uint8_t)space;
}

dbg_status dbg_vmx_guest(IN OUT dbg_ctx *dbg, OUT em_x86_guest *guest)
{
    dbg_status status;

    memset(guest, 0, sizeof *guest);
    if (dbg->state == DBG_STATE_DISCONNECTED)
        return DBG_E_DISCONNECTED;
    if (!(dbg->target.regblocks & EM_RB_BIT(EM_RB_X86_GUEST)))
        return DBG_E_UNSUPPORTED;
    status = DBG_OK;
    if (!(dbg->regs.valid & EM_RB_BIT(EM_RB_X86_GUEST)))
        status = fetch_regs_raw(dbg, EM_RB_BIT(EM_RB_X86_GUEST));
    if (status == DBG_OK && !(dbg->regs.valid & EM_RB_BIT(EM_RB_X86_GUEST)))
        status = DBG_E_PROTOCOL;
    if (status == DBG_OK)
        *guest = dbg->regs.guest;
    return check_link(dbg, status);
}

dbg_space dbg_get_space(IN const dbg_ctx *dbg)
{
    return (dbg_space)dbg->space;
}

static dbg_cpu_mode guest_mode_of(IN const guest_state *guest)
{
    const em_x86_regs *regs;

    regs = &guest->regs;
    if (!(regs->ctrl.cr0 & 1))
        return DBG_MODE_REAL16;
    if (regs->valid & EM_RB_BIT(EM_RB_X86_SEG)) {
        if ((regs->ctrl.efer & (1u << 10)) && EM_SEG_L(regs->seg.cs.attr))
            return DBG_MODE_LONG64;
        return EM_SEG_DB(regs->seg.cs.attr) ? DBG_MODE_PROT32 : DBG_MODE_PROT16;
    }
    return (regs->ctrl.efer & (1u << 10)) ? DBG_MODE_LONG64 : DBG_MODE_PROT32;
}

static void guest_load_regs(IN OUT dbg_ctx *dbg, IN OUT guest_state *guest)
{
    const em_x86_guest *block;

    if (!(dbg->target.regblocks & EM_RB_BIT(EM_RB_X86_GUEST))) {
        if (guest->non_root && (dbg->regs.valid & EM_RB_BIT(EM_RB_X86_CORE))) {
            guest->regs.core = dbg->regs.core;
            guest->regs.seg = dbg->regs.seg;
            guest->regs.valid |= dbg->regs.valid & (EM_RB_BIT(EM_RB_X86_CORE) |
                                                    EM_RB_BIT(EM_RB_X86_SEG));
            guest->gprs_valid = true;
        }
        return;
    }
    if (!(dbg->regs.valid & EM_RB_BIT(EM_RB_X86_GUEST)) &&
        fetch_regs_raw(dbg, EM_RB_BIT(EM_RB_X86_GUEST)) != DBG_OK)
        return;
    if (!(dbg->regs.valid & EM_RB_BIT(EM_RB_X86_GUEST)))
        return;
    block = &dbg->regs.guest;
    if (!(block->valid & EM_GUEST_V_RIP) && guest->non_root &&
        (dbg->regs.valid & EM_RB_BIT(EM_RB_X86_CORE))) {
        guest->regs.core = dbg->regs.core;
        guest->regs.valid |= EM_RB_BIT(EM_RB_X86_CORE);
        guest->gprs_valid = true;
    }
    if (block->valid & EM_GUEST_V_RIP) {
        guest->regs.core = block->core;
        guest->regs.valid |= EM_RB_BIT(EM_RB_X86_CORE);
        guest->gprs_valid = (block->valid & EM_GUEST_V_GPRS) != 0;
    }
    if (block->valid & EM_GUEST_V_SEGS) {
        guest->regs.seg = block->seg;
        guest->regs.valid |= EM_RB_BIT(EM_RB_X86_SEG);
    }
}

dbg_status guest_prepare(IN OUT dbg_ctx *dbg)
{
    guest_state *guest;
    em_x86_vmx   vmx;
    uint64_t     host_efer;
    dbg_status   status;

    guest = &dbg->guest;
    if (guest->ready && guest->generation == dbg->stop_generation && guest->cpu == dbg->cpu &&
        (dbg->regs.valid & EM_RB_BIT(EM_RB_X86_VMX)))
        return guest->status;
    memset(guest, 0, sizeof *guest);
    status = vmx_state_raw(dbg, &vmx);
    if (status != DBG_OK && status != DBG_E_UNSUPPORTED)
        return status;
    guest->ready = true;
    guest->generation = dbg->stop_generation;
    guest->cpu = dbg->cpu;
    if (status == DBG_E_UNSUPPORTED) {
        guest->status = DBG_E_NO_VMX_STATE;
        return guest->status;
    }
    guest->vmx_on = (vmx.valid & EM_VMX_V_STATE) && (vmx.flags & EM_VMX_F_ON);
    guest->non_root = (vmx.valid & EM_VMX_V_STATE) && (vmx.flags & EM_VMX_F_NON_ROOT);
    if (vmx.valid & EM_VMX_V_HOST) {
        host_efer = vmx.host_efer;
        if ((vmx.valid & EM_VMX_V_CTLS) && (vmx.exit_ctls & EM_VMX_EXIT_HOST_64))
            host_efer |= 1ull << 10;
        xlate_paging_from_regs(vmx.host_cr0, vmx.host_cr3, vmx.host_cr4, host_efer,
                               &guest->host_paging);
        guest->host_valid = true;
        guest->host_mode = (host_efer & (1ull << 10)) ? DBG_MODE_LONG64 : DBG_MODE_PROT32;
    }
    if ((vmx.valid & (EM_VMX_V_STATE | EM_VMX_V_GUEST | EM_VMX_V_CTLS)) !=
        (EM_VMX_V_STATE | EM_VMX_V_GUEST | EM_VMX_V_CTLS)) {
        guest->status = DBG_E_NO_VMCS_FIELDS;
        return guest->status;
    }
    if (!(vmx.flags & EM_VMX_F_ON)) {
        guest->status = DBG_E_VMX_OFF;
        return guest->status;
    }
    if (!(vmx.flags & EM_VMX_F_VMCS)) {
        guest->status = DBG_E_NO_VMCS;
        return guest->status;
    }

    xlate_paging_from_regs(vmx.guest_cr0, vmx.guest_cr3, vmx.guest_cr4, vmx.guest_efer,
                           &guest->paging);
    guest->use_ept = (vmx.flags & EM_VMX_F_EPT) != 0;
    guest->ept.eptp = vmx.eptp;
    guest->ept.mbec = (vmx.proc_ctls2 & EM_VMX_PROC2_MBEC) != 0;
    if (guest->use_ept && guest->paging.mode == XLATE_MODE_PAE) {
        guest->paging.pdpte_loaded = true;
        memcpy(guest->paging.pdpte, vmx.guest_pdpte, sizeof guest->paging.pdpte);
    }
    guest->regs.ctrl.cr0 = vmx.guest_cr0;
    guest->regs.ctrl.cr3 = vmx.guest_cr3;
    guest->regs.ctrl.cr4 = vmx.guest_cr4;
    guest->regs.ctrl.efer = vmx.guest_efer;
    guest->regs.valid = EM_RB_BIT(EM_RB_X86_CTRL);
    guest_load_regs(dbg, guest);
    guest->mode = guest_mode_of(guest);
    guest->status = DBG_OK;
    return DBG_OK;
}

const em_x86_regs *space_regs(IN const dbg_ctx *dbg)
{
    if (dbg->space != DBG_SPACE_GUEST)
        return dbg_regs(dbg);
    if (!dbg->guest.ready || dbg->guest.status != DBG_OK)
        return NULL;
    return &dbg->guest.regs;
}

uint64_t space_pc(IN const dbg_ctx *dbg)
{
    const em_x86_regs *regs;
    uint64_t           cs_base;

    if (dbg->space != DBG_SPACE_GUEST)
        return dbg_pc(dbg);
    regs = space_regs(dbg);
    if (!regs || !(regs->valid & EM_RB_BIT(EM_RB_X86_CORE)))
        return 0;
    cs_base = (regs->valid & EM_RB_BIT(EM_RB_X86_SEG)) ? regs->seg.cs.base : 0;
    switch (dbg->guest.mode) {
        case DBG_MODE_LONG64:
            return regs->core.rip;
        case DBG_MODE_PROT32:
            return (cs_base + (uint32_t)regs->core.rip) & 0xFFFFFFFFull;
        case DBG_MODE_PROT16:
        case DBG_MODE_REAL16:
            break;
    }
    return cs_base + (regs->core.rip & 0xFFFF);
}

bool guest_reg_missing(IN const dbg_ctx *dbg, IN uint16_t offset)
{
    size_t start;
    size_t relative;

    if (dbg->space != DBG_SPACE_GUEST)
        return false;
    start = offsetof(em_x86_regs, ctrl);
    if (offset >= start && offset < start + sizeof(em_x86_ctrl)) {
        relative = offset - start;
        return relative != offsetof(em_x86_ctrl, cr0) && relative != offsetof(em_x86_ctrl, cr3) &&
               relative != offsetof(em_x86_ctrl, cr4) && relative != offsetof(em_x86_ctrl, efer);
    }
    start = offsetof(em_x86_regs, core);
    if (dbg->guest.gprs_valid || offset < start || offset >= start + sizeof(em_x86_core))
        return false;
    relative = offset - start;
    return relative != offsetof(em_x86_core, rip) && relative != offsetof(em_x86_core, rsp) &&
           relative != offsetof(em_x86_core, rflags);
}

static void guest_walk_fault(IN OUT guest_state *guest, IN const xlate_walk *walk, IN uint64_t addr)
{
    const xlate_entry *entry;

    if (walk->fault == XLATE_FAULT_NOT_PRESENT) {
        entry = &walk->entries[walk->fault_index];
        snprintf(guest->fault_text, sizeof guest->fault_text,
                 "gva %llx is not present in the guest page tables (%s)",
                 (unsigned long long)addr, xlate_level_name(entry->level));
    } else if (walk->fault_index < walk->entry_count) {
        entry = &walk->entries[walk->fault_index];
        snprintf(guest->fault_text, sizeof guest->fault_text,
                 "gva %llx: %s reading the guest %s at gpa %llx", (unsigned long long)addr,
                 xlate_fault_name(walk->fault), xlate_level_name(entry->level),
                 (unsigned long long)entry->entry_addr);
    } else {
        snprintf(guest->fault_text, sizeof guest->fault_text, "gva %llx -> gpa %llx: %s",
                 (unsigned long long)addr, (unsigned long long)(walk->phys | (addr & 0xFFFu)),
                 xlate_fault_name(walk->fault));
    }
}

static dbg_status guest_translate(IN OUT dbg_ctx *dbg, IN uint8_t space, IN uint64_t addr,
                                  OUT guest_page *result)
{
    guest_state   *guest;
    xlate_walk    *walk;
    xlate_ept_walk ept_walk;
    guest_page     entry;
    uint64_t       page;
    uint32_t       index;
    dbg_status     status;

    status = guest_prepare(dbg);
    guest = &dbg->guest;
    if (space == GUEST_SPACE_HVA) {
        if (!guest->ready || !guest->host_valid)
            return DBG_E_UNSUPPORTED;
    } else if (status != DBG_OK) {
        return status;
    }
    page = addr & ~0xFFFull;
    for (index = 0; index < guest->cache_count; index++) {
        if (guest->cache[index].page == page && guest->cache[index].space == space) {
            *result = guest->cache[index];
            return DBG_OK;
        }
    }

    memset(&entry, 0, sizeof entry);
    entry.page = page;
    entry.space = space;
    if (space == EM_SPACE_PHYS) {
        entry.hpa_page = page;
        if (guest->use_ept) {
            status = xlate_ept_walk_gpa(host_phys_read, dbg, &guest->ept, page, &ept_walk);
            if (status == DBG_E_FAULT)
                snprintf(guest->fault_text, sizeof guest->fault_text, "gpa %llx: %s",
                         (unsigned long long)addr, xlate_fault_name(ept_walk.fault));
            if (status != DBG_OK)
                return status;
            entry.hpa_page = ept_walk.hpa & ~0xFFFull;
            entry.ept_read_only = !(ept_walk.perms & XLATE_EPT_W);
        }
    } else {
        walk = malloc(sizeof *walk);
        if (!walk)
            return DBG_E_NOMEM;
        if (space == GUEST_SPACE_HVA)
            status = xlate_walk_va(host_phys_read, dbg, &guest->host_paging, NULL, page, walk);
        else
            status = xlate_walk_va(host_phys_read, dbg, &guest->paging,
                                   guest->use_ept ? &guest->ept : NULL, page, walk);
        if (status == DBG_OK) {
            entry.hpa_page = walk->pa & ~0xFFFull;
            entry.read_only = !(walk->flags & EM_XLATE_WRITABLE);
            entry.ept_read_only = space != GUEST_SPACE_HVA && guest->use_ept &&
                                  !(walk->final_ept.perms & XLATE_EPT_W);
        }
        if (status == DBG_E_FAULT && space != GUEST_SPACE_HVA)
            guest_walk_fault(guest, walk, addr);
        free(walk);
        if (status != DBG_OK)
            return status;
    }

    guest->cache[guest->cache_next] = entry;
    guest->cache_next = (guest->cache_next + 1) % GUEST_PAGE_CACHE;
    if (guest->cache_count < GUEST_PAGE_CACHE)
        guest->cache_count++;
    *result = entry;
    return DBG_OK;
}

static uint32_t page_chunk(IN uint64_t addr, IN uint32_t remaining)
{
    uint32_t chunk;

    chunk = 0x1000u - (uint32_t)(addr & 0xFFFu);
    return chunk < remaining ? chunk : remaining;
}

static void guest_site(IN uint8_t space, IN uint64_t addr, IN const guest_page *entry,
                       OUT bp_site *site)
{
    site->virt = space != EM_SPACE_PHYS;
    site->space = space == GUEST_SPACE_HVA ? DBG_SPACE_HOST : DBG_SPACE_GUEST;
    site->addr = addr;
    site->phys = true;
    site->hpa = entry->hpa_page | (addr & 0xFFFu);
}

static dbg_status guest_read(IN OUT dbg_ctx *dbg, IN uint8_t space, IN uint64_t addr,
                             OUT uint8_t *buf, IN uint32_t len, OUT uint32_t *done)
{
    guest_page entry;
    bp_site    site;
    uint64_t   cursor;
    uint32_t   chunk;
    uint32_t   got;
    dbg_status status;

    *done = 0;
    status = DBG_OK;
    while (*done < len) {
        cursor = addr + *done;
        chunk = page_chunk(cursor, len - *done);
        status = guest_translate(dbg, space, cursor, &entry);
        if (status != DBG_OK)
            break;
        guest_site(space, cursor, &entry, &site);
        got = 0;
        status = mem_read_raw(dbg, EM_SPACE_PHYS, site.hpa, buf + *done, chunk, &got);
        bp_hide(dbg, &site, buf + *done, got);
        *done += got;
        if (status != DBG_OK)
            break;
    }
    if (status == DBG_E_FAULT && *done)
        status = DBG_E_PARTIAL;
    return status;
}

static dbg_status write_masked(IN OUT dbg_ctx *dbg, IN uint8_t space, IN uint64_t addr,
                               IN const bp_site *site, IN const uint8_t *data, IN uint32_t len,
                               OUT uint32_t *done)
{
    uint8_t   *copy;
    dbg_status status;

    *done = 0;
    if (!dbg->soft_planted || !len)
        return mem_write_raw(dbg, space, addr, data, len, done);
    copy = malloc(len);
    if (!copy)
        return DBG_E_NOMEM;
    memcpy(copy, data, len);
    bp_mask_write(dbg, site, copy, len);
    status = mem_write_raw(dbg, space, addr, copy, len, done);
    bp_commit_write(dbg, site, data, *done);
    free(copy);
    return status;
}

static dbg_status guest_write(IN OUT dbg_ctx *dbg, IN uint8_t space, IN uint64_t addr,
                              IN const uint8_t *buf, IN uint32_t len, OUT uint32_t *done)
{
    guest_page entry;
    bp_site    site;
    uint64_t   cursor;
    uint32_t   chunk;
    uint32_t   written;
    bool       pte_read_only;
    bool       ept_read_only;
    dbg_status status;

    *done = 0;
    status = DBG_OK;
    pte_read_only = false;
    ept_read_only = false;
    while (*done < len) {
        cursor = addr + *done;
        chunk = page_chunk(cursor, len - *done);
        status = guest_translate(dbg, space, cursor, &entry);
        if (status != DBG_OK)
            break;
        pte_read_only = pte_read_only || entry.read_only;
        ept_read_only = ept_read_only || entry.ept_read_only;
        guest_site(space, cursor, &entry, &site);
        written = 0;
        status = write_masked(dbg, EM_SPACE_PHYS, site.hpa, &site, buf + *done, chunk, &written);
        *done += written;
        if (status != DBG_OK)
            break;
    }
    dbg->guest.cache_count = 0;
    if (space != GUEST_SPACE_HVA && (pte_read_only || ept_read_only))
        dbg_out(dbg, DBG_OUT_NORMAL, "note: written although %s%s%s mark%s the page read-only\n",
                pte_read_only ? "the guest page tables" : "",
                pte_read_only && ept_read_only ? " and " : "", ept_read_only ? "the EPT" : "",
                pte_read_only && ept_read_only ? "" : "s");
    if (status == DBG_E_FAULT && *done)
        status = DBG_E_PARTIAL;
    return status;
}

static bool host_walk_needed(IN OUT dbg_ctx *dbg)
{
    if (!(dbg->target.regblocks & EM_RB_BIT(EM_RB_X86_VMX)) || !dbg_cpu_stopped(dbg, dbg->cpu))
        return false;
    guest_prepare(dbg);
    return dbg->guest.ready && dbg->guest.non_root && dbg->guest.host_valid;
}

bool vmx_non_root(IN OUT dbg_ctx *dbg)
{
    if (!(dbg->target.regblocks & EM_RB_BIT(EM_RB_X86_VMX)) || !dbg_cpu_stopped(dbg, dbg->cpu))
        return false;
    guest_prepare(dbg);
    return dbg->guest.ready && dbg->guest.non_root;
}

bool vmx_on(IN OUT dbg_ctx *dbg)
{
    if (!(dbg->target.regblocks & EM_RB_BIT(EM_RB_X86_VMX)) || !dbg_cpu_stopped(dbg, dbg->cpu))
        return false;
    guest_prepare(dbg);
    return dbg->guest.ready && dbg->guest.vmx_on;
}

static void host_site(IN uint8_t space, IN uint64_t addr, OUT bp_site *site)
{
    site->virt = space == EM_SPACE_VIRT;
    site->space = DBG_SPACE_HOST;
    site->addr = addr;
    site->phys = space == EM_SPACE_PHYS;
    site->hpa = addr;
}

dbg_status code_read(IN OUT dbg_ctx *dbg, IN uint64_t addr, OUT void *buf, IN uint32_t len,
                     OUT uint32_t *done)
{
    bp_site    site;
    dbg_status status;

    *done = 0;
    if (vmx_non_root(dbg))
        return guest_read(dbg, EM_SPACE_VIRT, addr, (uint8_t *)buf, len, done);
    status = mem_read_raw(dbg, EM_SPACE_VIRT, addr, buf, len, done);
    host_site(EM_SPACE_VIRT, addr, &site);
    bp_hide(dbg, &site, (uint8_t *)buf, *done);
    return status;
}

const char *dbg_vmx_exit_name(IN uint32_t exit_reason)
{
    switch (exit_reason & 0xFFFF) {
        case 0:
            return "exception or NMI";
        case 1:
            return "external interrupt";
        case 2:
            return "triple fault";
        case 7:
            return "interrupt window";
        case 9:
            return "task switch";
        case 10:
            return "CPUID";
        case 12:
            return "HLT";
        case 18:
            return "VMCALL";
        case 28:
            return "control-register access";
        case 29:
            return "debug-register access";
        case 30:
            return "I/O instruction";
        case 31:
            return "RDMSR";
        case 32:
            return "WRMSR";
        case 37:
            return "monitor trap flag";
        case 48:
            return "EPT violation";
        case 49:
            return "EPT misconfiguration";
        case 52:
            return "preemption timer";
        case 55:
            return "XSETBV";
    }
    return "?";
}

static void vm_step_arm(IN OUT dbg_ctx *dbg)
{
    em_x86_vmx vmx;
    dbg_insn   insn;
    uint8_t    code[15];
    uint32_t   read_len;
    uint64_t   pc;
    bool       in_guest;

    memset(&dbg->vm_step, 0, sizeof dbg->vm_step);
    if (!(dbg->target.regblocks & EM_RB_BIT(EM_RB_X86_VMX)))
        return;
    in_guest = vmx_non_root(dbg);
    pc = dbg_pc(dbg);
    read_len = 0;
    code_read(dbg, pc, code, sizeof code, &read_len);
    if (!in_guest) {
        if (dbg->vm_follow || read_len < 3 || code[0] != 0x0F || code[1] != 0x01 ||
            (code[2] != 0xC2 && code[2] != 0xC3))
            return;
        if (vmx_state_raw(dbg, &vmx) != DBG_OK || !(vmx.valid & EM_VMX_V_HOST) ||
            !(vmx.flags & EM_VMX_F_VMCS))
            return;
        dbg->vm_step.active = true;
        dbg->vm_step.entry = true;
        dbg->vm_step.cpu = dbg->cpu;
        dbg->vm_step.start_pc = pc;
        dbg->vm_step.next_pc = pc + 3;
        dbg->vm_step.host_rip = vmx.host_rip;
        return;
    }
    dbg->vm_step.active = true;
    dbg->vm_step.follow = dbg->vm_follow;
    dbg->vm_step.cpu = dbg->cpu;
    dbg->vm_step.start_pc = pc;
    dbg->vm_step.eptp = dbg->guest.use_ept ? dbg->guest.ept.eptp : 0;
    if (read_len && disasm_decode(dbg->mode, pc, code, read_len, &insn, NULL) &&
        insn.flow == DBG_FLOW_NONE) {
        dbg->vm_step.next_known = true;
        dbg->vm_step.next_pc = pc + insn.len;
    }
}

static void vm_step_note(IN dbg_ctx *dbg, IN const char *what)
{
    const vm_step *step;

    step = &dbg->vm_step;
    if (step->have_exit_reason)
        dbg_out(dbg, DBG_OUT_NORMAL, "VM exit %u (%s) during the step: %s\n", step->exit_reason,
                dbg_vmx_exit_name(step->exit_reason), what);
    else
        dbg_out(dbg, DBG_OUT_NORMAL, "VM exit during the step: %s\n", what);
}

/* A step of vmlaunch / vmresume in the host, staying in the host. When its stop comes in
 * the guest, the VM entry happened: run the guest until the VM exit brings the cpu back
 * to the VMCS's host rip. A stop in the host is the entry failing. */
static bool vm_entry_on_stop(IN OUT dbg_ctx *dbg)
{
    vm_step   *step;
    em_x86_vmx vmx;
    bool       in_guest;
    dbg_status status;

    step = &dbg->vm_step;
    in_guest = vmx_non_root(dbg);
    if (!step->waiting) {
        step->active = false;
        if (dbg->last_stop.reason != EM_STOP_STEP || dbg->last_stop.cpu != step->cpu)
            return false;
        if (!in_guest) {
            if (dbg_pc(dbg) == step->next_pc)
                dbg_out(dbg, DBG_OUT_NORMAL, "VM entry failed: the cpu stayed in the host\n");
            return false;
        }
        if (bp_report_landed(dbg)) {
            dbg_out(dbg, DBG_OUT_NORMAL, "VM entry: stopped at a breakpoint in the guest\n");
            return false;
        }
        status = bp_temp_plant_space(dbg, step->host_rip, DBG_SPACE_HOST, 0);
        if (status == DBG_OK)
            status = resume_raw(dbg);
        if (status != DBG_OK) {
            bp_step_out_abort(dbg);
            dbg_out(dbg, DBG_OUT_NORMAL, "VM entry: stopped in the guest\n");
            return false;
        }
        step->active = true;
        step->waiting = true;
        return true;
    }

    step->active = false;
    step->waiting = false;
    if (dbg->temp_hit && !in_guest && dbg->last_stop.cpu == step->cpu &&
        dbg_pc(dbg) == step->host_rip) {
        if (vmx_state_raw(dbg, &vmx) == DBG_OK && (vmx.valid & EM_VMX_V_EXIT))
            dbg_out(dbg, DBG_OUT_NORMAL, "VM exit %u (%s): back at the host rip\n",
                    vmx.exit_reason, dbg_vmx_exit_name(vmx.exit_reason));
        else
            dbg_out(dbg, DBG_OUT_NORMAL, "VM exit: back at the host rip\n");
        return false;
    }
    bp_step_out_abort(dbg);
    dbg_out(dbg, DBG_OUT_NORMAL, "stopped before the VM exit\n");
    return false;
}

/* A step started in the guest. When its stop comes in root, the step caused a VM exit:
 * unless the step follows the cpu, run the hypervisor until the guest reaches its next
 * instruction. */
static bool vm_step_on_stop(IN OUT dbg_ctx *dbg)
{
    vm_step   *step;
    em_x86_vmx vmx;
    bool       in_guest;
    bool       same_vm;
    dbg_status status;

    step = &dbg->vm_step;
    if (step->entry)
        return vm_entry_on_stop(dbg);
    in_guest = vmx_non_root(dbg);
    if (!step->waiting) {
        if (dbg->last_stop.reason != EM_STOP_STEP || dbg->last_stop.cpu != step->cpu ||
            in_guest) {
            step->active = false;
            return false;
        }
        if (vmx_state_raw(dbg, &vmx) == DBG_OK && (vmx.valid & EM_VMX_V_EXIT)) {
            step->exit_reason = vmx.exit_reason;
            step->have_exit_reason = true;
        }
        if (bp_report_landed(dbg)) {
            vm_step_note(dbg, "stopped at a breakpoint in the hypervisor");
            step->active = false;
            return false;
        }
        if (step->follow) {
            vm_step_note(dbg, "stopped at the host rip");
            step->active = false;
            return false;
        }
        if (!step->next_known) {
            vm_step_note(dbg, "stopped in the hypervisor");
            step->active = false;
            return false;
        }
        status = bp_temp_plant_space(dbg, step->next_pc, DBG_SPACE_GUEST, step->eptp);
        if (status == DBG_OK)
            status = resume_raw(dbg);
        if (status != DBG_OK) {
            bp_step_out_abort(dbg);
            vm_step_note(dbg, "stopped in the hypervisor");
            step->active = false;
            return false;
        }
        step->waiting = true;
        return true;
    }

    step->active = false;
    step->waiting = false;
    same_vm = !step->eptp || (dbg->guest.use_ept && dbg->guest.ept.eptp == step->eptp);
    if (dbg->temp_hit && in_guest && same_vm && dbg->last_stop.cpu == step->cpu &&
        dbg_pc(dbg) == step->next_pc) {
        vm_step_note(dbg, "the hypervisor handled it");
        return false;
    }
    bp_step_out_abort(dbg);
    vm_step_note(dbg, "stopped before the guest's next instruction");
    return false;
}

uint64_t space_eptp(IN OUT dbg_ctx *dbg)
{
    if (guest_prepare(dbg) != DBG_OK || !dbg->guest.use_ept)
        return 0;
    return dbg->guest.ept.eptp;
}

static dbg_status stub_translate(IN OUT dbg_ctx *dbg, IN uint64_t va, OUT uint64_t *pa)
{
    em_xlate_req xlate_req;
    em_xlate_rep xlate_rep;
    uint32_t     reply_len;
    dbg_status   status;

    if (!dbg_target_supports(dbg, EM_CMD_TRANSLATE))
        return DBG_E_UNSUPPORTED;
    memset(&xlate_req, 0, sizeof xlate_req);
    xlate_req.vaddr = va;
    xlate_req.cpu = dbg->cpu;
    status = link_call(&dbg->link, EM_CMD_TRANSLATE, &xlate_req, sizeof xlate_req, NULL, 0,
                       &xlate_rep, sizeof xlate_rep, &reply_len, DBG_CALL_TIMEOUT_MS);
    if (status == DBG_OK && reply_len < sizeof xlate_rep)
        status = DBG_E_PROTOCOL;
    if (status == DBG_OK)
        *pa = xlate_rep.paddr;
    return status;
}

/* Host physical address of a virtual address of the space, without the stub's translation
 * when that would use the wrong cr3 (the guest's, in non-root). */
dbg_status space_translate(IN OUT dbg_ctx *dbg, IN uint8_t space, IN uint64_t addr,
                           OUT uint64_t *hpa)
{
    guest_page entry;
    dbg_status status;

    if (space == DBG_SPACE_GUEST || host_walk_needed(dbg)) {
        status = guest_translate(dbg, space == DBG_SPACE_GUEST ? EM_SPACE_VIRT : GUEST_SPACE_HVA,
                                 addr, &entry);
        if (status == DBG_OK)
            *hpa = entry.hpa_page | (addr & 0xFFFu);
        return status;
    }
    return stub_translate(dbg, addr, hpa);
}

dbg_space dbg_exec_space(IN OUT dbg_ctx *dbg)
{
    return vmx_non_root(dbg) ? DBG_SPACE_GUEST : DBG_SPACE_HOST;
}

void guest_overlay_begin(IN OUT dbg_ctx *dbg, OUT guest_overlay *saved)
{
    const em_x86_regs *view;

    saved->regs = dbg->regs;
    saved->mode = dbg->mode;
    saved->pdata = dbg->pdata;
    saved->pdata_count = dbg->pdata_count;
    memcpy(saved->no_image, dbg->no_image, sizeof saved->no_image);
    saved->no_image_count = dbg->no_image_count;
    saved->no_image_generation = dbg->no_image_generation;
    dbg->pdata = NULL;
    dbg->pdata_count = 0;
    dbg->no_image_count = 0;

    view = &dbg->guest.regs;
    memset(&dbg->regs.core, 0, sizeof dbg->regs.core);
    memset(&dbg->regs.seg, 0, sizeof dbg->regs.seg);
    dbg->regs.ctrl = view->ctrl;
    dbg->regs.valid &= ~(EM_RB_BIT(EM_RB_X86_CORE) | EM_RB_BIT(EM_RB_X86_SEG) |
                         EM_RB_BIT(EM_RB_X86_CTRL) | EM_RB_BIT(EM_RB_X86_SYS) |
                         EM_RB_BIT(EM_RB_X86_FPU));
    dbg->regs.valid |= EM_RB_BIT(EM_RB_X86_CTRL);
    if (view->valid & EM_RB_BIT(EM_RB_X86_CORE)) {
        dbg->regs.core = view->core;
        dbg->regs.valid |= EM_RB_BIT(EM_RB_X86_CORE);
    }
    if (view->valid & EM_RB_BIT(EM_RB_X86_SEG)) {
        dbg->regs.seg = view->seg;
        dbg->regs.valid |= EM_RB_BIT(EM_RB_X86_SEG);
    }
    dbg->mode = dbg->guest.mode;
}

void guest_overlay_end(IN OUT dbg_ctx *dbg, IN const guest_overlay *saved)
{
    unwind_forget(dbg);
    dbg->pdata = saved->pdata;
    dbg->pdata_count = saved->pdata_count;
    memcpy(dbg->no_image, saved->no_image, sizeof dbg->no_image);
    dbg->no_image_count = saved->no_image_count;
    dbg->no_image_generation = saved->no_image_generation;
    dbg->regs = saved->regs;
    dbg->mode = saved->mode;
}

dbg_status regs_put_raw(IN OUT dbg_ctx *dbg, IN uint32_t block)
{
    struct {
        em_regs_req req;
        em_rb_hdr   block_hdr;
    } set_req;
    const void *data;
    uint32_t    size;
    dbg_status  status;

    size = em_x86_rb_size(block);
    status = require_cpu_stopped(dbg, dbg->cpu);
    if (status != DBG_OK)
        return status;
    data = block_ptr(&dbg->regs, block);
    if (!data || !(dbg->regs.valid & EM_RB_BIT(block)))
        return DBG_E_BADARG;

    dbg->inline_skip = 0;
    memset(&set_req, 0, sizeof set_req);
    set_req.req.cpu = dbg->cpu;
    set_req.block_hdr.id = (uint16_t)block;
    set_req.block_hdr.size = size;
    return link_call(&dbg->link, EM_CMD_SET_REGS, &set_req, sizeof set_req, data, size, NULL, 0,
                     NULL, DBG_CALL_TIMEOUT_MS);
}

dbg_status dbg_put_regs(IN OUT dbg_ctx *dbg, IN uint32_t block)
{
    return check_link(dbg, regs_put_raw(dbg, block));
}

dbg_status mem_read_raw(IN OUT dbg_ctx *dbg, IN uint8_t space, IN uint64_t addr, OUT void *buf,
                        IN uint32_t len, OPT_OUT uint32_t *done)
{
    em_mem_req mem_req;
    uint32_t   total;
    uint32_t   reply_len;
    dbg_status status;

    total = 0;
    status = DBG_OK;
    if (done)
        *done = 0;
    if (dbg->state == DBG_STATE_DISCONNECTED)
        return DBG_E_DISCONNECTED;

    while (total < len) {
        mem_req.addr     = addr + total;
        mem_req.len      = len - total < dbg->link.peer_max ? len - total : dbg->link.peer_max;
        mem_req.cpu      = dbg->cpu;
        mem_req.space    = space;
        mem_req.reserved = 0;
        status = link_call(&dbg->link, EM_CMD_READ_MEM, &mem_req, sizeof mem_req, NULL, 0,
                           (uint8_t *)buf + total, mem_req.len, &reply_len, DBG_CALL_TIMEOUT_MS);
        total += reply_len;
        if (status != DBG_OK)
            break;
    }
    if (done)
        *done = total;
    if (status == DBG_E_FAULT && total)
        status = DBG_E_PARTIAL;
    return status;
}

dbg_status mem_write_raw(IN OUT dbg_ctx *dbg, IN uint8_t space, IN uint64_t addr,
                         IN const void *buf, IN uint32_t len, OPT_OUT uint32_t *done)
{
    em_mem_req mem_req;
    uint32_t   total;
    uint32_t   chunk;
    dbg_status status;

    total = 0;
    chunk = dbg->link.peer_max - (uint32_t)sizeof mem_req;
    status = DBG_OK;
    if (done)
        *done = 0;
    if (dbg->state == DBG_STATE_DISCONNECTED)
        return DBG_E_DISCONNECTED;

    while (total < len) {
        mem_req.addr     = addr + total;
        mem_req.len      = len - total < chunk ? len - total : chunk;
        mem_req.cpu      = dbg->cpu;
        mem_req.space    = space;
        mem_req.reserved = 0;
        status = link_call(&dbg->link, EM_CMD_WRITE_MEM, &mem_req, sizeof mem_req,
                           (const uint8_t *)buf + total, mem_req.len, NULL, 0, NULL,
                           DBG_CALL_TIMEOUT_MS);
        if (status != DBG_OK)
            break;
        total += mem_req.len;
    }
    if (done)
        *done = total;
    if (status == DBG_E_FAULT && total)
        status = DBG_E_PARTIAL;
    return status;
}

dbg_status dbg_read_mem(IN OUT dbg_ctx *dbg, IN uint8_t space, IN uint64_t addr, OUT void *buf,
                        IN uint32_t len, OPT_OUT uint32_t *done)
{
    bp_site    site;
    uint32_t   read_len;
    dbg_status status;

    read_len = 0;
    if (dbg->space == DBG_SPACE_GUEST) {
        status = guest_read(dbg, space, addr, (uint8_t *)buf, len, &read_len);
    } else if (space == EM_SPACE_VIRT && host_walk_needed(dbg)) {
        status = guest_read(dbg, GUEST_SPACE_HVA, addr, (uint8_t *)buf, len, &read_len);
    } else {
        status = mem_read_raw(dbg, space, addr, buf, len, &read_len);
        host_site(space, addr, &site);
        bp_hide(dbg, &site, (uint8_t *)buf, read_len);
    }
    if (done)
        *done = read_len;
    return check_link(dbg, status);
}

dbg_status dbg_write_mem(IN OUT dbg_ctx *dbg, IN uint8_t space, IN uint64_t addr,
                         IN const void *buf, IN uint32_t len, OPT_OUT uint32_t *done)
{
    bp_site    site;
    uint32_t   written;
    dbg_status status;

    written = 0;
    if (dbg->space == DBG_SPACE_GUEST) {
        status = guest_write(dbg, space, addr, (const uint8_t *)buf, len, &written);
    } else if (space == EM_SPACE_VIRT && host_walk_needed(dbg)) {
        status = guest_write(dbg, GUEST_SPACE_HVA, addr, (const uint8_t *)buf, len, &written);
    } else {
        host_site(space, addr, &site);
        status = write_masked(dbg, space, addr, &site, (const uint8_t *)buf, len, &written);
        dbg->guest.cache_count = 0;
    }
    if (done)
        *done = written;
    return check_link(dbg, status);
}

static dbg_status send_continue(IN OUT dbg_ctx *dbg, IN uint16_t flags, IN uint16_t cpu)
{
    em_continue_req continue_req;
    dbg_cpu_set     run;
    uint32_t        bitmap_len;
    uint16_t        index;
    bool            held_any;
    bool            solo;
    dbg_status      status;

    memset(&continue_req, 0, sizeof continue_req);
    continue_req.flags = flags;
    continue_req.cpu = cpu;
    dbg_cpu_set_none(&run);
    bitmap_len = 0;
    held_any = false;
    solo = run_solo(dbg);
    for (index = 0; index < dbg_cpu_count(dbg); index++) {
        if (dbg_cpu_held(dbg, index) || (solo && index != dbg->solo_cpu)) {
            held_any = true;
            continue;
        }
        dbg_cpu_set_add(&run, index);
        bitmap_len = (uint32_t)index / 8 + 1;
    }
    if (!bitmap_len)
        return DBG_E_HELD;
    if (!held_any)
        bitmap_len = 0;
    status = link_call(&dbg->link, EM_CMD_CONTINUE, &continue_req, sizeof continue_req,
                       bitmap_len ? run.bits : NULL, bitmap_len, NULL, 0, NULL,
                       DBG_CALL_TIMEOUT_MS);
    if (status == DBG_OK) {
        dbg->state = DBG_STATE_RUNNING;
        if (!dbg_cpu_stopped(dbg, dbg->cpu))
            dbg->regs.valid = 0;
        for (index = 0; index < dbg_cpu_count(dbg); index++)
            if (dbg_cpu_set_has(&run, index))
                dbg_cpu_set_remove(&dbg->bps_reported, index);
    }
    return status;
}

dbg_status resume_raw(IN OUT dbg_ctx *dbg)
{
    return send_continue(dbg, 0, 0);
}

void run_solo_begin(IN OUT dbg_ctx *dbg)
{
    dbg->solo = dbg_target_has_run_set(dbg);
    dbg->solo_cpu = dbg->cpu;
}

bool run_solo(IN const dbg_ctx *dbg)
{
    return dbg->solo && dbg->solo_cpu < dbg_cpu_count(dbg);
}

/* Calling stub step handler to step to the next instruction, removes current cpu from bps_reported set */
dbg_status step_raw(IN OUT dbg_ctx *dbg)
{
    em_step_req step_req;
    dbg_status  status;

    if (dbg_cpu_held(dbg, dbg->cpu))
        return DBG_E_HELD;
    memset(&step_req, 0, sizeof step_req);
    step_req.cpu = dbg->cpu;
    status = link_call(&dbg->link, EM_CMD_STEP, &step_req, sizeof step_req, NULL, 0, NULL, 0,
                       NULL, DBG_CALL_TIMEOUT_MS);
    if (status != DBG_OK)
        return status;
    dbg_cpu_set_remove(&dbg->bps_reported, dbg->cpu);
    dbg->state = DBG_STATE_RUNNING;
    dbg->regs.valid = 0;
    wait_stopped(dbg, DBG_WAIT_STOP_MS);
    return dbg->state == DBG_STATE_STOPPED ? DBG_OK : DBG_E_TIMEOUT;
}

dbg_status dbg_continue(IN OUT dbg_ctx *dbg)
{
    bool       moved;
    bool       stop_here;
    dbg_status status;

    status = require_stopped(dbg);
    if (status != DBG_OK)
        return status;
    dbg->solo = false;
    status = bp_step_past_all(dbg, &moved, &stop_here);
    if (status != DBG_OK || stop_here)
        return check_link(dbg, status);
    if (moved)
        dbg->stop_raw = false;
    status = send_continue(dbg, 0, 0);
    if (status == DBG_OK)
        emit(dbg, DBG_EV_RUNNING);
    return check_link(dbg, status);
}

dbg_status dbg_continue_wake(IN OUT dbg_ctx *dbg, IN uint16_t cpu)
{
    bool       moved;
    bool       stop_here;
    dbg_status status;

    status = require_stopped(dbg);
    if (status != DBG_OK)
        return status;
    if (!dbg_target_has_continue_step(dbg))
        return DBG_E_UNSUPPORTED;
    if (dbg_cpu_held(dbg, cpu))
        return DBG_E_HELD;
    dbg->solo = false;
    status = dbg_set_cpu(dbg, cpu);
    if (status == DBG_OK)
        status = bp_step_past_all(dbg, &moved, &stop_here);
    if (status != DBG_OK || stop_here || moved)
        return check_link(dbg, status);
    status = send_continue(dbg, EM_CONTINUE_STEP, cpu);
    if (status == DBG_OK)
        emit(dbg, DBG_EV_RUNNING);
    return check_link(dbg, status);
}

static dbg_status send_back(IN OUT dbg_ctx *dbg, IN uint16_t type)
{
    em_step_req step_req;
    em_empty    empty;
    dbg_status  status;

    memset(&step_req, 0, sizeof step_req);
    memset(&empty, 0, sizeof empty);
    step_req.cpu = dbg->cpu;
    if (type == EM_CMD_STEP_BACK)
        status = link_call(&dbg->link, type, &step_req, sizeof step_req, NULL, 0, NULL, 0, NULL,
                           DBG_CALL_TIMEOUT_MS);
    else
        status = link_call(&dbg->link, type, &empty, sizeof empty, NULL, 0, NULL, 0, NULL,
                           DBG_CALL_TIMEOUT_MS);
    if (status != DBG_OK)
        return status;
    dbg_cpu_set_none(&dbg->bps_reported);
    dbg->going_back = true;
    dbg->state = DBG_STATE_RUNNING;
    dbg->regs.valid = 0;
    dbg->guest.cache_count = 0;
    return DBG_OK;
}

static dbg_status go_back(IN OUT dbg_ctx *dbg, IN uint16_t type)
{
    uint16_t   index;
    dbg_status status;

    status = require_stopped(dbg);
    if (status != DBG_OK)
        return status;
    if (!dbg_target_has_reverse(dbg))
        return DBG_E_UNSUPPORTED;
    for (index = 0; index < dbg_cpu_count(dbg); index++)
        if (dbg_cpu_held(dbg, index))
            return DBG_E_HELD;
    dbg->solo = false;
    dbg->plan.kind = PLAN_NONE;
    status = send_back(dbg, type);
    if (status == DBG_OK && type == EM_CMD_STEP_BACK)
        wait_stopped(dbg, DBG_WAIT_STOP_MS);
    if (status == DBG_OK && dbg->link.open && dbg->state == DBG_STATE_RUNNING)
        emit(dbg, DBG_EV_RUNNING);
    return check_link(dbg, status);
}

dbg_status dbg_step_back(IN OUT dbg_ctx *dbg)
{
    return go_back(dbg, EM_CMD_STEP_BACK);
}

dbg_status dbg_continue_back(IN OUT dbg_ctx *dbg)
{
    return go_back(dbg, EM_CMD_CONTINUE_BACK);
}

dbg_status dbg_step(IN OUT dbg_ctx *dbg)
{
    bool       stepped;
    dbg_status status;

    status = require_stopped(dbg);
    if (status != DBG_OK)
        return status;
    vm_step_arm(dbg);
    status = bp_step_past(dbg, &stepped);
    if (!stepped && status == DBG_OK)
        status = step_raw(dbg);
    if (status == DBG_E_TIMEOUT) {
        status = DBG_OK;
        if (dbg->link.open && dbg->state == DBG_STATE_RUNNING)
            emit(dbg, DBG_EV_RUNNING);
    }
    status = check_link(dbg, status);
    if (dbg->vm_step.waiting && dbg->state == DBG_STATE_RUNNING) {
        dbg_settle(dbg, DBG_WAIT_STOP_MS);
        if (dbg->link.open && dbg->state == DBG_STATE_RUNNING)
            emit(dbg, DBG_EV_RUNNING);
    }
    return status;
}

dbg_status dbg_pause(IN OUT dbg_ctx *dbg)
{
    em_empty   empty_req;
    dbg_status status;

    if (dbg->state == DBG_STATE_DISCONNECTED)
        return DBG_E_DISCONNECTED;
    if (dbg->state == DBG_STATE_STOPPED)
        return DBG_OK;
    memset(&empty_req, 0, sizeof empty_req);
    status = link_call(&dbg->link, EM_CMD_PAUSE, &empty_req, sizeof empty_req, NULL, 0, NULL, 0,
                       NULL, DBG_CALL_TIMEOUT_MS);
    if (status == DBG_OK)
        wait_stopped(dbg, DBG_WAIT_STOP_MS);
    return check_link(dbg, status);
}

dbg_status dbg_translate(IN OUT dbg_ctx *dbg, IN uint64_t va, OUT uint64_t *pa,
                         OPT_OUT uint32_t *flags)
{
    em_xlate_req xlate_req;
    em_xlate_rep xlate_rep;
    uint32_t     reply_len;
    dbg_status   status;

    if (dbg->state == DBG_STATE_DISCONNECTED)
        return DBG_E_DISCONNECTED;
    if (!dbg_target_supports(dbg, EM_CMD_TRANSLATE))
        return DBG_E_UNSUPPORTED;
    memset(&xlate_req, 0, sizeof xlate_req);
    xlate_req.vaddr = va;
    xlate_req.cpu = dbg->cpu;
    status = link_call(&dbg->link, EM_CMD_TRANSLATE, &xlate_req, sizeof xlate_req, NULL, 0,
                       &xlate_rep, sizeof xlate_rep, &reply_len, DBG_CALL_TIMEOUT_MS);
    if (status == DBG_OK && reply_len < sizeof xlate_rep)
        status = DBG_E_PROTOCOL;
    if (status == DBG_OK) {
        *pa = xlate_rep.paddr;
        if (flags)
            *flags = xlate_rep.flags;
    }
    return check_link(dbg, status);
}

dbg_status dbg_monitor(IN OUT dbg_ctx *dbg, IN const char *cmd)
{
    em_empty   empty_req;
    uint32_t   reply_len;
    dbg_status status;

    if (dbg->state == DBG_STATE_DISCONNECTED)
        return DBG_E_DISCONNECTED;
    if (!dbg_target_supports(dbg, EM_CMD_MONITOR))
        return DBG_E_UNSUPPORTED;
    memset(&empty_req, 0, sizeof empty_req);
    status = link_call(&dbg->link, EM_CMD_MONITOR, &empty_req, sizeof empty_req, cmd,
                       (uint32_t)strlen(cmd), dbg->scratch, LINK_MAX_PAYLOAD, &reply_len,
                       DBG_CALL_TIMEOUT_MS);
    if (status == DBG_OK && reply_len) {
        dbg->scratch[reply_len] = '\0';
        if (dbg->cb.output)
            dbg->cb.output(dbg->cb.user, DBG_OUT_TARGET, (const char *)dbg->scratch);
    }
    if (status == DBG_OK && dbg_cpu_stopped(dbg, dbg->cpu)) {
        dbg->regs.valid = 0;
        if (dbg_fetch_regs(dbg, EM_RB_STOPPED_SET & dbg->target.regblocks) == DBG_OK)
            dbg->mode = cpu_mode_of(&dbg->regs, dbg->mode);
        dbg->stop_generation++;
    }
    return check_link(dbg, status);
}

dbg_cpu_mode dbg_get_cpu_mode(IN const dbg_ctx *dbg)
{
    if (dbg->space == DBG_SPACE_GUEST && dbg->guest.ready && dbg->guest.status == DBG_OK)
        return dbg->guest.mode;
    if (dbg->space == DBG_SPACE_HOST && dbg->guest.ready && dbg->guest.non_root &&
        dbg->guest.host_valid && dbg->guest.generation == dbg->stop_generation)
        return dbg->guest.host_mode;
    return dbg->mode;
}

uint64_t dbg_pc(IN const dbg_ctx *dbg)
{
    const em_x86_regs *regs;

    regs = dbg_regs(dbg);
    if (!regs)
        return 0;
    switch (dbg->mode) {
        case DBG_MODE_LONG64:
            return regs->core.rip;
        case DBG_MODE_PROT32:
            return (regs->seg.cs.base + (uint32_t)regs->core.rip) & 0xFFFFFFFFull;
        case DBG_MODE_PROT16:
        case DBG_MODE_REAL16:
            break;
    }
    return (regs->seg.cs.base + (uint16_t)regs->core.rip) & 0xFFFFFFFFull;
}

static dbg_status send_back(IN OUT dbg_ctx *dbg, IN uint16_t type);

static void process_stop(IN OUT dbg_ctx *dbg)
{
    plan_result result;
    bp_stop     outcome;
    bool        resumed;
    bool        back;
    dbg_status  status;

    while (dbg->stop_raw) {
        dbg->stop_raw = false;
        dbg->frame_index = 0;
        dbg->stop_generation++;
        back = dbg->going_back;
        dbg->going_back = false;
        outcome = bp_hit(dbg);
        if (back && outcome != BP_STOP_REPORT && dbg->last_stop.reason != EM_STOP_STEP) {
            /* A hit that does not stop, such as a false condition: look further back. */
            if (send_back(dbg, EM_CMD_CONTINUE_BACK) == DBG_OK)
                return;
            outcome = BP_STOP_REPORT;
        }
        if (back && dbg->last_stop.reason == EM_STOP_HISTORY_END)
            dbg_out(dbg, DBG_OUT_NORMAL, "reached the start of the recording\n");
        if (back)
            outcome = BP_STOP_REPORT;
        if (outcome == BP_STOP_FOREIGN_EXEC || outcome == BP_STOP_FOREIGN_DATA ||
            outcome == BP_STOP_FILTERED_EXEC || outcome == BP_STOP_FILTERED_DATA) {
            status = bp_skip_foreign(dbg, outcome == BP_STOP_FOREIGN_EXEC ||
                                              outcome == BP_STOP_FILTERED_EXEC, &resumed);
            if (status == DBG_OK && resumed)
                return;
            if (status == DBG_OK && dbg->stop_raw)
                continue;
        }
        if (dbg->vm_step.active && vm_step_on_stop(dbg))
            return;
        if (outcome == BP_STOP_STEP_OUT) {
            status = bp_step_out_resume(dbg);
            if (status != DBG_OK)
                bp_step_out_abort(dbg);
            else if (!dbg->stop_raw)
                return;
            if (dbg->stop_raw)
                continue;
        }
        if (dbg->plan.kind != PLAN_NONE) {
            result = step_plan_on_stop(dbg);
            if (result == PLAN_RESUMED)
                return;
            if (result == PLAN_INTERRUPTED)
                continue;
        }
        if (dbg->link.open && dbg->state == DBG_STATE_STOPPED)
            emit(dbg, DBG_EV_STOPPED);
    }
}

void dbg_emit(IN dbg_ctx *dbg, IN dbg_event_kind kind)
{
    emit(dbg, kind);
}

void dbg_target_replaced(IN OUT dbg_ctx *dbg)
{
    bp_forget_planted(dbg);
    forget_unwind_caches(dbg);
    dbg->stop_generation++;
    dbg->frame_index = 0;
    dbg->regs.valid = 0;
    if (dbg_fetch_regs(dbg, EM_RB_STOPPED_SET & dbg->target.regblocks) == DBG_OK)
        dbg->mode = cpu_mode_of(&dbg->regs, dbg->mode);
    bp_plant_pending(dbg);
    memset(&dbg->last_stop, 0, sizeof dbg->last_stop);
    dbg->last_stop.cpu = dbg->cpu;
    dbg->last_stop.reason = EM_STOP_PAUSE;
    if (dbg->link.open && dbg->state == DBG_STATE_STOPPED)
        emit(dbg, DBG_EV_STOPPED);
}

uint64_t dbg_stack_pointer(IN const dbg_ctx *dbg)
{
    if (dbg->mode == DBG_MODE_LONG64)
        return dbg->regs.core.rsp;
    return (uint32_t)dbg->regs.core.rsp;
}

void dbg_settle(IN OUT dbg_ctx *dbg, IN uint32_t timeout_ms)
{
    uint64_t deadline;
    uint64_t now;

    deadline = plat_time_ms() + timeout_ms;
    while (dbg->link.open) {
        if (dbg->stop_raw) {
            process_stop(dbg);
            continue;
        }
        if (dbg->state == DBG_STATE_STOPPED)
            break;
        now = plat_time_ms();
        if (now >= deadline)
            break;
        link_pump(&dbg->link, (uint32_t)(deadline - now));
    }
}

static dbg_status run_to(IN OUT dbg_ctx *dbg, IN uint64_t target,
                         IN uint64_t step_out_sp)
{
    dbg_status status;
    bool       moved;
    bool       stop_here;

    if (dbg_cpu_held(dbg, dbg->cpu))
        return DBG_E_HELD;
    run_solo_begin(dbg);
    if (run_solo(dbg))
        status = bp_step_past_current(dbg, &moved, &stop_here);
    else
        status = bp_step_past_all(dbg, &moved, &stop_here);
    if (status == DBG_OK && moved && dbg_pc(dbg) == target)
        stop_here = true;
    if (status != DBG_OK || stop_here)
        return check_link(dbg, status);
    if (moved)
        dbg->stop_raw = false;
    status = bp_temp_plant(dbg, target);
    /* keep current stack addr, to avoid breaking on recursion in bp_hit() */
    dbg->step_out_sp = step_out_sp;
    if (status == DBG_OK)
        status = send_continue(dbg, 0, 0);
    if (status != DBG_OK) {
        bp_step_out_abort(dbg);
        return check_link(dbg, status);
    }
    dbg_settle(dbg, DBG_WAIT_STOP_MS);
    if (dbg->state == DBG_STATE_RUNNING)
        emit(dbg, DBG_EV_RUNNING);
    return check_link(dbg, DBG_OK);
}

dbg_status dbg_step_over(IN OUT dbg_ctx *dbg)
{
    dbg_insn   insn;
    uint8_t    code[15];
    uint32_t   read_len;
    uint64_t   pc;
    uint64_t   next;
    bool       over;
    dbg_status status;

    read_len = 0;
    over = false;
    status = require_stopped(dbg);
    if (status != DBG_OK)
        return status;
    pc = dbg_pc(dbg);
    code_read(dbg, pc, code, sizeof code, &read_len);
    if (read_len)
        disasm_decode(dbg->mode, pc, code, read_len, &insn, &over);
    if (!over)
        return dbg_step(dbg);
    next = pc + insn.len;
    return run_to(dbg, next, dbg_stack_pointer(dbg));
}

/* reads the return address from the function stack and runs run_to() until we reach that address */
dbg_status dbg_step_out(IN OUT dbg_ctx *dbg)
{
    sym_module *module;
    uint64_t    caller_sp;
    uint64_t    return_addr;
    uint32_t    pointer_size;
    uint32_t    read_len;
    dbg_status  status;

    caller_sp = 0;
    return_addr = 0;
    read_len = 0;
    status = require_stopped(dbg);
    if (status != DBG_OK)
        return status;
    module = sym_module_at(dbg, dbg_pc(dbg));
    if (module && sym_inline_level(module, dbg_pc(dbg), step_inline_skip(dbg)) != SYM_NO_INLINE)
        return step_inline_out(dbg);
    /* get stack address */
    if (!sym_frame_caller_sp(dbg, &caller_sp)) {
        dbg_out(dbg, DBG_OUT_ERROR,
                "step out: no frame information at %llx (load its symbols with load)\n",
                (unsigned long long)dbg_pc(dbg));
        return DBG_E_UNSUPPORTED;
    }
    /* read return address */
    pointer_size = dbg->mode == DBG_MODE_LONG64 ? 8u : 4u;
    status = code_read(dbg, caller_sp - pointer_size, &return_addr, pointer_size, &read_len);
    if (read_len != pointer_size) {
        dbg_out(dbg, DBG_OUT_ERROR, "step out: cannot read the return address at %llx\n",
                (unsigned long long)(caller_sp - pointer_size));
        return check_link(dbg, status == DBG_OK ? DBG_E_FAULT : status);
    }
    return run_to(dbg, return_addr, caller_sp);
}
