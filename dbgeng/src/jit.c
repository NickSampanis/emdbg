/* The host code a translating target generated for a guest address (EM_CMD_JIT). The rows
 * are the target's own instructions, decoded for the host's mode, each tagged with the guest
 * instruction it came from. The target answers only while it is stopped, and the host code
 * changes under us as the target links its blocks, so a caller fetches it again on each stop. */
#include <stdlib.h>
#include <string.h>

#include "dbg.h"
#include "disasm.h"

static dbg_cpu_mode jit_host_mode(IN uint8_t bits)
{
    switch (bits) {
    case 16:
        return DBG_MODE_PROT16;
    case 32:
        return DBG_MODE_PROT32;
    }
    return DBG_MODE_LONG64;
}

static dbg_status jit_info(IN OUT dbg_ctx *dbg, IN uint64_t addr, OUT em_jit_rep *rep,
                           OUT em_jit_map *map, OUT uint32_t *map_count)
{
    uint8_t    buffer[sizeof(em_jit_rep) + DBG_JIT_MAX_MAP * sizeof(em_jit_map)];
    em_jit_req req;
    uint32_t   reply_len;
    uint32_t   room;
    uint32_t   have;
    uint32_t   entries;
    dbg_status status;

    have = 0;
    for (;;) {
        memset(&req, 0, sizeof req);
        req.addr   = addr;
        req.offset = have;
        req.len    = DBG_JIT_MAX_MAP - have;
        req.cpu    = dbg_current_cpu(dbg);
        req.space  = EM_SPACE_VIRT;
        req.what   = EM_JIT_INFO;
        reply_len  = 0;
        status = link_call(&dbg->link, EM_CMD_JIT, &req, sizeof req, NULL, 0, buffer,
                           (uint32_t)sizeof buffer, &reply_len, DBG_CALL_TIMEOUT_MS);
        if (status != DBG_OK)
            return status;
        if (reply_len < sizeof *rep)
            return DBG_E_PROTOCOL;
        memcpy(rep, buffer, sizeof *rep);
        if (rep->state != EM_JIT_READY)
            break;
        room    = (reply_len - (uint32_t)sizeof *rep) / (uint32_t)sizeof(em_jit_map);
        entries = rep->tail_count < room ? rep->tail_count : room;
        if (entries > DBG_JIT_MAX_MAP - have)
            entries = DBG_JIT_MAX_MAP - have;
        if (!entries)
            break;
        memcpy(&map[have], buffer + sizeof *rep, entries * sizeof(em_jit_map));
        have += entries;
        if (have >= rep->map_count || have >= DBG_JIT_MAX_MAP)
            break;
    }
    *map_count = have;
    return DBG_OK;
}

static dbg_status jit_code(IN OUT dbg_ctx *dbg, IN uint64_t addr, IN uint32_t size,
                           OUT uint8_t *code)
{
    uint8_t    buffer[sizeof(em_jit_rep) + 1024];
    em_jit_req req;
    em_jit_rep rep;
    uint32_t   reply_len;
    uint32_t   room;
    uint32_t   done;
    uint32_t   got;
    dbg_status status;

    done = 0;
    while (done < size) {
        memset(&req, 0, sizeof req);
        req.addr   = addr;
        req.offset = done;
        req.len    = size - done < 1024 ? size - done : 1024;
        req.cpu    = dbg_current_cpu(dbg);
        req.space  = EM_SPACE_VIRT;
        req.what   = EM_JIT_CODE;
        reply_len  = 0;
        status = link_call(&dbg->link, EM_CMD_JIT, &req, sizeof req, NULL, 0, buffer,
                           (uint32_t)sizeof buffer, &reply_len, DBG_CALL_TIMEOUT_MS);
        if (status != DBG_OK)
            return status;
        if (reply_len < sizeof rep)
            return DBG_E_PROTOCOL;
        memcpy(&rep, buffer, sizeof rep);
        if (rep.state != EM_JIT_READY)
            return DBG_E_FAULT;
        room = reply_len - (uint32_t)sizeof rep;
        got  = rep.tail_count < room ? rep.tail_count : room;
        if (!got)
            return DBG_E_PARTIAL;
        memcpy(code + done, buffer + sizeof rep, got);
        done += got;
    }
    return DBG_OK;
}

/* The map entries that cover a host offset, or -1 before the first one. Guest instructions
 * that the target folded away share one host offset, so the answer is a range: first is the
 * earliest of them, last the latest. */
static int jit_map_at(IN const em_jit_map *map, IN uint32_t map_count, IN uint32_t host_off,
                      OUT int *first)
{
    uint32_t i;
    int      last;

    last = -1;
    for (i = 0; i < map_count; i++) {
        if (map[i].host_off > host_off)
            break;
        last = (int)i;
    }
    *first = last;
    while (*first > 0 && map[*first - 1].host_off == map[last].host_off)
        (*first)--;
    return last;
}

dbg_status dbg_jit_query(IN OUT dbg_ctx *dbg, IN uint64_t addr, OUT dbg_jit_block *block,
                         OUT dbg_jit_insn *insns, IN uint32_t max, OUT uint32_t *count)
{
    em_jit_map    map[DBG_JIT_MAX_MAP];
    em_jit_rep    rep;
    uint8_t      *code;
    dbg_jit_insn *row;
    dbg_cpu_mode  mode;
    uint32_t      map_count;
    uint32_t      size;
    uint32_t      offset;
    uint32_t      rows;
    uint32_t      left;
    int           entry;
    int           first;
    dbg_status    status;

    memset(block, 0, sizeof *block);
    *count = 0;
    if (!dbg_target_supports(dbg, EM_CMD_JIT))
        return DBG_E_UNSUPPORTED;
    if (dbg->state == DBG_STATE_DISCONNECTED)
        return DBG_E_DISCONNECTED;
    if (!dbg_cpu_stopped(dbg, dbg_current_cpu(dbg)))
        return DBG_E_RUNNING;

    map_count = 0;
    status = jit_info(dbg, addr, &rep, map, &map_count);
    if (status != DBG_OK)
        return status;

    block->host_addr   = rep.host_addr;
    block->guest_addr  = rep.guest_addr;
    block->host_size   = rep.host_size;
    block->body_size   = rep.body_size;
    block->guest_size  = rep.guest_size;
    block->insn_count  = rep.insn_count;
    block->xlate_flags = rep.xlate_flags;
    block->state       = rep.state;
    block->host_bits   = rep.host_bits;
    block->step        = (rep.flags & EM_JIT_F_STEP) != 0;
    block->fresh       = (rep.flags & EM_JIT_F_FRESH) != 0;
    if (rep.state != EM_JIT_READY || !rep.host_size)
        return DBG_OK;

    size = rep.host_size < DBG_JIT_MAX_CODE ? rep.host_size : DBG_JIT_MAX_CODE;
    code = (uint8_t *)malloc(size);
    if (!code)
        return DBG_E_NOMEM;
    status = jit_code(dbg, addr, size, code);
    if (status != DBG_OK) {
        free(code);
        return status;
    }

    mode   = jit_host_mode(rep.host_bits);
    offset = 0;
    rows   = 0;
    while (offset < size && rows < max) {
        row  = &insns[rows];
        left = size - offset;
        if (left > sizeof row->insn.bytes)
            left = (uint32_t)sizeof row->insn.bytes;
        memset(row, 0, sizeof *row);
        disasm_decode(mode, rep.host_addr + offset, code + offset, left, &row->insn, NULL);
        if (!row->insn.len)
            break;
        first = -1;
        entry = jit_map_at(map, map_count, offset, &first);
        if (rep.body_size && offset >= rep.body_size) {
            row->kind = DBG_JIT_TAIL;
        } else if (entry < 0) {
            row->kind = DBG_JIT_PROLOG;
        } else {
            row->kind       = DBG_JIT_INSN;
            row->guest_addr = rep.guest_addr + map[first].guest_off;
            row->guest_last = rep.guest_addr + map[entry].guest_off;
            row->first      = map[entry].host_off == offset;
        }
        offset += row->insn.len;
        rows++;
    }
    free(code);
    *count = rows;
    return DBG_OK;
}
