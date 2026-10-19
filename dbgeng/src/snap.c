#include "dbg.h"

#include <stdlib.h>
#include <string.h>

#define SNAP_TIMEOUT_MS  120000u
#define SNAP_ENTRY_MAX   (sizeof(em_snap_hdr) + EM_SNAP_ID_MAX + EM_SNAP_NAME_MAX)

static dbg_status require_target(IN const dbg_ctx *dbg, IN em_cmd cmd, IN bool stopped)
{
    if (dbg->state == DBG_STATE_DISCONNECTED)
        return DBG_E_DISCONNECTED;
    if (stopped && dbg->state != DBG_STATE_STOPPED)
        return DBG_E_RUNNING;
    if (!dbg_target_supports(dbg, cmd))
        return DBG_E_UNSUPPORTED;
    return DBG_OK;
}

static bool grow_table(IN OUT dbg_snap **table, IN OUT int *cap, IN int count)
{
    dbg_snap *grown;
    int       new_cap;

    if (count < *cap)
        return true;
    new_cap = *cap ? *cap * 2 : 8;
    grown = realloc(*table, (size_t)new_cap * sizeof *grown);
    if (!grown)
        return false;
    *table = grown;
    *cap = new_cap;
    return true;
}

static dbg_snap *snap_by_id(IN dbg_ctx *dbg, IN uint32_t id)
{
    int index;

    for (index = 0; index < dbg->snap_count; index++)
        if (dbg->snaps[index].id == id)
            return &dbg->snaps[index];
    return NULL;
}

static dbg_snap *snap_by_name(IN dbg_ctx *dbg, IN const char *name)
{
    int index;

    for (index = 0; index < dbg->snap_count; index++)
        if (!strcmp(dbg->snaps[index].name, name))
            return &dbg->snaps[index];
    return NULL;
}

static const dbg_snap *snap_same(IN const dbg_ctx *dbg, IN const dbg_snap *snap)
{
    int index;

    for (index = 0; index < dbg->snap_count; index++)
        if (!strcmp(dbg->snaps[index].vm_id, snap->vm_id) &&
            !strcmp(dbg->snaps[index].name, snap->name))
            return &dbg->snaps[index];
    return NULL;
}

static dbg_status parse_entry(IN const uint8_t *data, IN uint32_t len, OUT dbg_snap *snap,
                              OUT uint32_t *used)
{
    em_snap_hdr entry;

    if (len < sizeof entry)
        return DBG_E_PROTOCOL;
    memcpy(&entry, data, sizeof entry);
    if (entry.id_len > EM_SNAP_ID_MAX || entry.name_len > EM_SNAP_NAME_MAX ||
        (uint32_t)entry.id_len + entry.name_len > len - sizeof entry)
        return DBG_E_PROTOCOL;
    memset(snap, 0, sizeof *snap);
    memcpy(snap->vm_id, data + sizeof entry, entry.id_len);
    memcpy(snap->name, data + sizeof entry + entry.id_len, entry.name_len);
    snap->saved_at = entry.saved_at;
    *used = (uint32_t)sizeof entry + entry.id_len + entry.name_len;
    return DBG_OK;
}

static uint32_t put_entry(IN const char *vm_id, IN const char *name, OUT uint8_t *request)
{
    em_snap_hdr entry;
    size_t      id_len;
    size_t      name_len;

    id_len = strlen(vm_id);
    name_len = strlen(name);
    memset(&entry, 0, sizeof entry);
    entry.id_len = (uint16_t)id_len;
    entry.name_len = (uint16_t)name_len;
    memcpy(request, &entry, sizeof entry);
    memcpy(request + sizeof entry, vm_id, id_len);
    memcpy(request + sizeof entry + id_len, name, name_len);
    return (uint32_t)(sizeof entry + id_len + name_len);
}

static dbg_status entry_call(IN OUT dbg_ctx *dbg, IN em_cmd cmd, IN const dbg_snap *snap)
{
    uint8_t  request[SNAP_ENTRY_MAX];
    uint32_t request_len;

    request_len = put_entry(snap->vm_id, snap->name, request);
    return link_call(&dbg->link, (uint16_t)cmd, request, request_len, NULL, 0, NULL, 0, NULL,
                     SNAP_TIMEOUT_MS);
}

void snap_forget(IN OUT dbg_ctx *dbg)
{
    free(dbg->snaps);
    dbg->snaps = NULL;
    dbg->snap_count = 0;
    dbg->snap_cap = 0;
    dbg->next_snap_id = 0;
}

int dbg_snap_count(IN const dbg_ctx *dbg)
{
    return dbg->snap_count;
}

const dbg_snap *dbg_snap_get(IN const dbg_ctx *dbg, IN int index)
{
    if (index < 0 || index >= dbg->snap_count)
        return NULL;
    return &dbg->snaps[index];
}

dbg_status dbg_snap_list(IN OUT dbg_ctx *dbg)
{
    const dbg_snap *known;
    dbg_snap       *fresh;
    dbg_snap        snap;
    em_empty        empty_req;
    uint8_t        *reply;
    uint32_t        reply_len;
    uint32_t        offset;
    uint32_t        used;
    int             fresh_count;
    int             fresh_cap;
    dbg_status      status;

    status = require_target(dbg, EM_CMD_SNAP_LIST, false);
    if (status != DBG_OK)
        return status;
    fresh = NULL;
    fresh_count = 0;
    fresh_cap = 0;
    memset(&empty_req, 0, sizeof empty_req);
    status = link_call_alloc(&dbg->link, EM_CMD_SNAP_LIST, &empty_req, sizeof empty_req, NULL, 0,
                             &reply, &reply_len, DBG_CALL_TIMEOUT_MS);
    for (offset = 0; status == DBG_OK && offset < reply_len; offset += used) {
        status = parse_entry(reply + offset, reply_len - offset, &snap, &used);
        if (status != DBG_OK)
            break;
        if (!grow_table(&fresh, &fresh_cap, fresh_count)) {
            status = DBG_E_NOMEM;
            break;
        }
        known = snap_same(dbg, &snap);
        snap.id = known ? known->id : ++dbg->next_snap_id;
        fresh[fresh_count++] = snap;
    }
    free(reply);
    if (status != DBG_OK) {
        free(fresh);
        return dbg_finish(dbg, status);
    }
    free(dbg->snaps);
    dbg->snaps = fresh;
    dbg->snap_count = fresh_count;
    dbg->snap_cap = fresh_cap;
    return dbg_finish(dbg, DBG_OK);
}

dbg_status dbg_snap_save(IN OUT dbg_ctx *dbg, OPT_IN const char *name, OPT_OUT uint32_t *id)
{
    dbg_snap   saved;
    dbg_snap  *row;
    uint8_t    request[SNAP_ENTRY_MAX];
    uint8_t    reply[SNAP_ENTRY_MAX];
    uint32_t   request_len;
    uint32_t   reply_len;
    uint32_t   used;
    dbg_status status;

    status = require_target(dbg, EM_CMD_SNAP_SAVE, true);
    if (status != DBG_OK)
        return status;
    if (!name)
        name = "";
    if (strlen(name) > EM_SNAP_NAME_MAX)
        return DBG_E_BADARG;
    row = name[0] ? snap_by_name(dbg, name) : NULL;
    request_len = put_entry(row ? row->vm_id : "", name, request);
    bp_unplant_all(dbg);
    status = link_call(&dbg->link, EM_CMD_SNAP_SAVE, request, request_len, NULL, 0, reply,
                       sizeof reply, &reply_len, SNAP_TIMEOUT_MS);
    bp_plant_pending(dbg);
    if (status == DBG_OK)
        status = parse_entry(reply, reply_len, &saved, &used);
    if (status != DBG_OK)
        return dbg_finish(dbg, status);
    if (!row)
        row = snap_by_name(dbg, saved.name);
    if (row) {
        memcpy(row->vm_id, saved.vm_id, sizeof row->vm_id);
        memcpy(row->name, saved.name, sizeof row->name);
        row->saved_at = saved.saved_at;
    } else if (grow_table(&dbg->snaps, &dbg->snap_cap, dbg->snap_count)) {
        row = &dbg->snaps[dbg->snap_count++];
        *row = saved;
        row->id = ++dbg->next_snap_id;
    } else {
        return dbg_finish(dbg, DBG_E_NOMEM);
    }
    if (id)
        *id = row->id;
    return dbg_finish(dbg, DBG_OK);
}

dbg_status dbg_snap_load(IN OUT dbg_ctx *dbg, IN uint32_t id)
{
    dbg_snap  *snap;
    dbg_status status;

    status = require_target(dbg, EM_CMD_SNAP_LOAD, true);
    if (status != DBG_OK)
        return status;
    snap = snap_by_id(dbg, id);
    if (!snap)
        return DBG_E_BADARG;
    bp_unplant_all(dbg);
    status = entry_call(dbg, EM_CMD_SNAP_LOAD, snap);
    if (status == DBG_OK)
        dbg_target_replaced(dbg);
    else
        bp_plant_pending(dbg);
    return dbg_finish(dbg, status);
}

dbg_status dbg_snap_delete(IN OUT dbg_ctx *dbg, IN uint32_t id)
{
    dbg_snap  *snap;
    dbg_status status;

    status = require_target(dbg, EM_CMD_SNAP_DELETE, false);
    if (status != DBG_OK)
        return status;
    snap = snap_by_id(dbg, id);
    if (!snap)
        return DBG_E_BADARG;
    status = entry_call(dbg, EM_CMD_SNAP_DELETE, snap);
    if (status == DBG_OK) {
        memmove(snap, snap + 1, (size_t)(&dbg->snaps[dbg->snap_count] - (snap + 1)) * sizeof *snap);
        dbg->snap_count--;
    }
    return dbg_finish(dbg, status);
}
