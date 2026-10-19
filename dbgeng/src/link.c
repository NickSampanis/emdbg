#include "link.h"

#include <stdlib.h>
#include <string.h>

#include "emstub/proto.h"

#define LINK_MAX_REPLY  0x100000u

typedef struct reply_sink {
    uint8_t *buf;
    uint32_t cap;
    uint32_t len;
    bool     growable;
} reply_sink;

static dbg_status from_em(IN uint8_t status)
{
    switch (status) {
        case EM_OK:
            return DBG_OK;
        case EM_E_UNSUPPORTED:
            return DBG_E_UNSUPPORTED;
        case EM_E_BADARG:
            return DBG_E_BADARG;
        case EM_E_FAULT:
            return DBG_E_FAULT;
        case EM_E_PARTIAL:
            return DBG_E_PARTIAL;
        case EM_E_RUNNING:
            return DBG_E_RUNNING;
    }
    return DBG_E_PROTOCOL;
}

static void drop(IN OUT dbg_link *link)
{
    plat_sock_close(link->sock);
    link->sock = PLAT_SOCK_INVALID;
    link->open = false;
    link->rx_have = 0;
}

dbg_status link_open(OUT dbg_link *link, IN const char *host, IN uint16_t port,
                     IN uint32_t timeout_ms, IN link_event_fn on_event, IN void *user)
{
    memset(link, 0, sizeof *link);
    link->sock = PLAT_SOCK_INVALID;
    link->rx = malloc(sizeof(em_hdr) + LINK_MAX_PAYLOAD);
    link->tx = malloc(sizeof(em_hdr) + LINK_MAX_PAYLOAD);
    if (!link->rx || !link->tx) {
        link_close(link);
        return DBG_E_NOMEM;
    }
    link->sock = plat_tcp_connect(host, port, timeout_ms);
    if (link->sock == PLAT_SOCK_INVALID) {
        link_close(link);
        return DBG_E_CONNECT;
    }
    link->open     = true;
    link->next_seq = 1;
    link->peer_max = EM_MIN_PAYLOAD;
    link->on_event = on_event;
    link->user     = user;
    return DBG_OK;
}

void link_close(IN OUT dbg_link *link)
{
    plat_sock_close(link->sock);
    free(link->rx);
    free(link->tx);
    memset(link, 0, sizeof *link);
    link->sock = PLAT_SOCK_INVALID;
}

static int recv_packet(IN OUT dbg_link *link, IN uint32_t timeout_ms)
{
    em_hdr   hdr;
    uint32_t need;
    uint64_t deadline;
    uint64_t now;
    int      received;

    deadline = plat_time_ms() + timeout_ms;
    for (;;) {
        need = (uint32_t)sizeof hdr;
        if (link->rx_have >= sizeof hdr) {
            memcpy(&hdr, link->rx, sizeof hdr);
            if (hdr.magic != EM_MAGIC || hdr.len > LINK_MAX_PAYLOAD ||
                ((hdr.kind & ~EM_KIND_MORE) != EM_KIND_REPLY && hdr.kind != EM_KIND_EVENT)) {
                drop(link);
                return -1;
            }
            need += hdr.len;
            if (link->rx_have == need) {
                link->rx_have = 0;
                if (hdr.len && em_crc32(0, link->rx + sizeof hdr, hdr.len) != hdr.crc) {
                    drop(link);
                    return -1;
                }
                return 1;
            }
        }

        now = plat_time_ms();
        received = plat_sock_recv(link->sock, link->rx + link->rx_have, need - link->rx_have,
                                  now < deadline ? (uint32_t)(deadline - now) : 0);
        if (received < 0) {
            drop(link);
            return -1;
        }
        if (received == 0)
            return 0;
        link->rx_have += (uint32_t)received;
    }
}

static void dispatch_event(IN dbg_link *link, IN const em_hdr *hdr)
{
    if (link->on_event)
        link->on_event(link->user, hdr->type, link->rx + sizeof *hdr, hdr->len);
}

static bool sink_append(IN OUT reply_sink *sink, IN const uint8_t *data, IN uint32_t len)
{
    uint8_t *grown;
    uint32_t cap;

    if (!sink->growable) {
        if (len > sink->cap - sink->len)
            len = sink->cap - sink->len;
        if (len)
            memcpy(sink->buf + sink->len, data, len);
        sink->len += len;
        return true;
    }
    if (len > LINK_MAX_REPLY - sink->len)
        return false;
    if (len > sink->cap - sink->len) {
        cap = sink->cap ? sink->cap : 0x1000u;
        while (cap - sink->len < len)
            cap *= 2;
        grown = realloc(sink->buf, cap);
        if (!grown)
            return false;
        sink->buf = grown;
        sink->cap = cap;
    }
    if (len)
        memcpy(sink->buf + sink->len, data, len);
    sink->len += len;
    return true;
}

static dbg_status exchange(IN OUT dbg_link *link, IN uint16_t type, IN const void *req,
                           IN uint32_t req_len, IN const void *tail, IN uint32_t tail_len,
                           IN OUT reply_sink *sink, IN uint32_t timeout_ms)
{
    em_hdr   hdr;
    uint32_t seq;
    uint32_t len;
    uint64_t deadline;
    uint64_t now;
    int      result;

    len = req_len + tail_len;
    if (!link->open)
        return DBG_E_DISCONNECTED;
    if (len > link->peer_max || len > LINK_MAX_PAYLOAD)
        return DBG_E_BADARG;

    seq = link->next_seq++;
    if (link->next_seq == 0)
        link->next_seq = 1;

    if (req_len)
        memcpy(link->tx + sizeof hdr, req, req_len);
    if (tail_len)
        memcpy(link->tx + sizeof hdr + req_len, tail, tail_len);
    hdr.magic  = EM_MAGIC;
    hdr.type   = type;
    hdr.kind   = EM_KIND_REQ;
    hdr.status = 0;
    hdr.seq    = seq;
    hdr.len    = len;
    hdr.crc    = len ? em_crc32(0, link->tx + sizeof hdr, len) : 0;
    memcpy(link->tx, &hdr, sizeof hdr);
    if (plat_sock_send(link->sock, link->tx, (uint32_t)sizeof hdr + len) < 0) {
        drop(link);
        return DBG_E_DISCONNECTED;
    }

    deadline = plat_time_ms() + timeout_ms;
    for (;;) {
        now = plat_time_ms();
        result = recv_packet(link, now < deadline ? (uint32_t)(deadline - now) : 0);
        if (result < 0)
            return DBG_E_DISCONNECTED;
        if (result == 0)
            return DBG_E_TIMEOUT;

        memcpy(&hdr, link->rx, sizeof hdr);
        if (hdr.kind == EM_KIND_EVENT) {
            dispatch_event(link, &hdr);
            if (!link->open)
                return DBG_E_DISCONNECTED;
            continue;
        }
        if (hdr.seq != seq)
            continue;
        if (hdr.type != type)
            return DBG_E_PROTOCOL;
        if (!sink_append(sink, link->rx + sizeof hdr, hdr.len))
            return DBG_E_NOMEM;
        if (!(hdr.kind & EM_KIND_MORE))
            return from_em(hdr.status);
        deadline = plat_time_ms() + timeout_ms;
    }
}

dbg_status link_call(IN OUT dbg_link *link, IN uint16_t type, IN const void *req,
                     IN uint32_t req_len, IN const void *tail, IN uint32_t tail_len,
                     OPT_OUT void *reply, IN uint32_t cap, OPT_OUT uint32_t *reply_len,
                     IN uint32_t timeout_ms)
{
    reply_sink sink;
    dbg_status status;

    sink.buf = (uint8_t *)reply;
    sink.cap = reply ? cap : 0;
    sink.len = 0;
    sink.growable = false;
    status = exchange(link, type, req, req_len, tail, tail_len, &sink, timeout_ms);
    if (reply_len)
        *reply_len = sink.len;
    return status;
}

dbg_status link_call_alloc(IN OUT dbg_link *link, IN uint16_t type, IN const void *req,
                           IN uint32_t req_len, IN const void *tail, IN uint32_t tail_len,
                           OUT uint8_t **reply, OUT uint32_t *reply_len, IN uint32_t timeout_ms)
{
    reply_sink sink;
    dbg_status status;

    sink.buf = NULL;
    sink.cap = 0;
    sink.len = 0;
    sink.growable = true;
    status = exchange(link, type, req, req_len, tail, tail_len, &sink, timeout_ms);
    if (status != DBG_OK) {
        free(sink.buf);
        sink.buf = NULL;
        sink.len = 0;
    }
    *reply = sink.buf;
    *reply_len = sink.len;
    return status;
}

void link_pump(IN OUT dbg_link *link, IN uint32_t timeout_ms)
{
    em_hdr hdr;

    while (link->open && recv_packet(link, timeout_ms) > 0) {
        memcpy(&hdr, link->rx, sizeof hdr);
        if (hdr.kind == EM_KIND_EVENT)
            dispatch_event(link, &hdr);
        timeout_ms = 0;
    }
}
