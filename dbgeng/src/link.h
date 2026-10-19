#ifndef DBGENG_LINK_H
#define DBGENG_LINK_H

#include <stdbool.h>
#include <stdint.h>

#include "emdbg/dbgeng.h"
#include "plat.h"

#define LINK_MAX_PAYLOAD  0x10000u

typedef void (*link_event_fn)(IN void *user, IN uint16_t type, IN const uint8_t *payload,
                              IN uint32_t len);

typedef struct dbg_link {
    plat_sock     sock;
    bool          open;
    uint32_t      next_seq;
    uint32_t      peer_max;
    uint32_t      rx_have;
    uint8_t      *rx;
    uint8_t      *tx;
    link_event_fn on_event;
    void         *user;
} dbg_link;

dbg_status link_open(OUT dbg_link *link, IN const char *host, IN uint16_t port,
                     IN uint32_t timeout_ms, IN link_event_fn on_event, IN void *user);
void       link_close(IN OUT dbg_link *link);

dbg_status link_call(IN OUT dbg_link *link, IN uint16_t type, IN const void *req,
                     IN uint32_t req_len, IN const void *tail, IN uint32_t tail_len,
                     OPT_OUT void *reply, IN uint32_t cap, OPT_OUT uint32_t *reply_len,
                     IN uint32_t timeout_ms);
dbg_status link_call_alloc(IN OUT dbg_link *link, IN uint16_t type, IN const void *req,
                           IN uint32_t req_len, IN const void *tail, IN uint32_t tail_len,
                           OUT uint8_t **reply, OUT uint32_t *reply_len, IN uint32_t timeout_ms);

void       link_pump(IN OUT dbg_link *link, IN uint32_t timeout_ms);

#endif
