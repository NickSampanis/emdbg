#ifndef DBGENG_PLAT_H
#define DBGENG_PLAT_H

#include <stdint.h>

#include "emdbg/annotate.h"

typedef intptr_t plat_sock;
#define PLAT_SOCK_INVALID ((plat_sock)-1)

int       plat_net_init(void);
void      plat_net_cleanup(void);

plat_sock plat_tcp_connect(IN const char *host, IN uint16_t port, IN uint32_t timeout_ms);

int       plat_sock_send(IN plat_sock sock, IN const void *buf, IN uint32_t len);

int       plat_sock_recv(IN plat_sock sock, OUT void *buf, IN uint32_t len, IN uint32_t timeout_ms);

void      plat_sock_close(IN plat_sock sock);

uint64_t  plat_time_ms(void);

typedef void (*plat_dir_fn)(IN void *user, IN const char *name);

int       plat_list_dir(IN const char *dir, IN plat_dir_fn fn, IN void *user);

#endif
