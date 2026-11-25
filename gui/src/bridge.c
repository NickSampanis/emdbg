/* MCP bridge: a localhost socket the emdbg_mcp shim connects to, so Claude can drive the
 * same session as the GUI. Requests are handled on the GUI thread from app_tick; commands
 * go through app_exec like typed ones, so the panes follow them. See mcp/bridge_proto.h. */
#include "app.h"
#include "bridge_proto.h"

#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <SDL3/SDL.h>

#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
typedef SOCKET bridge_sock;
#define BRIDGE_SOCK_INVALID INVALID_SOCKET
#else
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <sys/socket.h>
#include <unistd.h>
typedef int bridge_sock;
#define BRIDGE_SOCK_INVALID (-1)
#endif

struct bridge {
    app_state  *app;
    uint16_t    port;
    bridge_sock listener;
    bridge_sock client;
    uint8_t    *in_buf;
    uint32_t    in_len;

    bool        capturing;
    bool        capture_error;
    bool        capture_truncated;
    char       *capture;
    size_t      capture_len;

    bool        waiting;
    uint64_t    wait_deadline;
    uint32_t    wait_timeout_ms;
    uint32_t    wait_stop_count;
};

#define BRIDGE_IN_CAP      (BRIDGE_MAX_REQUEST + 4u)
#define BRIDGE_CAPTURE_CAP (BRIDGE_MAX_REPLY - 4096u)

static void sock_close(bridge_sock sock)
{
    if (sock == BRIDGE_SOCK_INVALID)
        return;
#ifdef _WIN32
    closesocket(sock);
#else
    close(sock);
#endif
}

static void sock_set_blocking(bridge_sock sock, bool blocking)
{
#ifdef _WIN32
    u_long nonblock;

    nonblock = blocking ? 0 : 1;
    ioctlsocket(sock, FIONBIO, &nonblock);
#else
    int flags;

    flags = fcntl(sock, F_GETFL, 0);
    if (flags < 0)
        return;
    fcntl(sock, F_SETFL, blocking ? (flags & ~O_NONBLOCK) : (flags | O_NONBLOCK));
#endif
}

static bool sock_would_block(void)
{
#ifdef _WIN32
    return WSAGetLastError() == WSAEWOULDBLOCK;
#else
    return errno == EAGAIN || errno == EWOULDBLOCK;
#endif
}

static bool sock_send_all(bridge_sock sock, const void *buf, size_t len)
{
    const char *data;
    int         sent;
    int         flags;

    data = (const char *)buf;
    flags = 0;
#ifdef MSG_NOSIGNAL
    flags = MSG_NOSIGNAL;
#endif
    while (len) {
        sent = send(sock, data, len > 0x10000 ? 0x10000 : (int)len, flags);
        if (sent <= 0)
            return false;
        data += sent;
        len -= (size_t)sent;
    }
    return true;
}

static void drop_client(bridge *bridge, const char *why)
{
    char line[128];

    if (bridge->client == BRIDGE_SOCK_INVALID)
        return;
    sock_close(bridge->client);
    bridge->client = BRIDGE_SOCK_INVALID;
    bridge->in_len = 0;
    bridge->waiting = false;
    bridge->capturing = false;
    snprintf(line, sizeof line, "MCP client disconnected (%s)\n", why);
    app_log(bridge->app, DBG_OUT_NORMAL, line);
}

bridge *bridge_open(app_state *app)
{
    struct sockaddr_in addr;
    bridge            *bridge;
    const char        *env;
    unsigned long      port;
    char               line[160];
#ifdef _WIN32
    WSADATA            wsa_data;
#else
    int                reuse;
#endif

    port = BRIDGE_DEFAULT_PORT;
    env = getenv(BRIDGE_PORT_ENV);
    if (env && env[0])
        port = strtoul(env, NULL, 10);
    if (port == 0 || port > 65535)
        return NULL;

#ifdef _WIN32
    if (WSAStartup(MAKEWORD(2, 2), &wsa_data) != 0)
        return NULL;
#endif
    bridge = (struct bridge *)calloc(1, sizeof *bridge);
    if (!bridge)
        return NULL;
    bridge->app = app;
    bridge->port = (uint16_t)port;
    bridge->client = BRIDGE_SOCK_INVALID;
    bridge->in_buf = (uint8_t *)malloc(BRIDGE_IN_CAP);
    bridge->capture = (char *)malloc(BRIDGE_CAPTURE_CAP + 1);
    bridge->listener = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (!bridge->in_buf || !bridge->capture || bridge->listener == BRIDGE_SOCK_INVALID)
        goto fail;
#ifndef _WIN32
    reuse = 1;
    setsockopt(bridge->listener, SOL_SOCKET, SO_REUSEADDR, &reuse, sizeof reuse);
#endif
    memset(&addr, 0, sizeof addr);
    addr.sin_family = AF_INET;
    addr.sin_port = htons(bridge->port);
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (bind(bridge->listener, (struct sockaddr *)&addr, sizeof addr) != 0 ||
        listen(bridge->listener, 1) != 0)
        goto fail;
    sock_set_blocking(bridge->listener, false);
    snprintf(line, sizeof line, "MCP bridge listening on 127.0.0.1:%u\n", bridge->port);
    app_log(app, DBG_OUT_NORMAL, line);
    return bridge;

fail:
    snprintf(line, sizeof line, "MCP bridge: cannot listen on 127.0.0.1:%lu (set %s to "
             "another port, 0 to disable)\n", port, BRIDGE_PORT_ENV);
    app_log(app, DBG_OUT_ERROR, line);
    sock_close(bridge->listener);
    free(bridge->in_buf);
    free(bridge->capture);
    free(bridge);
    return NULL;
}

void bridge_close(bridge *bridge)
{
    if (!bridge)
        return;
    sock_close(bridge->client);
    sock_close(bridge->listener);
    free(bridge->in_buf);
    free(bridge->capture);
    free(bridge);
}

void bridge_output(bridge *bridge, dbg_out_kind kind, const char *text)
{
    size_t len;
    size_t room;

    if (!bridge || !bridge->capturing || kind == DBG_OUT_ECHO)
        return;
    if (kind == DBG_OUT_ERROR)
        bridge->capture_error = true;
    len = strlen(text);
    room = BRIDGE_CAPTURE_CAP - bridge->capture_len;
    if (len > room) {
        len = room;
        bridge->capture_truncated = true;
    }
    memcpy(bridge->capture + bridge->capture_len, text, len);
    bridge->capture_len += len;
}

static void capture_begin(bridge *bridge)
{
    bridge->capturing = true;
    bridge->capture_error = false;
    bridge->capture_truncated = false;
    bridge->capture_len = 0;
}

static void capture_text(bridge *bridge, const char *text)
{
    bool capturing;

    capturing = bridge->capturing;
    bridge->capturing = true;
    bridge_output(bridge, DBG_OUT_NORMAL, text);
    bridge->capturing = capturing;
}

static void state_text(bridge *bridge)
{
    app_state         *app;
    em_x86_regs        regs;
    uint64_t           pc;
    uint16_t           cpu;
    char               symbol[192];
    char               line[512];

    app = bridge->app;
    if (!app->dbg) {
        capture_text(bridge, "target: dbgeng not initialised\n");
        return;
    }
    switch (dbg_get_state(app->dbg)) {
        case DBG_STATE_DISCONNECTED:
            capture_text(bridge, "target: disconnected (connect with .connect host:port)\n");
            return;
        case DBG_STATE_RUNNING:
            capture_text(bridge, "target: running\n");
            return;
        case DBG_STATE_STOPPED:
            break;
    }
    cpu = dbg_current_cpu(app->dbg);
    pc = dbg_pc(app->dbg);
    if (!pc && dbg_cpu_regs(app->dbg, cpu, &regs) == DBG_OK)
        pc = regs.core.rip;
    if (!dbg_sym_format(app->dbg, pc, symbol, sizeof symbol))
        symbol[0] = '\0';
    snprintf(line, sizeof line,
             "target: stopped (%s, reported by cpu %u)\n"
             "current cpu: %u of %u\n"
             "pc: %016" PRIx64 " %s\n",
             app_reason_name(app->last_reason), app->last_cpu, cpu,
             dbg_cpu_count(app->dbg), pc, symbol);
    capture_text(bridge, line);
}

static void send_reply(bridge *bridge, bool ok)
{
    uint8_t     header[4];
    const char *status;
    uint32_t    len;

    if (bridge->capture_truncated)
        capture_text(bridge, "\n[output truncated]\n");
    bridge->capturing = false;
    status = ok ? "ok\n" : "error\n";
    len = (uint32_t)(strlen(status) + bridge->capture_len);
    header[0] = (uint8_t)len;
    header[1] = (uint8_t)(len >> 8);
    header[2] = (uint8_t)(len >> 16);
    header[3] = (uint8_t)(len >> 24);
    sock_set_blocking(bridge->client, true);
    if (!sock_send_all(bridge->client, header, sizeof header) ||
        !sock_send_all(bridge->client, status, strlen(status)) ||
        !sock_send_all(bridge->client, bridge->capture, bridge->capture_len)) {
        drop_client(bridge, "send failed");
        return;
    }
    sock_set_blocking(bridge->client, false);
}

static void finish_wait(bridge *bridge, bool timed_out)
{
    char line[128];

    bridge->waiting = false;
    if (timed_out) {
        snprintf(line, sizeof line, "timed out after %u ms\n", bridge->wait_timeout_ms);
        capture_text(bridge, line);
    }
    state_text(bridge);
    send_reply(bridge, true);
}

static void check_wait(bridge *bridge)
{
    app_state *app;

    app = bridge->app;
    if (!app->dbg || app->stop_count != bridge->wait_stop_count ||
        dbg_get_state(app->dbg) != DBG_STATE_RUNNING)
        finish_wait(bridge, false);
    else if (SDL_GetTicks() >= bridge->wait_deadline)
        finish_wait(bridge, true);
}

static void handle_request(bridge *bridge, char *request)
{
    app_state    *app;
    char         *arg;
    unsigned long timeout_ms;

    app = bridge->app;
    arg = strchr(request, '\n');
    if (arg)
        *arg++ = '\0';
    else
        arg = request + strlen(request);
    capture_begin(bridge);

    if (!strcmp(request, "exec")) {
        app_exec(app, NULL, arg);
        capture_text(bridge, "---\n");
        state_text(bridge);
        send_reply(bridge, !bridge->capture_error);
    } else if (!strcmp(request, "state")) {
        state_text(bridge);
        send_reply(bridge, true);
    } else if (!strcmp(request, "wait")) {
        timeout_ms = strtoul(arg, NULL, 10);
        if (timeout_ms > BRIDGE_MAX_WAIT_MS)
            timeout_ms = BRIDGE_MAX_WAIT_MS;
        bridge->waiting = true;
        bridge->wait_timeout_ms = (uint32_t)timeout_ms;
        bridge->wait_deadline = SDL_GetTicks() + timeout_ms;
        bridge->wait_stop_count = app->stop_count;
        check_wait(bridge);
    } else {
        capture_text(bridge, "unknown bridge operation\n");
        send_reply(bridge, false);
    }
}

static void accept_client(bridge *bridge)
{
    bridge_sock sock;
    int         nodelay;

    sock = accept(bridge->listener, NULL, NULL);
    if (sock == BRIDGE_SOCK_INVALID)
        return;
    if (bridge->client != BRIDGE_SOCK_INVALID)
        drop_client(bridge, "replaced by a new connection");
    nodelay = 1;
    setsockopt(sock, IPPROTO_TCP, TCP_NODELAY, (const char *)&nodelay, sizeof nodelay);
    sock_set_blocking(sock, false);
    bridge->client = sock;
    bridge->in_len = 0;
    app_log(bridge->app, DBG_OUT_NORMAL, "MCP client connected\n");
}

static bool read_client(bridge *bridge)
{
    int received;

    while (bridge->in_len < BRIDGE_IN_CAP) {
        received = recv(bridge->client, (char *)bridge->in_buf + bridge->in_len,
                        (int)(BRIDGE_IN_CAP - bridge->in_len), 0);
        if (received > 0) {
            bridge->in_len += (uint32_t)received;
            continue;
        }
        if (received < 0 && sock_would_block())
            return true;
        drop_client(bridge, received == 0 ? "closed" : "receive failed");
        return false;
    }
    return true;
}

void bridge_poll(bridge *bridge)
{
    uint32_t len;
    char    *request;

    if (!bridge)
        return;
    accept_client(bridge);
    if (bridge->client == BRIDGE_SOCK_INVALID)
        return;
    if (bridge->waiting) {
        check_wait(bridge);
        if (bridge->waiting || bridge->client == BRIDGE_SOCK_INVALID)
            return;
    }
    if (!read_client(bridge))
        return;

    while (bridge->client != BRIDGE_SOCK_INVALID && !bridge->waiting && bridge->in_len >= 4) {
        len = (uint32_t)bridge->in_buf[0] | (uint32_t)bridge->in_buf[1] << 8 |
              (uint32_t)bridge->in_buf[2] << 16 | (uint32_t)bridge->in_buf[3] << 24;
        if (len > BRIDGE_MAX_REQUEST) {
            drop_client(bridge, "request too large");
            return;
        }
        if (bridge->in_len < 4 + len)
            return;
        request = (char *)malloc(len + 1);
        if (!request) {
            drop_client(bridge, "out of memory");
            return;
        }
        memcpy(request, bridge->in_buf + 4, len);
        request[len] = '\0';
        bridge->in_len -= 4 + len;
        memmove(bridge->in_buf, bridge->in_buf + 4 + len, bridge->in_len);
        handle_request(bridge, request);
        free(request);
    }
}
