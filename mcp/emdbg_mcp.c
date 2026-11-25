/* emdbg_mcp: MCP server (JSON-RPC over stdio) that forwards tool calls to a running emdbg
 * GUI through its localhost bridge (bridge_proto.h). Claude and the user share the GUI's
 * session: every command shows up in its Command pane. */
#include "bridge_proto.h"

#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <fcntl.h>
#include <io.h>
typedef SOCKET shim_sock;
#define SHIM_SOCK_INVALID INVALID_SOCKET
#else
#include <arpa/inet.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <unistd.h>
typedef int shim_sock;
#define SHIM_SOCK_INVALID (-1)
#endif

#define SHIM_VERSION          "0.1.0"
#define SHIM_PROTOCOL_VERSION "2025-06-18"
#define SHIM_EXEC_TIMEOUT_MS  300000u
#define SHIM_STATE_TIMEOUT_MS 30000u
#define SHIM_WAIT_DEFAULT_MS  10000u
#define SHIM_WAIT_MARGIN_MS   30000u

/* --- growable string ------------------------------------------------------------------- */

typedef struct strbuf {
    char  *data;
    size_t len;
    size_t cap;
} strbuf;

static void sb_reserve(strbuf *buf, size_t extra)
{
    size_t new_cap;
    char  *new_data;

    if (buf->len + extra + 1 <= buf->cap)
        return;
    new_cap = buf->cap ? buf->cap : 256;
    while (new_cap < buf->len + extra + 1)
        new_cap *= 2;
    new_data = (char *)realloc(buf->data, new_cap);
    if (!new_data) {
        fprintf(stderr, "emdbg_mcp: out of memory\n");
        exit(1);
    }
    buf->data = new_data;
    buf->cap = new_cap;
}

static void sb_append_len(strbuf *buf, const char *text, size_t len)
{
    sb_reserve(buf, len);
    memcpy(buf->data + buf->len, text, len);
    buf->len += len;
    buf->data[buf->len] = '\0';
}

static void sb_append(strbuf *buf, const char *text)
{
    sb_append_len(buf, text, strlen(text));
}

static void sb_free(strbuf *buf)
{
    free(buf->data);
    buf->data = NULL;
    buf->len = buf->cap = 0;
}

/* Length of the valid UTF-8 sequence at text, 0 if it isn't one. */
static size_t utf8_sequence(const unsigned char *text, size_t avail)
{
    size_t   need;
    size_t   index;
    uint32_t code;

    if (text[0] < 0x80)
        return 1;
    if ((text[0] & 0xE0) == 0xC0) {
        need = 2;
        code = text[0] & 0x1F;
    } else if ((text[0] & 0xF0) == 0xE0) {
        need = 3;
        code = text[0] & 0x0F;
    } else if ((text[0] & 0xF8) == 0xF0) {
        need = 4;
        code = text[0] & 0x07;
    } else {
        return 0;
    }
    if (need > avail)
        return 0;
    for (index = 1; index < need; index++) {
        if ((text[index] & 0xC0) != 0x80)
            return 0;
        code = code << 6 | (text[index] & 0x3F);
    }
    if ((need == 2 && code < 0x80) || (need == 3 && code < 0x800) ||
        (need == 4 && (code < 0x10000 || code > 0x10FFFF)) || (code >= 0xD800 && code <= 0xDFFF))
        return 0;
    return need;
}

/* Appends text as a JSON string literal; bytes that aren't valid UTF-8 become '?'. */
static void sb_append_json_string(strbuf *buf, const char *text, size_t len)
{
    const unsigned char *bytes;
    size_t               index;
    size_t               seq;
    char                 escape[8];

    bytes = (const unsigned char *)text;
    sb_append(buf, "\"");
    index = 0;
    while (index < len) {
        switch (bytes[index]) {
            case '"':
                sb_append(buf, "\\\"");
                index++;
                continue;
            case '\\':
                sb_append(buf, "\\\\");
                index++;
                continue;
            case '\n':
                sb_append(buf, "\\n");
                index++;
                continue;
            case '\r':
                sb_append(buf, "\\r");
                index++;
                continue;
            case '\t':
                sb_append(buf, "\\t");
                index++;
                continue;
            default:
                break;
        }
        if (bytes[index] < 0x20 || bytes[index] == 0x7F) {
            snprintf(escape, sizeof escape, "\\u%04x", bytes[index]);
            sb_append(buf, escape);
            index++;
            continue;
        }
        seq = utf8_sequence(bytes + index, len - index);
        if (!seq) {
            sb_append(buf, "?");
            index++;
            continue;
        }
        sb_append_len(buf, text + index, seq);
        index += seq;
    }
    sb_append(buf, "\"");
}

/* --- minimal JSON parser --------------------------------------------------------------- */

typedef enum json_type {
    JSON_NULL,
    JSON_BOOL,
    JSON_NUMBER,
    JSON_STRING,
    JSON_ARRAY,
    JSON_OBJECT,
} json_type;

typedef struct json_value {
    json_type          type;
    const char        *raw;       /* the value's text in the input */
    size_t             raw_len;
    char              *key;       /* member name inside an object */
    char              *string;    /* decoded string */
    size_t             string_len;
    double             number;
    bool               boolean;
    struct json_value *child;
    struct json_value *next;
} json_value;

typedef struct json_parser {
    const char *text;
    size_t      pos;
    size_t      len;
    int         depth;
} json_parser;

static void json_free(json_value *value)
{
    json_value *next;

    while (value) {
        next = value->next;
        json_free(value->child);
        free(value->key);
        free(value->string);
        free(value);
        value = next;
    }
}

static void json_skip_space(json_parser *parser)
{
    while (parser->pos < parser->len &&
           (parser->text[parser->pos] == ' ' || parser->text[parser->pos] == '\t' ||
            parser->text[parser->pos] == '\n' || parser->text[parser->pos] == '\r'))
        parser->pos++;
}

static int json_hex4(json_parser *parser, uint32_t *code)
{
    int  index;
    char digit;

    if (parser->pos + 4 > parser->len)
        return -1;
    *code = 0;
    for (index = 0; index < 4; index++) {
        digit = parser->text[parser->pos++];
        *code <<= 4;
        if (digit >= '0' && digit <= '9')
            *code |= (uint32_t)(digit - '0');
        else if (digit >= 'a' && digit <= 'f')
            *code |= (uint32_t)(digit - 'a' + 10);
        else if (digit >= 'A' && digit <= 'F')
            *code |= (uint32_t)(digit - 'A' + 10);
        else
            return -1;
    }
    return 0;
}

static void utf8_encode(strbuf *buf, uint32_t code)
{
    char bytes[4];

    if (code < 0x80) {
        bytes[0] = (char)code;
        sb_append_len(buf, bytes, 1);
    } else if (code < 0x800) {
        bytes[0] = (char)(0xC0 | code >> 6);
        bytes[1] = (char)(0x80 | (code & 0x3F));
        sb_append_len(buf, bytes, 2);
    } else if (code < 0x10000) {
        bytes[0] = (char)(0xE0 | code >> 12);
        bytes[1] = (char)(0x80 | ((code >> 6) & 0x3F));
        bytes[2] = (char)(0x80 | (code & 0x3F));
        sb_append_len(buf, bytes, 3);
    } else {
        bytes[0] = (char)(0xF0 | code >> 18);
        bytes[1] = (char)(0x80 | ((code >> 12) & 0x3F));
        bytes[2] = (char)(0x80 | ((code >> 6) & 0x3F));
        bytes[3] = (char)(0x80 | (code & 0x3F));
        sb_append_len(buf, bytes, 4);
    }
}

static int json_parse_string(json_parser *parser, strbuf *result)
{
    char     current;
    uint32_t code;
    uint32_t low;

    parser->pos++;
    sb_append(result, "");
    while (parser->pos < parser->len) {
        current = parser->text[parser->pos++];
        if (current == '"')
            return 0;
        if ((unsigned char)current < 0x20)
            return -1;
        if (current != '\\') {
            sb_append_len(result, &current, 1);
            continue;
        }
        if (parser->pos >= parser->len)
            return -1;
        current = parser->text[parser->pos++];
        switch (current) {
            case '"':
            case '\\':
            case '/':
                sb_append_len(result, &current, 1);
                break;
            case 'b':
                sb_append(result, "\b");
                break;
            case 'f':
                sb_append(result, "\f");
                break;
            case 'n':
                sb_append(result, "\n");
                break;
            case 'r':
                sb_append(result, "\r");
                break;
            case 't':
                sb_append(result, "\t");
                break;
            case 'u':
                if (json_hex4(parser, &code) != 0)
                    return -1;
                if (code >= 0xD800 && code <= 0xDBFF && parser->pos + 6 <= parser->len &&
                    parser->text[parser->pos] == '\\' && parser->text[parser->pos + 1] == 'u') {
                    parser->pos += 2;
                    if (json_hex4(parser, &low) != 0)
                        return -1;
                    if (low >= 0xDC00 && low <= 0xDFFF)
                        code = 0x10000 + ((code - 0xD800) << 10) + (low - 0xDC00);
                    else
                        code = '?';
                } else if (code >= 0xD800 && code <= 0xDFFF) {
                    code = '?';
                }
                utf8_encode(result, code);
                break;
            default:
                return -1;
        }
    }
    return -1;
}

static json_value *json_parse_value(json_parser *parser);

static json_value *json_parse_members(json_parser *parser, json_value *container, bool object)
{
    json_value **tail;
    json_value  *member;
    strbuf       key;
    char         close;

    close = object ? '}' : ']';
    tail = &container->child;
    parser->pos++;
    json_skip_space(parser);
    if (parser->pos < parser->len && parser->text[parser->pos] == close) {
        parser->pos++;
        return container;
    }
    for (;;) {
        memset(&key, 0, sizeof key);
        json_skip_space(parser);
        if (object) {
            if (parser->pos >= parser->len || parser->text[parser->pos] != '"' ||
                json_parse_string(parser, &key) != 0) {
                sb_free(&key);
                return NULL;
            }
            json_skip_space(parser);
            if (parser->pos >= parser->len || parser->text[parser->pos] != ':') {
                sb_free(&key);
                return NULL;
            }
            parser->pos++;
        }
        member = json_parse_value(parser);
        if (!member) {
            sb_free(&key);
            return NULL;
        }
        member->key = key.data;
        *tail = member;
        tail = &member->next;
        json_skip_space(parser);
        if (parser->pos >= parser->len)
            return NULL;
        if (parser->text[parser->pos] == close) {
            parser->pos++;
            return container;
        }
        if (parser->text[parser->pos] != ',')
            return NULL;
        parser->pos++;
    }
}

static json_value *json_parse_value(json_parser *parser)
{
    json_value *value;
    strbuf      string;
    const char *start;
    char       *number_end;
    size_t      word_len;

    json_skip_space(parser);
    if (parser->pos >= parser->len || parser->depth > 64)
        return NULL;
    value = (json_value *)calloc(1, sizeof *value);
    if (!value)
        return NULL;
    start = parser->text + parser->pos;
    value->raw = start;
    parser->depth++;
    switch (*start) {
        case '{':
        case '[':
            value->type = *start == '{' ? JSON_OBJECT : JSON_ARRAY;
            if (!json_parse_members(parser, value, *start == '{'))
                goto fail;
            break;
        case '"':
            value->type = JSON_STRING;
            memset(&string, 0, sizeof string);
            if (json_parse_string(parser, &string) != 0) {
                sb_free(&string);
                goto fail;
            }
            value->string = string.data;
            value->string_len = string.len;
            break;
        case 't':
        case 'f':
        case 'n':
            word_len = *start == 'f' ? 5 : 4;
            if (parser->pos + word_len > parser->len)
                goto fail;
            if (!strncmp(start, "true", 4)) {
                value->type = JSON_BOOL;
                value->boolean = true;
            } else if (!strncmp(start, "false", 5)) {
                value->type = JSON_BOOL;
            } else if (!strncmp(start, "null", 4)) {
                value->type = JSON_NULL;
            } else {
                goto fail;
            }
            parser->pos += word_len;
            break;
        default:
            value->type = JSON_NUMBER;
            value->number = strtod(start, &number_end);
            if (number_end == start)
                goto fail;
            parser->pos += (size_t)(number_end - start);
            break;
    }
    parser->depth--;
    value->raw_len = (size_t)(parser->text + parser->pos - start);
    return value;

fail:
    parser->depth--;
    json_free(value);
    return NULL;
}

static json_value *json_parse(const char *text, size_t len)
{
    json_parser parser;
    json_value *value;

    parser.text = text;
    parser.pos = 0;
    parser.len = len;
    parser.depth = 0;
    value = json_parse_value(&parser);
    if (!value)
        return NULL;
    json_skip_space(&parser);
    if (parser.pos != parser.len) {
        json_free(value);
        return NULL;
    }
    return value;
}

static const json_value *json_get(const json_value *object, const char *key)
{
    const json_value *member;

    if (!object || object->type != JSON_OBJECT)
        return NULL;
    for (member = object->child; member; member = member->next)
        if (member->key && !strcmp(member->key, key))
            return member;
    return NULL;
}

static const char *json_get_string(const json_value *object, const char *key)
{
    const json_value *member;

    member = json_get(object, key);
    return member && member->type == JSON_STRING ? member->string : NULL;
}

/* --- bridge connection ----------------------------------------------------------------- */

static shim_sock g_bridge = SHIM_SOCK_INVALID;
static uint16_t  g_port = BRIDGE_DEFAULT_PORT;

static void bridge_disconnect(void)
{
    if (g_bridge == SHIM_SOCK_INVALID)
        return;
#ifdef _WIN32
    closesocket(g_bridge);
#else
    close(g_bridge);
#endif
    g_bridge = SHIM_SOCK_INVALID;
}

/* Waits up to timeout_ms for the socket to be readable: 1 readable, 0 timeout, -1 error. */
static int sock_wait_readable(shim_sock sock, uint32_t timeout_ms)
{
    fd_set         read_set;
    struct timeval timeout;

    FD_ZERO(&read_set);
    FD_SET(sock, &read_set);
    timeout.tv_sec = (long)(timeout_ms / 1000);
    timeout.tv_usec = (long)(timeout_ms % 1000) * 1000;
    return select((int)sock + 1, &read_set, NULL, NULL, &timeout);
}

static bool bridge_connect(void)
{
    struct sockaddr_in addr;
    shim_sock          sock;
    int                nodelay;

    /* Nothing is sent unasked over a live connection, so a readable socket was closed. */
    if (g_bridge != SHIM_SOCK_INVALID && sock_wait_readable(g_bridge, 0) != 0)
        bridge_disconnect();
    if (g_bridge != SHIM_SOCK_INVALID)
        return true;
    sock = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (sock == SHIM_SOCK_INVALID)
        return false;
    memset(&addr, 0, sizeof addr);
    addr.sin_family = AF_INET;
    addr.sin_port = htons(g_port);
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (connect(sock, (struct sockaddr *)&addr, sizeof addr) != 0) {
#ifdef _WIN32
        closesocket(sock);
#else
        close(sock);
#endif
        return false;
    }
    nodelay = 1;
    setsockopt(sock, IPPROTO_TCP, TCP_NODELAY, (const char *)&nodelay, sizeof nodelay);
    g_bridge = sock;
    return true;
}

static bool send_all(shim_sock sock, const void *data, size_t len)
{
    const char *bytes;
    int         sent;

    bytes = (const char *)data;
    while (len) {
        sent = send(sock, bytes, (int)len, 0);
        if (sent <= 0)
            return false;
        bytes += sent;
        len -= (size_t)sent;
    }
    return true;
}

static bool recv_all(shim_sock sock, void *data, size_t len, uint32_t timeout_ms)
{
    char *bytes;
    int   received;

    bytes = (char *)data;
    while (len) {
        if (sock_wait_readable(sock, timeout_ms) <= 0)
            return false;
        received = recv(sock, bytes, (int)len, 0);
        if (received <= 0)
            return false;
        bytes += received;
        len -= (size_t)received;
    }
    return true;
}

/* Sends "op\narg" to the GUI. On success, ok tells the reply's status and reply holds its
 * text; on failure reply explains what went wrong. */
static bool bridge_call(const char *op, const char *arg, uint32_t timeout_ms, bool *ok,
                        strbuf *reply)
{
    strbuf   request;
    uint8_t  header[4];
    uint32_t len;
    char    *body;
    char    *newline;
    char     message[192];

    *ok = false;
    if (!bridge_connect()) {
        snprintf(message, sizeof message,
                 "emdbg GUI is not reachable on 127.0.0.1:%u. Start emdbg (the bridge "
                 "listens on %s, default %u).", g_port, BRIDGE_PORT_ENV, BRIDGE_DEFAULT_PORT);
        sb_append(reply, message);
        return false;
    }
    memset(&request, 0, sizeof request);
    sb_append(&request, op);
    sb_append(&request, "\n");
    sb_append(&request, arg);
    if (request.len > BRIDGE_MAX_REQUEST) {
        sb_free(&request);
        sb_append(reply, "request too large");
        return false;
    }
    len = (uint32_t)request.len;
    header[0] = (uint8_t)len;
    header[1] = (uint8_t)(len >> 8);
    header[2] = (uint8_t)(len >> 16);
    header[3] = (uint8_t)(len >> 24);
    if (!send_all(g_bridge, header, sizeof header) ||
        !send_all(g_bridge, request.data, request.len)) {
        sb_free(&request);
        bridge_disconnect();
        sb_append(reply, "lost the connection to the emdbg GUI while sending");
        return false;
    }
    sb_free(&request);
    if (!recv_all(g_bridge, header, sizeof header, timeout_ms)) {
        bridge_disconnect();
        sb_append(reply, "no reply from the emdbg GUI (timed out or connection lost)");
        return false;
    }
    len = (uint32_t)header[0] | (uint32_t)header[1] << 8 | (uint32_t)header[2] << 16 |
          (uint32_t)header[3] << 24;
    if (len > BRIDGE_MAX_REPLY) {
        bridge_disconnect();
        sb_append(reply, "reply from the emdbg GUI too large");
        return false;
    }
    body = (char *)malloc(len + 1);
    if (!body || !recv_all(g_bridge, body, len, timeout_ms)) {
        free(body);
        bridge_disconnect();
        sb_append(reply, "lost the connection to the emdbg GUI while receiving");
        return false;
    }
    body[len] = '\0';
    newline = strchr(body, '\n');
    if (newline) {
        *newline = '\0';
        *ok = !strcmp(body, "ok");
        sb_append(reply, newline + 1);
    } else {
        sb_append(reply, body);
    }
    free(body);
    return true;
}

/* --- MCP ------------------------------------------------------------------------------- */

static const char *g_instructions =
    "emdbg is a system-level x86 debugger for QEMU guests (firmware, kernels, hypervisors), "
    "with PDB and DWARF symbols. These tools drive the live session of the emdbg GUI the user "
    "has open, so the user sees every command in its Command pane and the panes follow it. "
    "Start with `state`. `exec` takes the same WinDbg-style command lines the Command pane "
    "does; run `exec` with `help` for the list. Commands that resume the target (g, gu, p, t "
    "over a long call) return while it runs: call `wait_for_stop` next, or `exec` `pause`.";

static const char *g_tools =
    "["
    "{\"name\":\"exec\","
    "\"description\":\"Run one emdbg command line in the shared GUI session, exactly as if "
    "typed in its Command pane. WinDbg-style commands: g (go), pause, t (step into), "
    "p (step over), gu (step out), bp/bl/bc/bd/be (breakpoints), r (registers), "
    "db/dw/dd/dq (memory), u (disassemble), k (call stack), dv (locals), ? <expr> (evaluate), "
    ".frame N, ~N s (switch cpu), .connect host:port, help (full list). Returns the command's "
    "output followed by the target state. Commands that resume the target return at once; "
    "use wait_for_stop after them.\","
    "\"inputSchema\":{\"type\":\"object\",\"properties\":{\"command\":{\"type\":\"string\","
    "\"description\":\"The command line, e.g. 'bp nt!KeBugCheckEx' or 'dq rsp L8'\"}},"
    "\"required\":[\"command\"]}},"
    "{\"name\":\"state\","
    "\"description\":\"Target state of the shared session: disconnected, running, or stopped "
    "with the stop reason, the current cpu and the pc with its symbol.\","
    "\"inputSchema\":{\"type\":\"object\",\"properties\":{}}},"
    "{\"name\":\"wait_for_stop\","
    "\"description\":\"Wait until the running target stops (breakpoint, step, pause, "
    "exception) or the timeout passes, then return the output printed meanwhile and the "
    "target state. Returns at once if the target is not running.\","
    "\"inputSchema\":{\"type\":\"object\",\"properties\":{\"timeout_ms\":{\"type\":\"integer\","
    "\"description\":\"How long to wait, default 10000, at most 600000\"}}}}"
    "]";

static void write_message(const strbuf *message)
{
    fwrite(message->data, 1, message->len, stdout);
    fputc('\n', stdout);
    fflush(stdout);
}

static void reply_result(const json_value *id, const char *result_json)
{
    strbuf message;

    memset(&message, 0, sizeof message);
    sb_append(&message, "{\"jsonrpc\":\"2.0\",\"id\":");
    sb_append_len(&message, id->raw, id->raw_len);
    sb_append(&message, ",\"result\":");
    sb_append(&message, result_json);
    sb_append(&message, "}");
    write_message(&message);
    sb_free(&message);
}

static void reply_error(const json_value *id, int code, const char *text)
{
    strbuf message;
    char   code_text[16];

    memset(&message, 0, sizeof message);
    sb_append(&message, "{\"jsonrpc\":\"2.0\",\"id\":");
    if (id)
        sb_append_len(&message, id->raw, id->raw_len);
    else
        sb_append(&message, "null");
    snprintf(code_text, sizeof code_text, "%d", code);
    sb_append(&message, ",\"error\":{\"code\":");
    sb_append(&message, code_text);
    sb_append(&message, ",\"message\":");
    sb_append_json_string(&message, text, strlen(text));
    sb_append(&message, "}}");
    write_message(&message);
    sb_free(&message);
}

static void handle_initialize(const json_value *id, const json_value *params)
{
    strbuf      result;
    const char *version;

    version = json_get_string(params, "protocolVersion");
    memset(&result, 0, sizeof result);
    sb_append(&result, "{\"protocolVersion\":");
    if (version)
        sb_append_json_string(&result, version, strlen(version));
    else
        sb_append(&result, "\"" SHIM_PROTOCOL_VERSION "\"");
    sb_append(&result, ",\"capabilities\":{\"tools\":{}},"
                       "\"serverInfo\":{\"name\":\"emdbg\",\"version\":\"" SHIM_VERSION "\"},"
                       "\"instructions\":");
    sb_append_json_string(&result, g_instructions, strlen(g_instructions));
    sb_append(&result, "}");
    reply_result(id, result.data);
    sb_free(&result);
}

static void handle_tools_list(const json_value *id)
{
    strbuf result;

    memset(&result, 0, sizeof result);
    sb_append(&result, "{\"tools\":");
    sb_append(&result, g_tools);
    sb_append(&result, "}");
    reply_result(id, result.data);
    sb_free(&result);
}

static void handle_tools_call(const json_value *id, const json_value *params)
{
    const json_value *arguments;
    const json_value *timeout;
    const char       *name;
    const char       *command;
    strbuf            text;
    strbuf            result;
    bool              ok;
    uint32_t          wait_ms;
    char              wait_arg[16];

    name = json_get_string(params, "name");
    arguments = json_get(params, "arguments");
    memset(&text, 0, sizeof text);
    ok = false;
    if (!name) {
        reply_error(id, -32602, "tools/call needs a tool name");
        return;
    }
    if (!strcmp(name, "exec")) {
        command = json_get_string(arguments, "command");
        if (!command)
            sb_append(&text, "exec needs a 'command' string");
        else
            bridge_call("exec", command, SHIM_EXEC_TIMEOUT_MS, &ok, &text);
    } else if (!strcmp(name, "state")) {
        bridge_call("state", "", SHIM_STATE_TIMEOUT_MS, &ok, &text);
    } else if (!strcmp(name, "wait_for_stop")) {
        wait_ms = SHIM_WAIT_DEFAULT_MS;
        timeout = json_get(arguments, "timeout_ms");
        if (timeout && timeout->type == JSON_NUMBER && timeout->number >= 0)
            wait_ms = timeout->number > BRIDGE_MAX_WAIT_MS ? BRIDGE_MAX_WAIT_MS
                                                           : (uint32_t)timeout->number;
        snprintf(wait_arg, sizeof wait_arg, "%u", wait_ms);
        bridge_call("wait", wait_arg, wait_ms + SHIM_WAIT_MARGIN_MS, &ok, &text);
    } else {
        sb_free(&text);
        reply_error(id, -32602, "unknown tool");
        return;
    }
    if (!text.data)
        sb_append(&text, "");
    memset(&result, 0, sizeof result);
    sb_append(&result, "{\"content\":[{\"type\":\"text\",\"text\":");
    sb_append_json_string(&result, text.data, text.len);
    sb_append(&result, ok ? "}],\"isError\":false}" : "}],\"isError\":true}");
    reply_result(id, result.data);
    sb_free(&result);
    sb_free(&text);
}

static void handle_message(const char *line, size_t len)
{
    json_value       *message;
    const json_value *id;
    const json_value *params;
    const char       *method;

    message = json_parse(line, len);
    if (!message || message->type != JSON_OBJECT) {
        reply_error(NULL, -32700, "parse error");
        json_free(message);
        return;
    }
    id = json_get(message, "id");
    method = json_get_string(message, "method");
    params = json_get(message, "params");
    if (!id || !method) {
        json_free(message);
        return;
    }
    if (!strcmp(method, "initialize"))
        handle_initialize(id, params);
    else if (!strcmp(method, "tools/list"))
        handle_tools_list(id);
    else if (!strcmp(method, "tools/call"))
        handle_tools_call(id, params);
    else if (!strcmp(method, "ping"))
        reply_result(id, "{}");
    else
        reply_error(id, -32601, "method not found");
    json_free(message);
}

int main(void)
{
    strbuf      line;
    const char *env;
    unsigned long port;
    int         current;
#ifdef _WIN32
    WSADATA     wsa_data;
#endif

#ifdef _WIN32
    _setmode(_fileno(stdin), _O_BINARY);
    _setmode(_fileno(stdout), _O_BINARY);
    if (WSAStartup(MAKEWORD(2, 2), &wsa_data) != 0) {
        fprintf(stderr, "emdbg_mcp: WSAStartup failed\n");
        return 1;
    }
#endif
    env = getenv(BRIDGE_PORT_ENV);
    if (env && env[0]) {
        port = strtoul(env, NULL, 10);
        if (port > 0 && port <= 65535)
            g_port = (uint16_t)port;
    }

    memset(&line, 0, sizeof line);
    for (;;) {
        current = getchar();
        if (current == EOF)
            break;
        if (current != '\n') {
            if (current != '\r') {
                sb_reserve(&line, 1);
                line.data[line.len++] = (char)current;
            }
            continue;
        }
        if (line.len) {
            line.data[line.len] = '\0';
            handle_message(line.data, line.len);
        }
        line.len = 0;
    }
    sb_free(&line);
    bridge_disconnect();
#ifdef _WIN32
    WSACleanup();
#endif
    return 0;
}
