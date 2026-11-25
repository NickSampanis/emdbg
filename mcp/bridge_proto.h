/* Protocol between the emdbg GUI and the emdbg_mcp shim, over a localhost TCP socket.
 *
 * Every message is a 4-byte little-endian length followed by that many bytes of text.
 * Request: the operation on the first line, its argument after the newline:
 *   "exec\n<command line>"   run a command line as if typed in the Command pane
 *   "state\n"                connection, run state, processor, pc, last stop
 *   "wait\n<timeout ms>"     reply once the target stops (or at once if it isn't running)
 * Reply: "ok\n" or "error\n" followed by the text (captured debugger output). */
#ifndef EMDBG_BRIDGE_PROTO_H
#define EMDBG_BRIDGE_PROTO_H

#define BRIDGE_DEFAULT_PORT  50002
#define BRIDGE_PORT_ENV      "EMDBG_MCP_PORT"
#define BRIDGE_MAX_REQUEST   (64u * 1024u)
#define BRIDGE_MAX_REPLY     (512u * 1024u)
#define BRIDGE_MAX_WAIT_MS   600000u

#endif
