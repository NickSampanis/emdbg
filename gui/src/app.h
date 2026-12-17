#ifndef EMDBG_GUI_APP_H
#define EMDBG_GUI_APP_H

#include <stdbool.h>
#include <stdint.h>

#define CIMGUI_DEFINE_ENUMS_AND_STRUCTS
#include "cimgui.h"

#include "emdbg/dbgeng.h"

typedef struct bridge bridge;

/* Pane names. Every processor has its own set of panes: the window ID is
 * "###cpu<n>.<name>", so the shown title can change (it gets " (CPU n)" while the pane is
 * outside its processor's tab) without losing the saved dock position. */
#define WIN_DISASM "Disassembly"
#define WIN_SOURCE "Source"
#define WIN_REGS   "Registers"
#define WIN_JIT    "JIT"
#define WIN_LOCALS "Locals"
#define WIN_WATCH  "Watch"
#define WIN_STACK  "Call Stack"
#define WIN_VMX    "VMX"

/* Global windows: one for the whole target. */
#define WIN_CMD    "Command"
#define WIN_CPUS   "CPUs"

/* Pane bits. scroll_mask uses the first three: panes that should scroll the current
 * selection into view on their next draw. outside_mask: panes drawn outside their
 * processor's tab in the last frame. */
enum {
    PANE_DISASM = 1 << 0,
    PANE_SOURCE = 1 << 1,
    PANE_JIT    = 1 << 2,
    PANE_ALL    = PANE_DISASM | PANE_SOURCE | PANE_JIT,
    PANE_REGS   = 1 << 3,
    PANE_LOCALS = 1 << 4,
    PANE_WATCH  = 1 << 5,
    PANE_STACK  = 1 << 6,
    PANE_VMX    = 1 << 7,
};

#define APP_MAX_CPUS      256     /* processors shown as tabs */
#define APP_LOG_LINES     2048
#define APP_LOG_LINE_SIZE 256
#define APP_CODE_INSNS    64      /* instructions fetched at a time for the disassembly pane */
#define APP_CODE_MAX      8192    /* instructions kept; scrolling fetches more up to this */
#define APP_CODE_ABOVE    16      /* instructions shown above pc after a stop */
#define APP_HISTORY       128     /* commands remembered for Up / Down */
#define APP_PATH_SIZE     1024
#define APP_WATCHES       64      /* expressions in the Watch pane */
#define APP_LOCALS        128     /* locals shown in the Locals pane */
#define APP_EXPR_SIZE     256
#define APP_EVAL_NODES    2048    /* evaluated rows of both panes, refilled after each stop */
#define APP_FRAMES        256     /* frames shown in the Call Stack pane */

/* One evaluated row of the Locals / Watch trees. Children are loaded when the row is
 * first expanded and stay until the next refresh. */
typedef struct eval_node {
    char     name[64];
    char     expr[APP_EXPR_SIZE];
    char     type[128];
    char     value[DBG_VALUE_TEXT];
    bool     ok;
    bool     expandable;
    bool     children_loaded;
    int      first_child;
    int      child_count;
} eval_node;

/* Everything the panes of one processor show. Allocated when its tab is first opened.
 * The data is refreshed lazily: after a stop, the first visible pane of the processor
 * syncs it (view_sync), switching dbgeng to that processor if needed (view_bind). */
typedef struct cpu_view {
    uint16_t    cpu;
    ImGuiID     dockspace;         /* this processor's dockspace inside the CPUs window */
    bool        reset_layout;
    bool        select_locals;     /* the layout was just built: open Locals' tab */
    unsigned    outside_mask;
    unsigned    outside_next;      /* collected during this frame */
    uint32_t    synced;            /* app->stop_count of the last refresh, 0 = never */

    uint64_t    selected;          /* address shared by disasm, source and JIT */
    unsigned    scroll_mask;

    /* Registers at the last two refreshes, to highlight what the last step changed, and
     * the pc (dbg_pc: rip, or cs:ip outside long mode). */
    uint64_t    pc;
    em_x86_regs last_regs;
    em_x86_regs prev_regs;
    bool        have_last;
    bool        have_prev;

    /* Instructions around pc (code_addr), refreshed on every stop. Scrolling to either end
     * decodes more: forwards from the last one, backwards (dbg_disasm_back) before the first. */
    uint64_t    code_addr;
    dbg_insn   *code;              /* APP_CODE_MAX entries */
    uint32_t    code_len;
    bool        code_end;          /* nothing more can be decoded after the last one */
    bool        code_begin;        /* nothing more can be decoded before the first one */
    uint32_t    code_added_above;  /* rows put above the first one: scroll down by them */
    float       code_row_h;        /* row height and scroll of the last draw */
    float       code_scroll_y;

    /* JIT pane: the host code of the translation block that covers jit_addr, fetched again
     * on every stop, because the target patches and frees its blocks as it runs. */
    uint64_t      jit_addr;
    uint32_t      jit_stop;        /* app->stop_count of the fetch, 0 = never */
    dbg_jit_block jit_block;
    dbg_jit_insn *jit_insns;       /* DBG_JIT_MAX_INSNS entries, allocated on first use */
    uint32_t      jit_count;
    dbg_status    jit_status;

    int         sel_reg;           /* selected row in the registers pane, -1 = none */

    /* VMX state at the last refresh (targets that report it). in_guest: the processor
     * stopped in non-root, so the panes show the guest (dbg_exec_space). */
    bool         vmx_known;
    bool         in_guest;
    em_x86_vmx   vmx;
    bool         guest_known;
    em_x86_guest guest_regs;
    int          vmx_sel;          /* selected row in the VMX pane, 1-based, 0 = none */

    /* Registers pane, when a caller frame is selected: what the unwinder recovered for it
     * (dbg_get_frame_regs), loaded once per refresh like the Locals. */
    dbg_frame_regs frame_regs;
    char           frame_regs_site[160];
    bool           frame_regs_loaded;
    bool           frame_regs_ok;

    /* Source pane: the shown file, split into NUL-terminated lines. */
    char         src_file[APP_PATH_SIZE];   /* path from dbgeng, "" = nothing shown */
    bool         src_found;
    bool         src_refresh;      /* look the selected address up again */
    char        *src_text;
    uint32_t    *src_lines;        /* offset of each line in src_text */
    bool        *src_in_comment;   /* each line starts inside a block comment */
    uint32_t     src_line_count;
    uint32_t     src_top;          /* 0-based first line drawn: the pane scrolls by line, as
                                    * ImGui's float positions cannot reach the end of huge files */
    float        src_wheel;        /* wheel turns not yet worth a whole line */
    float        src_grab_offset;  /* mouse y inside the scrollbar grab when the drag began */
    uint32_t     src_sel_line;    /* 1-based, 0 = none */
    uint32_t     src_sel_anchor;   /* other end of a selected range (Shift+click / drag) */
    bool         src_dragging;
    char         src_word[128];    /* identifier under the mouse at the last right-click */
    uint32_t     src_menu_line;    /* line that was right-clicked */
    int          src_module_count; /* dbg_module_count at the last lookup */
    bool         src_find_open;    /* Ctrl+F bar shown */
    bool         src_find_focus;   /* put the keyboard in the find box next frame */
    bool         src_find_missing; /* the last search found nothing */
    char         src_find[128];
    char         src_find_last[128];   /* src_find when last searched, to spot typing */

    /* Locals and Watch panes. eval_dirty drops every evaluated row (after a stop or a
     * command); rows are evaluated again lazily when drawn. The watch expressions
     * themselves are shared by all processors (app_state). */
    int          watch_roots[APP_WATCHES];   /* node index, -1 = not evaluated yet */
    char         watch_input[APP_EXPR_SIZE];
    int          watch_edit;                 /* row being edited, -1 = none */
    bool         watch_focus_input;
    int          local_roots[APP_LOCALS];
    bool         local_params[APP_LOCALS];
    int          local_count;
    bool         locals_loaded;
    char         locals_message[128];
    char         locals_header[192];         /* function of the selected frame */
    bool         locals_caller;              /* the header is a caller frame's */
    eval_node    eval_nodes[APP_EVAL_NODES];
    int          eval_node_count;
    bool         eval_dirty;

    /* Call Stack pane, walked again after each refresh. view_frame is the frame the code
     * panes show (dbgeng's selected frame, .frame N); frame_pc is its pc, the return
     * address for caller frames. */
    dbg_frame    stack_frames[APP_FRAMES];
    char         stack_sites[APP_FRAMES][160];
    int          stack_count;
    bool         stack_loaded;
    uint32_t     view_frame;
    uint64_t     frame_pc;
    dbg_frame    frame;
} cpu_view;

/* A place in the command log: line (log_total numbering) and column (character). */
typedef struct log_pos {
    uint64_t line;
    int      col;
} log_pos;

typedef struct app_state {
    bool show_disasm;
    bool show_source;
    bool show_regs;
    bool show_jit;
    bool show_cmd;
    bool show_locals;
    bool show_watch;
    bool show_stack;
    bool show_vmx;
    bool show_demo;
    bool reset_layout;
    bool quit;

    dbg_ctx    *dbg;
    bridge     *bridge;            /* MCP bridge (bridge.c), NULL when disabled */
    char        target_addr[128];  /* host:port for the Connect button */

    /* Set by the dbgeng event callback; handled in app_frame, because the GUI must
     * not call dbgeng from inside a callback. */
    bool           stop_pending;
    em_stop_reason last_reason;
    uint16_t       last_cpu;       /* processor that reported the last stop */
    uint32_t       stop_count;     /* stops (and target changes) seen; views sync against it */
    bool           row_hover;      /* code rows highlight under the mouse; off from a stop
                                      until the next left click, so stepping isn't confusing */

    /* One view per processor, allocated on first use. active is the selected tab: commands,
     * steps and shortcuts act on it. select_tab asks the tab bar to switch (-1 = no). */
    cpu_view   *views[APP_MAX_CPUS];
    uint16_t    active;
    int         select_tab;
    uint64_t    tab_pc[APP_MAX_CPUS];        /* rip shown in a tab's tooltip */
    uint32_t    tab_pc_stop[APP_MAX_CPUS];   /* stop_count it was read at, 0 = never */

    char         cmd_input[256];
    bool         cmd_focus;        /* give the command input focus on the next frame */
    char         goto_input[APP_EXPR_SIZE];   /* toolbar's Go to box (Ctrl+G) */
    bool         goto_focus;       /* give the Go to box focus on the next frame */
    char         history[APP_HISTORY][256];   /* typed commands, ring buffer */
    int          hist_first;
    int          hist_count;
    int          hist_pos;         /* entry shown by Up/Down, -1 = new line */
    char         log[APP_LOG_LINES][APP_LOG_LINE_SIZE];
    dbg_out_kind log_kind[APP_LOG_LINES];
    int          log_first;        /* ring buffer start */
    int          log_count;
    bool         log_scroll;       /* scroll to the last line on the next draw */
    uint64_t     log_total;        /* lines ever logged; numbers lines across the ring */
    log_pos      log_sel_anchor;   /* selected text: from the anchor to the end, any order */
    log_pos      log_sel_end;
    bool         log_has_sel;
    bool         log_dragging;
    uint64_t     log_menu_line;    /* line that was right-clicked */

    /* Symbol and source folders, saved in imgui.ini as [emdbg][Paths]. The edit_ copies
     * belong to the folders dialog. */
    char         sym_path[APP_PATH_SIZE];
    char         src_path[APP_PATH_SIZE];
    char         exe_path[APP_PATH_SIZE];
    char         edit_sym_path[APP_PATH_SIZE];
    char         edit_src_path[APP_PATH_SIZE];
    char         edit_exe_path[APP_PATH_SIZE];
    bool         open_paths;       /* open the folders dialog on the next frame */

    /* Watch expressions, shared by every processor's Watch pane and saved in imgui.ini. */
    char         watch_exprs[APP_WATCHES][APP_EXPR_SIZE];
    int          watch_count;
} app_state;

void app_init(app_state *app);
void app_shutdown(app_state *app);
void app_frame(app_state *app);

/* Polls the target and the MCP bridge and handles a stop. app_frame calls it; main calls it
 * alone while the window is minimized, so the target and the bridge keep being served. */
void app_tick(app_state *app);

/* Name of a stop reason: "breakpoint", "step", ... */
const char *app_reason_name(em_stop_reason reason);

/* Append text to the command log; splits on newlines. */
void app_log(app_state *app, dbg_out_kind kind, const char *text);

/* Run a command line through dbgeng on a processor (NULL = the active one); also used by
 * buttons and shortcuts. "clear" is handled by the GUI. */
void app_exec(app_state *app, cpu_view *view, const char *line);

/* Number of processor tabs: the target's processors, 1 while disconnected. */
uint16_t app_cpu_count(const app_state *app);

/* The processor can be examined: the target is stopped, or this processor is held while
 * others run on a target that can read it (EM_FEAT_HELD_ACCESS). */
bool app_cpu_stopped(const app_state *app, uint16_t cpu);

/* Why a processor cannot be examined: "running", or held on a target that cannot read
 * held processors while others run. */
const char *app_cpu_unreadable(const app_state *app, uint16_t cpu);

/* The view of a processor, allocated on first use; NULL if out of memory. */
cpu_view *app_view(app_state *app, uint16_t cpu);

/* Every view drops its evaluated rows (and with sources, looks the source up again). */
void app_views_dirty(app_state *app, bool sources);

/* Makes the view's processor dbgeng's current one. False while the target is not stopped
 * or the switch failed. */
bool view_bind(app_state *app, cpu_view *view);

/* Refreshes the view after a stop: registers, code at pc, selection. Called by the panes. */
void view_sync(app_state *app, cpu_view *view);

/* Begin a processor's pane window (always pair with igEnd). Returns igBegin's result. */
bool pane_begin(app_state *app, cpu_view *view, const char *name, unsigned pane, bool *open);

/* Select an address and scroll every pane of the view except `origin` to it. */
void view_select(cpu_view *view, uint64_t addr, unsigned origin);

/* Show the code at an address or symbol expression (dbg_eval_addr) in the view's code panes,
 * without running. The next stop shows the pc again. Errors go to the command log. */
void app_goto(app_state *app, cpu_view *view, const char *expr);

/* Disassembly pane code: decode from addr (replacing what is shown), or append the next
 * APP_CODE_INSNS instructions after the last one. */
void view_code_load(app_state *app, cpu_view *view, uint64_t addr);
void view_code_more(app_state *app, cpu_view *view);

/* Puts up to `want` (at most APP_CODE_INSNS) instructions before the first one; returns how
 * many. Drops instructions from the end past APP_CODE_MAX. */
uint32_t view_code_above(app_state *app, cpu_view *view, uint32_t want);

/* Shown instead of a pane's contents while the view has no registers. True if it drew. */
bool view_unavailable(app_state *app, cpu_view *view);

/* Set or clear an exec breakpoint through the command line, so it shows in the log. */
void app_toggle_bp(app_state *app, uint64_t addr);

/* Set a breakpoint for one processor (or EM_CPU_ALL), or change the processor of the one
 * at addr: ~<n> bp <addr> / ~* bp <addr>. */
void app_set_bp_cpu(app_state *app, uint64_t addr, uint16_t cpu);

/* The breakpoint is enabled and stops this processor. */
bool app_bp_stops(const dbg_bp *bp, uint16_t cpu);

/* Breakpoint items of a code pane's right-click menu, for the code at addr. */
void app_bp_menu_items(app_state *app, cpu_view *view, uint64_t addr);

/* Gutter marks for a row starting at `min` with height `h`. */
void app_draw_pc_arrow(ImVec2 min, float h);
void app_draw_frame_arrow(ImVec2 min, float h);
void app_draw_bp_mark(ImVec2 min, float h, const dbg_bp *bp, uint16_t cpu);

/* Around a code row's Selectable: while row_hover is off, the row under the mouse looks
 * as it does without the mouse. Pass what app_row_hover_begin returned to the end call. */
bool app_row_hover_begin(const app_state *app, bool selected);
void app_row_hover_end(bool pushed);

/* settings.c: folders persistence and the folders dialog. */
void settings_register(app_state *app);
void settings_sync(app_state *app);
void paths_dialog(app_state *app);

void source_free(cpu_view *view);

/* bridge.c: localhost socket for the emdbg_mcp shim (mcp/bridge_proto.h). bridge_open
 * returns NULL when disabled or the port is taken; the other calls accept NULL. */
bridge *bridge_open(app_state *app);
void    bridge_close(bridge *bridge);
void    bridge_poll(bridge *bridge);
void    bridge_output(bridge *bridge, dbg_out_kind kind, const char *text);

/* syntax.c: draw a line with syntax colors as one text item. The C functions take whether the
 * line starts inside a block comment and return whether the next one does; scan only tracks
 * that. The instruction's mnemonic is drawn in mnemonic_color. */
bool syntax_c_scan(const char *line, bool in_comment);
bool syntax_c_draw(const char *line, bool in_comment);
void syntax_asm_draw(const char *text, ImU32 mnemonic_color);

void pane_disasm(app_state *app, cpu_view *view);
void pane_source(app_state *app, cpu_view *view);
void pane_registers(app_state *app, cpu_view *view);
void pane_jit(app_state *app, cpu_view *view);
void pane_locals(app_state *app, cpu_view *view);
void pane_watch(app_state *app, cpu_view *view);
void pane_stack(app_state *app, cpu_view *view);
void pane_vmx(app_state *app, cpu_view *view);
void pane_command(app_state *app);

/* pane_watch.c: Locals / Watch evaluation cache and the shared watch list. */
void eval_refresh(cpu_view *view);
void watch_add(app_state *app, const char *expr);

/* Shared colors (ABGR). */
#define COL_PC_BG     0x5000B4FFu   /* amber, translucent */
#define COL_FRAME_BG  0x4040C060u   /* green, translucent: selected caller frame */
#define COL_FRAME     0xFF60D060u
#define COL_BP        0xFF3C3CE6u   /* red */
#define COL_BP_BG     0x353C3CE6u
#define COL_BP_CPU    0xFF2E9BFFu   /* orange: breakpoint for one processor */
#define COL_ADDR      0xFFB0B0B0u
#define COL_DIM       0xFF808080u
#define COL_CHANGED   0xFF5050FFu   /* register changed */
#define COL_HEADER    0xFFE0C080u
#define COL_ERROR     0xFF6060FFu
#define COL_TARGET    0xFFD0D080u
#define COL_LINK      0xFFFFA050u   /* light blue: clickable source location in the log */

static inline ImVec2 v2(float x, float y) { ImVec2 v = { x, y }; return v; }

static inline void text_col(ImU32 col, const char *text)
{
    igPushStyleColor_U32(ImGuiCol_Text, col);
    igTextUnformatted(text, NULL);
    igPopStyleColor(1);
}

#endif
