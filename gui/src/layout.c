/* App lifetime, dbgeng callbacks, processor views, main menu, toolbar, dockspaces and the
 * default layouts.
 *
 * Layout: the main dockspace holds the CPUs window and the Command pane. The CPUs window
 * has one tab per processor, and each tab holds that processor's own dockspace with its
 * own Disassembly, Source, Registers, JIT, Locals, Watch and Call Stack panes. Only the
 * selected tab's dockspace is shown; the others are kept alive, so their panes keep
 * their places. A pane dragged out of its tab stays visible and says which processor it
 * shows. */
#include "app.h"

#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* --- dbgeng callbacks ---------------------------------------------------------------- */

static void on_output(void *user, dbg_out_kind kind, const char *text)
{
    app_log((app_state *)user, kind, text);
    bridge_output(((app_state *)user)->bridge, kind, text);
}

static void on_event(void *user, const dbg_event *ev)
{
    app_state *app = (app_state *)user;
    cpu_view  *view;
    int        cpu;

    switch (ev->kind) {
    case DBG_EV_STOPPED:
        app->stop_pending = true;
        app->last_reason = ev->reason;
        app->last_cpu = ev->cpu;
        break;
    case DBG_EV_DISCONNECTED:
        for (cpu = 0; cpu < APP_MAX_CPUS; cpu++) {
            view = app->views[cpu];
            if (!view)
                continue;
            view->have_last = false;
            view->have_prev = false;
            view->code_len = 0;
            view->synced = 0;
            view->eval_dirty = true;
        }
        break;
    case DBG_EV_CONNECTED:
    case DBG_EV_RUNNING:
        break;
    }
}

/* After a stop: the views refresh lazily (view_sync); the stopped processor's tab is
 * selected. */
static void handle_stop(app_state *app)
{
    app->stop_pending = false;
    app->stop_count++;
    app->row_hover = false;
    app_views_dirty(app, false);
    if (app->last_cpu >= app_cpu_count(app) || app->last_cpu >= APP_MAX_CPUS)
        return;
    app->active = app->last_cpu;
    app->select_tab = app->last_cpu;
}

/* Code shown for a caller frame starts at its function when the return address is close
 * enough to fit in the pane, so the call itself is visible. */
#define FRAME_CODE_CONTEXT 0x100

/* After .frame N (from the Call Stack pane or typed): show that frame in the view's code
 * panes. dbgeng must be on the view's processor. */
static void follow_frame(app_state *app, cpu_view *view)
{
    dbg_frame  frame;
    dbg_symbol symbol;
    uint64_t   start;

    if (dbg_get_frame(app->dbg) == view->view_frame)
        return;
    if (dbg_frame_info(app->dbg, &frame) != DBG_OK)
        return;
    view->view_frame = frame.number;
    view->frame_pc = frame.pc;
    view->frame = frame;
    start = frame.pc;
    if (frame.is_caller && dbg_sym_name(app->dbg, frame.pc - 1, &symbol) && symbol.function &&
        symbol.offset + 1 < FRAME_CODE_CONTEXT)
        start = frame.pc - 1 - symbol.offset;
    view_code_load(app, view, start);
    view_select(view, frame.pc, 0);
}

/* --- lifetime ------------------------------------------------------------------------ */

void app_init(app_state *app)
{
    dbg_callbacks cb;

    memset(app, 0, sizeof *app);
    app->show_disasm = true;
    app->show_source = true;
    app->show_regs   = true;
    app->show_cmd    = true;
    app->show_locals = true;
    app->show_watch  = true;
    app->show_stack  = true;
    app->show_vmx    = true;
    app->stop_count  = 1;
    app->row_hover   = true;
    app->select_tab  = -1;
    strcpy(app->target_addr, "127.0.0.1:4242");
    app->hist_pos = -1;

    cb.output = on_output;
    cb.event  = on_event;
    cb.user   = app;
    app->dbg = dbg_create(&cb);
    settings_register(app);
    if (!app->dbg)
        app_log(app, DBG_OUT_ERROR, "failed to initialise dbgeng\n");
    else
        app_log(app, DBG_OUT_NORMAL, "Not connected. Start a stub (e.g. emstub_fake_target) "
                                     "and press Connect, or type .connect host:port\n");
    app->bridge = bridge_open(app);
}

void app_shutdown(app_state *app)
{
    int cpu;

    bridge_close(app->bridge);
    app->bridge = NULL;
    dbg_destroy(app->dbg);
    app->dbg = NULL;
    for (cpu = 0; cpu < APP_MAX_CPUS; cpu++) {
        if (!app->views[cpu])
            continue;
        source_free(app->views[cpu]);
        free(app->views[cpu]->code);
        free(app->views[cpu]->jit_insns);
        free(app->views[cpu]);
        app->views[cpu] = NULL;
    }
}

/* --- processor views ------------------------------------------------------------------ */

uint16_t app_cpu_count(const app_state *app)
{
    uint16_t count;

    count = app->dbg ? dbg_cpu_count(app->dbg) : 1;
    return count > APP_MAX_CPUS ? APP_MAX_CPUS : count;
}

cpu_view *app_view(app_state *app, uint16_t cpu)
{
    cpu_view *view;
    char      name[32];

    if (cpu >= APP_MAX_CPUS)
        return NULL;
    if (app->views[cpu])
        return app->views[cpu];
    view = calloc(1, sizeof *view);
    if (!view)
        return NULL;
    view->code = malloc(APP_CODE_MAX * sizeof *view->code);
    if (!view->code) {
        free(view);
        return NULL;
    }
    view->cpu = cpu;
    snprintf(name, sizeof name, "cpu%u.dockspace", cpu);
    view->dockspace = igImHashStr(name, 0, 0);
    view->sel_reg = -1;
    view->watch_edit = -1;
    eval_refresh(view);
    app->views[cpu] = view;
    return view;
}

void app_views_dirty(app_state *app, bool sources)
{
    int cpu;

    for (cpu = 0; cpu < APP_MAX_CPUS; cpu++) {
        if (!app->views[cpu])
            continue;
        app->views[cpu]->eval_dirty = true;
        if (sources)
            app->views[cpu]->src_refresh = true;
    }
}

bool app_cpu_stopped(const app_state *app, uint16_t cpu)
{
    return app->dbg && dbg_cpu_stopped(app->dbg, cpu);
}

const char *app_cpu_unreadable(const app_state *app, uint16_t cpu)
{
    if (app->dbg && dbg_cpu_held(app->dbg, cpu))
        return "held, but this target cannot read held processors while others run";
    return "running";
}

bool view_bind(app_state *app, cpu_view *view)
{
    if (!app_cpu_stopped(app, view->cpu))
        return false;
    if (dbg_current_cpu(app->dbg) != view->cpu) {
        if (dbg_set_cpu(app->dbg, view->cpu) != DBG_OK)
            return false;
        if (view->view_frame && view->synced == app->stop_count)
            dbg_set_frame(app->dbg, view->view_frame);
    }
    dbg_set_space(app->dbg, dbg_exec_space(app->dbg));
    return true;
}

void view_sync(app_state *app, cpu_view *view)
{
    const em_x86_regs *regs;

    if (view->synced == app->stop_count || !view_bind(app, view))
        return;
    view->synced = app->stop_count;
    view->eval_dirty = true;
    view->view_frame = 0;
    view->vmx_known = dbg_vmx_state(app->dbg, &view->vmx) == DBG_OK;
    view->in_guest = view->vmx_known && (view->vmx.flags & EM_VMX_F_NON_ROOT);
    view->guest_known = view->vmx_known && dbg_vmx_guest(app->dbg, &view->guest_regs) == DBG_OK;
    regs = dbg_regs(app->dbg);
    if (!regs) {
        view->have_last = false;
        return;
    }
    view->prev_regs = view->last_regs;
    view->have_prev = view->have_last;
    view->last_regs = *regs;
    view->have_last = true;
    view->pc = dbg_pc(app->dbg);

    view_code_load(app, view, view->pc);
    view->frame_pc = view->code_addr;
    view_select(view, view->code_addr, 0);
}

/* The window's dock tree is this processor's dockspace (its tab). */
static bool in_own_dockspace(const cpu_view *view)
{
    ImGuiDockNode *node;

    node = igGetWindowDockNode();
    while (node && node->ParentNode)
        node = node->ParentNode;
    return node && node->ID == view->dockspace;
}

bool pane_begin(app_state *app, cpu_view *view, const char *name, unsigned pane, bool *open)
{
    const char *guest;
    char        title[128];
    bool        visible;

    guest = view->in_guest && view->synced == app->stop_count ? " [guest]" : "";
    if (view->outside_mask & pane)
        snprintf(title, sizeof title, "%s%s (CPU %u)###cpu%u.%s", name, guest, view->cpu,
                 view->cpu, name);
    else
        snprintf(title, sizeof title, "%s%s###cpu%u.%s", name, guest, view->cpu, name);
    visible = igBegin(title, open, 0);
    if (!in_own_dockspace(view))
        view->outside_next |= pane;
    if (visible) {
        view_sync(app, view);
        if (view->eval_dirty)
            eval_refresh(view);
    }
    return visible;
}

bool view_unavailable(app_state *app, cpu_view *view)
{
    if (!app->dbg || dbg_get_state(app->dbg) == DBG_STATE_DISCONNECTED) {
        igTextDisabled("Not connected.");
        return true;
    }
    if (!app_cpu_stopped(app, view->cpu)) {
        igTextWrapped("CPU %u is %s.", view->cpu, app_cpu_unreadable(app, view->cpu));
        return true;
    }
    if (view->synced != app->stop_count || !view->have_last) {
        igTextDisabled("Cannot read the registers of CPU %u.", view->cpu);
        return true;
    }
    return false;
}

void view_code_load(app_state *app, cpu_view *view, uint64_t addr)
{
    view->code_addr = addr;
    view->code_len = 0;
    view->code_end = false;
    view->code_begin = false;
    view->code_added_above = 0;
    view_code_more(app, view);
    view_code_above(app, view, APP_CODE_ABOVE);
}

uint32_t view_code_above(app_state *app, cpu_view *view, uint32_t want)
{
    dbg_insn above[APP_CODE_INSNS];
    uint32_t count;
    uint32_t keep;

    if (!app->dbg || view->code_begin || !view->code_len || !view_bind(app, view))
        return 0;
    if (want > APP_CODE_INSNS)
        want = APP_CODE_INSNS;
    count = 0;
    if (dbg_disasm_back(app->dbg, view->code[0].addr, above, want, &count, NULL) != DBG_OK ||
        !count) {
        view->code_begin = true;
        return 0;
    }
    keep = view->code_len;
    if (keep + count > APP_CODE_MAX) {
        keep = APP_CODE_MAX - count;
        view->code_end = false;
    }
    memmove(view->code + count, view->code, keep * sizeof *view->code);
    memcpy(view->code, above, count * sizeof *view->code);
    view->code_len = keep + count;
    return count;
}

void view_code_more(app_state *app, cpu_view *view)
{
    const dbg_insn *last;
    uint64_t        next;
    uint32_t        want;
    uint32_t        count;

    if (!app->dbg || view->code_end)
        return;
    if (view->code_len >= APP_CODE_MAX || !view_bind(app, view)) {
        view->code_end = true;
        return;
    }
    last = view->code_len ? &view->code[view->code_len - 1] : NULL;
    next = last ? last->addr + last->len : view->code_addr;
    want = APP_CODE_MAX - view->code_len < APP_CODE_INSNS ? APP_CODE_MAX - view->code_len
                                                            : APP_CODE_INSNS;
    count = 0;
    if (dbg_disasm(app->dbg, next, view->code + view->code_len, want, &count) != DBG_OK ||
        !count) {
        view->code_end = true;
        return;
    }
    view->code_len += count;
}

void view_select(cpu_view *view, uint64_t addr, unsigned origin)
{
    view->selected = addr;
    view->scroll_mask = PANE_ALL & ~origin;
}

void app_goto(app_state *app, cpu_view *view, const char *expr)
{
    char     error[160];
    char     line[APP_EXPR_SIZE + 200];
    uint64_t addr;

    while (*expr == ' ' || *expr == '\t')
        expr++;
    if (!*expr || !app->dbg || !view)
        return;
    view_sync(app, view);
    if (!view_bind(app, view)) {
        snprintf(line, sizeof line, "goto %s: CPU %u cannot be examined\n", expr, view->cpu);
        app_log(app, DBG_OUT_ERROR, line);
        return;
    }
    if (dbg_eval_addr(app->dbg, expr, &addr, error, sizeof error) != DBG_OK) {
        snprintf(line, sizeof line, "goto %s: %s\n", expr, error);
        app_log(app, DBG_OUT_ERROR, line);
        return;
    }
    view_select(view, addr, 0);
}

/* Breakpoints set from a code pane belong to what the pane shows: the guest's are vbp. */
static const char *bp_command(app_state *app)
{
    return dbg_get_space(app->dbg) == DBG_SPACE_GUEST ? "vbp" : "bp";
}

void app_toggle_bp(app_state *app, uint64_t addr)
{
    const dbg_bp *bp;
    char          line[64];

    bp = dbg_bp_find(app->dbg, addr, EM_BP_EXEC);
    if (bp)
        snprintf(line, sizeof line, "bc %u", bp->id);
    else
        snprintf(line, sizeof line, "%s %" PRIx64, bp_command(app), addr);
    app_exec(app, NULL, line);
}

void app_draw_pc_arrow(ImVec2 min, float h)
{
    ImDrawList *draw_list;
    float       center_x;
    float       center_y;
    float       radius;

    draw_list = igGetWindowDrawList();
    center_x = min.x + h * 0.5f;
    center_y = min.y + h * 0.5f;
    radius = h * 0.3f;
    ImDrawList_AddTriangleFilled(draw_list, v2(center_x - radius, center_y - radius),
                                 v2(center_x + radius, center_y),
                                 v2(center_x - radius, center_y + radius), 0xFF00D0FFu);
}

/* Hollow arrow: the selected caller frame (return address). */
void app_draw_frame_arrow(ImVec2 min, float h)
{
    ImDrawList *draw_list;
    float       center_x;
    float       center_y;
    float       radius;

    draw_list = igGetWindowDrawList();
    center_x = min.x + h * 0.5f;
    center_y = min.y + h * 0.5f;
    radius = h * 0.3f;
    ImDrawList_AddTriangle(draw_list, v2(center_x - radius, center_y - radius),
                           v2(center_x + radius, center_y),
                           v2(center_x - radius, center_y + radius), COL_FRAME, 1.5f);
}

void app_set_bp_cpu(app_state *app, uint64_t addr, uint16_t cpu)
{
    char line[64];

    if (cpu == EM_CPU_ALL)
        snprintf(line, sizeof line, "~* %s %" PRIx64, bp_command(app), addr);
    else
        snprintf(line, sizeof line, "~%x %s %" PRIx64, cpu, bp_command(app), addr);
    app_exec(app, NULL, line);
}

bool app_bp_stops(const dbg_bp *bp, uint16_t cpu)
{
    return bp->enabled && (bp->cpu == EM_CPU_ALL || bp->cpu == cpu);
}

/* Red: every processor; orange: one processor. Filled when it stops this tab's processor,
 * hollow when it is disabled or meant for another processor. Hovering it says which. */
bool app_row_hover_begin(const app_state *app, bool selected)
{
    if (app->row_hover)
        return false;
    igPushStyleColor_U32(ImGuiCol_HeaderHovered,
                         selected ? igGetColorU32_Col(ImGuiCol_Header, 1.0f) : 0);
    return true;
}

void app_row_hover_end(bool pushed)
{
    if (pushed)
        igPopStyleColor(1);
}

void app_draw_bp_mark(ImVec2 min, float h, const dbg_bp *bp, uint16_t cpu)
{
    ImDrawList *draw_list;
    ImVec2      center;
    ImU32       color;
    char        state[48];

    draw_list = igGetWindowDrawList();
    center = v2(min.x + h * 0.5f, min.y + h * 0.5f);
    color = bp->cpu == EM_CPU_ALL ? COL_BP : COL_BP_CPU;
    if (app_bp_stops(bp, cpu))
        ImDrawList_AddCircleFilled(draw_list, center, h * 0.32f, color, 0);
    else
        ImDrawList_AddCircle(draw_list, center, h * 0.32f, color, 0, 1.5f);
    if (!igIsMouseHoveringRect(min, v2(min.x + h, min.y + h), true))
        return;
    if (!bp->enabled)
        snprintf(state, sizeof state, " (disabled)");
    else if (dbg_bp_pending(bp))
        snprintf(state, sizeof state, " (pending: %s)", dbg_bp_pending(bp));
    else
        state[0] = '\0';
    if (bp->cpu == EM_CPU_ALL)
        igSetTooltip("Breakpoint %u%s", bp->id, state);
    else
        igSetTooltip("Breakpoint %u: CPU %u only%s", bp->id, bp->cpu, state);
}

/* Breakpoint items of the disassembly and source menus, for the code at addr. */
void app_bp_menu_items(app_state *app, cpu_view *view, uint64_t addr)
{
    const dbg_bp *bp;
    char          label[64];
    bool          several;

    bp = dbg_bp_find(app->dbg, addr, EM_BP_EXEC);
    several = app_cpu_count(app) > 1;
    if (!bp) {
        if (igMenuItem_Bool(several ? "Set breakpoint (all CPUs)" : "Set breakpoint", "F2", false,
                            true))
            app_toggle_bp(app, addr);
        snprintf(label, sizeof label, "Set breakpoint for CPU %u only", view->cpu);
        if (several && igMenuItem_Bool(label, NULL, false, true))
            app_set_bp_cpu(app, addr, view->cpu);
        return;
    }
    if (igMenuItem_Bool("Remove breakpoint", "F2", false, true)) {
        app_toggle_bp(app, addr);
        return;
    }
    snprintf(label, sizeof label, "Break only on CPU %u", view->cpu);
    if (several && bp->cpu != view->cpu && igMenuItem_Bool(label, NULL, false, true))
        app_set_bp_cpu(app, addr, view->cpu);
    if (several && bp->cpu != EM_CPU_ALL && igMenuItem_Bool("Break on all CPUs", NULL, false, true))
        app_set_bp_cpu(app, addr, EM_CPU_ALL);
}

/* The command runs on `view`'s processor. Afterwards: a command that switched processors
 * (~<n>s) selects that processor's tab; one that selected a frame (.frame) moves the
 * view's code panes to it; one that changed registers (r) updates the view. */
void app_exec(app_state *app, cpu_view *view, const char *line)
{
    const em_x86_regs *regs;
    cpu_view          *current;

    if (!strcmp(line, "clear")) {
        app->log_first = app->log_count = 0;
        app->log_has_sel = false;
        return;
    }
    if (!app->dbg)
        return;
    if (!view)
        view = app_view(app, app->active);
    if (view)
        view_bind(app, view);
    dbg_set_space(app->dbg, dbg_exec_space(app->dbg));
    dbg_exec(app->dbg, line);
    dbg_set_space(app->dbg, dbg_exec_space(app->dbg));
    app_views_dirty(app, false);
    if (app->stop_pending) {
        handle_stop(app);
        return;
    }
    if (!app_cpu_stopped(app, dbg_current_cpu(app->dbg)))
        return;
    current = app_view(app, dbg_current_cpu(app->dbg));
    if (!current)
        return;
    if (current != view) {
        app->active = current->cpu;
        app->select_tab = current->cpu;
    }
    if (current->synced != app->stop_count)
        return;
    regs = dbg_regs(app->dbg);
    if (regs) {
        current->last_regs = *regs;
        current->pc = dbg_pc(app->dbg);
    }
    follow_frame(app, current);
}

/* --- shortcuts, menu and toolbar ----------------------------------------------------- */

static bool is_stopped(const app_state *app)
{
    return app->dbg && dbg_get_state(app->dbg) == DBG_STATE_STOPPED;
}

static bool is_running(const app_state *app)
{
    return app->dbg && dbg_get_state(app->dbg) == DBG_STATE_RUNNING;
}

/* The selected tab's processor can be stepped: the target is stopped and it is not held. */
static bool active_can_run(const app_state *app)
{
    return is_stopped(app) && !dbg_cpu_held(app->dbg, app->active);
}

static void connect_or_disconnect(app_state *app)
{
    char line[160];

    if (app->dbg && dbg_get_state(app->dbg) != DBG_STATE_DISCONNECTED) {
        app_exec(app, NULL, ".disconnect");
    } else {
        snprintf(line, sizeof line, ".connect %s", app->target_addr);
        app_exec(app, NULL, line);
    }
}

/* Seconds a step key must be held before it repeats; after that it steps once per frame,
 * so every step is drawn and the user sees where to let go. */
#define STEP_REPEAT_DELAY 0.25f

static bool step_key(ImGuiKey key)
{
    ImGuiKeyData *data;

    data = igGetKeyData_Key(key);
    if (!data || !data->Down)
        return false;
    return data->DownDuration == 0.0f || data->DownDuration >= STEP_REPEAT_DELAY;
}

/* x64dbg (F7 / F8) and Visual Studio / WinDbg (F11 / F10 / Shift+F11) key bindings. They
 * also work while a text field has focus: F keys type nothing. Steps act on the selected
 * processor's tab. */
static void handle_shortcuts(app_state *app)
{
    bool shift;

    shift = igGetIO_Nil()->KeyShift;
    if (igIsKeyChordPressed_Nil(ImGuiKey_F9) && is_stopped(app))
        app_exec(app, NULL, "g");
    if (igIsKeyChordPressed_Nil(ImGuiKey_F12) && is_running(app))
        app_exec(app, NULL, "pause");
    if (igIsKeyChordPressed_Nil(ImGuiMod_Shift | ImGuiKey_F11) && active_can_run(app))
        app_exec(app, NULL, "gu");
    else if (!shift && (step_key(ImGuiKey_F7) || step_key(ImGuiKey_F11)) && active_can_run(app))
        app_exec(app, NULL, "t");
    else if (!shift && (step_key(ImGuiKey_F8) || step_key(ImGuiKey_F10)) && active_can_run(app))
        app_exec(app, NULL, "p");
    if (igIsKeyChordPressed_Nil(ImGuiMod_Ctrl | ImGuiKey_G) && app_cpu_stopped(app, app->active))
        app->goto_focus = true;
}

static void main_menu(app_state *app)
{
    bool connected = app->dbg && dbg_get_state(app->dbg) != DBG_STATE_DISCONNECTED;

    if (!igBeginMainMenuBar())
        return;

    if (igBeginMenu("File", true)) {
        if (igMenuItem_Bool(connected ? "Disconnect" : "Connect", NULL, false, app->dbg != NULL))
            connect_or_disconnect(app);
        if (igMenuItem_Bool("Detach", NULL, false, connected))
            app_exec(app, NULL, ".detach");
        igSetItemTooltip("Removes all breakpoints, lets the target run and disconnects. "
                         "Disconnect leaves the target stopped.");
        igSeparator();
        if (igMenuItem_Bool("Folders (symbols, sources, executables)...", NULL, false, app->dbg != NULL))
            app->open_paths = true;
        igSeparator();
        if (igMenuItem_Bool("Exit", "Alt+F4", false, true))
            app->quit = true;
        igEndMenu();
    }
    if (igBeginMenu("View", true)) {
        igMenuItem_BoolPtr(WIN_DISASM, NULL, &app->show_disasm, true);
        igMenuItem_BoolPtr(WIN_SOURCE, NULL, &app->show_source, true);
        igMenuItem_BoolPtr(WIN_REGS,   NULL, &app->show_regs,   true);
        igMenuItem_BoolPtr(WIN_JIT,    NULL, &app->show_jit,    true);
        igMenuItem_BoolPtr(WIN_LOCALS, NULL, &app->show_locals, true);
        igMenuItem_BoolPtr(WIN_WATCH,  NULL, &app->show_watch,  true);
        igMenuItem_BoolPtr(WIN_STACK,  NULL, &app->show_stack,  true);
        igMenuItem_BoolPtr(WIN_VMX,    NULL, &app->show_vmx,    true);
        igMenuItem_BoolPtr(WIN_CMD,    NULL, &app->show_cmd,    true);
        igSeparator();
        if (igMenuItem_Bool("Reset layout", NULL, false, true))
            app->reset_layout = true;
        igMenuItem_BoolPtr("ImGui demo", NULL, &app->show_demo, true);
        igEndMenu();
    }
    if (igBeginMenu("Debug", true)) {
        if (igMenuItem_Bool("Run", "F9", false, is_stopped(app)))
            app_exec(app, NULL, "g");
        if (igMenuItem_Bool("Pause", "F12", false, is_running(app)))
            app_exec(app, NULL, "pause");
        igSeparator();
        if (igMenuItem_Bool("Step into", "F7 / F11", false, active_can_run(app)))
            app_exec(app, NULL, "t");
        if (igMenuItem_Bool("Step over", "F8 / F10", false, active_can_run(app)))
            app_exec(app, NULL, "p");
        if (igMenuItem_Bool("Step out", "Shift+F11", false, active_can_run(app)))
            app_exec(app, NULL, "gu");
        if (igMenuItem_Bool("Step to next call", NULL, false, active_can_run(app)))
            app_exec(app, NULL, "pc");
        if (igMenuItem_Bool("Step to next branch", NULL, false, active_can_run(app)))
            app_exec(app, NULL, "ph");
        igSeparator();
        if (igMenuItem_Bool("Step by source line", NULL,
                            app->dbg && dbg_get_source_step(app->dbg), app->dbg != NULL))
            app_exec(app, NULL, dbg_get_source_step(app->dbg) ? "l-t" : "l+t");
        if (igMenuItem_Bool("Steps follow VM entry / exit", NULL,
                            app->dbg && dbg_get_vm_follow(app->dbg), app->dbg != NULL))
            app_exec(app, NULL, dbg_get_vm_follow(app->dbg) ? ".vmstep stay" : ".vmstep follow");
        igEndMenu();
    }
    igEndMainMenuBar();
}

const char *app_reason_name(em_stop_reason r)
{
    switch (r) {
    case EM_STOP_ATTACH:     return "attached";
    case EM_STOP_PAUSE:      return "paused";
    case EM_STOP_STEP:       return "step";
    case EM_STOP_BREAKPOINT: return "breakpoint";
    case EM_STOP_WATCH:      return "watchpoint";
    case EM_STOP_EXCEPTION:  return "exception";
    case EM_STOP_RESET:      return "reset";
    case EM_STOP_HISTORY_END: return "start of recording";
    }
    return "?";
}

/* "target: stopped (breakpoint) at <rip> <symbol>" for the selected processor; with
 * several processors, also which one stopped. */
static void vmx_badge(const app_state *app, const cpu_view *view)
{
    if (!view || view->synced != app->stop_count || !view->vmx_known)
        return;
    if (!(view->vmx.flags & EM_VMX_F_ON))
        text_col(COL_DIM, "[Host]");
    else if (view->vmx.flags & EM_VMX_F_NON_ROOT)
        text_col(COL_FRAME, (view->vmx.flags & EM_VMX_F_EPT) ? "[Guest, EPT]" : "[Guest]");
    else
        text_col(COL_HEADER, "[Host, VMX root]");
    igSameLine(0, -1);
}

static void status_text(app_state *app, const em_hello_rep *target)
{
    cpu_view *view;
    char      where[224];
    char      symbol[160];

    view = app->views[app->active];
    vmx_badge(app, view);
    if (!view || view->synced != app->stop_count || !view->have_last) {
        igText("%s: stopped (%s)", target->target, app_reason_name(app->last_reason));
        return;
    }
    if (!dbg_sym_format(app->dbg, view->pc, symbol, sizeof symbol))
        symbol[0] = '\0';
    snprintf(where, sizeof where, "%016" PRIx64 " %s", view->pc, symbol);
    if (app_cpu_count(app) == 1)
        igText("%s: stopped (%s) at %s", target->target, app_reason_name(app->last_reason), where);
    else if (app->last_cpu == app->active)
        igText("%s: CPU %u stopped (%s) at %s", target->target, app->last_cpu,
               app_reason_name(app->last_reason), where);
    else
        igText("%s: CPU %u stopped (%s);  CPU %u at %s", target->target, app->last_cpu,
               app_reason_name(app->last_reason), app->active, where);
}

/* While some processors are held: "running; CPU 0 held" (up to a few numbers). */
static void running_text(app_state *app, const em_hello_rep *target)
{
    char     held[96];
    uint16_t cpu;
    int      count;
    int      len;

    count = 0;
    len = 0;
    held[0] = '\0';
    for (cpu = 0; cpu < app_cpu_count(app); cpu++) {
        if (!dbg_cpu_held(app->dbg, cpu))
            continue;
        if (count < 6)
            len += snprintf(held + len, sizeof held - (size_t)len, "%s%u", count ? ", " : "", cpu);
        count++;
    }
    if (!count)
        igText("%s: running", target->target);
    else
        igText("%s: running; CPU%s %s%s held", target->target, count > 1 ? "s" : "", held,
               count > 6 ? ", ..." : "");
}

static void toolbar_contents(app_state *app)
{
    const em_hello_rep *target = app->dbg ? dbg_target(app->dbg) : NULL;
    bool                connected = target != NULL;
    bool                source_mode;
    bool                vm_follow;
    bool                held;
    bool                can_goto;
    bool                do_goto;
    char                line[32];

    igSetNextItemWidth(igGetFontSize() * 11);
    igBeginDisabled(connected);
    if (igInputText("##target", app->target_addr, sizeof app->target_addr,
                    ImGuiInputTextFlags_EnterReturnsTrue, NULL, NULL))
        connect_or_disconnect(app);
    igEndDisabled();
    igSameLine(0, -1);
    if (igButton(connected ? "Disconnect" : "Connect", v2(0, 0)))
        connect_or_disconnect(app);
    igSameLine(0, -1);
    igSeparatorEx(ImGuiSeparatorFlags_Vertical, 1.0f);
    igSameLine(0, -1);

    igBeginDisabled(!is_stopped(app));
    if (igButton("Run", v2(0, 0)))
        app_exec(app, NULL, "g");
    igSetItemTooltip("Runs every processor that is not held.");
    igSameLine(0, -1);
    igEndDisabled();

    igBeginDisabled(!active_can_run(app) || !dbg_target_has_continue_step(app->dbg));
    if (igButton("Wake", v2(0, 0))) {
        snprintf(line, sizeof line, "~%x wake", app->active);
        app_exec(app, NULL, line);
    }
    igSetItemTooltip("Runs every processor until CPU %u executes its next instruction "
                     "(~%x wake); for a halted processor, the first one after it wakes.",
                     app->active, app->active);
    igSameLine(0, -1);
    igEndDisabled();

    igBeginDisabled(!is_stopped(app) || !dbg_target_has_run_set(app->dbg));
    held = app->dbg && dbg_cpu_held(app->dbg, app->active);
    if (igButton(held ? "Unhold###hold" : "Hold###hold", v2(0, 0))) {
        snprintf(line, sizeof line, "~%x %s", app->active, held ? "unhold" : "hold");
        app_exec(app, NULL, line);
    }
    if (held)
        igSetItemTooltip("Lets CPU %u run again with the others (~%x unhold).", app->active,
                         app->active);
    else
        igSetItemTooltip("Keeps CPU %u where it is while the others run (~%x hold).",
                         app->active, app->active);
    igSameLine(0, -1);
    igEndDisabled();

    igBeginDisabled(!is_running(app));
    if (igButton("Pause", v2(0, 0)))
        app_exec(app, NULL, "pause");
    igSameLine(0, -1);
    igEndDisabled();

    igBeginDisabled(!active_can_run(app));
    if (igButton("Step into", v2(0, 0)))
        app_exec(app, NULL, "t");
    igSetItemTooltip("Steps CPU %u (the selected tab).", app->active);
    igSameLine(0, -1);
    if (igButton("Step over", v2(0, 0)))
        app_exec(app, NULL, "p");
    igSetItemTooltip("Steps CPU %u (the selected tab).", app->active);
    igSameLine(0, -1);
    if (igButton("Step out", v2(0, 0)))
        app_exec(app, NULL, "gu");
    igSetItemTooltip("Runs CPU %u (the selected tab) to the return.", app->active);
    igSameLine(0, -1);
    igEndDisabled();

    /* Step mode: F10 / F11 / t / p step by source line or by instruction. */
    source_mode = app->dbg && dbg_get_source_step(app->dbg);
    if (source_mode)
        igPushStyleColor_U32(ImGuiCol_Button, igGetColorU32_Col(ImGuiCol_ButtonActive, 1.0f));
    if (igButton(source_mode ? "Source" : "Asm", v2(igGetFontSize() * 4, 0)) && app->dbg)
        app_exec(app, NULL, source_mode ? "l-t" : "l+t");
    if (source_mode)
        igPopStyleColor(1);
    if (igIsItemHovered(0))
        igSetTooltip("Steps go by %s. Click to switch.", source_mode ? "source line" : "instruction");
    igSameLine(0, -1);

    /* VM step mode: steps across VM entry / exit stay in their space or follow the cpu. */
    vm_follow = app->dbg && dbg_get_vm_follow(app->dbg);
    if (vm_follow)
        igPushStyleColor_U32(ImGuiCol_Button, igGetColorU32_Col(ImGuiCol_ButtonActive, 1.0f));
    if (igButton(vm_follow ? "VM: follow" : "VM: stay", v2(igGetFontSize() * 6, 0)) && app->dbg)
        app_exec(app, NULL, vm_follow ? ".vmstep stay" : ".vmstep follow");
    if (vm_follow)
        igPopStyleColor(1);
    if (igIsItemHovered(0))
        igSetTooltip("%s", vm_follow
                               ? "Steps follow the cpu: vmlaunch / vmresume step into the guest, "
                                 "a guest step that exits stops at the host rip. Click to switch."
                               : "Steps stay in their space: vmlaunch / vmresume run to the VM "
                                 "exit at the host rip, a guest step that exits runs to the "
                                 "guest's next instruction. Click to switch.");
    igSameLine(0, -1);

    igSeparatorEx(ImGuiSeparatorFlags_Vertical, 1.0f);
    igSameLine(0, -1);
    can_goto = app_cpu_stopped(app, app->active);
    igBeginDisabled(!can_goto);
    if (app->goto_focus && can_goto) {
        igSetKeyboardFocusHere(0);
        app->goto_focus = false;
    }
    igSetNextItemWidth(igGetFontSize() * 16);
    do_goto = igInputTextWithHint("##goto", "address / module!function", app->goto_input,
                                  sizeof app->goto_input,
                                  ImGuiInputTextFlags_EnterReturnsTrue |
                                  ImGuiInputTextFlags_AutoSelectAll, NULL, NULL);
    igSetItemTooltip("Shows the code at an address or symbol (Ctrl+G). The next stop "
                     "returns to rip.");
    igSameLine(0, -1);
    if (igButton("Go to", v2(0, 0)))
        do_goto = true;
    igSameLine(0, -1);
    igEndDisabled();
    if (do_goto && can_goto)
        app_goto(app, app_view(app, app->active), app->goto_input);

    igSeparatorEx(ImGuiSeparatorFlags_Vertical, 1.0f);
    igSameLine(0, -1);
    igAlignTextToFramePadding();
    if (!connected)
        igTextDisabled("Not connected");
    else if (is_stopped(app))
        status_text(app, target);
    else
        running_text(app, target);
}

/* --- processor tabs ------------------------------------------------------------------ */

#define TAB_PC_UNREADABLE UINT64_MAX

/* Hovering a tab shows where that processor is; read once per stop for tabs not opened. */
static void tab_tooltip(app_state *app, uint16_t cpu)
{
    em_x86_regs regs;
    cpu_view   *view;
    char        symbol[160];
    uint64_t    pc;

    if (!app_cpu_stopped(app, cpu)) {
        igSetTooltip("CPU %u: %s", cpu, is_running(app) ? app_cpu_unreadable(app, cpu)
                                                         : "not connected");
        return;
    }
    view = app->views[cpu];
    if (view && view->synced == app->stop_count && view->have_last) {
        pc = view->pc;
    } else {
        if (app->tab_pc_stop[cpu] != app->stop_count) {
            app->tab_pc_stop[cpu] = app->stop_count;
            app->tab_pc[cpu] = dbg_cpu_regs(app->dbg, cpu, &regs) == DBG_OK ? regs.core.rip
                                                                            : TAB_PC_UNREADABLE;
        }
        pc = app->tab_pc[cpu];
    }
    if (pc == TAB_PC_UNREADABLE) {
        igSetTooltip("CPU %u: registers not readable", cpu);
        return;
    }
    if (!dbg_sym_format(app->dbg, pc, symbol, sizeof symbol))
        symbol[0] = '\0';
    if (cpu == app->last_cpu)
        igSetTooltip("CPU %u stopped here (%s)\nrip %016" PRIx64 " %s", cpu,
                     app_reason_name(app->last_reason), pc, symbol);
    else
        igSetTooltip("CPU %u\nrip %016" PRIx64 " %s", cpu, pc, symbol);
}

static void dock_pane(const cpu_view *view, const char *name, ImGuiID node)
{
    char id[64];

    snprintf(id, sizeof id, "###cpu%u.%s", view->cpu, name);
    igDockBuilderDockWindow(id, node);
}

/* One processor's panes. The JIT node is always part of the layout: while the JIT pane is
 * closed the node is empty and hidden, and Disassembly/Source take its space. */
static void build_cpu_layout(const cpu_view *view, ImVec2 size)
{
    ImGuiID root, right, center, code, jit, disasm, source, regs, vars;

    root = view->dockspace;
    igDockBuilderRemoveNode(root);
    igDockBuilderAddNode(root, ImGuiDockNodeFlags_DockSpace);
    igDockBuilderSetNodeSize(root, size);

    igDockBuilderSplitNode(root,   ImGuiDir_Right, 0.30f, &right,  &center);
    igDockBuilderSplitNode(center, ImGuiDir_Down,  0.40f, &jit,    &code);
    igDockBuilderSplitNode(code,   ImGuiDir_Right, 0.50f, &source, &disasm);
    igDockBuilderSplitNode(right,  ImGuiDir_Down,  0.50f, &vars,   &regs);

    dock_pane(view, WIN_DISASM, disasm);
    dock_pane(view, WIN_SOURCE, source);
    dock_pane(view, WIN_JIT,    jit);
    dock_pane(view, WIN_REGS,   regs);
    dock_pane(view, WIN_LOCALS, vars);
    dock_pane(view, WIN_WATCH,  vars);
    dock_pane(view, WIN_STACK,  vars);
    dock_pane(view, WIN_VMX,    regs);
    igDockBuilderFinish(root);
}

static void cpu_dockspace(cpu_view *view)
{
    if (view->reset_layout || igDockBuilderGetNode(view->dockspace) == NULL) {
        build_cpu_layout(view, igGetContentRegionAvail());
        view->select_locals = true;
        view->reset_layout = false;
    }
    igDockSpace(view->dockspace, v2(0, 0), ImGuiDockNodeFlags_None, NULL);
}

/* A tab the user clicked becomes the active processor. While select_tab is pending (a
 * stop or ~<n>s chose a tab), the tab bar still shows the old one for a frame. */
static void tab_selected(app_state *app, int selected)
{
    if (selected < 0)
        return;
    if (app->select_tab >= 0) {
        if (selected != app->select_tab)
            return;
        app->select_tab = -1;
    }
    app->active = (uint16_t)selected;
}

static void cpus_window(app_state *app)
{
    ImGuiWindowClass window_class;
    ImGuiTabItemFlags tab_flags;
    cpu_view         *view;
    char              label[48];
    uint16_t          count;
    uint16_t          cpu;
    int               selected;
    bool              visible;
    bool              tab_open;

    memset(&window_class, 0, sizeof window_class);
    window_class.ParentViewportId = (ImGuiID)-1;
    window_class.DockingAllowUnclassed = true;
    window_class.DockNodeFlagsOverrideSet = ImGuiDockNodeFlags_NoTabBar |
                                            ImGuiDockNodeFlags_NoDockingOverMe;
    igSetNextWindowClass(&window_class);
    igPushStyleVar_Vec2(ImGuiStyleVar_WindowPadding, v2(0, 0));
    visible = igBegin(WIN_CPUS, NULL, ImGuiWindowFlags_NoScrollbar |
                                      ImGuiWindowFlags_NoScrollWithMouse |
                                      ImGuiWindowFlags_NoCollapse);
    igPopStyleVar(1);

    count = app_cpu_count(app);
    selected = -1;
    if (visible && igBeginTabBar("cpu_tabs", ImGuiTabBarFlags_FittingPolicyScroll |
                                             ImGuiTabBarFlags_TabListPopupButton)) {
        for (cpu = 0; cpu < count; cpu++) {
            tab_flags = app->select_tab == cpu ? ImGuiTabItemFlags_SetSelected : 0;
            snprintf(label, sizeof label, "CPU %u%s%s###cpu_tab%u", cpu,
                     app->dbg && dbg_cpu_held(app->dbg, cpu) ? " held" : "",
                     count > 1 && is_stopped(app) && cpu == app->last_cpu ? " *" : "", cpu);
            tab_open = igBeginTabItem(label, NULL, tab_flags);
            if (igIsItemHovered(0))
                tab_tooltip(app, cpu);
            if (!tab_open)
                continue;
            selected = cpu;
            view = app_view(app, cpu);
            if (view)
                cpu_dockspace(view);
            igEndTabItem();
        }
        igEndTabBar();
    }
    tab_selected(app, selected);
    for (cpu = 0; cpu < count; cpu++)
        if (app->views[cpu] && cpu != selected)
            igDockSpace(app->views[cpu]->dockspace, v2(0, 0), ImGuiDockNodeFlags_KeepAliveOnly,
                        NULL);
    igEnd();
}

/* --- dockspace ----------------------------------------------------------------------- */

static void build_main_layout(ImGuiID dockspace, ImVec2 size)
{
    ImGuiID top, bottom;

    igDockBuilderRemoveNode(dockspace);
    igDockBuilderAddNode(dockspace, ImGuiDockNodeFlags_DockSpace);
    igDockBuilderSetNodeSize(dockspace, size);
    igDockBuilderSplitNode(dockspace, ImGuiDir_Down, 0.20f, &bottom, &top);
    igDockBuilderDockWindow(WIN_CPUS, top);
    igDockBuilderDockWindow(WIN_CMD,  bottom);
    igDockBuilderFinish(dockspace);
}

static void host_windows(app_state *app)
{
    const ImGuiViewport *vp    = igGetMainViewport();
    ImGuiStyle          *style = igGetStyle();
    float                bar_h = igGetFrameHeight() + style->WindowPadding.y * 2.0f;
    ImVec2               dock_pos  = v2(vp->WorkPos.x, vp->WorkPos.y + bar_h);
    ImVec2               dock_size = v2(vp->WorkSize.x, vp->WorkSize.y - bar_h);
    ImGuiWindowFlags     fixed = ImGuiWindowFlags_NoDecoration | ImGuiWindowFlags_NoMove |
                                 ImGuiWindowFlags_NoDocking | ImGuiWindowFlags_NoSavedSettings |
                                 ImGuiWindowFlags_NoScrollbar | ImGuiWindowFlags_NoBringToFrontOnFocus |
                                 ImGuiWindowFlags_NoNavFocus;
    ImGuiID              dockspace;
    int                  cpu;

    igSetNextWindowPos(vp->WorkPos, ImGuiCond_Always, v2(0, 0));
    igSetNextWindowSize(v2(vp->WorkSize.x, bar_h), ImGuiCond_Always);
    igSetNextWindowViewport(vp->ID);
    igBegin("##toolbar", NULL, fixed);
    toolbar_contents(app);
    igEnd();

    igSetNextWindowPos(dock_pos, ImGuiCond_Always, v2(0, 0));
    igSetNextWindowSize(dock_size, ImGuiCond_Always);
    igSetNextWindowViewport(vp->ID);
    igPushStyleVar_Vec2(ImGuiStyleVar_WindowPadding, v2(0, 0));
    igPushStyleVar_Float(ImGuiStyleVar_WindowBorderSize, 0);
    igBegin("##dockhost", NULL, fixed);
    igPopStyleVar(2);

    dockspace = igGetID_Str("cpus_dockspace");   /* scoped to ##dockhost */
    if (app->reset_layout || igDockBuilderGetNode(dockspace) == NULL) {
        build_main_layout(dockspace, dock_size);
        for (cpu = 0; cpu < APP_MAX_CPUS; cpu++)
            if (app->views[cpu])
                app->views[cpu]->reset_layout = true;
        app->reset_layout = false;
    }
    igDockSpace(dockspace, v2(0, 0), ImGuiDockNodeFlags_None, NULL);
    igEnd();
}

/* Every pane of every processor that has a view. Panes of tabs that are not selected are
 * hidden by their dockspace and cost nothing, unless the user dragged them out. A new
 * layout opens its Locals / Watch / Call Stack node on Locals. */
static void draw_views(app_state *app)
{
    cpu_view *view;
    char      name[64];
    uint16_t  count;
    uint16_t  cpu;

    count = app_cpu_count(app);
    for (cpu = 0; cpu < count; cpu++) {
        view = app->views[cpu];
        if (!view)
            continue;
        pane_disasm(app, view);
        pane_source(app, view);
        pane_jit(app, view);
        pane_registers(app, view);
        pane_locals(app, view);
        pane_watch(app, view);
        pane_stack(app, view);
        pane_vmx(app, view);
        if (view->select_locals) {
            snprintf(name, sizeof name, "###cpu%u.%s", view->cpu, WIN_LOCALS);
            igSetWindowFocus_Str(name);
            view->select_locals = false;
        }
        view->outside_mask = view->outside_next;
        view->outside_next = 0;
    }
}

void app_tick(app_state *app)
{
    if (app->dbg)
        dbg_poll(app->dbg);
    if (app->stop_pending)
        handle_stop(app);
    bridge_poll(app->bridge);
}

void app_frame(app_state *app)
{
    cpu_view *active;

    app_tick(app);
    if (igIsMouseClicked_Bool(ImGuiMouseButton_Left, false))
        app->row_hover = true;
    settings_sync(app);
    if (app->active >= app_cpu_count(app))
        app->active = 0;
    active = app_view(app, app->active);
    if (active) {
        view_bind(app, active);
        view_sync(app, active);
    }

    handle_shortcuts(app);

    main_menu(app);
    host_windows(app);
    cpus_window(app);
    paths_dialog(app);

    draw_views(app);
    pane_command(app);

    if (app->show_demo)
        igShowDemoWindow(&app->show_demo);
}
