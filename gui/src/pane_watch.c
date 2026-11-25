/* Locals and Watch panes: trees of evaluated expressions (dbg_locals, dbg_eval,
 * dbg_eval_children), one set per processor. Evaluating reads target memory, so rows are
 * cached in view->eval_nodes and evaluated again only after eval_refresh (each stop and
 * command). A row's ImGui ID is its expression, so expanded rows stay expanded across
 * stops. The watch expressions are shared: every processor's Watch pane evaluates the
 * same list on its own processor. */
#include "app.h"

#include <stdio.h>
#include <string.h>

void eval_refresh(cpu_view *view)
{
    int index;

    view->eval_dirty = false;
    view->eval_node_count = 0;
    for (index = 0; index < APP_WATCHES; index++)
        view->watch_roots[index] = -1;
    view->local_count = 0;
    view->locals_loaded = false;
    view->locals_message[0] = '\0';
    view->locals_header[0] = '\0';
    view->stack_loaded = false;
    view->frame_regs_loaded = false;
}

void watch_add(app_state *app, const char *expr)
{
    while (*expr == ' ')
        expr++;
    if (!*expr || app->watch_count >= APP_WATCHES)
        return;
    snprintf(app->watch_exprs[app->watch_count], APP_EXPR_SIZE, "%s", expr);
    app->watch_count++;
    app_views_dirty(app, false);
    igMarkIniSettingsDirty_Nil();
}

static void watch_remove(app_state *app, int index)
{
    if (index < 0 || index >= app->watch_count)
        return;
    memmove(app->watch_exprs[index], app->watch_exprs[index + 1],
            (size_t)(app->watch_count - index - 1) * sizeof app->watch_exprs[0]);
    app->watch_count--;
    app_views_dirty(app, false);
    igMarkIniSettingsDirty_Nil();
}

static int node_new(cpu_view *view, const char *name, const char *expr)
{
    eval_node *node;

    if (view->eval_node_count >= APP_EVAL_NODES)
        return -1;
    node = &view->eval_nodes[view->eval_node_count];
    memset(node, 0, sizeof *node);
    snprintf(node->name, sizeof node->name, "%s", name);
    snprintf(node->expr, sizeof node->expr, "%s", expr);
    return view->eval_node_count++;
}

static void node_fill(eval_node *node, const dbg_eval_result *result, bool ok)
{
    snprintf(node->type, sizeof node->type, "%s", result->type);
    snprintf(node->value, sizeof node->value, "%s", result->value);
    node->expandable = ok && result->expandable;
    node->ok = ok;
}

static int node_eval(app_state *app, cpu_view *view, const char *expr)
{
    dbg_eval_result result;
    int             index;
    bool            ok;

    index = node_new(view, expr, expr);
    if (index < 0)
        return -1;
    memset(&result, 0, sizeof result);
    ok = view_bind(app, view) && dbg_eval(app->dbg, expr, &result) == DBG_OK;
    node_fill(&view->eval_nodes[index], &result, ok);
    return index;
}

static void add_child(void *user, const dbg_eval_child *child)
{
    cpu_view *view;
    int       index;

    view = (cpu_view *)user;
    index = node_new(view, child->name, child->expr);
    if (index >= 0)
        node_fill(&view->eval_nodes[index], child->result, true);
}

static void load_children(app_state *app, cpu_view *view, int index)
{
    dbg_eval_result failure;
    int             first;
    int             error_index;

    first = view->eval_node_count;
    view->eval_nodes[index].children_loaded = true;
    if (!view_bind(app, view) ||
        dbg_eval_children(app->dbg, view->eval_nodes[index].expr, add_child, view) != DBG_OK) {
        view->eval_node_count = first;
        error_index = node_new(view, "", "");
        if (error_index >= 0) {
            memset(&failure, 0, sizeof failure);
            snprintf(failure.value, sizeof failure.value, "<cannot read>");
            node_fill(&view->eval_nodes[error_index], &failure, false);
        }
    }
    view->eval_nodes[index].first_child = first;
    view->eval_nodes[index].child_count = view->eval_node_count - first;
}

/* Right-click menu of a row. watch_index >= 0 for top-level Watch rows. */
static void node_menu(app_state *app, cpu_view *view, int index, int watch_index)
{
    eval_node *node;

    if (!igBeginPopupContextItem(NULL, ImGuiPopupFlags_MouseButtonRight))
        return;
    node = &view->eval_nodes[index];
    if (igMenuItem_Bool("Copy value", NULL, false, true))
        igSetClipboardText(node->value);
    if (igMenuItem_Bool("Copy expression", NULL, false, node->expr[0] != '\0'))
        igSetClipboardText(node->expr);
    if (watch_index < 0 && igMenuItem_Bool("Add to watch", NULL, false, node->expr[0] != '\0'))
        watch_add(app, node->expr);
    if (watch_index >= 0) {
        if (igMenuItem_Bool("Edit", NULL, false, true)) {
            snprintf(view->watch_input, sizeof view->watch_input, "%s",
                     app->watch_exprs[watch_index]);
            view->watch_edit = watch_index;
            view->watch_focus_input = true;
        }
        if (igMenuItem_Bool("Remove", "Del", false, true))
            watch_remove(app, watch_index);
    }
    igEndPopup();
}

static void draw_node(app_state *app, cpu_view *view, int index, int watch_index, bool param)
{
    eval_node         *node;
    ImGuiTreeNodeFlags flags;
    bool               open;
    int                child;

    node = &view->eval_nodes[index];
    igTableNextRow(0, 0);
    igTableSetColumnIndex(0);
    flags = ImGuiTreeNodeFlags_SpanFullWidth | ImGuiTreeNodeFlags_OpenOnArrow |
            ImGuiTreeNodeFlags_OpenOnDoubleClick;
    if (!node->expandable)
        flags |= ImGuiTreeNodeFlags_Leaf | ImGuiTreeNodeFlags_NoTreePushOnOpen;
    if (param)
        igPushStyleColor_U32(ImGuiCol_Text, COL_HEADER);
    open = igTreeNodeEx_StrStr(node->expr[0] ? node->expr : "##error", flags, "%s", node->name);
    if (param)
        igPopStyleColor(1);
    node_menu(app, view, index, watch_index);
    if (watch_index >= 0 && igIsItemFocused() && igIsKeyPressed_Bool(ImGuiKey_Delete, false))
        watch_remove(app, watch_index);

    igTableSetColumnIndex(1);
    node = &view->eval_nodes[index];
    if (node->ok)
        igTextUnformatted(node->value, NULL);
    else
        text_col(COL_ERROR, node->value);
    igTableSetColumnIndex(2);
    text_col(COL_DIM, node->type);

    if (!open || !node->expandable)
        return;
    if (!node->children_loaded)
        load_children(app, view, index);
    node = &view->eval_nodes[index];
    for (child = 0; child < node->child_count; child++)
        draw_node(app, view, node->first_child + child, -1, false);
    if (view->eval_node_count >= APP_EVAL_NODES) {
        igTableNextRow(0, 0);
        igTableSetColumnIndex(0);
        igTextDisabled("(too many rows; collapse something)");
    }
    igTreePop();
}

static bool begin_tree_table(const char *id, float height)
{
    ImGuiTableFlags flags;

    flags = ImGuiTableFlags_ScrollY | ImGuiTableFlags_RowBg | ImGuiTableFlags_Resizable |
            ImGuiTableFlags_BordersInnerV;
    if (!igBeginTable(id, 3, flags, v2(0, height), 0))
        return false;
    igTableSetupScrollFreeze(0, 1);
    igTableSetupColumn("Name", ImGuiTableColumnFlags_WidthStretch, 0.35f, 0);
    igTableSetupColumn("Value", ImGuiTableColumnFlags_WidthStretch, 0.45f, 0);
    igTableSetupColumn("Type", ImGuiTableColumnFlags_WidthStretch, 0.20f, 0);
    igTableHeadersRow();
    return true;
}

/* --- Locals ------------------------------------------------------------------------- */

static void add_local(void *user, const dbg_local *local)
{
    cpu_view        *view;
    dbg_eval_result  result;
    int              index;

    view = (cpu_view *)user;
    if (view->local_count >= APP_LOCALS)
        return;
    index = node_new(view, local->name, local->name);
    if (index < 0)
        return;
    snprintf(result.type, sizeof result.type, "%s", local->type);
    snprintf(result.value, sizeof result.value, "%s", local->value);
    result.expandable = local->expandable;
    node_fill(&view->eval_nodes[index], &result, local->value[0] != '<');
    view->local_roots[view->local_count] = index;
    view->local_params[view->local_count] = local->is_param;
    view->local_count++;
}

/* The locals of the selected frame, and its function for the header line. */
static void load_locals(app_state *app, cpu_view *view)
{
    dbg_frame  frame;
    dbg_status status;
    char       symbol[160];

    view->locals_loaded = true;
    if (!view_bind(app, view)) {
        snprintf(view->locals_message, sizeof view->locals_message, "Cannot switch to CPU %u.",
                 view->cpu);
        return;
    }
    if (dbg_frame_info(app->dbg, &frame) == DBG_OK &&
        dbg_frame_format(app->dbg, &frame, symbol, sizeof symbol)) {
        view->locals_caller = frame.number != 0;
        if (frame.number)
            snprintf(view->locals_header, sizeof view->locals_header, "frame %02x: %s",
                     frame.number, symbol);
        else
            snprintf(view->locals_header, sizeof view->locals_header, "%s", symbol);
    }
    status = dbg_locals(app->dbg, add_local, view);
    if (status == DBG_E_BADARG)
        snprintf(view->locals_message, sizeof view->locals_message,
                 "No function symbols at the pc (load them with load).");
    else if (status != DBG_OK)
        snprintf(view->locals_message, sizeof view->locals_message, "%s", dbg_status_str(status));
    else if (!view->local_count)
        snprintf(view->locals_message, sizeof view->locals_message, "No locals in this function.");
}

void pane_locals(app_state *app, cpu_view *view)
{
    int index;

    if (!app->show_locals)
        return;
    if (!pane_begin(app, view, WIN_LOCALS, PANE_LOCALS, &app->show_locals)) {
        igEnd();
        return;
    }
    if (view_unavailable(app, view)) {
        igEnd();
        return;
    }
    if (!view->locals_loaded)
        load_locals(app, view);
    if (view->locals_header[0])
        text_col(view->locals_caller ? COL_FRAME : COL_HEADER, view->locals_header);
    if (view->locals_message[0]) {
        igTextDisabled("%s", view->locals_message);
    } else if (begin_tree_table("locals", 0)) {
        for (index = 0; index < view->local_count; index++)
            draw_node(app, view, view->local_roots[index], -1, view->local_params[index]);
        igEndTable();
    }
    igEnd();
}

/* --- Watch -------------------------------------------------------------------------- */

static void watch_input(app_state *app, cpu_view *view)
{
    ImGuiInputTextFlags flags;
    const char         *hint;

    flags = ImGuiInputTextFlags_EnterReturnsTrue;
    hint = view->watch_edit >= 0 ? "edit the expression (Enter)" : "add an expression (Enter)";
    igSetNextItemWidth(-1);
    if (view->watch_focus_input) {
        igSetKeyboardFocusHere(0);
        view->watch_focus_input = false;
    }
    if (!igInputTextWithHint("##watch_add", hint, view->watch_input, sizeof view->watch_input,
                             flags, NULL, NULL))
        return;
    if (view->watch_edit >= 0 && view->watch_edit < app->watch_count) {
        if (view->watch_input[0]) {
            snprintf(app->watch_exprs[view->watch_edit], APP_EXPR_SIZE, "%s", view->watch_input);
            app_views_dirty(app, false);
            igMarkIniSettingsDirty_Nil();
        } else {
            watch_remove(app, view->watch_edit);
        }
    } else {
        watch_add(app, view->watch_input);
    }
    view->watch_edit = -1;
    view->watch_input[0] = '\0';
    view->watch_focus_input = true;
}

void pane_watch(app_state *app, cpu_view *view)
{
    bool ready;
    int  index;

    if (!app->show_watch)
        return;
    if (!pane_begin(app, view, WIN_WATCH, PANE_WATCH, &app->show_watch)) {
        igEnd();
        return;
    }
    ready = app_cpu_stopped(app, view->cpu) && view->synced == app->stop_count;
    if (begin_tree_table("watch", -igGetFrameHeightWithSpacing())) {
        for (index = 0; index < app->watch_count; index++) {
            if (!ready) {
                igTableNextRow(0, 0);
                igTableSetColumnIndex(0);
                igTextUnformatted(app->watch_exprs[index], NULL);
                igTableSetColumnIndex(1);
                igTextDisabled(!app->dbg || dbg_get_state(app->dbg) == DBG_STATE_DISCONNECTED
                                   ? "(not connected)"
                                   : !app_cpu_stopped(app, view->cpu)
                                         ? (dbg_cpu_runs(app->dbg, view->cpu)
                                                ? "(running)"
                                                : "(held, not readable while others run)")
                                         : "(registers not readable)");
                continue;
            }
            if (view->watch_roots[index] < 0)
                view->watch_roots[index] = node_eval(app, view, app->watch_exprs[index]);
            if (view->watch_roots[index] >= 0)
                draw_node(app, view, view->watch_roots[index], index, false);
        }
        igEndTable();
    }
    watch_input(app, view);
    igEnd();
}
