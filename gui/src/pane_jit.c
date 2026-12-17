/* JIT pane: the host code the target's JIT generated for the block that covers the address
 * the Disassembly pane shows. The rows are the target's own instructions at their own host
 * addresses; the guest address of each one is the only guest text, in the first column.
 * The target answers only while it is stopped (dbg_jit_query), and it patches its blocks as
 * it runs, so the block is fetched again on every stop. Nothing steps here: the host code
 * runs inside the target's process, not under this debugger. */
#include "app.h"

#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>

#define COL_CALL  0xFFFFC080u     /* light blue */
#define COL_JUMP  0xFF60D0FFu     /* yellow */
#define COL_RET   0xFF8080FFu     /* light red */

static ImU32 flow_color(uint8_t flow)
{
    switch (flow) {
    case DBG_FLOW_CALL:
    case DBG_FLOW_INT:
    case DBG_FLOW_SYSCALL: return COL_CALL;
    case DBG_FLOW_JMP:
    case DBG_FLOW_JCC:     return COL_JUMP;
    case DBG_FLOW_RET:     return COL_RET;
    }
    return igGetColorU32_Col(ImGuiCol_Text, 1.0f);
}

static const char *state_text(uint8_t state)
{
    switch (state) {
    case EM_JIT_NONE:    return "no host code for this address yet";
    case EM_JIT_PENDING: return "a translator holds this address";
    case EM_JIT_STALE:   return "the block for this address is gone";
    }
    return "";
}

/* The guest address the pane follows: the selection, or the pc. */
static uint64_t jit_target(const cpu_view *view)
{
    if (view->selected)
        return view->selected;
    return view->have_last ? view->pc : 0;
}

static void jit_fetch(app_state *app, cpu_view *view, uint64_t addr)
{
    if (!view->jit_insns) {
        view->jit_insns = malloc(DBG_JIT_MAX_INSNS * sizeof *view->jit_insns);
        if (!view->jit_insns) {
            view->jit_status = DBG_E_NOMEM;
            return;
        }
    }
    view->jit_addr = addr;
    view->jit_stop = app->stop_count;
    view->jit_count = 0;
    view->jit_status = dbg_jit_query(app->dbg, addr, &view->jit_block, view->jit_insns,
                                     DBG_JIT_MAX_INSNS, &view->jit_count);
}

static void jit_header(const cpu_view *view)
{
    const dbg_jit_block *block;
    char                 text[224];

    block = &view->jit_block;
    snprintf(text, sizeof text,
             "host %016" PRIX64 "  %" PRIu32 " bytes  <-  guest %016" PRIX64 "  %" PRIu32
             " bytes, %" PRIu32 " instructions%s",
             block->host_addr, block->host_size, block->guest_addr, block->guest_size,
             block->insn_count, block->step ? "  [step block]" : "");
    text_col(COL_HEADER, text);
    if (block->step && block->fresh)
        igTextDisabled("The target translated this block for the pane, as one step: it runs "
                       "the next step.");
    else if (block->step)
        igTextDisabled("The target is stepping, so it translated one guest instruction only.");
    else if (block->fresh)
        igTextDisabled("The target had no block here yet and translated this one for the pane.");
}

/* The row covers a guest address: its own, or one of several that the target folded into
 * the same host code. */
static bool row_holds(const dbg_jit_insn *row, uint64_t addr)
{
    if (row->kind != DBG_JIT_INSN || !addr)
        return false;
    return addr >= row->guest_addr && addr <= row->guest_last;
}

/* One host instruction. A row of the guest instruction at the pc gets the pc background and
 * the arrow; the tail rows (exit and helper stubs) belong to no guest instruction. */
static void draw_row(cpu_view *view, uint32_t i, uint64_t guest_pc, float line_h)
{
    const dbg_jit_insn *row;
    ImVec2              rmin;
    char                text[48];
    bool                selected;
    bool                is_pc;
    uint32_t            k;
    int                 n;

    row = &view->jit_insns[i];
    selected = row_holds(row, view->selected);
    is_pc = row_holds(row, guest_pc);
    igTableNextRow(0, 0);
    if (is_pc)
        igTableSetBgColor(ImGuiTableBgTarget_RowBg1, COL_PC_BG, -1);

    igTableSetColumnIndex(0);
    igPushID_Int((int)i);
    if (igSelectable_Bool("##row", selected, ImGuiSelectableFlags_SpanAllColumns, v2(0, 0)) &&
        row->kind == DBG_JIT_INSN)
        view_select(view, row->guest_addr, PANE_JIT);
    igPopID();
    rmin = igGetItemRectMin();
    if (is_pc && row->first)
        app_draw_pc_arrow(rmin, line_h);
    if ((view->scroll_mask & PANE_JIT) && selected && row->first)
        igSetScrollHereY(0.3f);

    snprintf(text, sizeof text, "%016" PRIX64, row->insn.addr);
    igTableSetColumnIndex(1);
    text_col(COL_ADDR, text);

    n = 0;
    for (k = 0; k < row->insn.len && n + 4 < (int)sizeof text; k++)
        n += snprintf(text + n, sizeof text - (size_t)n, "%02X ", row->insn.bytes[k]);
    text[n] = '\0';
    igTableSetColumnIndex(2);
    text_col(COL_DIM, text);

    igTableSetColumnIndex(3);
    if (row->insn.valid && row->kind == DBG_JIT_INSN)
        syntax_asm_draw(row->insn.text, flow_color(row->insn.flow));
    else
        text_col(COL_DIM, row->insn.text);
}

void pane_jit(app_state *app, cpu_view *view)
{
    ImGuiTableFlags flags = ImGuiTableFlags_ScrollY | ImGuiTableFlags_RowBg |
                            ImGuiTableFlags_Resizable | ImGuiTableFlags_BordersInnerV |
                            ImGuiTableFlags_SizingFixedFit;
    uint64_t        addr;
    uint64_t        guest_pc;
    float           line_h;
    uint32_t        i;

    if (!app->show_jit)
        return;
    if (!pane_begin(app, view, WIN_JIT, PANE_JIT, &app->show_jit)) {
        igEnd();
        view->scroll_mask &= ~PANE_JIT;
        return;
    }
    if (view_unavailable(app, view)) {
        igEnd();
        view->scroll_mask &= ~PANE_JIT;
        return;
    }
    if (!app->dbg || !dbg_target_supports(app->dbg, EM_CMD_JIT)) {
        igTextDisabled(app->dbg && dbg_target_has_jit(app->dbg)
                           ? "The target has a JIT, but it does not answer JIT queries."
                           : "The target has no JIT.");
        igEnd();
        view->scroll_mask &= ~PANE_JIT;
        return;
    }

    addr = jit_target(view);
    if (!addr) {
        igTextDisabled("No address is selected.");
        igEnd();
        view->scroll_mask &= ~PANE_JIT;
        return;
    }
    if (view->jit_stop != app->stop_count || view->jit_addr != addr)
        jit_fetch(app, view, addr);

    if (view->jit_status != DBG_OK) {
        igTextDisabled("Cannot read the host code: %s.", dbg_status_str(view->jit_status));
        igEnd();
        view->scroll_mask &= ~PANE_JIT;
        return;
    }
    if (view->jit_block.state != EM_JIT_READY || !view->jit_count) {
        igTextDisabled("%016" PRIX64 ": %s.", addr, state_text(view->jit_block.state));
        igEnd();
        view->scroll_mask &= ~PANE_JIT;
        return;
    }

    jit_header(view);
    guest_pc = view->have_last ? view->pc : 0;
    if (igBeginTable("jit", 4, flags, v2(0, 0), 0)) {
        line_h = igGetTextLineHeight();
        igTableSetupScrollFreeze(0, 1);
        igTableSetupColumn("", ImGuiTableColumnFlags_WidthFixed | ImGuiTableColumnFlags_NoResize,
                           line_h, 0);
        igTableSetupColumn("Address", ImGuiTableColumnFlags_WidthFixed, 0, 0);
        igTableSetupColumn("Bytes", ImGuiTableColumnFlags_WidthFixed, 0, 0);
        igTableSetupColumn("Instruction", ImGuiTableColumnFlags_WidthStretch, 0, 0);
        igTableHeadersRow();
        for (i = 0; i < view->jit_count; i++)
            draw_row(view, i, guest_pc, line_h);
        igEndTable();
    }
    view->scroll_mask &= ~PANE_JIT;
    igEnd();
}
