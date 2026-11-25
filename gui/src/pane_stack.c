/* Call Stack pane: frames from dbg_stack_walk, walked again after each refresh (stop or
 * command). Double-click a frame (or use its menu) to make it the selected frame: that
 * runs ".frame N" on the pane's processor, so its Locals, Watch, dv and dx evaluate in
 * that frame and its code panes show it (layout.c, follow_frame). */
#include "app.h"

#include <inttypes.h>
#include <stdio.h>
#include <string.h>

typedef struct stack_walk {
    app_state *app;
    cpu_view  *view;
} stack_walk;

static bool add_frame(void *user, const dbg_frame *frame)
{
    stack_walk *walk;
    cpu_view   *view;

    walk = (stack_walk *)user;
    view = walk->view;
    if (view->stack_count >= APP_FRAMES)
        return false;
    view->stack_frames[view->stack_count] = *frame;
    if (!dbg_frame_format(walk->app->dbg, frame, view->stack_sites[view->stack_count],
                          sizeof view->stack_sites[0]))
        snprintf(view->stack_sites[view->stack_count], sizeof view->stack_sites[0],
                 "0x%016" PRIx64, frame->pc);
    view->stack_count++;
    return true;
}

static void load_frames(app_state *app, cpu_view *view)
{
    stack_walk walk;

    view->stack_loaded = true;
    view->stack_count = 0;
    if (!view_bind(app, view))
        return;
    walk.app = app;
    walk.view = view;
    dbg_stack_walk(app->dbg, APP_FRAMES, add_frame, &walk);
}

static void switch_frame(app_state *app, cpu_view *view, uint32_t number)
{
    char line[32];

    snprintf(line, sizeof line, ".frame %x", number);
    app_exec(app, view, line);
}

static void copy_hex(uint64_t value)
{
    char text[24];

    snprintf(text, sizeof text, "%016" PRIX64, value);
    igSetClipboardText(text);
}

static void frame_menu(cpu_view *view, int index, int *switch_to)
{
    const dbg_frame *frame;

    if (!igBeginPopupContextItem("frame_menu", ImGuiPopupFlags_MouseButtonRight))
        return;
    frame = &view->stack_frames[index];
    if (igMenuItem_Bool("Switch to frame", "double-click", false,
                        frame->number != view->view_frame))
        *switch_to = (int)frame->number;
    igSeparator();
    if (igMenuItem_Bool("Copy call site", NULL, false, true))
        igSetClipboardText(view->stack_sites[index]);
    if (igMenuItem_Bool("Copy address", NULL, false, true))
        copy_hex(frame->pc);
    if (igMenuItem_Bool("Copy return address", NULL, false, frame->have_return))
        copy_hex(frame->return_addr);
    if (igMenuItem_Bool("Copy stack pointer", NULL, false, true))
        copy_hex(frame->sp);
    igEndPopup();
}

static void draw_frames(app_state *app, cpu_view *view)
{
    ImGuiTableFlags  flags;
    const dbg_frame *frame;
    char             text[24];
    uint32_t         selected;
    int              index;
    int              switch_to;

    switch_to = -1;
    selected = view->view_frame;
    flags = ImGuiTableFlags_ScrollY | ImGuiTableFlags_RowBg | ImGuiTableFlags_Resizable |
            ImGuiTableFlags_BordersInnerV | ImGuiTableFlags_SizingFixedFit;
    if (!igBeginTable("stack", 4, flags, v2(0, 0), 0))
        return;
    igTableSetupScrollFreeze(0, 1);
    igTableSetupColumn("#", ImGuiTableColumnFlags_WidthFixed, 0, 0);
    igTableSetupColumn("Call Site", ImGuiTableColumnFlags_WidthStretch, 0, 0);
    igTableSetupColumn("Child-SP", ImGuiTableColumnFlags_WidthFixed, 0, 0);
    igTableSetupColumn("Return Address", ImGuiTableColumnFlags_WidthFixed, 0, 0);
    igTableHeadersRow();

    for (index = 0; index < view->stack_count; index++) {
        frame = &view->stack_frames[index];
        igTableNextRow(0, 0);
        if (index == 0)
            igTableSetBgColor(ImGuiTableBgTarget_RowBg1, COL_PC_BG, -1);
        else if (frame->number == selected)
            igTableSetBgColor(ImGuiTableBgTarget_RowBg1, COL_FRAME_BG, -1);

        igTableSetColumnIndex(0);
        igPushID_Int(index);
        snprintf(text, sizeof text, "%02x", frame->number);
        if (igSelectable_Bool(text, frame->number == selected,
                              ImGuiSelectableFlags_SpanAllColumns |
                              ImGuiSelectableFlags_AllowDoubleClick, v2(0, 0)) &&
            igIsMouseDoubleClicked_Nil(ImGuiMouseButton_Left))
            switch_to = (int)frame->number;
        frame_menu(view, index, &switch_to);
        igPopID();

        igTableSetColumnIndex(1);
        igTextUnformatted(view->stack_sites[index], NULL);
        igTableSetColumnIndex(2);
        snprintf(text, sizeof text, "%016" PRIX64, frame->sp);
        text_col(COL_ADDR, text);
        igTableSetColumnIndex(3);
        if (frame->have_return) {
            snprintf(text, sizeof text, "%016" PRIX64, frame->return_addr);
            text_col(COL_ADDR, text);
        } else {
            igTextDisabled("-");
        }
    }
    if (view->stack_count && !view->stack_frames[view->stack_count - 1].have_caller_sp) {
        igTableNextRow(0, 0);
        igTableSetColumnIndex(1);
        igTextDisabled("(no unwind information below here: load the module's symbols with load)");
    }
    igEndTable();

    if (switch_to >= 0 && (uint32_t)switch_to != selected)
        switch_frame(app, view, (uint32_t)switch_to);
}

void pane_stack(app_state *app, cpu_view *view)
{
    if (!app->show_stack)
        return;
    if (!pane_begin(app, view, WIN_STACK, PANE_STACK, &app->show_stack)) {
        igEnd();
        return;
    }
    if (!view_unavailable(app, view)) {
        if (!view->stack_loaded)
            load_frames(app, view);
        draw_frames(app, view);
    }
    igEnd();
}
