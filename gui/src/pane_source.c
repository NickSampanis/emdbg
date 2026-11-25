/* Source pane: the source line of the selected address (the pc after a stop), from symbols
 * loaded with load. Click selects a line, double-click / F2 toggles a breakpoint on it,
 * Ctrl+F searches the file. */
#include "app.h"

#include <ctype.h>
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define TAB_WIDTH    4
#define MAX_BP_LINES 256

void source_free(cpu_view *view)
{
    free(view->src_text);
    free(view->src_lines);
    free(view->src_in_comment);
    view->src_text = NULL;
    view->src_lines = NULL;
    view->src_in_comment = NULL;
    view->src_line_count = 0;
}

static char *read_whole_file(const char *path, size_t *size)
{
    FILE *file;
    char *data;
    long  length;

    data = NULL;
    file = fopen(path, "rb");
    if (!file)
        return NULL;
    if (fseek(file, 0, SEEK_END) == 0) {
        length = ftell(file);
        if (length >= 0 && fseek(file, 0, SEEK_SET) == 0) {
            data = malloc((size_t)length + 1);
            if (data && fread(data, 1, (size_t)length, file) != (size_t)length) {
                free(data);
                data = NULL;
            }
            *size = (size_t)length;
        }
    }
    fclose(file);
    return data;
}

/* Reads the whole file, expands tabs and splits it into NUL-terminated lines. */
static bool source_load(cpu_view *view, const char *path)
{
    char    *raw;
    size_t   size;
    size_t   index;
    size_t   out;
    size_t   tabs;
    size_t   newlines;
    uint32_t count;
    uint32_t line;
    int      column;
    bool     in_comment;

    size = 0;
    out = 0;
    tabs = 0;
    newlines = 0;
    count = 1;
    column = 0;
    raw = read_whole_file(path, &size);
    if (!raw)
        return false;
    for (index = 0; index < size; index++) {
        tabs += raw[index] == '\t';
        newlines += raw[index] == '\n';
    }
    view->src_text = malloc(size + tabs * TAB_WIDTH + 1);
    view->src_lines = malloc((newlines + 1) * sizeof *view->src_lines);
    view->src_in_comment = malloc((newlines + 1) * sizeof *view->src_in_comment);
    if (!view->src_text || !view->src_lines || !view->src_in_comment) {
        free(raw);
        source_free(view);
        return false;
    }

    view->src_lines[0] = 0;
    for (index = 0; index < size; index++) {
        if (raw[index] == '\r')
            continue;
        if (raw[index] == '\n') {
            view->src_text[out++] = '\0';
            view->src_lines[count++] = (uint32_t)out;
            column = 0;
        } else if (raw[index] == '\t') {
            do {
                view->src_text[out++] = ' ';
                column++;
            } while (column % TAB_WIDTH);
        } else {
            view->src_text[out++] = raw[index];
            column++;
        }
    }
    view->src_text[out] = '\0';
    if (count > 1 && view->src_lines[count - 1] == out)   /* the file ends with a newline */
        count--;
    view->src_line_count = count;
    in_comment = false;
    for (line = 0; line < count; line++) {
        view->src_in_comment[line] = in_comment;
        in_comment = syntax_c_scan(view->src_text + view->src_lines[line], in_comment);
    }
    free(raw);
    return true;
}

/* A caller frame's line is the call's, and an inlined call's line is where it was inlined:
 * dbgeng works both out from the frame. */
static bool selection_source(app_state *app, cpu_view *view, dbg_source *location)
{
    if (view->view_frame && view->selected == view->frame_pc)
        return dbg_frame_source(app->dbg, &view->frame, location);
    if (view->have_last && view->selected == view->pc)
        return dbg_pc_source(app->dbg, view->cpu, view->pc, location);
    return dbg_source_at(app->dbg, view->selected, location);
}

/* Shows the file and line of the selected address. Returns the line to scroll to, or 0. */
static uint32_t follow_selection(app_state *app, cpu_view *view)
{
    dbg_source location;

    view->src_module_count = dbg_module_count(app->dbg);
    view->src_refresh = false;
    if (!selection_source(app, view, &location))
        return 0;
    if (strcmp(location.file, view->src_file) != 0) {
        source_free(view);
        snprintf(view->src_file, sizeof view->src_file, "%s", location.file);
        view->src_found = location.file_found && source_load(view, location.file);
    }
    view->src_sel_line = location.line;
    view->src_sel_anchor = location.line;
    return location.line;
}

/* The address whose module the shown file belongs to, so a module loaded twice resolves
 * lines in the copy being looked at. */
static uint64_t source_context(const cpu_view *view)
{
    return view->selected ? view->selected : view->pc;
}

static void toggle_line(app_state *app, cpu_view *view, uint32_t line)
{
    uint64_t addr;

    if (dbg_line_addr(app->dbg, view->src_file, line, source_context(view), &addr) == DBG_OK)
        app_toggle_bp(app, addr);
    else
        app_log(app, DBG_OUT_ERROR, "no code at or after this line\n");
}

/* Click selects a line (and its address); Shift+click extends the range for copying. */
static void select_line(app_state *app, cpu_view *view, uint32_t line, bool extend)
{
    uint64_t addr;

    view->src_sel_line = line;
    if (!extend || !view->src_sel_anchor)
        view->src_sel_anchor = line;
    if (dbg_line_addr(app->dbg, view->src_file, line, source_context(view), &addr) == DBG_OK)
        view_select(view, addr, PANE_SOURCE);
}

static bool line_selected(const cpu_view *view, uint32_t line)
{
    uint32_t first;
    uint32_t last;

    if (!view->src_sel_line || !view->src_sel_anchor)
        return false;
    first = view->src_sel_anchor < view->src_sel_line ? view->src_sel_anchor : view->src_sel_line;
    last = view->src_sel_anchor < view->src_sel_line ? view->src_sel_line : view->src_sel_anchor;
    return line >= first && line <= last;
}

static void copy_lines(cpu_view *view)
{
    char    *text;
    size_t   len;
    size_t   line_len;
    uint32_t first;
    uint32_t last;
    uint32_t line;

    len = 0;
    if (!view->src_sel_line || !view->src_sel_anchor)
        return;
    first = view->src_sel_anchor < view->src_sel_line ? view->src_sel_anchor : view->src_sel_line;
    last = view->src_sel_anchor < view->src_sel_line ? view->src_sel_line : view->src_sel_anchor;
    if (last > view->src_line_count)
        last = view->src_line_count;
    for (line = first; line <= last; line++)
        len += strlen(view->src_text + view->src_lines[line - 1]) + 1;
    text = malloc(len + 1);
    if (!text)
        return;
    len = 0;
    for (line = first; line <= last; line++) {
        line_len = strlen(view->src_text + view->src_lines[line - 1]);
        memcpy(text + len, view->src_text + view->src_lines[line - 1], line_len);
        len += line_len;
        text[len++] = '\n';
    }
    text[len] = '\0';
    igSetClipboardText(text);
    free(text);
}

static bool is_word_char(char ch)
{
    return isalnum((unsigned char)ch) || ch == '_';
}

/* The identifier at horizontal offset x (pixels) into text, or "" if there is none. */
static void word_at(const char *text, float x, char *word, size_t cap)
{
    size_t length;
    size_t index;
    size_t start;
    size_t end;

    word[0] = '\0';
    length = strlen(text);
    if (x < 0)
        return;
    for (index = 0; index < length; index++)
        if (igCalcTextSize(text, text + index + 1, false, -1.0f).x > x)
            break;
    if (index >= length || !is_word_char(text[index]))
        return;
    start = index;
    while (start > 0 && is_word_char(text[start - 1]))
        start--;
    end = index;
    while (end < length && is_word_char(text[end]))
        end++;
    if (end - start >= cap)
        end = start + cap - 1;
    memcpy(word, text + start, end - start);
    word[end - start] = '\0';
}

static void insert_in_command(app_state *app, const char *word)
{
    size_t len;

    len = strlen(app->cmd_input);
    snprintf(app->cmd_input + len, sizeof app->cmd_input - len, "%s%s",
             len && app->cmd_input[len - 1] != ' ' ? " " : "", word);
}

/* Right-click menu: the word under the mouse, then the selected lines and the breakpoint of
 * the clicked line. */
static void source_menu(app_state *app, cpu_view *view)
{
    char     label[192];
    char     command[160];
    uint64_t addr;
    bool     known;

    if (!igBeginPopup("source_menu", 0))
        return;
    if (view->src_word[0]) {
        snprintf(label, sizeof label, "Copy \"%s\"", view->src_word);
        if (igMenuItem_Bool(label, NULL, false, true))
            igSetClipboardText(view->src_word);
        snprintf(label, sizeof label, "Insert \"%s\" in the command line", view->src_word);
        if (igMenuItem_Bool(label, NULL, false, true))
            insert_in_command(app, view->src_word);
        known = dbg_sym_addr(app->dbg, view->src_word, strlen(view->src_word), &addr);
        snprintf(label, sizeof label, "Breakpoint on %s", view->src_word);
        if (igMenuItem_Bool(label, NULL, false, known)) {
            snprintf(command, sizeof command, "bp %s", view->src_word);
            app_exec(app, view, command);
        }
        igSeparator();
    }
    if (igMenuItem_Bool(view->src_sel_anchor != view->src_sel_line ? "Copy lines" : "Copy line",
                        "Ctrl+C", false, true))
        copy_lines(view);
    igSeparator();
    if (dbg_line_addr(app->dbg, view->src_file, view->src_menu_line, source_context(view),
                      &addr) == DBG_OK)
        app_bp_menu_items(app, view, addr);
    else
        igMenuItem_Bool("No code at or after this line", NULL, false, false);
    igEndPopup();
}

/* Lines of the shown file that have exec breakpoints, with a copy of each breakpoint. */
static int collect_bp_lines(app_state *app, cpu_view *view, uint32_t *lines, dbg_bp *bps)
{
    const dbg_bp *bp;
    dbg_source    location;
    int           count;
    int           index;

    count = 0;
    for (index = 0; index < dbg_bp_count(app->dbg) && count < MAX_BP_LINES; index++) {
        bp = dbg_bp_get(app->dbg, index);
        if (bp->type != EM_BP_EXEC || !dbg_source_at(app->dbg, bp->addr, &location) ||
            strcmp(location.file, view->src_file))
            continue;
        lines[count] = location.line;
        bps[count] = *bp;
        count++;
    }
    return count;
}

/* Several breakpoints on one line: show the one that matters most to this processor. */
static int bp_rank(const dbg_bp *bp, uint16_t cpu)
{
    return app_bp_stops(bp, cpu) ? 2 : bp->enabled ? 1 : 0;
}

static uint32_t pc_line_in_file(app_state *app, cpu_view *view)
{
    dbg_source location;

    if (!app_cpu_stopped(app, view->cpu) ||
        !dbg_pc_source(app->dbg, view->cpu, view->pc, &location) ||
        strcmp(location.file, view->src_file))
        return 0;
    return location.line;
}

static uint32_t frame_line_in_file(app_state *app, cpu_view *view)
{
    dbg_source location;

    if (!app_cpu_stopped(app, view->cpu) ||
        !dbg_frame_source(app->dbg, &view->frame, &location) ||
        strcmp(location.file, view->src_file))
        return 0;
    return location.line;
}

static bool line_has(const char *line, const char *text)
{
    size_t len;
    size_t index;

    len = strlen(text);
    for (; *line; line++) {
        for (index = 0; index < len && line[index]; index++)
            if (tolower((unsigned char)line[index]) != tolower((unsigned char)text[index]))
                break;
        if (index == len)
            return true;
    }
    return false;
}

/* The next line after from (step 1) or before it (step -1) containing text, any case,
 * wrapping around the file. 0 = none. */
static uint32_t find_line(const cpu_view *view, const char *text, uint32_t from, int step)
{
    uint32_t count;
    uint32_t line;
    uint32_t tried;

    count = view->src_line_count;
    if (!text[0] || !count)
        return 0;
    line = from;
    if (line < 1 || line > count)
        line = step > 0 ? count : 1;
    for (tried = 0; tried < count; tried++) {
        line = step > 0 ? line % count + 1 : line > 1 ? line - 1 : count;
        if (line_has(view->src_text + view->src_lines[line - 1], text))
            return line;
    }
    return 0;
}

/* Ctrl+F bar. Typing searches from the selected line; Enter / F3 finds the next match,
 * Shift+Enter / Shift+F3 the previous one, Esc closes. Returns the line found, or 0. */
static uint32_t find_bar(cpu_view *view, bool focused)
{
    uint32_t found;
    uint32_t from;
    int      step;
    bool     shift;

    step = 0;
    found = 0;
    shift = igGetIO_Nil()->KeyShift;
    if (focused && igIsKeyChordPressed_Nil(ImGuiMod_Ctrl | ImGuiKey_F)) {
        view->src_find_open = true;
        view->src_find_focus = true;
    }
    if (!view->src_find_open)
        return 0;
    if (focused && igIsKeyPressed_Bool(ImGuiKey_Escape, false)) {
        view->src_find_open = false;
        return 0;
    }
    if (focused && igIsKeyPressed_Bool(ImGuiKey_F3, false))
        step = shift ? -1 : 1;

    igTextUnformatted("Find", NULL);
    igSameLine(0, -1);
    igSetNextItemWidth(igGetFontSize() * 16);
    if (view->src_find_focus) {
        igSetKeyboardFocusHere(0);
        view->src_find_focus = false;
    }
    if (igInputText("##find", view->src_find, sizeof view->src_find,
                    ImGuiInputTextFlags_EnterReturnsTrue, NULL, NULL)) {
        step = shift ? -1 : 1;
        view->src_find_focus = true;            /* Enter leaves the box: keep typing */
    }
    igSameLine(0, -1);
    if (igArrowButton("##find_prev", ImGuiDir_Up))
        step = -1;
    igSameLine(0, -1);
    if (igArrowButton("##find_next", ImGuiDir_Down))
        step = 1;
    igSameLine(0, -1);
    if (igSmallButton("x"))
        view->src_find_open = false;
    if (view->src_find_missing && view->src_find[0]) {
        igSameLine(0, -1);
        text_col(COL_DIM, "not found");
    }

    if (strcmp(view->src_find, view->src_find_last)) {
        /* Typing: the selected line itself may match. */
        snprintf(view->src_find_last, sizeof view->src_find_last, "%s", view->src_find);
        from = view->src_sel_line ? view->src_sel_line - 1 : 0;
        found = find_line(view, view->src_find, from, 1);
    } else if (step) {
        found = find_line(view, view->src_find, view->src_sel_line, step);
    } else {
        return 0;
    }
    view->src_find_missing = !found;
    return found;
}

/* Draws the file; returns the line double-clicked, or 0. */
static uint32_t draw_lines(app_state *app, cpu_view *view, uint32_t scroll_line)
{
    ImGuiTableFlags   flags;
    ImGuiListClipper *clipper;
    uint32_t          bp_lines[MAX_BP_LINES];
    dbg_bp            bp_list[MAX_BP_LINES];
    int               bp_count;
    int               bp_index;
    int               index;
    int               row;
    uint32_t          pc_line;
    uint32_t          frame_line;
    uint32_t          line;
    uint32_t          toggle;
    float             line_height;
    float             text_x;
    ImVec2            row_min;
    char              number[16];
    bool              right_clicked;
    bool              open_menu;
    bool              hover_pushed;

    toggle = 0;
    open_menu = false;
    flags = ImGuiTableFlags_ScrollY | ImGuiTableFlags_RowBg | ImGuiTableFlags_BordersInnerV |
            ImGuiTableFlags_SizingFixedFit;
    pc_line = view->have_last ? pc_line_in_file(app, view) : 0;
    frame_line = view->view_frame ? frame_line_in_file(app, view) : 0;
    bp_count = collect_bp_lines(app, view, bp_lines, bp_list);
    if (!igBeginTable("source", 3, flags, v2(0, 0), 0))
        return 0;
    line_height = igGetTextLineHeight();
    igTableSetupColumn("", ImGuiTableColumnFlags_WidthFixed | ImGuiTableColumnFlags_NoResize,
                       line_height, 0);
    igTableSetupColumn("Line", ImGuiTableColumnFlags_WidthFixed, 0, 0);
    igTableSetupColumn("Text", ImGuiTableColumnFlags_WidthStretch, 0, 0);

    clipper = ImGuiListClipper_ImGuiListClipper();
    ImGuiListClipper_Begin(clipper, (int)view->src_line_count, -1.0f);
    if (scroll_line && scroll_line <= view->src_line_count)
        ImGuiListClipper_IncludeItemByIndex(clipper, (int)scroll_line - 1);
    while (ImGuiListClipper_Step(clipper)) {
        for (row = clipper->DisplayStart; row < clipper->DisplayEnd; row++) {
            line = (uint32_t)row + 1;
            bp_index = -1;
            for (index = 0; index < bp_count; index++)
                if (bp_lines[index] == line &&
                    (bp_index < 0 || bp_rank(&bp_list[index], view->cpu) >
                                         bp_rank(&bp_list[bp_index], view->cpu)))
                    bp_index = index;

            igTableNextRow(0, 0);
            if (line == pc_line)
                igTableSetBgColor(ImGuiTableBgTarget_RowBg1, COL_PC_BG, -1);
            else if (line == frame_line)
                igTableSetBgColor(ImGuiTableBgTarget_RowBg1, COL_FRAME_BG, -1);
            else if (bp_index >= 0 && app_bp_stops(&bp_list[bp_index], view->cpu))
                igTableSetBgColor(ImGuiTableBgTarget_RowBg1, COL_BP_BG, -1);

            igTableSetColumnIndex(0);
            igPushID_Int(row);
            hover_pushed = app_row_hover_begin(app, line_selected(view, line));
            igSelectable_Bool("##row", line_selected(view, line),
                              ImGuiSelectableFlags_SpanAllColumns, v2(0, 0));
            app_row_hover_end(hover_pushed);
            row_min = igGetItemRectMin();
            right_clicked = igIsItemClicked(ImGuiMouseButton_Right);
            if (igIsItemClicked(ImGuiMouseButton_Left)) {
                select_line(app, view, line, igGetIO_Nil()->KeyShift);
                view->src_dragging = true;
            } else if (view->src_dragging && line != view->src_sel_line &&
                       igIsItemHovered(ImGuiHoveredFlags_AllowWhenBlockedByActiveItem)) {
                view->src_sel_line = line;
            }
            if (igIsItemHovered(0) && igIsMouseDoubleClicked_Nil(ImGuiMouseButton_Left))
                toggle = line;
            igPopID();
            if (bp_index >= 0)
                app_draw_bp_mark(row_min, line_height, &bp_list[bp_index], view->cpu);
            if (line == pc_line)
                app_draw_pc_arrow(row_min, line_height);
            else if (line == frame_line)
                app_draw_frame_arrow(row_min, line_height);
            if (line == scroll_line)
                igSetScrollHereY(0.3f);

            snprintf(number, sizeof number, "%u", line);
            igTableSetColumnIndex(1);
            text_col(COL_DIM, number);
            igTableSetColumnIndex(2);
            text_x = igGetCursorScreenPos().x;
            syntax_c_draw(view->src_text + view->src_lines[row], view->src_in_comment[row]);
            if (right_clicked) {
                word_at(view->src_text + view->src_lines[row], igGetMousePos().x - text_x,
                        view->src_word, sizeof view->src_word);
                view->src_menu_line = line;
                if (!line_selected(view, line))
                    select_line(app, view, line, false);
                open_menu = true;
            }
        }
    }
    ImGuiListClipper_End(clipper);
    ImGuiListClipper_destroy(clipper);
    if (!igIsMouseDown_Nil(ImGuiMouseButton_Left))
        view->src_dragging = false;
    if (open_menu)
        igOpenPopup_Str("source_menu", 0);
    source_menu(app, view);
    igEndTable();
    return toggle;
}

void pane_source(app_state *app, cpu_view *view)
{
    uint32_t scroll_line;
    uint32_t toggle;
    uint32_t found;
    bool     focused;

    scroll_line = 0;
    toggle = 0;
    if (!app->show_source)
        return;
    if (!pane_begin(app, view, WIN_SOURCE, PANE_SOURCE, &app->show_source) || !app->dbg) {
        igEnd();
        view->scroll_mask &= ~PANE_SOURCE;
        return;
    }

    if ((view->scroll_mask & PANE_SOURCE) || view->src_refresh ||
        view->src_module_count != dbg_module_count(app->dbg))
        scroll_line = follow_selection(app, view);
    view->scroll_mask &= ~PANE_SOURCE;

    if (!view->src_file[0]) {
        if (dbg_module_count(app->dbg))
            igTextDisabled("No source line for %016" PRIx64 ".", view->selected);
        else
            igTextDisabled("No symbols. Load them with load <file> <base | start end>.");
    } else if (!view->src_found) {
        igTextWrapped("Source file not found: %s", view->src_file);
        if (igButton("Set source folders...", v2(0, 0)))
            app->open_paths = true;
    } else {
        focused = igIsWindowFocused(ImGuiFocusedFlags_RootAndChildWindows);
        found = find_bar(view, focused);
        if (found) {
            view->src_sel_line = found;
            view->src_sel_anchor = found;
            scroll_line = found;
        }
        toggle = draw_lines(app, view, scroll_line);
        /* Not while typing in the find box: there Ctrl+C copies its text. */
        if (focused && !igIsAnyItemActive()) {
            if (igIsKeyChordPressed_Nil(ImGuiKey_F2) && view->src_sel_line)
                toggle = view->src_sel_line;
            if (igIsKeyChordPressed_Nil(ImGuiMod_Ctrl | ImGuiKey_C))
                copy_lines(view);
        }
    }
    igEnd();

    /* After the table: the command may change breakpoints and the selection. */
    if (toggle)
        toggle_line(app, view, toggle);
}
