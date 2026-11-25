#include "app.h"

#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void log_line(app_state *app, dbg_out_kind kind, const char *text, size_t len)
{
    int slot;

    if (app->log_count < APP_LOG_LINES) {
        slot = (app->log_first + app->log_count++) % APP_LOG_LINES;
    } else {
        slot = app->log_first;
        app->log_first = (app->log_first + 1) % APP_LOG_LINES;
    }
    if (len >= APP_LOG_LINE_SIZE)
        len = APP_LOG_LINE_SIZE - 1;
    memcpy(app->log[slot], text, len);
    app->log[slot][len] = '\0';
    app->log_kind[slot] = kind;
    app->log_scroll = true;
    app->log_total++;
}

void app_log(app_state *app, dbg_out_kind kind, const char *text)
{
    const char *nl;

    while (*text) {
        nl = strchr(text, '\n');
        if (!nl) {
            log_line(app, kind, text, strlen(text));
            break;
        }
        log_line(app, kind, text, (size_t)(nl - text));
        text = nl + 1;
    }
}

/* --- command history -------------------------------------------------------------------- */

static const char *history_at(const app_state *app, int i)
{
    return app->history[(app->hist_first + i) % APP_HISTORY];
}

/* Remember a typed command; skips blank lines and repeats of the last entry. */
static void history_add(app_state *app, const char *line)
{
    int slot;

    app->hist_pos = -1;
    if (!line[0] || (app->hist_count && !strcmp(history_at(app, app->hist_count - 1), line)))
        return;
    if (app->hist_count < APP_HISTORY) {
        slot = (app->hist_first + app->hist_count++) % APP_HISTORY;
    } else {
        slot = app->hist_first;
        app->hist_first = (app->hist_first + 1) % APP_HISTORY;
    }
    snprintf(app->history[slot], sizeof app->history[slot], "%s", line);
}

/* Up / Down in the command input walk the history; Down past the newest gives an
 * empty line. */
static int history_callback(ImGuiInputTextCallbackData *data)
{
    app_state *app = (app_state *)data->UserData;
    int        pos = app->hist_pos;

    if (data->EventFlag != ImGuiInputTextFlags_CallbackHistory)
        return 0;
    if (data->EventKey == ImGuiKey_UpArrow) {
        if (pos == -1)
            pos = app->hist_count - 1;          /* stays -1 when the history is empty */
        else if (pos > 0)
            pos--;
    } else if (data->EventKey == ImGuiKey_DownArrow) {
        if (pos != -1 && ++pos >= app->hist_count)
            pos = -1;
    }
    if (pos == app->hist_pos)
        return 0;
    app->hist_pos = pos;
    ImGuiInputTextCallbackData_DeleteChars(data, 0, data->BufTextLen);
    ImGuiInputTextCallbackData_InsertChars(data, 0, pos == -1 ? "" : history_at(app, pos), NULL);
    return 0;
}

/* --- pane ------------------------------------------------------------------------------- */

static ImU32 kind_color(dbg_out_kind kind)
{
    switch (kind) {
    case DBG_OUT_ECHO:   return COL_DIM;
    case DBG_OUT_ERROR:  return COL_ERROR;
    case DBG_OUT_TARGET: return COL_TARGET;
    case DBG_OUT_SOURCE_LINK:
    case DBG_OUT_NORMAL: break;
    }
    return igGetColorU32_Col(ImGuiCol_Text, 1.0f);
}

/* --- log selection and copy ------------------------------------------------------------- */

/* The log is drawn in a monospace font, so a column is a character: the mouse maps to a
 * line and column directly. Drag selects text, Shift+click extends, double-click selects a
 * word, triple-click a line. */

#define LOG_PREVIEW 40            /* characters of a command shown in a menu label */

/* Number of the index-th visible line, stable while the ring buffer wraps. */
static uint64_t log_number(const app_state *app, int index)
{
    return app->log_total - (uint64_t)app->log_count + (uint64_t)index;
}

/* Ring slot of a line number, or -1 if the line is no longer kept. */
static int log_slot(const app_state *app, uint64_t number)
{
    uint64_t first;

    first = app->log_total - (uint64_t)app->log_count;
    if (number < first || number >= app->log_total)
        return -1;
    return (app->log_first + (int)(number - first)) % APP_LOG_LINES;
}

static const char *log_text(const app_state *app, uint64_t number)
{
    int slot;

    slot = log_slot(app, number);
    return slot < 0 ? "" : app->log[slot];
}

static int pos_compare(log_pos a, log_pos b)
{
    if (a.line != b.line)
        return a.line < b.line ? -1 : 1;
    return a.col < b.col ? -1 : a.col > b.col;
}

static bool sel_empty(const app_state *app)
{
    return !app->log_has_sel || !pos_compare(app->log_sel_anchor, app->log_sel_end);
}

/* The selection with start before end. */
static void sel_ordered(const app_state *app, log_pos *start, log_pos *end)
{
    if (pos_compare(app->log_sel_anchor, app->log_sel_end) <= 0) {
        *start = app->log_sel_anchor;
        *end = app->log_sel_end;
    } else {
        *start = app->log_sel_end;
        *end = app->log_sel_anchor;
    }
}

/* Columns [first, last) of a line that are selected; continues tells whether the line's
 * end is selected too (the selection goes on to the next line). */
static bool sel_columns(const app_state *app, uint64_t number, int len, int *first, int *last,
                        bool *continues)
{
    log_pos start;
    log_pos end;

    if (sel_empty(app))
        return false;
    sel_ordered(app, &start, &end);
    if (number < start.line || number > end.line)
        return false;
    *first = number == start.line ? start.col : 0;
    *last = number == end.line ? end.col : len;
    *continues = number != end.line;
    if (*first > len)
        *first = len;
    if (*last > len)
        *last = len;
    return *last > *first || *continues;
}

/* Copies the selected text (or every line) to the clipboard. */
static void log_copy(app_state *app, bool all)
{
    const char *line;
    char       *text;
    size_t      len;
    int         index;
    int         first;
    int         last;
    bool        continues;

    len = 0;
    text = malloc((size_t)app->log_count * (APP_LOG_LINE_SIZE + 1) + 1);
    if (!text)
        return;
    for (index = 0; index < app->log_count; index++) {
        line = log_text(app, log_number(app, index));
        if (all) {
            first = 0;
            last = (int)strlen(line);
            continues = true;
        } else if (!sel_columns(app, log_number(app, index), (int)strlen(line), &first, &last,
                                &continues)) {
            continue;
        }
        memcpy(text + len, line + first, (size_t)(last - first));
        len += (size_t)(last - first);
        if (continues)
            text[len++] = '\n';
    }
    text[len] = '\0';
    igSetClipboardText(text);
    free(text);
}

static void log_select_all(app_state *app)
{
    if (!app->log_count)
        return;
    app->log_sel_anchor.line = log_number(app, 0);
    app->log_sel_anchor.col = 0;
    app->log_sel_end.line = log_number(app, app->log_count - 1);
    app->log_sel_end.col = (int)strlen(log_text(app, app->log_sel_end.line));
    app->log_has_sel = true;
}

static bool is_space(char ch)
{
    return ch == ' ' || ch == '\t';
}

/* Double-click: the run of non-blank characters at pos. */
static void select_word(app_state *app, log_pos pos)
{
    const char *line;
    int         len;
    int         start;
    int         end;

    line = log_text(app, pos.line);
    len = (int)strlen(line);
    start = pos.col;
    if (start >= len || is_space(line[start]))
        start--;
    if (start < 0 || is_space(line[start]))
        return;
    end = start;
    while (start > 0 && !is_space(line[start - 1]))
        start--;
    while (end < len && !is_space(line[end]))
        end++;
    app->log_sel_anchor.line = app->log_sel_end.line = pos.line;
    app->log_sel_anchor.col = start;
    app->log_sel_end.col = end;
    app->log_has_sel = true;
}

static void select_line(app_state *app, uint64_t number)
{
    app->log_sel_anchor.line = app->log_sel_end.line = number;
    app->log_sel_anchor.col = 0;
    app->log_sel_end.col = (int)strlen(log_text(app, number));
    app->log_has_sel = true;
}

/* The command in a log line: an echoed command without its "> ", or the text before a
 * "; comment" (find prints "load <name> <base>   ; <file>"). False if there is none. */
static bool line_command(const app_state *app, uint64_t number, char *command, size_t cap)
{
    const char *line;
    const char *end;
    int         slot;

    slot = log_slot(app, number);
    if (slot < 0)
        return false;
    line = app->log[slot];
    if (app->log_kind[slot] == DBG_OUT_ECHO && !strncmp(line, "> ", 2)) {
        line += 2;
        end = line + strlen(line);
    } else {
        end = strchr(line, ';');
        if (!end)
            end = line + strlen(line);
    }
    while (line < end && is_space(*line))
        line++;
    while (end > line && is_space(end[-1]))
        end--;
    if (end == line || (size_t)(end - line) >= cap)
        return false;
    memcpy(command, line, (size_t)(end - line));
    command[end - line] = '\0';
    return true;
}

/* The selected text if it is on one line, else the clicked line's command. */
static bool menu_command(const app_state *app, char *command, size_t cap)
{
    log_pos start;
    log_pos end;

    if (sel_empty(app))
        return line_command(app, app->log_menu_line, command, cap);
    sel_ordered(app, &start, &end);
    if (start.line != end.line || (size_t)(end.col - start.col) >= cap)
        return line_command(app, app->log_menu_line, command, cap);
    memcpy(command, log_text(app, start.line) + start.col, (size_t)(end.col - start.col));
    command[end.col - start.col] = '\0';
    return command[0] != '\0';
}

static void put_in_command_line(app_state *app, const char *command)
{
    snprintf(app->cmd_input, sizeof app->cmd_input, "%s", command);
    app->cmd_focus = true;
}

static void log_menu(app_state *app)
{
    char command[256];
    char label[96];
    bool have_command;

    if (!igBeginPopupContextWindow("log_menu", ImGuiPopupFlags_MouseButtonRight))
        return;
    have_command = menu_command(app, command, sizeof command);
    if (igMenuItem_Bool("Copy", "Ctrl+C", false, !sel_empty(app)))
        log_copy(app, false);
    if (igMenuItem_Bool("Copy line", NULL, false, log_slot(app, app->log_menu_line) >= 0))
        igSetClipboardText(log_text(app, app->log_menu_line));
    if (have_command) {
        snprintf(label, sizeof label, "Copy \"%.*s%s\"", LOG_PREVIEW, command,
                 strlen(command) > LOG_PREVIEW ? "..." : "");
        if (strcmp(command, log_text(app, app->log_menu_line)) &&
            igMenuItem_Bool(label, NULL, false, true))
            igSetClipboardText(command);
        snprintf(label, sizeof label, "Put \"%.*s%s\" in the command line", LOG_PREVIEW, command,
                 strlen(command) > LOG_PREVIEW ? "..." : "");
        if (igMenuItem_Bool(label, NULL, false, true))
            put_in_command_line(app, command);
    }
    igSeparator();
    if (igMenuItem_Bool("Copy all", NULL, false, app->log_count > 0))
        log_copy(app, true);
    if (igMenuItem_Bool("Select all", "Ctrl+A", false, app->log_count > 0))
        log_select_all(app);
    igSeparator();
    if (igMenuItem_Bool("Clear", NULL, false, app->log_count > 0))
        app_exec(app, NULL, "clear");
    igEndPopup();
}

/* Where the mouse is in the text: origin is the first line's top-left on screen. */
static log_pos pos_at(const app_state *app, ImVec2 origin, float line_h, float char_w)
{
    ImVec2  mouse;
    log_pos pos;
    int     index;
    int     len;

    mouse = igGetMousePos();
    index = (int)floorf((mouse.y - origin.y) / line_h);
    if (index < 0)
        index = 0;
    if (index >= app->log_count)
        index = app->log_count - 1;
    pos.line = log_number(app, index);
    len = (int)strlen(log_text(app, pos.line));
    pos.col = (int)floorf((mouse.x - origin.x) / char_w + 0.5f);
    if (pos.col < 0)
        pos.col = 0;
    if (pos.col > len)
        pos.col = len;
    return pos;
}

static void log_mouse(app_state *app, ImVec2 origin, float line_h, float char_w)
{
    ImGuiWindow *window;
    ImVec2       mouse;
    log_pos      pos;
    bool         inside;
    int          clicks;

    if (!app->log_count)
        return;
    window = igGetCurrentWindow();
    mouse = igGetMousePos();
    inside = igIsWindowHovered(0) && mouse.x >= window->InnerRect.Min.x &&
             mouse.x < window->InnerRect.Max.x && mouse.y >= window->InnerRect.Min.y &&
             mouse.y < window->InnerRect.Max.y;
    pos = pos_at(app, origin, line_h, char_w);
    if (inside && igIsMouseClicked_Bool(ImGuiMouseButton_Left, false)) {
        clicks = igGetMouseClickedCount(ImGuiMouseButton_Left);
        if (clicks == 2) {
            select_word(app, pos);
        } else if (clicks >= 3) {
            select_line(app, pos.line);
        } else {
            if (!igGetIO_Nil()->KeyShift || !app->log_has_sel)
                app->log_sel_anchor = pos;
            app->log_sel_end = pos;
            app->log_has_sel = true;
            app->log_dragging = true;
        }
    }
    if (inside && igIsMouseClicked_Bool(ImGuiMouseButton_Right, false))
        app->log_menu_line = pos.line;
    if (!igIsMouseDown_Nil(ImGuiMouseButton_Left)) {
        app->log_dragging = false;
        return;
    }
    if (!app->log_dragging)
        return;
    app->log_sel_end = pos;
    if (mouse.y < window->InnerRect.Min.y)
        igSetScrollY_Float(igGetScrollY() - line_h);
    else if (mouse.y > window->InnerRect.Max.y)
        igSetScrollY_Float(igGetScrollY() + line_h);
}

/* A DBG_OUT_SOURCE_LINK line, "<expr> [<file> @ <line>]:" (u prints one where the source
 * is known): the bracketed part is drawn as a link; clicking it shows <expr> in the code
 * panes (app_goto). A drag that starts on it still selects text. */
static void link_row(app_state *app, const char *line, ImVec2 at, float line_h, float char_w)
{
    const char *open;
    const char *close;
    const char *expr_end;
    ImDrawList *draw_list;
    ImVec2      mouse;
    ImVec2      min;
    ImVec2      max;
    char        expr[APP_EXPR_SIZE];
    bool        hovered;

    open = strrchr(line, '[');
    if (!open) {
        igTextUnformatted(line, NULL);
        return;
    }
    close = strchr(open, ']');
    close = close ? close + 1 : open + strlen(open);
    expr_end = open;
    while (expr_end > line && is_space(expr_end[-1]))
        expr_end--;

    igTextUnformatted(line, open);
    igSameLine(0, 0);
    igPushStyleColor_U32(ImGuiCol_Text, COL_LINK);
    igTextUnformatted(open, close);
    igPopStyleColor(1);
    if (*close) {
        igSameLine(0, 0);
        igTextUnformatted(close, NULL);
    }

    min = v2(at.x + (float)(open - line) * char_w, at.y);
    max = v2(at.x + (float)(close - line) * char_w, at.y + line_h);
    mouse = igGetMousePos();
    hovered = igIsWindowHovered(0) && mouse.x >= min.x && mouse.x < max.x &&
              mouse.y >= min.y && mouse.y < max.y;
    if (!hovered || expr_end == line || (size_t)(expr_end - line) >= sizeof expr)
        return;
    draw_list = igGetWindowDrawList();
    ImDrawList_AddLine(draw_list, v2(min.x, min.y + igGetFontSize()),
                       v2(max.x, min.y + igGetFontSize()), COL_LINK, 1.0f);
    igSetMouseCursor(ImGuiMouseCursor_Hand);
    memcpy(expr, line, (size_t)(expr_end - line));
    expr[expr_end - line] = '\0';
    igSetTooltip("Show %s in the Disassembly and Source panes", expr);
    if (igIsMouseReleased_Nil(ImGuiMouseButton_Left) &&
        !igIsMouseDragPastThreshold(ImGuiMouseButton_Left, -1.0f))
        app_goto(app, app_view(app, app->active), expr);
}

/* One log line: the selection's background, then the coloured text. */
static void log_row(app_state *app, int index, float line_h, float char_w)
{
    ImDrawList *draw_list;
    const char *line;
    uint64_t    number;
    ImVec2      at;
    int         first;
    int         last;
    int         slot;
    bool        continues;

    number = log_number(app, index);
    slot = log_slot(app, number);
    line = app->log[slot];
    at = igGetCursorScreenPos();
    if (sel_columns(app, number, (int)strlen(line), &first, &last, &continues)) {
        draw_list = igGetWindowDrawList();
        ImDrawList_AddRectFilled(draw_list, v2(at.x + (float)first * char_w, at.y),
                                 v2(at.x + (float)last * char_w + (continues ? char_w * 0.5f : 0),
                                    at.y + line_h),
                                 igGetColorU32_Col(ImGuiCol_TextSelectedBg, 1.0f), 0, 0);
    }
    if (app->log_kind[slot] == DBG_OUT_SOURCE_LINK)
        link_row(app, line, at, line_h, char_w);
    else
        text_col(kind_color(app->log_kind[slot]), line[0] ? line : " ");
}

static void log_view(app_state *app)
{
    ImGuiListClipper *clipper;
    ImVec2            origin;
    float             line_h;
    float             char_w;
    int               index;

    origin = igGetCursorScreenPos();
    line_h = igGetTextLineHeightWithSpacing();
    char_w = igCalcTextSize("M", NULL, false, -1.0f).x;
    log_mouse(app, origin, line_h, char_w);

    clipper = ImGuiListClipper_ImGuiListClipper();
    ImGuiListClipper_Begin(clipper, app->log_count, line_h);
    while (ImGuiListClipper_Step(clipper))
        for (index = clipper->DisplayStart; index < clipper->DisplayEnd; index++)
            log_row(app, index, line_h, char_w);
    ImGuiListClipper_End(clipper);
    ImGuiListClipper_destroy(clipper);

    log_menu(app);
    if (igIsWindowFocused(0)) {
        if (igIsKeyChordPressed_Nil(ImGuiMod_Ctrl | ImGuiKey_C) && !sel_empty(app))
            log_copy(app, false);
        if (igIsKeyChordPressed_Nil(ImGuiMod_Ctrl | ImGuiKey_A))
            log_select_all(app);
    }
    /* After the clipper the cursor is past the last line: scroll it to the bottom. */
    if (app->log_scroll)
        igSetScrollHereY(1.0f);
    app->log_scroll = false;
}

void pane_command(app_state *app)
{
    float input_h;

    if (!app->show_cmd)
        return;
    if (!igBegin(WIN_CMD, &app->show_cmd, 0)) {
        igEnd();
        return;
    }

    input_h = igGetFrameHeightWithSpacing();
    if (igBeginChild_Str("log", v2(0, -input_h), 0, ImGuiWindowFlags_HorizontalScrollbar))
        log_view(app);
    igEndChild();

    igSetNextItemWidth(-1);
    if (app->cmd_focus) {
        igSetKeyboardFocusHere(0);
        app->cmd_focus = false;
    }
    if (igInputText("##cmd", app->cmd_input, sizeof app->cmd_input,
                    ImGuiInputTextFlags_EnterReturnsTrue | ImGuiInputTextFlags_CallbackHistory,
                    history_callback, app)) {
        history_add(app, app->cmd_input);
        app_exec(app, NULL, app->cmd_input);   /* an empty line repeats the last step / dump */
        app->cmd_input[0] = '\0';
        app->log_scroll = true;
        igSetKeyboardFocusHere(-1);      /* keep focus in the input after Enter */
    }
    igEnd();
}
