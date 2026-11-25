/* Syntax highlighting for the code panes: C / C++ source lines and Intel-syntax instructions.
 * Each line is drawn as colored runs on the window draw list, then a Dummy reserves its
 * size so the cell lays out like one text item. */
#include "app.h"

#include <ctype.h>
#include <string.h>

#define COL_SYN_KEYWORD  0xFFD69C56u   /* blue */
#define COL_SYN_TYPE     0xFFB0C94Eu   /* teal */
#define COL_SYN_FUNCTION 0xFFAADCDCu   /* pale yellow */
#define COL_SYN_NUMBER   0xFFA8CEB5u   /* pale green */
#define COL_SYN_STRING   0xFF7891CEu   /* orange */
#define COL_SYN_COMMENT  0xFF55996Au   /* green */
#define COL_SYN_PREPROC  0xFFC086C5u   /* magenta */
#define COL_SYN_REGISTER 0xFFB0C94Eu   /* teal */

typedef struct syntax_out {
    ImDrawList *draw_list;      /* NULL: only track the comment state */
    ImVec2      pos;
    const char *run_start;
    const char *run_end;
    ImU32       run_color;
} syntax_out;

static const char *const c_keywords[] = {
    "alignas", "alignof", "asm", "auto", "break", "case", "catch", "class", "const",
    "consteval", "constexpr", "constinit", "const_cast", "continue", "co_await", "co_return",
    "co_yield", "decltype", "default", "delete", "do", "dynamic_cast", "else", "enum",
    "explicit", "export", "extern", "false", "final", "for", "friend", "goto", "if", "inline",
    "mutable", "namespace", "new", "noexcept", "nullptr", "NULL", "operator", "override",
    "private", "protected", "public", "register", "reinterpret_cast", "requires", "restrict",
    "return", "sizeof", "static", "static_assert", "static_cast", "struct", "switch",
    "template", "this", "thread_local", "throw", "true", "try", "typedef", "typeid",
    "typename", "union", "using", "virtual", "volatile", "while", "_Alignas", "_Alignof",
    "_Atomic", "_Generic", "_Noreturn", "_Static_assert", "_Thread_local", "__asm",
    "__attribute__", "__cdecl", "__declspec", "__fastcall", "__forceinline", "__inline",
    "__stdcall", "__thiscall", "__vectorcall",
};

static const char *const c_types[] = {
    "bool", "char", "char8_t", "char16_t", "char32_t", "double", "float", "int", "long",
    "short", "signed", "unsigned", "void", "wchar_t", "_Bool", "_Complex", "size_t",
    "ssize_t", "ptrdiff_t", "intptr_t", "uintptr_t", "int8_t", "int16_t", "int32_t",
    "int64_t", "uint8_t", "uint16_t", "uint32_t", "uint64_t", "__int8", "__int16", "__int32",
    "__int64", "BOOL", "BYTE", "WORD", "DWORD", "QWORD", "UINT8", "UINT16", "UINT32",
    "UINT64", "INT8", "INT16", "INT32", "INT64", "UINTN", "INTN", "VOID", "CHAR8", "CHAR16",
    "BOOLEAN", "ULONG", "LONG", "USHORT", "UCHAR", "SIZE_T", "ULONG64", "ULONGLONG",
};

static const char *const asm_size_words[] = {
    "byte", "word", "dword", "qword", "tbyte", "fword", "oword", "xmmword", "ymmword",
    "zmmword", "ptr", "short", "near", "far",
};

static const char *const asm_prefixes[] = {
    "lock", "rep", "repe", "repz", "repne", "repnz", "bnd", "notrack", "xacquire",
    "xrelease", "data16", "addr32",
};

static bool word_in(const char *word, size_t length, const char *const *list, size_t count)
{
    size_t index;

    for (index = 0; index < count; index++)
        if (strlen(list[index]) == length && memcmp(list[index], word, length) == 0)
            return true;
    return false;
}

static bool is_ident_start(char ch)
{
    return isalpha((unsigned char)ch) || ch == '_' || ch == '$';
}

static bool is_ident_char(char ch)
{
    return isalnum((unsigned char)ch) || ch == '_' || ch == '$';
}

static void out_flush(syntax_out *out)
{
    if (!out->draw_list || out->run_start >= out->run_end)
        return;
    ImDrawList_AddText_Vec2(out->draw_list, out->pos, out->run_color, out->run_start,
                            out->run_end);
    out->pos.x += igCalcTextSize(out->run_start, out->run_end, false, -1.0f).x;
    out->run_start = out->run_end;
}

/* Adjacent text of one color is drawn as one run. */
static void out_emit(syntax_out *out, const char *start, const char *end, ImU32 color)
{
    if (!out->draw_list || start >= end)
        return;
    if (out->run_end == start && out->run_color == color) {
        out->run_end = end;
        return;
    }
    out_flush(out);
    out->run_start = start;
    out->run_end = end;
    out->run_color = color;
}

static void out_begin(syntax_out *out, bool draw)
{
    out->draw_list = draw ? igGetWindowDrawList() : NULL;
    out->pos = draw ? igGetCursorScreenPos() : v2(0, 0);
    out->run_start = NULL;
    out->run_end = NULL;
    out->run_color = 0;
}

static void out_end(syntax_out *out)
{
    ImVec2 start;

    if (!out->draw_list)
        return;
    start = igGetCursorScreenPos();
    out_flush(out);
    igDummy(v2(out->pos.x - start.x, igGetTextLineHeight()));
}

/* Past the closing quote of a literal whose opening quote is just before text. */
static const char *skip_quoted(const char *text, char close)
{
    while (*text && *text != close) {
        if (*text == '\\' && text[1])
            text++;
        text++;
    }
    return *text ? text + 1 : text;
}

/* Digits, letters (hex digits, suffixes), '.', C++14 ' separators and exponent signs. */
static const char *skip_number(const char *text)
{
    while (is_ident_char(*text) || *text == '.' || *text == '\'') {
        if ((*text == 'e' || *text == 'E' || *text == 'p' || *text == 'P') &&
            (text[1] == '+' || text[1] == '-'))
            text++;
        text++;
    }
    return text;
}

static bool is_literal_prefix(const char *word, size_t length)
{
    static const char *const prefixes[] = { "L", "u", "U", "u8", "R", "LR", "uR", "UR", "u8R" };

    return word_in(word, length, prefixes, sizeof prefixes / sizeof *prefixes);
}

static bool followed_by_paren(const char *text)
{
    while (*text == ' ')
        text++;
    return *text == '(';
}

static bool c_line(const char *line, bool in_comment, bool draw)
{
    static const char *const include_words[] = { "include", "include_next", "import" };
    syntax_out  out;
    const char *cursor;
    const char *start;
    const char *directive;
    const char *comment_end;
    ImU32       plain;
    ImU32       color;
    size_t      length;
    bool        include;
    char        quote;

    out_begin(&out, draw);
    plain = igGetColorU32_Col(ImGuiCol_Text, 1.0f);
    cursor = line;
    include = false;
    if (in_comment) {
        comment_end = strstr(cursor, "*/");
        cursor = comment_end ? comment_end + 2 : cursor + strlen(cursor);
        out_emit(&out, line, cursor, COL_SYN_COMMENT);
        in_comment = !comment_end;
    } else {
        while (*cursor == ' ')
            cursor++;
        out_emit(&out, line, cursor, plain);
        if (*cursor == '#') {
            start = cursor++;
            while (*cursor == ' ')
                cursor++;
            directive = cursor;
            while (is_ident_char(*cursor))
                cursor++;
            include = word_in(directive, (size_t)(cursor - directive), include_words,
                              sizeof include_words / sizeof *include_words);
            out_emit(&out, start, cursor, COL_SYN_PREPROC);
        }
    }

    while (*cursor && !in_comment) {
        start = cursor;
        if (cursor[0] == '/' && cursor[1] == '/') {
            cursor += strlen(cursor);
            out_emit(&out, start, cursor, COL_SYN_COMMENT);
        } else if (cursor[0] == '/' && cursor[1] == '*') {
            comment_end = strstr(cursor + 2, "*/");
            cursor = comment_end ? comment_end + 2 : cursor + strlen(cursor);
            out_emit(&out, start, cursor, COL_SYN_COMMENT);
            in_comment = !comment_end;
        } else if (*cursor == '"' || *cursor == '\'' || (include && *cursor == '<')) {
            quote = *cursor == '<' ? '>' : *cursor;
            cursor = skip_quoted(cursor + 1, quote);
            out_emit(&out, start, cursor, COL_SYN_STRING);
        } else if (isdigit((unsigned char)*cursor) ||
                   (*cursor == '.' && isdigit((unsigned char)cursor[1]))) {
            cursor = skip_number(cursor);
            out_emit(&out, start, cursor, COL_SYN_NUMBER);
        } else if (is_ident_start(*cursor)) {
            while (is_ident_char(*cursor))
                cursor++;
            length = (size_t)(cursor - start);
            if ((*cursor == '"' || *cursor == '\'') && is_literal_prefix(start, length)) {
                cursor = skip_quoted(cursor + 1, *cursor);
                color = COL_SYN_STRING;
            } else if (word_in(start, length, c_keywords, sizeof c_keywords / sizeof *c_keywords)) {
                color = COL_SYN_KEYWORD;
            } else if (word_in(start, length, c_types, sizeof c_types / sizeof *c_types)) {
                color = COL_SYN_TYPE;
            } else if (followed_by_paren(cursor)) {
                color = COL_SYN_FUNCTION;
            } else {
                color = plain;
            }
            out_emit(&out, start, cursor, color);
        } else {
            cursor++;
            out_emit(&out, start, cursor, plain);
        }
    }
    out_end(&out);
    return in_comment;
}

bool syntax_c_scan(const char *line, bool in_comment)
{
    return c_line(line, in_comment, false);
}

bool syntax_c_draw(const char *line, bool in_comment)
{
    return c_line(line, in_comment, true);
}

void syntax_asm_draw(const char *text, ImU32 mnemonic_color)
{
    syntax_out  out;
    const char *cursor;
    const char *start;
    ImU32       plain;
    ImU32       color;
    size_t      length;
    bool        in_mnemonic;

    out_begin(&out, true);
    plain = igGetColorU32_Col(ImGuiCol_Text, 1.0f);
    cursor = text;
    in_mnemonic = true;
    while (*cursor) {
        start = cursor;
        if (isdigit((unsigned char)*cursor)) {
            cursor = skip_number(cursor);
            out_emit(&out, start, cursor, COL_SYN_NUMBER);
        } else if (is_ident_start(*cursor)) {
            while (is_ident_char(*cursor) || *cursor == '.')
                cursor++;
            length = (size_t)(cursor - start);
            if (in_mnemonic) {
                /* Prefixes (lock, rep...) and the mnemonic: the first words. */
                color = mnemonic_color;
                in_mnemonic = word_in(start, length, asm_prefixes,
                                      sizeof asm_prefixes / sizeof *asm_prefixes);
            } else if (word_in(start, length, asm_size_words,
                               sizeof asm_size_words / sizeof *asm_size_words)) {
                color = COL_DIM;
            } else {
                color = COL_SYN_REGISTER;
            }
            out_emit(&out, start, cursor, color);
        } else {
            cursor++;
            out_emit(&out, start, cursor, plain);
        }
    }
    out_end(&out);
}
