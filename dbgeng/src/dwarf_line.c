#include "dwarf.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define LINE_PATH_MAX        1024u
#define LINE_MAX_COMPONENTS  128u
#define LINE_MAX_FORMATS     32u
#define LINE_NO_FILE         UINT32_MAX

#define DW_LNS_copy               1u
#define DW_LNS_advance_pc         2u
#define DW_LNS_advance_line       3u
#define DW_LNS_set_file           4u
#define DW_LNS_set_column         5u
#define DW_LNS_negate_stmt        6u
#define DW_LNS_set_basic_block    7u
#define DW_LNS_const_add_pc       8u
#define DW_LNS_fixed_advance_pc   9u
#define DW_LNS_set_prologue_end   10u
#define DW_LNS_set_epilogue_begin 11u
#define DW_LNS_set_isa            12u

#define DW_LNE_end_sequence       1u
#define DW_LNE_set_address        2u
#define DW_LNE_define_file        3u

#define DW_LNCT_path              1u
#define DW_LNCT_directory_index   2u

typedef struct line_file {
    const char *name;
    uint64_t    dir;
    uint32_t    index;
} line_file;

typedef struct line_format {
    uint64_t content;
    uint16_t form;
} line_format;

typedef struct line_program {
    dwarf_reader     *reader;
    const dwarf_unit *unit;
    uint16_t          version;
    uint8_t           min_inst;
    bool              default_stmt;
    int8_t            line_base;
    uint8_t           line_range;
    uint8_t           opcode_base;
    uint8_t           opcode_lengths[256];
    const char      **dirs;
    uint32_t          dir_count;
    uint32_t          dir_cap;
    line_file        *files;
    uint32_t          file_count;
    uint32_t          file_cap;
    uint64_t          end;
} line_program;

typedef struct line_row {
    uint64_t address;
    uint64_t file;
    int64_t  line;
    bool     valid;
} line_row;

typedef struct line_state {
    uint64_t address;
    uint64_t file;
    int64_t  line;
    bool     is_stmt;
} line_state;

static bool is_separator(IN char ch)
{
    return ch == '/' || ch == '\\';
}

static bool is_absolute(IN const char *path)
{
    return is_separator(path[0]) || (isalpha((unsigned char)path[0]) && path[1] == ':');
}

static void normalize_path(IN OUT char *path)
{
    size_t   starts[LINE_MAX_COMPONENTS];
    bool     parent[LINE_MAX_COMPONENTS];
    size_t   root;
    size_t   read;
    size_t   write;
    size_t   start;
    size_t   len;
    uint32_t count;
    bool     is_parent;

    root = 0;
    if (isalpha((unsigned char)path[0]) && path[1] == ':')
        root = 2;
    if (is_separator(path[root]))
        path[root++] = '/';
    read = root;
    write = root;
    count = 0;
    while (path[read]) {
        while (is_separator(path[read]))
            read++;
        if (!path[read])
            break;
        len = 0;
        while (path[read + len] && !is_separator(path[read + len]))
            len++;
        is_parent = len == 2 && path[read] == '.' && path[read + 1] == '.';
        if (len == 1 && path[read] == '.') {
            read += len;
            continue;
        }
        if (is_parent && count && !parent[count - 1]) {
            write = starts[--count];
            read += len;
            continue;
        }
        if (is_parent && !count && root) {
            read += len;
            continue;
        }
        start = write;
        if (write > root)
            path[write++] = '/';
        memmove(path + write, path + read, len);
        write += len;
        read += len;
        if (count < LINE_MAX_COMPONENTS) {
            starts[count] = start;
            parent[count] = is_parent;
            count++;
        }
    }
    path[write] = '\0';
}

static void join_path(IN const char *dir, IN const char *name, OUT char *path, IN size_t cap)
{
    size_t dir_len;

    dir_len = dir ? strlen(dir) : 0;
    if (!dir_len || is_absolute(name))
        snprintf(path, cap, "%s", name);
    else
        snprintf(path, cap, "%s%s%s", dir, is_separator(dir[dir_len - 1]) ? "" : "/", name);
}

static const char *directory_of(IN const line_program *program, IN uint64_t dir)
{
    if (program->version >= 5)
        return dir < program->dir_count ? program->dirs[dir] : NULL;
    if (!dir)
        return program->unit->comp_dir;
    return dir - 1 < program->dir_count ? program->dirs[dir - 1] : NULL;
}

static uint32_t file_index(IN OUT line_program *program, IN uint64_t file)
{
    line_file  *entry;
    const char *dir;
    char        partial[LINE_PATH_MAX];
    char        path[LINE_PATH_MAX];

    if (program->version < 5) {
        if (!file)
            return LINE_NO_FILE;
        file--;
    }
    if (file >= program->file_count)
        return LINE_NO_FILE;
    entry = &program->files[file];
    if (entry->index != LINE_NO_FILE)
        return entry->index;
    dir = directory_of(program, entry->dir);
    if (dir && !is_absolute(dir) && program->unit->comp_dir) {
        join_path(program->unit->comp_dir, dir, partial, sizeof partial);
        join_path(partial, entry->name, path, sizeof path);
    } else if (!dir && program->unit->comp_dir) {
        join_path(program->unit->comp_dir, entry->name, path, sizeof path);
    } else {
        join_path(dir, entry->name, path, sizeof path);
    }
    normalize_path(path);
    entry->index = symbuild_file(program->reader->builder, path, strlen(path));
    return entry->index;
}

static bool add_dir(IN OUT line_program *program, IN const char *dir)
{
    void *grown;

    if (program->dir_count == program->dir_cap) {
        grown = realloc(program->dirs, (size_t)(program->dir_cap ? program->dir_cap * 2 : 16) *
                                       sizeof *program->dirs);
        if (!grown)
            return false;
        program->dirs = grown;
        program->dir_cap = program->dir_cap ? program->dir_cap * 2 : 16;
    }
    program->dirs[program->dir_count++] = dir ? dir : "";
    return true;
}

static bool add_file(IN OUT line_program *program, IN const char *name, IN uint64_t dir)
{
    void *grown;

    if (program->file_count == program->file_cap) {
        grown = realloc(program->files, (size_t)(program->file_cap ? program->file_cap * 2 : 32) *
                                        sizeof *program->files);
        if (!grown)
            return false;
        program->files = grown;
        program->file_cap = program->file_cap ? program->file_cap * 2 : 32;
    }
    program->files[program->file_count].name = name ? name : "";
    program->files[program->file_count].dir = dir;
    program->files[program->file_count].index = LINE_NO_FILE;
    program->file_count++;
    return true;
}

static bool read_entries(IN OUT line_program *program, IN OUT dwarf_cursor *cursor,
                         IN bool files)
{
    line_format formats[LINE_MAX_FORMATS];
    dwarf_value value;
    const char *name;
    uint64_t    count;
    uint64_t    entry;
    uint64_t    dir;
    uint32_t    format_count;
    uint32_t    index;

    format_count = dwarf_u8(cursor);
    if (format_count > LINE_MAX_FORMATS)
        return false;
    for (index = 0; index < format_count; index++) {
        formats[index].content = dwarf_uleb(cursor);
        formats[index].form = (uint16_t)dwarf_uleb(cursor);
    }
    count = dwarf_uleb(cursor);
    for (entry = 0; entry < count && !cursor->failed; entry++) {
        name = NULL;
        dir = 0;
        for (index = 0; index < format_count; index++) {
            if (!dwarf_read_form(program->reader, program->unit, cursor, formats[index].form, 0,
                                 &value))
                return false;
            if (formats[index].content == DW_LNCT_path && value.value_class == DWARF_VALUE_STRING)
                name = value.text;
            else if (formats[index].content == DW_LNCT_directory_index &&
                     (value.value_class == DWARF_VALUE_CONSTANT ||
                      value.value_class == DWARF_VALUE_SIGNED))
                dir = value.number;
        }
        if (files ? !add_file(program, name, dir) : !add_dir(program, name))
            return false;
    }
    return !cursor->failed;
}

static bool read_legacy_entries(IN OUT line_program *program, IN OUT dwarf_cursor *cursor)
{
    const char *name;
    uint64_t    dir;

    for (;;) {
        name = dwarf_cstr(cursor);
        if (!name)
            return false;
        if (!*name)
            break;
        if (!add_dir(program, name))
            return false;
    }
    for (;;) {
        name = dwarf_cstr(cursor);
        if (!name)
            return false;
        if (!*name)
            break;
        dir = dwarf_uleb(cursor);
        dwarf_uleb(cursor);
        dwarf_uleb(cursor);
        if (cursor->failed || !add_file(program, name, dir))
            return false;
    }
    return true;
}

static bool read_header(IN OUT line_program *program, IN OUT dwarf_cursor *cursor)
{
    uint64_t length;
    uint64_t header_length;
    uint64_t program_start;
    uint32_t index;

    length = dwarf_initial_length(cursor);
    if (cursor->failed || length > cursor->size - cursor->pos)
        return false;
    program->end = cursor->pos + length;
    program->version = dwarf_u16(cursor);
    if (program->version < 2 || program->version > 5)
        return false;
    if (program->version >= 5) {
        cursor->addr_size = dwarf_u8(cursor);
        dwarf_u8(cursor);
    }
    header_length = dwarf_offset(cursor);
    if (cursor->failed || header_length > program->end - cursor->pos)
        return false;
    program_start = cursor->pos + header_length;
    program->min_inst = dwarf_u8(cursor);
    if (program->version >= 4)
        dwarf_u8(cursor);
    program->default_stmt = dwarf_u8(cursor) != 0;
    program->line_base = (int8_t)dwarf_u8(cursor);
    program->line_range = dwarf_u8(cursor);
    program->opcode_base = dwarf_u8(cursor);
    if (cursor->failed || !program->line_range || !program->opcode_base)
        return false;
    memset(program->opcode_lengths, 0, sizeof program->opcode_lengths);
    for (index = 1; index < program->opcode_base; index++)
        program->opcode_lengths[index] = dwarf_u8(cursor);
    if (program->version >= 5) {
        if (!read_entries(program, cursor, false) || !read_entries(program, cursor, true))
            return false;
    } else if (!read_legacy_entries(program, cursor)) {
        return false;
    }
    cursor->pos = program_start;
    return !cursor->failed;
}

static void emit_row(IN OUT line_program *program, IN OUT line_row *previous,
                     IN const line_state *state, IN bool end_sequence)
{
    const dwarf_input *input;
    uint32_t           file;

    input = program->reader->input;
    if (previous->valid && state->address > previous->address && previous->line > 0 &&
        previous->line <= UINT32_MAX && previous->address >= input->code_start &&
        state->address <= input->code_end) {
        file = file_index(program, previous->file);
        if (file != LINE_NO_FILE)
            symbuild_line(program->reader->builder, input->bias + previous->address,
                          input->bias + state->address, (uint32_t)previous->line, file);
    }
    previous->valid = !end_sequence;
    previous->address = state->address;
    previous->file = state->file;
    previous->line = state->line;
}

static void reset_state(IN const line_program *program, OUT line_state *state)
{
    state->address = 0;
    state->file = 1;
    state->line = 1;
    state->is_stmt = program->default_stmt;
}

static void run_extended(IN OUT line_program *program, IN OUT dwarf_cursor *cursor,
                         IN OUT line_state *state, IN OUT line_row *previous)
{
    const char *name;
    uint64_t    len;
    uint64_t    extended_end;
    uint64_t    dir;
    uint8_t     sub_opcode;

    len = dwarf_uleb(cursor);
    if (cursor->failed || !len || len > program->end - cursor->pos) {
        cursor->failed = true;
        return;
    }
    extended_end = cursor->pos + len;
    sub_opcode = dwarf_u8(cursor);
    switch (sub_opcode) {
        case DW_LNE_end_sequence:
            emit_row(program, previous, state, true);
            reset_state(program, state);
            break;
        case DW_LNE_set_address:
            if (len - 1 >= 1 && len - 1 <= 8)
                state->address = dwarf_uint(cursor, (uint32_t)(len - 1));
            break;
        case DW_LNE_define_file:
            name = dwarf_cstr(cursor);
            dir = dwarf_uleb(cursor);
            if (name && !cursor->failed && !add_file(program, name, dir))
                cursor->failed = true;
            break;
        default:
            break;
    }
    if (!cursor->failed)
        cursor->pos = extended_end;
}

static void run_standard(IN OUT line_program *program, IN OUT dwarf_cursor *cursor,
                         IN uint8_t opcode, IN OUT line_state *state, IN OUT line_row *previous)
{
    uint32_t index;

    switch (opcode) {
        case DW_LNS_copy:
            emit_row(program, previous, state, false);
            break;
        case DW_LNS_advance_pc:
            state->address += dwarf_uleb(cursor) * program->min_inst;
            break;
        case DW_LNS_advance_line:
            state->line += dwarf_sleb(cursor);
            break;
        case DW_LNS_set_file:
            state->file = dwarf_uleb(cursor);
            break;
        case DW_LNS_negate_stmt:
            state->is_stmt = !state->is_stmt;
            break;
        case DW_LNS_const_add_pc:
            state->address += (uint64_t)((255u - program->opcode_base) / program->line_range) *
                              program->min_inst;
            break;
        case DW_LNS_fixed_advance_pc:
            state->address += dwarf_u16(cursor);
            break;
        case DW_LNS_set_basic_block:
        case DW_LNS_set_prologue_end:
        case DW_LNS_set_epilogue_begin:
            break;
        case DW_LNS_set_column:
        case DW_LNS_set_isa:
        default:
            for (index = 0; index < program->opcode_lengths[opcode]; index++)
                dwarf_uleb(cursor);
            break;
    }
}

static void run_program(IN OUT line_program *program, IN OUT dwarf_cursor *cursor)
{
    line_state state;
    line_row   previous;
    uint8_t    opcode;
    uint32_t   adjusted;

    memset(&previous, 0, sizeof previous);
    reset_state(program, &state);
    while (cursor->pos < program->end && !cursor->failed &&
           program->reader->builder->status == DBG_OK) {
        opcode = dwarf_u8(cursor);
        if (opcode >= program->opcode_base) {
            adjusted = (uint32_t)(opcode - program->opcode_base);
            state.address += (uint64_t)(adjusted / program->line_range) * program->min_inst;
            state.line += program->line_base + (int64_t)(adjusted % program->line_range);
            emit_row(program, &previous, &state, false);
        } else if (!opcode) {
            run_extended(program, cursor, &state, &previous);
        } else {
            run_standard(program, cursor, opcode, &state, &previous);
        }
    }
}

void dwarf_unit_call_files(IN OUT dwarf_reader *reader, IN const dwarf_unit *unit)
{
    line_program     program;
    dwarf_cursor     cursor;
    dwarf_call_site *call;
    uint32_t         index;
    uint32_t         file;

    if (!reader->call_site_count || !unit->has_stmt_list)
        return;
    memset(&program, 0, sizeof program);
    program.reader = reader;
    program.unit = unit;
    dwarf_cursor_init(&cursor, reader, DWARF_LINE, unit->stmt_list);
    cursor.addr_size = unit->addr_size;
    if (read_header(&program, &cursor)) {
        for (index = 0; index < reader->call_site_count; index++) {
            call = &reader->call_sites[index];
            file = file_index(&program, call->file);
            if (file != LINE_NO_FILE)
                symbuild_inline_call(reader->builder, call->site, file, call->line);
        }
    }
    reader->call_site_count = 0;
    free(program.dirs);
    free(program.files);
}

void dwarf_unit_lines(IN OUT dwarf_reader *reader, IN const dwarf_unit *unit)
{
    line_program program;
    dwarf_cursor cursor;
    bool         readable;

    memset(&program, 0, sizeof program);
    program.reader = reader;
    program.unit = unit;
    dwarf_cursor_init(&cursor, reader, DWARF_LINE, unit->stmt_list);
    cursor.addr_size = unit->addr_size;
    readable = read_header(&program, &cursor);
    if (readable)
        run_program(&program, &cursor);
    if (!readable || cursor.failed)
        reader->bad_lines++;
    free(program.dirs);
    free(program.files);
}
