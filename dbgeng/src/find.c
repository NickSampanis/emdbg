#include "dbg.h"
#include "disasm.h"
#include "elf.h"
#include "image.h"
#include "plat.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define FIND_MAX_LEN       256u
#define FIND_FILE_MATCHES  16
#define FIND_EXTENSION     32
#define FIND_MIN_DISTINCT  4u
#define FIND_GOOD_DISTINCT 8u
#define FIND_MIN_USABLE    16u
#define FIND_SLIDE         0x200u
#define WALK_PAGE          0x1000u
#define WALK_CHUNK         0x10000u
#define WALK_LIMIT         0x1000000u
#define HEADER_READ        0x1000u
#define RECORD_READ        0x400u
#define NOTES_READ         0x1000u
#define DEBUG_ENTRIES_READ (16u * 28u)
#define LINKED_CHECK_BYTES  64u
#define LINKED_MIN_COMPARED 16u
#define LINKED_MAX_DIFFER_RATIO 8u

typedef struct image_search {
    const image_header *header;
    dbg_image          *out;
    const char         *dir;
} image_search;

typedef struct ids_search {
    const char *dir;
    uint64_t    fingerprint;
    char       *path;
    size_t      cap;
    bool        found;
} ids_search;

typedef struct linked_search {
    dbg_ctx    *dbg;
    const char *dir;
    uint64_t    addr;
    uint8_t     space;
    dbg_image  *image;
} linked_search;

typedef struct find_state {
    dbg_ctx            *dbg;
    const char         *dir;
    const char         *extension;
    const byte_pattern *pattern;
    uint64_t            addr;
    dbg_find_match     *matches;
    int                 max;
    int                 count;
    int                 files;
    dbg_status          status;
} find_state;

static void walk_dirs(IN dbg_ctx *dbg, IN const char *dirs, OUT char *dir_text, IN plat_dir_fn fn,
                      IN void *user, IN bool quiet)
{
    const char *dir;
    const char *dir_end;
    size_t      dir_len;

    for (dir = dirs; *dir; dir = *dir_end ? dir_end + 1 : dir_end) {
        dir_end = strchr(dir, ';');
        if (!dir_end)
            dir_end = dir + strlen(dir);
        dir_len = (size_t)(dir_end - dir);
        while (dir_len && (dir[dir_len - 1] == '/' || dir[dir_len - 1] == '\\'))
            dir_len--;
        if (!dir_len || dir_len >= DBG_FIND_PATH)
            continue;
        memcpy(dir_text, dir, dir_len);
        dir_text[dir_len] = '\0';
        if (plat_list_dir(dir_text, fn, user) != 0 && !quiet)
            dbg_out(dbg, DBG_OUT_ERROR, "%s: cannot list the folder\n", dir_text);
    }
}

static bool has_extension(IN const char *name, IN const char *extension)
{
    size_t name_len;
    size_t extension_len;
    size_t index;

    name_len = strlen(name);
    extension_len = strlen(extension);
    if (name_len <= extension_len)
        return false;
    for (index = 0; index < extension_len; index++)
        if (tolower((unsigned char)name[name_len - extension_len + index]) !=
            tolower((unsigned char)extension[index]))
            return false;
    return true;
}

static void add_match(IN OUT find_state *state, IN const char *path, IN const image_match *found)
{
    dbg_find_match *match;

    state->count++;
    if (state->count > state->max)
        return;
    match = &state->matches[state->count - 1];
    snprintf(match->file, sizeof match->file, "%s", path);
    match->offset = found->offset;
    match->rva = found->rva;
    match->vaddr = found->vaddr;
    match->base = state->addr - found->vaddr;
    match->is_pe = found->format == DBG_IMAGE_PE;
    match->is_elf = found->format == DBG_IMAGE_ELF;
    match->aligned = !found->alignment || match->base % found->alignment == 0;
}

static int match_debug_sibling(IN OUT find_state *state, IN OUT char *path,
                               IN OUT image_match *found, IN int hits)
{
    image_match debug_found[FIND_FILE_MATCHES];
    char        debug_path[DBG_FIND_PATH];
    uint8_t    *data;
    size_t      size;
    size_t      stem_len;
    int         debug_hits;

    size = 0;
    stem_len = strlen(path) - strlen(".elf");
    if (snprintf(debug_path, sizeof debug_path, "%.*s.debug", (int)stem_len, path) >=
        (int)sizeof debug_path)
        return hits;
    data = sym_read_file(debug_path, &size);
    if (!data)
        return hits;
    debug_hits = image_match_bytes(data, size, state->pattern, debug_found, FIND_FILE_MATCHES);
    free(data);
    if (debug_hits <= 0)
        return debug_hits < 0 ? debug_hits : hits;
    memcpy(found, debug_found, (size_t)debug_hits * sizeof *found);
    snprintf(path, DBG_FIND_PATH, "%s", debug_path);
    return debug_hits;
}

static void search_file(IN OUT void *user, IN const char *name)
{
    find_state *state;
    image_match found[FIND_FILE_MATCHES];
    char        path[DBG_FIND_PATH];
    uint8_t    *data;
    size_t      size;
    int         hits;
    int         index;

    state = user;
    size = 0;
    if (state->status != DBG_OK || !has_extension(name, state->extension))
        return;
    if (snprintf(path, sizeof path, "%s/%s", state->dir, name) >= (int)sizeof path)
        return;
    data = sym_read_file(path, &size);
    if (!data)
        return;
    state->files++;
    hits = image_match_bytes(data, size, state->pattern, found, FIND_FILE_MATCHES);
    free(data);
    if (hits > 0 && has_extension(name, ".elf"))
        hits = match_debug_sibling(state, path, found, hits);
    if (hits < 0) {
        state->status = DBG_E_NOMEM;
        return;
    }
    for (index = 0; index < hits; index++)
        add_match(state, path, &found[index]);
}

static uint32_t usable_count(IN const uint8_t *wildcard, IN uint32_t len)
{
    uint32_t usable;
    uint32_t index;

    usable = 0;
    for (index = 0; index < len; index++)
        usable += !wildcard[index];
    return usable;
}

static uint32_t distinct_usable(IN const byte_pattern *pattern)
{
    bool     seen[256];
    uint32_t distinct;
    uint32_t index;

    distinct = 0;
    memset(seen, 0, sizeof seen);
    for (index = 0; index < pattern->len; index++) {
        if (pattern->wildcard[index])
            continue;
        if (!seen[pattern->bytes[index]])
            distinct++;
        seen[pattern->bytes[index]] = true;
    }
    return distinct;
}

static bool good_window(IN const uint8_t *span, IN const uint8_t *wildcard, IN uint32_t len,
                        IN uint32_t usable)
{
    byte_pattern pattern;

    pattern.bytes = span;
    pattern.wildcard = wildcard;
    pattern.len = len;
    return usable * 4 >= len * 3 && distinct_usable(&pattern) >= FIND_GOOD_DISTINCT;
}

static uint32_t pick_window(IN const uint8_t *span, IN const uint8_t *wildcard,
                            IN const uint8_t *starts, IN uint32_t span_len, IN uint32_t len)
{
    byte_pattern pattern;
    uint32_t     offset;
    uint32_t     best;
    uint32_t     best_usable;
    uint32_t     usable;

    best = 0;
    best_usable = usable_count(wildcard, len);
    if (good_window(span, wildcard, len, best_usable))
        return 0;
    for (offset = 1; offset + len <= span_len; offset++) {
        if (!starts[offset])
            continue;
        usable = usable_count(wildcard + offset, len);
        pattern.bytes = span + offset;
        pattern.wildcard = wildcard + offset;
        pattern.len = len;
        if (usable <= best_usable || distinct_usable(&pattern) < FIND_GOOD_DISTINCT)
            continue;
        best = offset;
        best_usable = usable;
        if (good_window(span + offset, wildcard + offset, len, usable))
            break;
    }
    return best;
}

static void normalize_extension(IN const char *extension, OUT char *normalized, IN size_t cap)
{
    while (*extension == '*')
        extension++;
    snprintf(normalized, cap, "%s%s", *extension == '.' ? "" : ".", extension);
}

static dbg_status find_bytes(IN OUT dbg_ctx *dbg, IN uint64_t addr, IN uint32_t len,
                             IN const char *extension, OPT_IN const char *dirs,
                             OUT dbg_find_match *matches, IN int max, OUT int *count,
                             OUT int *files_searched, IN bool quiet)
{
    find_state   state;
    byte_pattern pattern;
    uint8_t      span[FIND_MAX_LEN + FIND_SLIDE];
    uint8_t      wildcard[FIND_MAX_LEN + FIND_SLIDE];
    uint8_t      starts[FIND_MAX_LEN + FIND_SLIDE];
    char         normalized[FIND_EXTENSION];
    char         dir_text[DBG_FIND_PATH];
    uint32_t     done;
    uint32_t     decoded;
    uint32_t     window;
    uint32_t     usable;
    dbg_status   status;

    done = 0;
    *count = 0;
    *files_searched = 0;
    if (dbg->state == DBG_STATE_DISCONNECTED)
        return DBG_E_DISCONNECTED;
    if (len == 0 || len > FIND_MAX_LEN)
        return DBG_E_BADARG;
    if (!dirs || !*dirs)
        dirs = dbg_get_exe_path(dbg);
    if (!*dirs) {
        if (!quiet)
            dbg_out(dbg, DBG_OUT_ERROR,
                    "no folder given and no executable folders set (.exepath)\n");
        return DBG_E_BADARG;
    }
    normalize_extension(extension, normalized, sizeof normalized);
    status = dbg_read_mem(dbg, paging_enabled(dbg) ? EM_SPACE_VIRT : EM_SPACE_PHYS, addr, span,
                          len + FIND_SLIDE, &done);
    if (done < len) {
        if (!quiet)
            dbg_out(dbg, DBG_OUT_ERROR, "cannot read %u bytes at %llx\n", len,
                    (unsigned long long)addr);
        return status == DBG_OK ? DBG_E_FAULT : status;
    }

    decoded = disasm_address_mask(dbg_get_cpu_mode(dbg), span, done, wildcard, starts);
    window = 0;
    if (decoded < FIND_MIN_USABLE)
        memset(wildcard, 0, done);
    else
        window = pick_window(span, wildcard, starts, done, len);
    pattern.bytes = span + window;
    pattern.wildcard = wildcard + window;
    pattern.len = len;
    usable = usable_count(pattern.wildcard, len);
    if (distinct_usable(&pattern) < FIND_MIN_DISTINCT && usable >= FIND_MIN_DISTINCT) {
        if (!quiet)
            dbg_out(dbg, DBG_OUT_ERROR,
                    "the bytes at %llx are nearly all the same (%02x...) and would match "
                    "everywhere; pick an address with code or data\n",
                    (unsigned long long)addr, span[0]);
        return DBG_E_BADARG;
    }
    if (usable < FIND_MIN_USABLE && usable < len) {
        if (!quiet)
            dbg_out(dbg, DBG_OUT_ERROR,
                    "only %u of %u bytes are left after masking addresses; use a larger L\n",
                    usable, len);
        return DBG_E_BADARG;
    }
    if (!quiet)
        dbg_out(dbg, DBG_OUT_NORMAL, "searching %u bytes at %llx (%s, %u masked as addresses)\n",
                len, (unsigned long long)(addr + window),
                decoded < FIND_MIN_USABLE ? "data" : "code", len - usable);

    memset(&state, 0, sizeof state);
    state.dbg = dbg;
    state.dir = dir_text;
    state.extension = normalized;
    state.pattern = &pattern;
    state.addr = addr + window;
    state.matches = matches;
    state.max = max;
    state.status = DBG_OK;
    walk_dirs(dbg, dirs, dir_text, search_file, &state, quiet);
    *count = state.count;
    *files_searched = state.files;
    return state.status;
}

dbg_status dbg_find(IN OUT dbg_ctx *dbg, IN uint64_t addr, IN uint32_t len,
                    IN const char *extension, OPT_IN const char *dirs, OUT dbg_find_match *matches,
                    IN int max, OUT int *count, OUT int *files_searched)
{
    return find_bytes(dbg, addr, len, extension, dirs, matches, max, count, files_searched, false);
}

static bool header_magic(IN const uint8_t *bytes)
{
    return !memcmp(bytes, "MZ", 2) || !memcmp(bytes, "VZ", 2) || !memcmp(bytes, "\x7f" "ELF", 4);
}

static bool read_failed(IN dbg_status status)
{
    return status != DBG_OK && status != DBG_E_FAULT && status != DBG_E_PARTIAL;
}

static void module_name_from(IN const char *path, OUT char *name, IN size_t cap)
{
    const char *start;
    const char *cursor;
    const char *dot;
    size_t      len;

    start = path;
    for (cursor = path; *cursor; cursor++)
        if (*cursor == '/' || *cursor == '\\' || *cursor == ':')
            start = cursor + 1;
    dot = strrchr(start, '.');
    len = dot && dot != start ? (size_t)(dot - start) : strlen(start);
    if (len >= cap)
        len = cap - 1;
    memcpy(name, start, len);
    name[len] = '\0';
}

static uint32_t read_codeview(IN OUT dbg_ctx *dbg, IN uint8_t space, IN uint64_t base,
                              IN const image_header *header, OUT uint8_t *record, IN uint32_t cap)
{
    uint8_t  entries[DEBUG_ENTRIES_READ];
    uint32_t entries_len;
    uint32_t record_rva;
    uint32_t record_size;
    uint32_t done;

    done = 0;
    if (!header->debug_rva || !header->debug_size)
        return 0;
    entries_len = header->debug_size < sizeof entries ? header->debug_size
                                                      : (uint32_t)sizeof entries;
    if (read_failed(dbg_read_mem(dbg, space, base + header->debug_rva, entries, entries_len,
                                 &done)))
        return 0;
    if (!image_debug_record(entries, done, &record_rva, &record_size))
        return 0;
    if (record_size > cap)
        record_size = cap;
    done = 0;
    if (read_failed(dbg_read_mem(dbg, space, base + record_rva, record, record_size, &done)))
        return 0;
    return done;
}

static void read_debug_name(IN OUT dbg_ctx *dbg, IN uint8_t space, IN const image_header *header,
                            IN OUT dbg_image *image)
{
    uint8_t  record[RECORD_READ];
    uint32_t size;

    size = read_codeview(dbg, space, image->base, header, record, sizeof record);
    if (image_codeview_path(record, size, image->debug_path, sizeof image->debug_path))
        module_name_from(image->debug_path, image->name, sizeof image->name);
}

bool image_pdb_id(IN OUT dbg_ctx *dbg, IN uint64_t base, OUT uint8_t *guid, OUT uint32_t *age)
{
    image_header header;
    uint8_t      data[HEADER_READ];
    uint8_t      record[RECORD_READ];
    uint8_t      space;
    uint32_t     done;
    uint32_t     size;

    done = 0;
    if (!dbg_cpu_stopped(dbg, dbg->cpu) || !dbg_regs(dbg))
        return false;
    space = paging_enabled(dbg) ? EM_SPACE_VIRT : EM_SPACE_PHYS;
    if (read_failed(dbg_read_mem(dbg, space, base, data, sizeof data, &done)) || done < 4 ||
        !image_parse_header(data, done, &header) || header.format != DBG_IMAGE_PE)
        return false;
    size = read_codeview(dbg, space, base, &header, record, sizeof record);
    if (size < 24 || memcmp(record, "RSDS", 4))
        return false;
    memcpy(guid, record + 4, 16);
    *age = (uint32_t)record[20] | (uint32_t)record[21] << 8 | (uint32_t)record[22] << 16 |
           (uint32_t)record[23] << 24;
    return true;
}

static void read_build_id(IN OUT dbg_ctx *dbg, IN uint8_t space, IN const image_header *header,
                          IN OUT dbg_image *image)
{
    uint8_t  notes[NOTES_READ];
    uint32_t index;
    uint32_t len;
    uint32_t done;

    for (index = 0; index < header->note_count; index++) {
        len = header->note_size[index] < sizeof notes ? (uint32_t)header->note_size[index]
                                                      : (uint32_t)sizeof notes;
        done = 0;
        if (read_failed(dbg_read_mem(dbg, space, image->base + header->note_vaddr[index], notes,
                                     len, &done)))
            return;
        if (image_build_id(notes, done, image->build_id, sizeof image->build_id,
                           &image->build_id_len))
            return;
    }
}

static void match_file(IN OUT void *user, IN const char *name)
{
    image_search *search;
    image_header  header;
    uint8_t       data[HEADER_READ];
    char          path[DBG_FIND_PATH];
    FILE         *file;
    size_t        size;

    search = user;
    if (search->out->file[0])
        return;
    if (snprintf(path, sizeof path, "%s/%s", search->dir, name) >= (int)sizeof path)
        return;
    file = fopen(path, "rb");
    if (!file)
        return;
    size = fread(data, 1, sizeof data, file);
    fclose(file);
    if (size < 4 || !header_magic(data) || !image_parse_header(data, size, &header) ||
        header.fingerprint != search->header->fingerprint)
        return;
    snprintf(search->out->file, sizeof search->out->file, "%s", path);
}

static void match_ids(IN OUT void *user, IN const char *name)
{
    ids_search *search;
    char        path[DBG_FIND_PATH];
    uint64_t    fingerprint;

    search = user;
    if (search->found || !has_extension(name, ".ids"))
        return;
    if (snprintf(path, sizeof path, "%s/%s", search->dir, name) >= (int)sizeof path)
        return;
    if (!ids_file_fingerprint(path, &fingerprint) || fingerprint != search->fingerprint)
        return;
    snprintf(search->path, search->cap, "%s", path);
    search->found = true;
}

bool image_find_ids(IN dbg_ctx *dbg, IN uint64_t fingerprint, OUT char *path, IN size_t cap)
{
    ids_search search;
    char       dir_text[DBG_FIND_PATH];

    memset(&search, 0, sizeof search);
    search.dir = dir_text;
    search.fingerprint = fingerprint;
    search.path = path;
    search.cap = cap;
    if (cap)
        path[0] = '\0';
    if (!fingerprint || !cap)
        return false;
    if (*dbg_get_sym_path(dbg))
        walk_dirs(dbg, dbg_get_sym_path(dbg), dir_text, match_ids, &search, false);
    if (!search.found && *dbg_get_exe_path(dbg))
        walk_dirs(dbg, dbg_get_exe_path(dbg), dir_text, match_ids, &search, false);
    return search.found;
}

static bool try_header(IN OUT dbg_ctx *dbg, IN uint8_t space, IN uint64_t header_addr,
                       IN uint64_t addr, IN bool identify, IN OUT dbg_image *image)
{
    image_header header;
    image_search search;
    uint8_t      data[HEADER_READ];
    char         dir_text[DBG_FIND_PATH];
    uint32_t     done;

    done = 0;
    if (read_failed(dbg_read_mem(dbg, space, header_addr, data, sizeof data, &done)))
        return false;
    if (done < 4 || !image_parse_header(data, done, &header) || header_addr < header.base_delta)
        return false;
    image->format = header.format;
    image->header = header_addr;
    image->base = header_addr - header.base_delta;
    image->bias = image->base - header.link_base;
    image->size = header.size;
    image->fingerprint = header.fingerprint;
    image->contains = addr >= image->base && addr - image->base < image->size;
    if (!image->contains || !identify)
        return true;
    if (header.format == DBG_IMAGE_ELF)
        read_build_id(dbg, space, &header, image);
    else
        read_debug_name(dbg, space, &header, image);
    if (image_find_ids(dbg, header.fingerprint, image->file, sizeof image->file)) {
        image->ids_match = true;
        module_name_from(image->file, image->name, sizeof image->name);
    } else if (!image->name[0]) {
        search.header = &header;
        search.out = image;
        search.dir = dir_text;
        if (*dbg_get_exe_path(dbg))
            walk_dirs(dbg, dbg_get_exe_path(dbg), dir_text, match_file, &search, false);
        if (!image->file[0] && *dbg_get_sym_path(dbg))
            walk_dirs(dbg, dbg_get_sym_path(dbg), dir_text, match_file, &search, false);
        if (image->file[0])
            module_name_from(image->file, image->name, sizeof image->name);
    }
    return true;
}

static bool page_has_magic(IN OUT dbg_ctx *dbg, IN uint8_t space, IN uint64_t page,
                           OUT bool *readable)
{
    uint8_t  probe[4];
    uint32_t done;

    done = 0;
    if (read_failed(dbg_read_mem(dbg, space, page, probe, sizeof probe, &done)) ||
        done < sizeof probe) {
        *readable = false;
        return false;
    }
    return header_magic(probe);
}

static dbg_status walk_image(IN OUT dbg_ctx *dbg, IN uint64_t addr, IN bool identify,
                             OUT dbg_image *image)
{
    uint8_t   *chunk;
    uint64_t   top;
    uint64_t   start;
    uint64_t   floor;
    uint64_t   candidate;
    uint32_t   len;
    uint32_t   done;
    uint8_t    space;
    bool       readable;
    bool       magic;
    bool       found;
    dbg_status status;

    memset(image, 0, sizeof *image);
    if (dbg->state == DBG_STATE_DISCONNECTED)
        return DBG_E_DISCONNECTED;
    chunk = malloc(WALK_CHUNK);
    if (!chunk)
        return DBG_E_NOMEM;
    space = paging_enabled(dbg) ? EM_SPACE_VIRT : EM_SPACE_PHYS;
    top = addr & ~(uint64_t)(WALK_PAGE - 1);
    floor = top >= WALK_LIMIT ? top - WALK_LIMIT : 0;
    image->lowest = top;
    found = false;
    readable = true;
    for (;;) {
        start = top - floor >= WALK_CHUNK - WALK_PAGE ? top - (WALK_CHUNK - WALK_PAGE) : floor;
        len = (uint32_t)(top + WALK_PAGE - start);
        done = 0;
        status = dbg_read_mem(dbg, space, start, chunk, len, &done);
        if (read_failed(status)) {
            free(chunk);
            return status;
        }
        for (candidate = top;; candidate -= WALK_PAGE) {
            if (done == len)
                magic = header_magic(chunk + (candidate - start));
            else
                magic = page_has_magic(dbg, space, candidate, &readable);
            if (!readable)
                break;
            image->lowest = candidate;
            if (magic && try_header(dbg, space, candidate, addr, identify, image)) {
                found = true;
                break;
            }
            if (candidate == start)
                break;
        }
        if (found || !readable || start == floor)
            break;
        top = start - WALK_PAGE;
    }
    free(chunk);
    if (!found)
        image->format = DBG_IMAGE_NONE;
    return DBG_OK;
}

static bool linked_bytes_match(IN OUT dbg_ctx *dbg, IN const elf_file *elf,
                               IN const elf_section *section, IN const uint8_t *relocated,
                               IN uint8_t space, IN uint64_t addr)
{
    uint8_t  memory[LINKED_CHECK_BYTES];
    uint64_t offset;
    uint64_t available;
    uint32_t len;
    uint32_t done;
    uint32_t index;
    uint32_t matched;
    uint32_t differed;

    done = 0;
    matched = 0;
    differed = 0;
    if (!elf_vaddr_offset(elf, addr, &offset, &available))
        return false;
    if (available > section->addr + section->size - addr)
        available = section->addr + section->size - addr;
    len = available < LINKED_CHECK_BYTES ? (uint32_t)available : LINKED_CHECK_BYTES;
    if (read_failed(dbg_read_mem(dbg, space, addr, memory, len, &done)) || done < len)
        return false;
    for (index = 0; index < len; index++) {
        if (relocated[offset + index])
            continue;
        if (memory[index] == elf->data[offset + index])
            matched++;
        else
            differed++;
    }
    return matched >= LINKED_MIN_COMPARED &&
           differed * LINKED_MAX_DIFFER_RATIO <= matched + differed;
}

static void match_linked_file(IN OUT void *user, IN const char *name)
{
    linked_search     *search;
    const elf_section *section;
    elf_file           elf;
    uint8_t           *data;
    uint8_t           *relocated;
    uint64_t           start;
    uint64_t           end;
    size_t             size;
    char               path[DBG_FIND_PATH];

    search = user;
    size = 0;
    relocated = NULL;
    if (search->image->linked || (!has_extension(name, ".elf") && !has_extension(name, ".debug")))
        return;
    if (snprintf(path, sizeof path, "%s/%s", search->dir, name) >= (int)sizeof path)
        return;
    data = sym_read_file(path, &size);
    if (!data)
        return;
    if (elf_open(data, size, &elf) == DBG_OK) {
        section = elf.type == ELF_ET_EXEC ? elf_code_section_at(&elf, search->addr) : NULL;
        if (section && elf_mark_relocated(&elf, &relocated) == DBG_OK &&
            linked_bytes_match(search->dbg, &elf, section, relocated, search->space, search->addr) &&
            elf_code_span(&elf, &start, &end)) {
            memset(search->image, 0, sizeof *search->image);
            search->image->format = DBG_IMAGE_ELF;
            search->image->contains = true;
            search->image->linked = true;
            search->image->base = start;
            search->image->header = start;
            search->image->size = end - start;
            search->image->lowest = start;
            snprintf(search->image->file, sizeof search->image->file, "%s", path);
            module_name_from(path, search->image->name, sizeof search->image->name);
        }
        free(relocated);
        elf_close(&elf);
    }
    free(data);
}

static void find_linked_elf(IN OUT dbg_ctx *dbg, IN uint64_t addr, IN OUT dbg_image *image)
{
    linked_search search;
    char          dir_text[DBG_FIND_PATH];

    memset(&search, 0, sizeof search);
    search.dbg = dbg;
    search.dir = dir_text;
    search.addr = addr;
    search.space = paging_enabled(dbg) ? EM_SPACE_VIRT : EM_SPACE_PHYS;
    search.image = image;
    if (*dbg_get_sym_path(dbg))
        walk_dirs(dbg, dbg_get_sym_path(dbg), dir_text, match_linked_file, &search, false);
    if (!image->linked && *dbg_get_exe_path(dbg))
        walk_dirs(dbg, dbg_get_exe_path(dbg), dir_text, match_linked_file, &search, false);
}

static bool names_match(IN const char *left, IN const char *right)
{
    while (*left && tolower((unsigned char)*left) == tolower((unsigned char)*right)) {
        left++;
        right++;
    }
    return *left == '\0' && *right == '\0';
}

dbg_status dbg_find_symbols(IN OUT dbg_ctx *dbg, IN uint64_t addr, IN uint32_t len,
                            OPT_IN const char *dirs, OUT dbg_find_match *matches, IN int max,
                            OUT int *count, OUT int *files_searched)
{
    static const char *const extensions[2] = { ".elf", ".debug" };
    int        stored;
    int        files;
    int        pass;
    int        kept;
    int        pass_count;
    int        pass_files;
    int        index;
    int        prior;
    bool       duplicate;
    dbg_status status;

    stored = 0;
    files = 0;
    *count = 0;
    *files_searched = 0;
    for (pass = 0; pass < 2 && stored < max; pass++) {
        pass_count = 0;
        pass_files = 0;
        status = find_bytes(dbg, addr, len, extensions[pass], dirs, matches + stored, max - stored,
                            &pass_count, &pass_files, true);
        files += pass_files;
        if (status == DBG_E_DISCONNECTED || status == DBG_E_NOMEM)
            return status;
        if (status != DBG_OK)
            continue;
        if (pass_count > max - stored)
            pass_count = max - stored;
        kept = 0;
        for (index = 0; index < pass_count; index++) {
            duplicate = false;
            for (prior = 0; prior < stored + kept && !duplicate; prior++)
                duplicate = names_match(matches[prior].file, matches[stored + index].file);
            if (duplicate)
                continue;
            if (kept != index)
                matches[stored + kept] = matches[stored + index];
            kept++;
        }
        stored += kept;
    }
    *count = stored;
    *files_searched = files;
    return DBG_OK;
}

static void take_file(IN const char *path, IN sym_file_kind kind, IN OUT char *out)
{
    if (out[0] || !path[0] || sym_file_kind_of(path) != kind)
        return;
    snprintf(out, DBG_FIND_PATH, "%s", path);
}

static void take_located(IN const dbg_ctx *dbg, IN const char *name, IN sym_file_kind kind,
                         IN OUT char *out)
{
    char *found;

    if (out[0] || !name[0])
        return;
    found = sym_locate_any(dbg, name);
    if (!found)
        return;
    take_file(found, kind, out);
    free(found);
}

static void take_named(IN const dbg_ctx *dbg, IN const char *name, IN const char *extension,
                       IN sym_file_kind kind, IN OUT char *out)
{
    char file[DBG_FIND_PATH];

    if (out[0] || !name[0])
        return;
    if (snprintf(file, sizeof file, "%s%s", name, extension) < (int)sizeof file)
        take_located(dbg, file, kind, out);
}

static void take_sibling(IN const char *path, IN const char *extension, IN sym_file_kind kind,
                         IN OUT char *out)
{
    char        sibling[DBG_FIND_PATH];
    const char *start;
    const char *cursor;
    const char *dot;
    size_t      stem_len;

    if (out[0] || !path[0])
        return;
    start = path;
    for (cursor = path; *cursor; cursor++)
        if (*cursor == '/' || *cursor == '\\' || *cursor == ':')
            start = cursor + 1;
    dot = strrchr(start, '.');
    stem_len = dot && dot != start ? (size_t)(dot - path) : strlen(path);
    if (snprintf(sibling, sizeof sibling, "%.*s%s", (int)stem_len, path, extension) <
        (int)sizeof sibling)
        take_file(sibling, kind, out);
}

static void find_symbol_files(IN const dbg_ctx *dbg, IN OUT dbg_image *image)
{
    if (image->ids_match)
        snprintf(image->ids_file, sizeof image->ids_file, "%s", image->file);
    take_located(dbg, image->debug_path, SYM_FILE_PDB, image->pdb_file);
    take_named(dbg, image->name, ".pdb", SYM_FILE_PDB, image->pdb_file);
    take_sibling(image->debug_path, ".debug", SYM_FILE_ELF, image->dwarf_file);
    take_file(image->debug_path, SYM_FILE_ELF, image->dwarf_file);
    if (!image->ids_match) {
        take_sibling(image->file, ".debug", SYM_FILE_ELF, image->dwarf_file);
        take_file(image->file, SYM_FILE_ELF, image->dwarf_file);
    }
    take_named(dbg, image->name, ".debug", SYM_FILE_ELF, image->dwarf_file);
    take_named(dbg, image->name, ".elf", SYM_FILE_ELF, image->dwarf_file);
}

const char *dbg_image_symbol_file(IN const dbg_image *image)
{
    if (image->pdb_file[0])
        return image->pdb_file;
    if (image->dwarf_file[0])
        return image->dwarf_file;
    if (image->ids_file[0])
        return image->ids_file;
    return NULL;
}

static void remember_image(IN OUT dbg_ctx *dbg, IN const dbg_image *image)
{
    const char *chosen;
    int         index;
    int         slot;

    slot = -1;
    for (index = 0; index < dbg->found_image_count && slot < 0; index++)
        if (names_match(dbg->found_images[index].name, image->name))
            slot = index;
    if (slot < 0 && dbg->found_image_count < FOUND_IMAGE_SLOTS) {
        slot = dbg->found_image_count++;
    } else if (slot < 0) {
        slot = dbg->found_image_next;
        dbg->found_image_next = (dbg->found_image_next + 1) % FOUND_IMAGE_SLOTS;
    }
    chosen = dbg_image_symbol_file(image);
    snprintf(dbg->found_images[slot].name, sizeof dbg->found_images[slot].name, "%s",
             image->name);
    snprintf(dbg->found_images[slot].symbol_file, sizeof dbg->found_images[slot].symbol_file,
             "%s", chosen ? chosen : "");
    dbg->found_images[slot].addr = image->base;
}

const char *found_symbol_file(IN const dbg_ctx *dbg, IN const char *name)
{
    int index;

    for (index = 0; index < dbg->found_image_count; index++)
        if (names_match(dbg->found_images[index].name, name) &&
            dbg->found_images[index].symbol_file[0])
            return dbg->found_images[index].symbol_file;
    return NULL;
}

bool found_image_named(IN const dbg_ctx *dbg, IN const char *file)
{
    char name[128];
    int  index;

    module_name_from(file, name, sizeof name);
    for (index = 0; index < dbg->found_image_count; index++)
        if (names_match(dbg->found_images[index].name, name))
            return true;
    return false;
}

dbg_status dbg_find_image(IN OUT dbg_ctx *dbg, IN uint64_t addr, OUT dbg_image *image)
{
    const char *chosen;
    dbg_status  status;

    status = walk_image(dbg, addr, true, image);
    if (status == DBG_OK && (image->format == DBG_IMAGE_NONE || !image->contains))
        find_linked_elf(dbg, addr, image);
    if (status == DBG_OK && image->format != DBG_IMAGE_NONE && image->contains &&
        image->name[0]) {
        find_symbol_files(dbg, image);
        chosen = dbg_image_symbol_file(image);
        snprintf(image->load_name, sizeof image->load_name, "%s",
                 chosen ? chosen : image->name);
        remember_image(dbg, image);
    }
    return status;
}

dbg_status dbg_sym_load_found(IN OUT dbg_ctx *dbg, IN const char *file)
{
    dbg_image  *image;
    const char *chosen;
    char        name[128];
    uint64_t    addr;
    int         index;
    bool        found;
    dbg_status  status;

    found = false;
    addr = 0;
    module_name_from(file, name, sizeof name);
    for (index = 0; index < dbg->found_image_count && !found; index++) {
        if (names_match(dbg->found_images[index].name, name)) {
            addr = dbg->found_images[index].addr;
            found = true;
        }
    }
    if (!found) {
        dbg_out(dbg, DBG_OUT_ERROR,
                "%s: no image of that name found yet; run find on an address inside it, or "
                "give load a base address\n", name);
        return DBG_E_BADARG;
    }
    if (!dbg_cpu_stopped(dbg, dbg->cpu))
        return dbg->state == DBG_STATE_DISCONNECTED ? DBG_E_DISCONNECTED : DBG_E_RUNNING;
    image = malloc(sizeof *image);
    if (!image)
        return DBG_E_NOMEM;
    status = dbg_find_image(dbg, addr, image);
    if (status == DBG_OK && (image->format == DBG_IMAGE_NONE || !image->contains ||
                             !names_match(image->name, name))) {
        dbg_out(dbg, DBG_OUT_ERROR, "%s: no longer at %llx; run find on an address inside it\n",
                name, (unsigned long long)addr);
        status = DBG_E_BADARG;
    }
    if (status == DBG_OK) {
        chosen = strcmp(name, file) ? file : dbg_image_symbol_file(image);
        if (chosen) {
            status = dbg_sym_load(dbg, chosen, image->bias);
        } else {
            dbg_out(dbg, DBG_OUT_ERROR,
                    "%s: no .pdb, DWARF (.debug/.elf) or .ids file found for the image at %llx\n",
                    name, (unsigned long long)image->base);
            status = DBG_E_BADARG;
        }
    }
    free(image);
    return status;
}

bool image_fingerprint(IN OUT dbg_ctx *dbg, IN uint64_t addr, OUT uint64_t *fingerprint)
{
    dbg_image image;

    *fingerprint = 0;
    if (!dbg_cpu_stopped(dbg, dbg->cpu) || !dbg_regs(dbg))
        return false;
    if (walk_image(dbg, addr, false, &image) != DBG_OK || image.format == DBG_IMAGE_NONE ||
        !image.contains)
        return false;
    *fingerprint = image.fingerprint;
    return true;
}

bool image_locate(IN OUT dbg_ctx *dbg, IN uint64_t addr, OUT uint64_t *base)
{
    dbg_image image;

    if (walk_image(dbg, addr, false, &image) != DBG_OK || image.format != DBG_IMAGE_PE ||
        !image.contains)
        return false;
    *base = image.base;
    return true;
}
