#ifndef DBGENG_PDB_H
#define DBGENG_PDB_H

#include <stddef.h>
#include <stdint.h>

#include "dbg.h"

#define PDB_MACHINE_X86   0x014cu

typedef struct msf_file {
    const uint8_t *data;
    size_t         size;
    uint32_t       block_size;
    uint32_t       block_count;
    uint8_t       *directory;
    uint32_t       stream_count;
    const uint8_t *sizes;
    uint32_t      *first_block;
} msf_file;

typedef struct pdb_stream {
    uint8_t *data;
    uint32_t size;
} pdb_stream;

typedef struct pdb_name_slot {
    const char *key;
    uint32_t    len;
    uint32_t    type;
} pdb_name_slot;

typedef struct pdb_types {
    pdb_stream     stream;
    uint32_t       first;
    uint32_t       count;
    uint32_t      *offsets;
    uint32_t      *map;
    uint32_t      *simple;
    pdb_name_slot *names;
    uint32_t       name_cap;
    bool           names_built;
    uint32_t      *pending;
    uint32_t       pending_count;
    uint32_t       pending_cap;
} pdb_types;

typedef struct pdb_inlinee {
    uint32_t id;
    uint32_t file_entry;
    uint32_t line;
} pdb_inlinee;

typedef struct pdb_reader {
    dbg_ctx       *dbg;
    sym_module    *module;
    msf_file       msf;
    sym_builder    builder;
    uint32_t      *section_rvas;
    uint32_t       section_count;
    pdb_stream     names;
    uint8_t        guid[16];
    uint32_t       age;
    uint16_t       machine;
    uint32_t      *file_cache;
    uint32_t       file_cache_size;
    const uint8_t *checksums;
    uint32_t       checksums_size;
    pdb_inlinee   *inlinees;
    uint32_t       inlinee_count;
    pdb_stream     ids;
    uint32_t       id_first;
    uint32_t       id_count;
    uint32_t      *id_offsets;
    pdb_types      types;
} pdb_reader;

static inline uint16_t read_u16(IN const uint8_t *bytes)
{
    return (uint16_t)(bytes[0] | bytes[1] << 8);
}

static inline uint32_t read_u32(IN const uint8_t *bytes)
{
    return (uint32_t)bytes[0] | (uint32_t)bytes[1] << 8 | (uint32_t)bytes[2] << 16 |
           (uint32_t)bytes[3] << 24;
}

dbg_status pdb_stream_read(IN pdb_reader *reader, IN uint32_t index, OUT pdb_stream *contents);
bool       pdb_section_rva(IN const pdb_reader *reader, IN uint16_t section, IN uint32_t offset,
                           OUT uint64_t *rva);
uint32_t   pdb_numeric(IN const uint8_t *data, IN uint32_t len, OUT int64_t *value);
bool       pdb_name(IN const uint8_t *data, IN uint32_t len, OUT const char **text,
                    OUT size_t *text_len);
uint32_t   pdb_file(IN OUT pdb_reader *reader, IN uint32_t entry);
bool       pdb_inlinee_start(IN const pdb_reader *reader, IN uint32_t id,
                             OUT uint32_t *file_entry, OUT uint32_t *line);
bool       pdb_id_name(IN const pdb_reader *reader, IN uint32_t id, OUT const char **name,
                       OUT size_t *len);

dbg_status pdb_types_open(IN OUT pdb_reader *reader);
uint32_t   pdb_type(IN OUT pdb_reader *reader, IN uint32_t index);
void       pdb_types_finish(IN OUT pdb_reader *reader);
void       pdb_types_close(IN OUT pdb_reader *reader);

void pdb_module_symbols(IN OUT pdb_reader *reader, IN const uint8_t *symbols, IN uint32_t size);
void pdb_global_data(IN OUT pdb_reader *reader, IN const uint8_t *record, IN uint16_t kind,
                     IN uint32_t len);

#endif
