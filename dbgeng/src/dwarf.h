#ifndef DBGENG_DWARF_H
#define DBGENG_DWARF_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "dbg.h"

#define DWARF_MAX_DEPTH            256u

#define DW_UT_compile              0x01u
#define DW_UT_type                 0x02u
#define DW_UT_partial              0x03u
#define DW_UT_skeleton             0x04u
#define DW_UT_split_compile        0x05u
#define DW_UT_split_type           0x06u

#define DW_TAG_array_type          0x01u
#define DW_TAG_class_type          0x02u
#define DW_TAG_enumeration_type    0x04u
#define DW_TAG_formal_parameter    0x05u
#define DW_TAG_lexical_block       0x0bu
#define DW_TAG_inlined_subroutine  0x1du
#define DW_TAG_member              0x0du
#define DW_TAG_pointer_type        0x0fu
#define DW_TAG_reference_type      0x10u
#define DW_TAG_compile_unit        0x11u
#define DW_TAG_structure_type      0x13u
#define DW_TAG_subroutine_type     0x15u
#define DW_TAG_typedef             0x16u
#define DW_TAG_union_type          0x17u
#define DW_TAG_unspecified_params  0x18u
#define DW_TAG_ptr_to_member_type  0x1fu
#define DW_TAG_subrange_type       0x21u
#define DW_TAG_base_type           0x24u
#define DW_TAG_const_type          0x26u
#define DW_TAG_enumerator          0x28u
#define DW_TAG_subprogram          0x2eu
#define DW_TAG_variable            0x34u
#define DW_TAG_volatile_type       0x35u
#define DW_TAG_restrict_type       0x37u
#define DW_TAG_partial_unit        0x3cu
#define DW_TAG_unspecified_type    0x3bu
#define DW_TAG_rvalue_ref_type     0x42u
#define DW_TAG_atomic_type         0x47u

#define DW_AT_location             0x02u
#define DW_AT_name                 0x03u
#define DW_AT_byte_size            0x0bu
#define DW_AT_bit_offset           0x0cu
#define DW_AT_bit_size             0x0du
#define DW_AT_const_value          0x1cu
#define DW_AT_lower_bound          0x22u
#define DW_AT_upper_bound          0x2fu
#define DW_AT_count                0x37u
#define DW_AT_data_member_location 0x38u
#define DW_AT_encoding             0x3eu
#define DW_AT_external             0x3fu
#define DW_AT_type                 0x49u
#define DW_AT_data_bit_offset      0x6bu
#define DW_AT_frame_base           0x40u

#define DW_ATE_address             0x01u
#define DW_ATE_boolean             0x02u
#define DW_ATE_float               0x04u
#define DW_ATE_signed              0x05u
#define DW_ATE_signed_char         0x06u
#define DW_ATE_unsigned            0x07u
#define DW_ATE_unsigned_char       0x08u
#define DW_ATE_UTF                 0x10u

#define DW_OP_addr                 0x03u
#define DW_OP_const1u              0x08u
#define DW_OP_const1s              0x09u
#define DW_OP_const2u              0x0au
#define DW_OP_const2s              0x0bu
#define DW_OP_const4u              0x0cu
#define DW_OP_const4s              0x0du
#define DW_OP_const8u              0x0eu
#define DW_OP_const8s              0x0fu
#define DW_OP_constu               0x10u
#define DW_OP_consts               0x11u
#define DW_OP_plus_uconst          0x23u
#define DW_OP_lit0                 0x30u
#define DW_OP_lit31                0x4fu
#define DW_OP_reg0                 0x50u
#define DW_OP_reg31                0x6fu
#define DW_OP_breg0                0x70u
#define DW_OP_breg31               0x8fu
#define DW_OP_regx                 0x90u
#define DW_OP_fbreg                0x91u
#define DW_OP_bregx                0x92u
#define DW_OP_call_frame_cfa       0x9cu
#define DW_OP_implicit_value       0x9eu
#define DW_OP_stack_value          0x9fu
#define DW_OP_addrx                0xa1u
#define DW_OP_GNU_uninit           0xf0u
#define DW_OP_GNU_addr_index       0xfbu

#define FRAME_BASE_NONE            0u
#define FRAME_BASE_CALLER_SP             1u
#define FRAME_BASE_REG             2u
#define DW_AT_stmt_list            0x10u
#define DW_AT_low_pc               0x11u
#define DW_AT_high_pc              0x12u
#define DW_AT_comp_dir             0x1bu
#define DW_AT_abstract_origin      0x31u
#define DW_AT_call_file            0x58u
#define DW_AT_call_line            0x59u
#define DW_AT_declaration          0x3cu
#define DW_AT_specification        0x47u
#define DW_AT_ranges               0x55u
#define DW_AT_str_offsets_base     0x72u
#define DW_AT_addr_base            0x73u
#define DW_AT_rnglists_base        0x74u
#define DW_AT_loclists_base        0x8cu
#define DW_AT_GNU_addr_base        0x2133u

#define DW_FORM_addr               0x01u
#define DW_FORM_block2             0x03u
#define DW_FORM_block4             0x04u
#define DW_FORM_data2              0x05u
#define DW_FORM_data4              0x06u
#define DW_FORM_data8              0x07u
#define DW_FORM_string             0x08u
#define DW_FORM_block              0x09u
#define DW_FORM_block1             0x0au
#define DW_FORM_data1              0x0bu
#define DW_FORM_flag               0x0cu
#define DW_FORM_sdata              0x0du
#define DW_FORM_strp               0x0eu
#define DW_FORM_udata              0x0fu
#define DW_FORM_ref_addr           0x10u
#define DW_FORM_ref1               0x11u
#define DW_FORM_ref2               0x12u
#define DW_FORM_ref4               0x13u
#define DW_FORM_ref8               0x14u
#define DW_FORM_ref_udata          0x15u
#define DW_FORM_indirect           0x16u
#define DW_FORM_sec_offset         0x17u
#define DW_FORM_exprloc            0x18u
#define DW_FORM_flag_present       0x19u
#define DW_FORM_strx               0x1au
#define DW_FORM_addrx              0x1bu
#define DW_FORM_ref_sup4           0x1cu
#define DW_FORM_strp_sup           0x1du
#define DW_FORM_data16             0x1eu
#define DW_FORM_line_strp          0x1fu
#define DW_FORM_ref_sig8           0x20u
#define DW_FORM_implicit_const     0x21u
#define DW_FORM_loclistx           0x22u
#define DW_FORM_rnglistx           0x23u
#define DW_FORM_ref_sup8           0x24u
#define DW_FORM_strx1              0x25u
#define DW_FORM_strx2              0x26u
#define DW_FORM_strx3              0x27u
#define DW_FORM_strx4              0x28u
#define DW_FORM_addrx1             0x29u
#define DW_FORM_addrx2             0x2au
#define DW_FORM_addrx3             0x2bu
#define DW_FORM_addrx4             0x2cu
#define DW_FORM_GNU_addr_index     0x1f01u
#define DW_FORM_GNU_str_index      0x1f02u
#define DW_FORM_GNU_ref_alt        0x1f20u
#define DW_FORM_GNU_strp_alt       0x1f21u

typedef enum dwarf_section_id {
    DWARF_INFO,
    DWARF_ABBREV,
    DWARF_STR,
    DWARF_LINE_STR,
    DWARF_STR_OFFSETS,
    DWARF_ADDR,
    DWARF_RNGLISTS,
    DWARF_RANGES,
    DWARF_LOCLISTS,
    DWARF_LOC,
    DWARF_LINE,
    DWARF_ARANGES,
    DWARF_FRAME,
    DWARF_SECTION_COUNT,
} dwarf_section_id;

typedef struct dwarf_bytes {
    const uint8_t *data;
    uint64_t       size;
} dwarf_bytes;

typedef const char *(*dwarf_symbol_fn)(IN void *user, IN uint64_t start, OUT size_t *len);

typedef struct dwarf_frame_base {
    uint8_t               kind;
    const struct reg_def *reg;
    int64_t               offset;
} dwarf_frame_base;

typedef struct cfi_fde {
    uint64_t start;
    uint64_t end;
    uint64_t cie;
    uint64_t instructions;
    uint64_t entry_end;
    uint8_t  section;
} cfi_fde;

typedef struct cfi_table {
    uint8_t  *data[2];
    uint64_t  size[2];
    uint64_t  vaddr[2];
    bool      big_endian;
    uint8_t   addr_size;
    uint16_t  machine;
    cfi_fde  *fdes;
    uint32_t  fde_count;
} cfi_table;

typedef struct cfi_source {
    const uint8_t *debug_frame;
    uint64_t       debug_frame_size;
    const uint8_t *eh_frame;
    uint64_t       eh_frame_size;
    uint64_t       eh_frame_vaddr;
    bool           big_endian;
    uint8_t        addr_size;
    uint16_t       machine;
} cfi_source;

typedef struct dwarf_input {
    const char     *file;
    dwarf_bytes     sections[DWARF_SECTION_COUNT];
    bool            big_endian;
    uint16_t        machine;
    uint64_t        bias;
    uint64_t        code_start;
    uint64_t        code_end;
    dwarf_symbol_fn symbol_name;
    void           *symbol_user;
} dwarf_input;

typedef enum dwarf_value_class {
    DWARF_VALUE_NONE,
    DWARF_VALUE_ADDRESS,
    DWARF_VALUE_CONSTANT,
    DWARF_VALUE_SIGNED,
    DWARF_VALUE_STRING,
    DWARF_VALUE_REFERENCE,
    DWARF_VALUE_SECTION_OFFSET,
    DWARF_VALUE_BLOCK,
    DWARF_VALUE_FLAG,
    DWARF_VALUE_RNGLIST_INDEX,
    DWARF_VALUE_LOCLIST_INDEX,
    DWARF_VALUE_SIGNATURE,
} dwarf_value_class;

typedef struct dwarf_value {
    uint8_t        value_class;
    uint16_t       form;
    uint64_t       number;
    int64_t        signed_number;
    const char    *text;
    const uint8_t *block;
    uint64_t       block_len;
} dwarf_value;

typedef struct dwarf_cursor {
    const uint8_t *data;
    uint64_t       size;
    uint64_t       pos;
    bool           big_endian;
    uint8_t        offset_size;
    uint8_t        addr_size;
    bool           failed;
} dwarf_cursor;

typedef struct dwarf_attr_spec {
    uint16_t name;
    uint16_t form;
    int64_t  implicit_const;
} dwarf_attr_spec;

typedef struct dwarf_abbrev {
    uint64_t code;
    uint16_t tag;
    bool     has_children;
    uint32_t first_spec;
    uint32_t spec_count;
} dwarf_abbrev;

typedef struct dwarf_abbrev_table {
    uint64_t         offset;
    dwarf_abbrev    *abbrevs;
    uint32_t         count;
    dwarf_attr_spec *specs;
    uint32_t         spec_count;
} dwarf_abbrev_table;

typedef struct dwarf_unit {
    uint64_t    offset;
    uint64_t    end;
    uint64_t    die_offset;
    uint16_t    version;
    uint8_t     unit_type;
    uint8_t     offset_size;
    uint8_t     addr_size;
    uint32_t    table;
    uint64_t    str_offsets_base;
    uint64_t    addr_base;
    uint64_t    rnglists_base;
    uint64_t    loclists_base;
    uint64_t    low_pc;
    const char *name;
    const char *comp_dir;
    uint64_t    stmt_list;
    bool        has_stmt_list;
} dwarf_unit;

typedef struct dwarf_type_slot {
    uint64_t offset;
    uint32_t type;
} dwarf_type_slot;

typedef struct dwarf_name_slot {
    const char *name;
    uint64_t    offset;
    uint8_t     kind;
} dwarf_name_slot;

typedef struct dwarf_pending {
    uint64_t offset;
    uint32_t type;
} dwarf_pending;

typedef struct dwarf_function {
    uint64_t offset;
    uint32_t first_func;
    uint32_t func_count;
} dwarf_function;

typedef struct dwarf_call_site {
    uint32_t site;
    uint64_t file;
    uint32_t line;
} dwarf_call_site;

typedef struct dwarf_inline_die {
    uint64_t offset;
    uint32_t site;
} dwarf_inline_die;

typedef struct dwarf_reader {
    dbg_ctx            *dbg;
    const dwarf_input  *input;
    sym_builder        *builder;
    dwarf_abbrev_table *tables;
    uint32_t            table_count;
    uint32_t            table_cap;
    dwarf_unit         *units;
    uint32_t            unit_count;
    uint32_t            unit_cap;
    uint32_t            bad_units;
    uint32_t            bad_lines;
    dwarf_type_slot    *type_slots;
    uint32_t            type_slot_cap;
    uint32_t            type_slot_used;
    dwarf_name_slot    *name_slots;
    uint32_t            name_slot_cap;
    uint32_t            name_slot_used;
    dwarf_pending      *pending;
    uint32_t            pending_count;
    uint32_t            pending_cap;
    uint32_t            void_type;
    dwarf_function     *functions;
    uint32_t            function_count;
    uint32_t            function_cap;
    dwarf_call_site    *call_sites;
    uint32_t            call_site_count;
    uint32_t            call_site_cap;
    dwarf_inline_die   *inline_dies;
    uint32_t            inline_die_count;
    uint32_t            inline_die_cap;
} dwarf_reader;

typedef struct dwarf_die {
    const dwarf_unit   *unit;
    const dwarf_abbrev *abbrev;
    uint64_t            offset;
    uint64_t            attrs;
    uint64_t            next;
} dwarf_die;

typedef struct dwarf_parent {
    uint16_t tag;
    uint64_t offset;
} dwarf_parent;

typedef void (*dwarf_die_fn)(IN void *user, IN const dwarf_die *die,
                             IN const dwarf_parent *parents, IN uint32_t depth);
typedef void (*dwarf_range_fn)(IN void *user, IN uint64_t start, IN uint64_t end);

const char *dwarf_section_name(IN dwarf_section_id id);
dbg_status  dwarf_parse(IN dbg_ctx *dbg, IN const dwarf_input *input, IN OUT sym_builder *builder);

void        dwarf_cursor_init(OUT dwarf_cursor *cursor, IN const dwarf_reader *reader,
                              IN dwarf_section_id id, IN uint64_t offset);
uint8_t     dwarf_u8(IN OUT dwarf_cursor *cursor);
uint16_t    dwarf_u16(IN OUT dwarf_cursor *cursor);
uint32_t    dwarf_u32(IN OUT dwarf_cursor *cursor);
uint64_t    dwarf_u64(IN OUT dwarf_cursor *cursor);
uint64_t    dwarf_uint(IN OUT dwarf_cursor *cursor, IN uint32_t size);
uint64_t    dwarf_uleb(IN OUT dwarf_cursor *cursor);
int64_t     dwarf_sleb(IN OUT dwarf_cursor *cursor);
uint64_t    dwarf_offset(IN OUT dwarf_cursor *cursor);
uint64_t    dwarf_addr(IN OUT dwarf_cursor *cursor);
const char *dwarf_cstr(IN OUT dwarf_cursor *cursor);
void        dwarf_skip(IN OUT dwarf_cursor *cursor, IN uint64_t len);
uint64_t    dwarf_initial_length(IN OUT dwarf_cursor *cursor);

const char *dwarf_string_at(IN const dwarf_reader *reader, IN dwarf_section_id id,
                            IN uint64_t offset);
bool        dwarf_read_form(IN const dwarf_reader *reader, IN const dwarf_unit *unit,
                            IN OUT dwarf_cursor *cursor, IN uint16_t form,
                            IN int64_t implicit_const, OUT dwarf_value *value);
bool        dwarf_die_read(IN const dwarf_reader *reader, IN const dwarf_unit *unit,
                           IN uint64_t offset, OUT dwarf_die *die);
bool        dwarf_die_at(IN const dwarf_reader *reader, IN uint64_t offset, OUT dwarf_die *die);
bool        dwarf_attr(IN const dwarf_reader *reader, IN const dwarf_die *die, IN uint16_t name,
                       OUT dwarf_value *value);
const char *dwarf_die_name(IN const dwarf_reader *reader, IN const dwarf_die *die);
bool        dwarf_die_ranges(IN const dwarf_reader *reader, IN const dwarf_die *die,
                             IN dwarf_range_fn fn, IN void *user);
bool        dwarf_unit_walk(IN const dwarf_reader *reader, IN const dwarf_unit *unit,
                            IN dwarf_die_fn fn, IN void *user);

bool        dwarf_children(IN const dwarf_reader *reader, IN const dwarf_die *die,
                           IN dwarf_die_fn fn, IN void *user);
bool        dwarf_indexed_addr(IN const dwarf_reader *reader, IN const dwarf_unit *unit,
                               IN uint64_t index, OUT uint64_t *addr);

void        dwarf_unit_lines(IN OUT dwarf_reader *reader, IN const dwarf_unit *unit);
void        dwarf_unit_call_files(IN OUT dwarf_reader *reader, IN const dwarf_unit *unit);
void        dwarf_unit_functions(IN OUT dwarf_reader *reader, IN const dwarf_unit *unit);
void        dwarf_unit_globals(IN OUT dwarf_reader *reader, IN const dwarf_unit *unit);
void        dwarf_function_locals(IN OUT dwarf_reader *reader);

void        dwarf_index_type(IN OUT dwarf_reader *reader, IN const dwarf_die *die);
uint32_t    dwarf_type(IN OUT dwarf_reader *reader, IN uint64_t offset);
uint32_t    dwarf_die_type(IN OUT dwarf_reader *reader, IN const dwarf_die *die);
void        dwarf_types_finish(IN OUT dwarf_reader *reader);
void        dwarf_types_free(IN OUT dwarf_reader *reader);

const struct reg_def *dwarf_reg(IN uint16_t machine, IN uint64_t number);
int         dwarf_gpr(IN uint16_t machine, IN uint64_t number);

void        dwarf_frame_base_of(IN const dwarf_reader *reader, IN const dwarf_die *die,
                                OUT dwarf_frame_base *base);
uint32_t    dwarf_var_locations(IN OUT dwarf_reader *reader, IN const dwarf_die *die,
                                IN const dwarf_frame_base *base);
bool        dwarf_expr_prepare(IN const dwarf_reader *reader, IN const dwarf_unit *unit,
                               IN const uint8_t *code, IN uint64_t len, OUT uint8_t *copy);

dbg_status  cfi_build(IN const cfi_source *source, OUT cfi_table **table);

#endif
