#ifndef DBGENG_DBG_H
#define DBGENG_DBG_H

#include <stdbool.h>
#include <stdint.h>

#include "emdbg/dbgeng.h"
#include "link.h"
#include "xlate.h"

#define DBG_CALL_TIMEOUT_MS  5000u
#define GUEST_PAGE_CACHE     16
#define GUEST_SPACE_HVA      2
#define DBG_WAIT_STOP_MS     1000u
#define IDS_MAGIC            "EIDS"
#define IDS_VERSION_SECTIONS 2u

typedef struct guest_page {
    uint64_t page;
    uint64_t hpa_page;
    uint8_t  space;
    bool     read_only;
    bool     ept_read_only;
} guest_page;

typedef struct guest_state {
    bool         ready;
    uint32_t     generation;
    uint16_t     cpu;
    dbg_status   status;
    em_x86_regs  regs;
    bool         gprs_valid;
    dbg_cpu_mode mode;
    xlate_paging paging;
    xlate_ept    ept;
    bool         use_ept;
    bool         vmx_on;
    bool         non_root;
    bool         host_valid;
    xlate_paging host_paging;
    dbg_cpu_mode host_mode;
    guest_page   cache[GUEST_PAGE_CACHE];
    uint32_t     cache_count;
    char         fault_text[160];
    uint32_t     cache_next;
} guest_state;

typedef struct vm_step {
    bool     active;
    bool     waiting;
    bool     next_known;
    bool     follow;
    bool     entry;
    uint16_t cpu;
    uint64_t start_pc;
    uint64_t next_pc;
    uint64_t host_rip;
    uint64_t eptp;
    uint32_t exit_reason;
    bool     have_exit_reason;
} vm_step;

typedef enum bp_impl {
    BP_IMPL_EMULATOR,
    BP_IMPL_SOFT,
    BP_IMPL_DR,
} bp_impl;

typedef struct bp_entry {
    dbg_bp    pub;
    bool      warned;
    uint8_t   impl;
    uint8_t   dr;
    uint8_t   orig;
    bool      soft_phys;
    uint64_t  soft_hpa;
    uint64_t  eptp;
} bp_entry;

typedef struct bp_site {
    bool     virt;
    uint8_t  space;
    uint64_t addr;
    bool     phys;
    uint64_t hpa;
} bp_site;

typedef struct sym_line {
    uint64_t start;
    uint64_t end;
    uint32_t line;
    uint32_t file;
} sym_line;

struct reg_def;

typedef enum sym_type_kind {
    SYM_TYPE_NONE,
    SYM_TYPE_VOID,
    SYM_TYPE_BOOL,
    SYM_TYPE_INT,
    SYM_TYPE_UINT,
    SYM_TYPE_FLOAT,
    SYM_TYPE_POINTER,
    SYM_TYPE_ARRAY,
    SYM_TYPE_STRUCT,
    SYM_TYPE_UNION,
    SYM_TYPE_ENUM,
    SYM_TYPE_FUNCTION,
    SYM_TYPE_TYPEDEF,
} sym_type_kind;

enum {
    SYM_TYPE_CONST    = 1 << 0,
    SYM_TYPE_VOLATILE = 1 << 1,
    SYM_TYPE_CHAR     = 1 << 2,
    SYM_TYPE_FORWARD  = 1 << 3,
    SYM_TYPE_VARARGS  = 1 << 4,
};

typedef enum sym_call_conv {
    SYM_CC_UNKNOWN,
    SYM_CC_CDECL,
    SYM_CC_STDCALL,
    SYM_CC_FASTCALL,
    SYM_CC_THISCALL,
    SYM_CC_MS_X64,
    SYM_CC_SYSV_X64,
    SYM_CC_CUSTOM,
    SYM_CC_REGPARM3,
} sym_call_conv;

typedef struct sym_type {
    uint8_t     kind;
    uint8_t     flags;
    uint8_t     call_conv;
    uint32_t    size;
    const char *name;
    uint32_t    target;
    uint32_t    count;
    uint32_t    first_member;
    uint32_t    member_count;
} sym_type;

typedef struct sym_member {
    const char *name;
    uint32_t    type;
    uint64_t    offset;
    uint16_t    bit_offset;
    uint16_t    bit_size;
    bool        has_entry_loc;
    uint32_t    entry_loc;
} sym_member;

typedef struct sym_enumerator {
    const char *name;
    int64_t     value;
} sym_enumerator;

typedef enum sym_loc_kind {
    SYM_LOC_NONE,
    SYM_LOC_ABSOLUTE,
    SYM_LOC_CALLER_SP,
    SYM_LOC_REG_RELATIVE,
    SYM_LOC_REGISTER,
    SYM_LOC_VALUE,
    SYM_LOC_EXPR,
} sym_loc_kind;

typedef struct sym_expr {
    uint32_t              offset;
    uint32_t              len;
    uint8_t               addr_size;
    uint8_t               frame_kind;
    bool                  big_endian;
    uint16_t              machine;
    const struct reg_def *frame_reg;
    int64_t               frame_offset;
} sym_expr;

typedef struct sym_expr_env {
    void *user;
    bool (*reg)(IN void *user, IN const struct reg_def *reg, OUT uint64_t *value);
    bool (*caller_sp)(IN void *user, OUT uint64_t *caller_sp);
    bool (*read)(IN void *user, IN uint64_t addr, OUT void *buf, IN uint32_t len);
    uint64_t bias;
} sym_expr_env;

typedef enum sym_expr_kind {
    SYM_EXPR_MEMORY,
    SYM_EXPR_VALUE,
} sym_expr_kind;

typedef struct sym_expr_result {
    uint8_t  kind;
    uint64_t addr;
    uint64_t bits;
} sym_expr_result;

enum {
    SYM_VAR_PARAM  = 1 << 0,
    SYM_VAR_LOCAL  = 1 << 1,
    SYM_VAR_GLOBAL = 1 << 2,
    SYM_VAR_STATIC = 1 << 3,
};

typedef struct sym_location {
    uint8_t               kind;
    const struct reg_def *reg;
    int64_t               offset;
    uint64_t              start;
    uint64_t              end;
} sym_location;

typedef struct sym_var {
    const char *name;
    uint32_t    type;
    uint32_t    flags;
    uint32_t    first_loc;
    uint32_t    loc_count;
    uint64_t    scope_start;
    uint64_t    scope_end;
    uint32_t    owner;
} sym_var;

typedef struct sym_caller_sp {
    uint64_t              start;
    const struct reg_def *reg;
    int64_t               offset;
} sym_caller_sp;

#define SYM_NO_INLINE UINT32_MAX
#define SYM_VAR_OWNER(site) ((site) == SYM_NO_INLINE ? 0u : (site) + 1u)

typedef struct sym_inline {
    const char *name;
    uint32_t    parent;
    uint32_t    call_file;
    uint32_t    call_line;
    uint64_t    entry;
} sym_inline;

typedef struct sym_inline_range {
    uint64_t start;
    uint64_t end;
    uint32_t site;
} sym_inline_range;

typedef struct sym_func {
    uint64_t    start;
    uint64_t    end;
    const char *name;
    uint32_t    type;
    uint32_t    first_var;
    uint32_t    var_count;
    uint32_t    first_caller_sp;
    uint32_t    caller_sp_count;
} sym_func;

typedef struct sym_file {
    char            *path;
    char            *resolved;
    bool             searched;
    const sym_line **by_line;
    uint32_t         by_line_count;
} sym_file;

typedef struct sym_module {
    dbg_module       pub;
    uint64_t         bias;
    char            *name;
    char            *symbol_file;
    char            *names;
    sym_func        *funcs;
    sym_line        *lines;
    sym_file        *files;
    uint32_t         file_count;
    sym_inline      *inlines;
    uint32_t         inline_count;
    sym_inline_range *inline_ranges;
    uint32_t         inline_range_count;
    const sym_func **by_name;
    const sym_var  **globals_by_name;
    char            *strings;
    sym_type        *types;
    sym_member      *members;
    sym_enumerator  *enumerators;
    sym_var         *vars;
    sym_var         *globals;
    sym_location    *locations;
    sym_caller_sp   *caller_sps;
    uint32_t         member_count;
    uint32_t         enumerator_count;
    uint32_t         var_count;
    uint32_t         location_count;
    uint32_t         caller_sp_count;
    uint8_t          pdb_guid[16];
    uint32_t         pdb_age;
    bool             has_pdb_id;
    uint64_t         image_fingerprint;
    bool             has_image_fingerprint;
    bool             is_elf;
    bool             sysv_abi;
    uint8_t          call_conv_override;
    struct cfi_table *cfi;
    uint8_t         *expr_bytes;
    sym_expr        *exprs;
    uint32_t         expr_count;
} sym_module;

typedef struct build_func {
    uint64_t start;
    uint64_t end;
    uint32_t name;
    uint32_t first_var;
    uint32_t var_count;
} build_func;

typedef struct build_type {
    uint8_t  kind;
    uint8_t  flags;
    uint32_t size;
    uint32_t name;
    uint32_t target;
    uint32_t count;
    uint32_t first_member;
    uint32_t member_count;
} build_type;

typedef struct build_member {
    uint32_t name;
    uint32_t type;
    uint64_t offset;
    uint16_t bit_offset;
    uint16_t bit_size;
} build_member;

typedef struct build_enum {
    uint32_t name;
    int64_t  value;
} build_enum;

typedef struct build_var {
    uint32_t name;
    uint32_t type;
    uint32_t flags;
    uint32_t first_loc;
    uint32_t loc_count;
    uint64_t scope_start;
    uint64_t scope_end;
    uint32_t owner;
} build_var;

typedef struct build_line {
    sym_line line;
    uint32_t depth;
} build_line;

typedef struct build_inline {
    uint32_t name;
    uint32_t parent;
    uint32_t depth;
    uint32_t call_file;
    uint32_t call_line;
    bool     call_from_lines;
    uint64_t entry;
} build_inline;

typedef struct sym_builder {
    sym_module   *module;
    dbg_status    status;
    char         *strings;
    size_t        string_len;
    size_t        string_cap;
    uint32_t     *slots;
    uint32_t      slot_cap;
    uint32_t      slot_used;
    build_func   *funcs;
    uint32_t      func_count;
    uint32_t      func_cap;
    uint32_t     *files;
    uint32_t      file_count;
    uint32_t      file_cap;
    sym_line     *lines;
    uint32_t      line_count;
    uint32_t      line_cap;
    build_line   *inline_lines;
    uint32_t      inline_line_count;
    uint32_t      inline_line_cap;
    uint32_t      inline_depth_max;
    build_inline *inlines;
    uint32_t      inline_count;
    uint32_t      inline_cap;
    sym_inline_range *inline_ranges;
    uint32_t      inline_range_count;
    uint32_t      inline_range_cap;
    build_type   *types;
    uint32_t      type_count;
    uint32_t      type_cap;
    build_member *members;
    uint32_t      member_count;
    uint32_t      member_cap;
    build_enum   *enums;
    uint32_t      enum_count;
    uint32_t      enum_cap;
    build_var    *vars;
    uint32_t      var_count;
    uint32_t      var_cap;
    build_var    *globals;
    uint32_t      global_count;
    uint32_t      global_cap;
    sym_location *locations;
    uint32_t      location_count;
    uint32_t      location_cap;
    uint8_t      *expr_bytes;
    uint32_t      expr_bytes_len;
    uint32_t      expr_bytes_cap;
    sym_expr     *exprs;
    uint32_t      expr_count;
    uint32_t      expr_cap;
} sym_builder;

#define UNWIND_NO_IMAGE_SLOTS 16
#define UNWIND_GPRS           16
#define UNWIND_GPR_SP         4
#define UNWIND_MAX_SAVES      16

#define BP_RET_SITES          16
#define BP_RET_FRAMES         128
#define BP_RET_POP_MAX        0x200u

#define FOUND_IMAGE_SLOTS     64

typedef struct found_image {
    char     name[128];
    char     symbol_file[DBG_FIND_PATH];
    uint64_t addr;
} found_image;

typedef struct bp_ret_frame {
    uint32_t bp_id;
    uint32_t call;
    uint8_t  site;
    uint16_t known;
    uint64_t pc;
    uint64_t caller_sp;
    uint64_t regs[UNWIND_GPRS];
} bp_ret_frame;

typedef struct unwind_save {
    uint8_t reg;
    uint8_t base;
    int64_t offset;
} unwind_save;

typedef struct unwind_result {
    uint8_t     base;
    int64_t     offset;
    uint32_t    save_count;
    unwind_save saves[UNWIND_MAX_SAVES];
} unwind_result;

typedef struct pdata_image {
    uint64_t base;
    uint64_t end;
    uint64_t fingerprint;
    uint8_t *table;
    uint32_t count;
    uint32_t generation;
} pdata_image;

typedef struct sym_line_info {
    const sym_module *module;
    uint32_t          file;
    uint32_t          line;
    uint64_t          start;
    uint64_t          end;
} sym_line_info;

typedef enum plan_kind {
    PLAN_NONE,
    PLAN_LINE,
    PLAN_TO_CALL,
    PLAN_TO_BRANCH,
} plan_kind;

typedef enum plan_wait {
    WAIT_NONE,
    WAIT_TARGET,
    WAIT_RETURN,
} plan_wait;

typedef enum plan_result {
    PLAN_LOOP,
    PLAN_RESUMED,
    PLAN_FINISHED,
    PLAN_INTERRUPTED,
    PLAN_FAILED,
} plan_result;

typedef struct step_plan {
    uint8_t       kind;
    uint8_t       wait;
    bool          into;
    bool          skip_first;
    bool          in_gap;
    bool          leave_inline;
    uint32_t      inline_site;
    uint32_t      inline_depth;
    uint32_t      inline_child;
    const sym_module *inline_module;
    uint64_t      target;
    uint64_t      return_sp;
    uint64_t      func_start;
    sym_line_info line;
    uint32_t      steps;
    dbg_status    status;
} step_plan;

struct dbg_ctx {
    /* protocol */
    dbg_callbacks cb;
    dbg_state     state;
    dbg_link      link;
    /* features */
    em_hello_rep  target;
    bool          have_target;
    bool          stop_raw;

    uint16_t      cpu;
    em_stopped    last_stop;
    em_x86_regs   regs;
    dbg_cpu_mode  mode;
    uint32_t      stop_count;
    dbg_cpu_set   bps_reported;
    dbg_cpu_set   held;
    bool          solo;
    uint16_t      solo_cpu;
    bool          going_back;

    bp_entry     *bps;
    int           bp_count;
    int           bp_cap;
    uint32_t      next_bp_id;
    bp_entry      temp_bp;
    bp_entry      ret_sites[BP_RET_SITES];
    bp_ret_frame  ret_frames[BP_RET_FRAMES];
    uint32_t      ret_frame_count;
    const bp_ret_frame *eval_return;
    int           soft_planted;
    bool          stop_landed;
    bool          force_soft_bp;

    dbg_snap     *snaps;
    int           snap_count;
    int           snap_cap;
    uint32_t      next_snap_id;
    uint64_t      step_out_sp;
    uint32_t      frame_index;
    uint8_t       call_conv_default;
    uint32_t      eval_bp_id;
    bool          temp_hit;
    bool          source_step;
    bool          vm_follow;
    step_plan     plan;

    uint32_t      stop_generation;
    uint32_t      inline_skip;
    uint32_t      inline_skip_generation;
    uint64_t      inline_skip_pc;
    uint16_t      inline_skip_cpu;
    pdata_image  *pdata;
    uint32_t      pdata_count;
    uint64_t      no_image[UNWIND_NO_IMAGE_SLOTS];
    uint32_t      no_image_count;
    uint32_t      no_image_generation;

    uint8_t      *scratch;

    sym_module   *modules;
    int           module_count;
    char         *sym_path;
    char         *src_path;
    char         *exe_path;
    found_image   found_images[FOUND_IMAGE_SLOTS];
    int           found_image_count;
    int           found_image_next;

    const char   *repeat;
    char          repeat_name[24];
    uint8_t       space;
    uint8_t       dump_space;
    uint8_t       unasm_space;
    guest_state   guest;
    vm_step       vm_step;
    struct pdata_park *parked;
    uint64_t      next_dump;
    bool          have_next_dump;
    uint64_t      next_unasm;
    bool          have_next_unasm;
    uint64_t      prev_unasm;
    bool          have_prev_unasm;
};

typedef struct pdata_park {
    pdata_image  *pdata;
    uint32_t      pdata_count;
    uint64_t      no_image[UNWIND_NO_IMAGE_SLOTS];
    uint32_t      no_image_count;
    uint32_t      no_image_generation;
} pdata_park;

typedef struct guest_overlay {
    em_x86_regs   regs;
    dbg_cpu_mode  mode;
    pdata_image  *pdata;
    uint32_t      pdata_count;
    uint64_t      no_image[UNWIND_NO_IMAGE_SLOTS];
    uint32_t      no_image_count;
    uint32_t      no_image_generation;
} guest_overlay;

void       dbg_out(IN dbg_ctx *dbg, IN dbg_out_kind kind, IN const char *fmt, ...);

dbg_status dbg_put_regs(IN OUT dbg_ctx *dbg, IN uint32_t block);

dbg_status mem_read_raw(IN OUT dbg_ctx *dbg, IN uint8_t space, IN uint64_t addr, OUT void *buf,
                        IN uint32_t len, OPT_OUT uint32_t *done);
dbg_status mem_write_raw(IN OUT dbg_ctx *dbg, IN uint8_t space, IN uint64_t addr,
                         IN const void *buf, IN uint32_t len, OPT_OUT uint32_t *done);
dbg_status regs_put_raw(IN OUT dbg_ctx *dbg, IN uint32_t block);

dbg_status host_phys_read(IN void *user, IN uint64_t pa, OUT void *buf, IN uint32_t len);
dbg_status guest_prepare(IN OUT dbg_ctx *dbg);
const em_x86_regs *space_regs(IN const dbg_ctx *dbg);
uint64_t   space_pc(IN const dbg_ctx *dbg);
bool       guest_reg_missing(IN const dbg_ctx *dbg, IN uint16_t offset);
bool       vmx_non_root(IN OUT dbg_ctx *dbg);
bool       vmx_on(IN OUT dbg_ctx *dbg);
uint64_t   space_eptp(IN OUT dbg_ctx *dbg);
dbg_status space_translate(IN OUT dbg_ctx *dbg, IN uint8_t space, IN uint64_t addr,
                           OUT uint64_t *hpa);
dbg_status code_read(IN OUT dbg_ctx *dbg, IN uint64_t addr, OUT void *buf, IN uint32_t len,
                     OUT uint32_t *done);
void       guest_overlay_begin(IN OUT dbg_ctx *dbg, OUT guest_overlay *saved);
void       guest_overlay_end(IN OUT dbg_ctx *dbg, IN const guest_overlay *saved);

dbg_status step_raw(IN OUT dbg_ctx *dbg);
dbg_status resume_raw(IN OUT dbg_ctx *dbg);

dbg_status dbg_finish(IN OUT dbg_ctx *dbg, IN dbg_status status);

dbg_status bp_unplant(IN OUT dbg_ctx *dbg, IN OUT bp_entry *entry);

bp_entry  *bp_find(IN OUT dbg_ctx *dbg, IN uint64_t addr, IN uint8_t type);
bp_entry  *bp_find_space(IN const dbg_ctx *dbg, IN uint64_t addr, IN uint8_t type,
                         IN uint8_t space);
void       bp_hide(IN const dbg_ctx *dbg, IN const bp_site *site, IN OUT uint8_t *buf,
                   IN uint32_t len);
void       bp_mask_write(IN const dbg_ctx *dbg, IN const bp_site *site, IN OUT uint8_t *buf,
                         IN uint32_t len);
void       bp_commit_write(IN OUT dbg_ctx *dbg, IN const bp_site *site, IN const uint8_t *data,
                           IN uint32_t len);

void       bp_plant_pending(IN OUT dbg_ctx *dbg);
void       bp_unplant_all(IN OUT dbg_ctx *dbg);
void       bp_forget_planted(IN OUT dbg_ctx *dbg);

typedef enum bp_stop {
    BP_STOP_REPORT,
    BP_STOP_STEP_OUT,
    BP_STOP_FOREIGN_EXEC,
    BP_STOP_FOREIGN_DATA,
    BP_STOP_FILTERED_EXEC,
    BP_STOP_FILTERED_DATA,
} bp_stop;

bp_stop    bp_hit(IN OUT dbg_ctx *dbg);
dbg_status value_condition(IN OUT dbg_ctx *dbg, IN const char *expr, OUT bool *truth,
                           OUT char *error, IN size_t error_cap);
bool       value_uses_ret(IN const char *expr);
bool       value_return_frame(IN OUT dbg_ctx *dbg, OUT bp_ret_frame *saved,
                              OUT uint64_t *return_addr, OUT char *error, IN size_t error_cap);
dbg_status bp_step_out_resume(IN OUT dbg_ctx *dbg);
void       bp_step_out_abort(IN OUT dbg_ctx *dbg);
dbg_status bp_skip_foreign(IN OUT dbg_ctx *dbg, IN bool exec, OUT bool *resumed);

dbg_status bp_step_past(IN OUT dbg_ctx *dbg, OUT bool *stepped);
dbg_status bp_step_past_all(IN OUT dbg_ctx *dbg, OUT bool *moved, OUT bool *stop_here);
dbg_status bp_step_past_current(IN OUT dbg_ctx *dbg, OUT bool *moved, OUT bool *stop_here);

void       sym_free_all(IN OUT dbg_ctx *dbg);

bool       paging_enabled(IN const dbg_ctx *dbg);

uint8_t   *sym_read_file(IN const char *path, OUT size_t *size);

typedef enum sym_file_kind {
    SYM_FILE_NONE,
    SYM_FILE_PDB,
    SYM_FILE_ELF,
    SYM_FILE_IDS,
} sym_file_kind;

sym_file_kind sym_file_kind_of(IN const char *path);
char         *sym_locate_any(IN const dbg_ctx *dbg, IN const char *name);

dbg_status ids_parse_v2(IN dbg_ctx *dbg, IN OUT sym_module *module, IN const uint8_t *data,
                        IN size_t size);
bool       ids_file_fingerprint(IN const char *path, OUT uint64_t *fingerprint);
dbg_status pdb_parse(IN dbg_ctx *dbg, IN OUT sym_module *module, IN const uint8_t *data,
                     IN size_t size);
bool       image_pdb_id(IN OUT dbg_ctx *dbg, IN uint64_t base, OUT uint8_t *guid,
                        OUT uint32_t *age);
bool       image_locate(IN OUT dbg_ctx *dbg, IN uint64_t addr, OUT uint64_t *base);
bool       image_fingerprint(IN OUT dbg_ctx *dbg, IN uint64_t addr, OUT uint64_t *fingerprint);
bool       image_find_ids(IN dbg_ctx *dbg, IN uint64_t fingerprint, OUT char *path, IN size_t cap);
const char *found_symbol_file(IN const dbg_ctx *dbg, IN const char *name);
bool       found_image_named(IN const dbg_ctx *dbg, IN const char *file);

bool       frame_unwind(IN OUT dbg_ctx *dbg, IN uint64_t pc, IN uint64_t lookup,
                        OUT unwind_result *rule);
int        unwind_gpr(IN const char *name, OUT uint8_t *shift, OUT uint8_t *size);
const char *unwind_gpr_name(IN uint8_t index);
bool       unwind_function_start(IN OUT dbg_ctx *dbg, IN uint64_t lookup, OUT uint64_t *start);
bool       frame_cfi_unwind(IN const sym_module *module, IN uint64_t lookup,
                            OUT unwind_result *rule, OUT bool *covered);
void       cfi_free(IN OUT struct cfi_table *table);
void       unwind_forget(IN OUT dbg_ctx *dbg);
void       snap_forget(IN OUT dbg_ctx *dbg);

void       symbuild_init(OUT sym_builder *builder, IN sym_module *module);
uint32_t   symbuild_string(IN OUT sym_builder *builder, IN const char *text, IN size_t len);
uint32_t   symbuild_func(IN OUT sym_builder *builder, IN uint64_t start, IN uint64_t end,
                         IN const char *name, IN size_t len);
void       symbuild_func_vars(IN OUT sym_builder *builder, IN uint32_t func, IN uint32_t first,
                              IN uint32_t count);
uint32_t   symbuild_type(IN OUT sym_builder *builder, IN const build_type *type);
void       symbuild_type_set(IN OUT sym_builder *builder, IN uint32_t index,
                             IN const build_type *type);
uint32_t   symbuild_member(IN OUT sym_builder *builder, IN const build_member *member);
uint32_t   symbuild_enum(IN OUT sym_builder *builder, IN const build_enum *value);
uint32_t   symbuild_location(IN OUT sym_builder *builder, IN const sym_location *location);
uint32_t   symbuild_var(IN OUT sym_builder *builder, IN bool global, IN const build_var *var);
uint32_t   symbuild_file(IN OUT sym_builder *builder, IN const char *path, IN size_t len);
uint32_t   symbuild_expr(IN OUT sym_builder *builder, IN const uint8_t *code, IN uint32_t len,
                         IN const sym_expr *info);
const char *sym_expr_eval(IN const sym_module *module, IN const sym_expr *expr,
                          IN const sym_expr_env *env, OUT sym_expr_result *result);
void       symbuild_line(IN OUT sym_builder *builder, IN uint64_t start, IN uint64_t end,
                         IN uint32_t line, IN uint32_t file);
void       symbuild_inline_line(IN OUT sym_builder *builder, IN uint64_t start, IN uint64_t end,
                                IN uint32_t line, IN uint32_t file, IN uint32_t depth);
uint32_t   symbuild_inline(IN OUT sym_builder *builder, IN const char *name, IN size_t len,
                           IN uint32_t parent, IN uint32_t depth);
void       symbuild_inline_call(IN OUT sym_builder *builder, IN uint32_t site, IN uint32_t file,
                                IN uint32_t line);
void       symbuild_inline_range(IN OUT sym_builder *builder, IN uint32_t site, IN uint64_t start,
                                 IN uint64_t end);
dbg_status symbuild_finish(IN OUT sym_builder *builder);
void       symbuild_free(IN OUT sym_builder *builder);

bool            sym_frame_caller_sp(IN OUT dbg_ctx *dbg, OUT uint64_t *caller_sp);
bool            sym_line_at(IN dbg_ctx *dbg, IN uint64_t addr, OUT sym_line_info *line_info);
uint64_t        sym_func_start(IN dbg_ctx *dbg, IN uint64_t addr);

void            dbg_emit(IN dbg_ctx *dbg, IN dbg_event_kind kind);
void            dbg_target_replaced(IN OUT dbg_ctx *dbg);
void            dbg_settle(IN OUT dbg_ctx *dbg, IN uint32_t timeout_ms);
bool            bp_report_landed(IN OUT dbg_ctx *dbg);
uint64_t        dbg_stack_pointer(IN const dbg_ctx *dbg);

dbg_status      bp_temp_plant(IN OUT dbg_ctx *dbg, IN uint64_t addr);
dbg_status      bp_temp_plant_space(IN OUT dbg_ctx *dbg, IN uint64_t addr, IN uint8_t space,
                                    IN uint64_t eptp);

plan_result     step_plan_on_stop(IN OUT dbg_ctx *dbg);
void            run_solo_begin(IN OUT dbg_ctx *dbg);
bool            run_solo(IN const dbg_ctx *dbg);

sym_module     *sym_module_at(IN dbg_ctx *dbg, IN uint64_t addr);
const sym_func *sym_func_in(IN const sym_module *module, IN uint64_t addr);
uint32_t        sym_inline_at(IN const sym_module *module, IN uint64_t addr);
uint32_t        sym_inline_depth(IN const sym_module *module, IN uint64_t addr);
uint32_t        sym_inline_level(IN const sym_module *module, IN uint64_t addr, IN uint32_t level);
const sym_inline_range *sym_inline_range_at(IN const sym_module *module, IN uint64_t addr);
dbg_status      step_inline_out(IN OUT dbg_ctx *dbg);
uint32_t        step_inline_skip(IN const dbg_ctx *dbg);
uint32_t        step_inline_skip_at(IN const dbg_ctx *dbg, IN uint16_t cpu, IN uint64_t pc);

#endif
