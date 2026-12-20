#ifndef EMDBG_DBGENG_H
#define EMDBG_DBGENG_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "emdbg/annotate.h"
#include "emstub/proto.h"
#include "emstub/regs_x86.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef struct dbg_ctx dbg_ctx;

typedef enum dbg_status {
    DBG_OK = 0,
    DBG_E_NOMEM,
    DBG_E_CONNECT,
    DBG_E_DISCONNECTED,
    DBG_E_PROTOCOL,
    DBG_E_TIMEOUT,
    DBG_E_RUNNING,
    DBG_E_UNSUPPORTED,
    DBG_E_BADARG,
    DBG_E_FAULT,
    DBG_E_PARTIAL,
    DBG_E_HELD,
    DBG_E_NO_VMX_STATE,
    DBG_E_NO_VMCS_FIELDS,
    DBG_E_VMX_OFF,
    DBG_E_NO_VMCS,
} dbg_status;

typedef enum dbg_state {
    DBG_STATE_DISCONNECTED,
    DBG_STATE_RUNNING,
    DBG_STATE_STOPPED,
} dbg_state;

typedef enum dbg_out_kind {
    DBG_OUT_NORMAL,
    DBG_OUT_ECHO,
    DBG_OUT_ERROR,
    DBG_OUT_TARGET,
    DBG_OUT_SOURCE_LINK,
} dbg_out_kind;

typedef enum dbg_event_kind {
    DBG_EV_CONNECTED,
    DBG_EV_DISCONNECTED,
    DBG_EV_RUNNING,
    DBG_EV_STOPPED,
} dbg_event_kind;

typedef struct dbg_event {
    dbg_event_kind kind;
    uint16_t       cpu;
    em_stop_reason reason;
    uint32_t       bp_id;
    uint64_t       addr;
    uint64_t       pc;
} dbg_event;

typedef struct dbg_callbacks {
    void (*output)(IN void *user, IN dbg_out_kind kind, IN const char *text);
    void (*event)(IN void *user, IN const dbg_event *event);
    void  *user;
} dbg_callbacks;

const char *dbg_status_str(IN dbg_status status);

dbg_ctx    *dbg_create(OPT_IN const dbg_callbacks *callbacks);
void        dbg_destroy(OPT_IN dbg_ctx *dbg);

dbg_status  dbg_connect(IN OUT dbg_ctx *dbg, IN const char *host, IN uint16_t port);
void        dbg_disconnect(IN OUT dbg_ctx *dbg);
dbg_status  dbg_detach(IN OUT dbg_ctx *dbg);

void        dbg_poll(IN OUT dbg_ctx *dbg);

dbg_state   dbg_get_state(IN const dbg_ctx *dbg);

const em_hello_rep *dbg_target(IN const dbg_ctx *dbg);
bool        dbg_target_supports(IN const dbg_ctx *dbg, IN em_cmd cmd);

uint16_t    dbg_current_cpu(IN const dbg_ctx *dbg);
uint16_t    dbg_cpu_count(IN const dbg_ctx *dbg);
dbg_status  dbg_cpu_regs(IN OUT dbg_ctx *dbg, IN uint16_t cpu, OUT em_x86_regs *regs);
dbg_status  dbg_set_cpu(IN OUT dbg_ctx *dbg, IN uint16_t cpu);

#define DBG_MAX_CPUS 1024

typedef struct dbg_cpu_set {
    bool    all;
    uint8_t bits[DBG_MAX_CPUS / 8];
} dbg_cpu_set;

/* cpu_set apis */
void        dbg_cpu_set_all(OUT dbg_cpu_set *set);
void        dbg_cpu_set_none(OUT dbg_cpu_set *set);
void        dbg_cpu_set_add(IN OUT dbg_cpu_set *set, IN uint16_t cpu);
void        dbg_cpu_set_remove(IN OUT dbg_cpu_set *set, IN uint16_t cpu);
bool        dbg_cpu_set_has(IN const dbg_cpu_set *set, IN uint16_t cpu);

/* target check features */
bool        dbg_target_has_run_set(IN const dbg_ctx *dbg);
bool        dbg_target_has_hw_watch(IN const dbg_ctx *dbg);
bool        dbg_target_has_jit(IN const dbg_ctx *dbg);
bool        dbg_target_has_continue_step(IN const dbg_ctx *dbg);
bool        dbg_target_has_reverse(IN const dbg_ctx *dbg);
bool        dbg_target_has_held_access(IN const dbg_ctx *dbg);
/* dbg_cpu_set_has(cpu) and dbg->state == DBG_STATE_RUNNING */
/* !dbg_cpu_set_has(cpu) and dbg->state == DBG_STATE_RUNNING */
bool        dbg_cpu_stopped(IN const dbg_ctx *dbg, IN uint16_t cpu);
bool        dbg_cpu_runs(IN const dbg_ctx *dbg, IN uint16_t cpu);
bool        dbg_cpu_held(IN const dbg_ctx *dbg, IN uint16_t cpu);
dbg_status  dbg_cpu_hold(IN OUT dbg_ctx *dbg, IN uint16_t cpu);
dbg_status  dbg_cpu_unhold(IN OUT dbg_ctx *dbg, IN uint16_t cpu);

const em_x86_regs *dbg_regs(IN const dbg_ctx *dbg);

dbg_status  dbg_fetch_regs(IN OUT dbg_ctx *dbg, IN uint32_t blocks);

dbg_status  dbg_read_mem(IN OUT dbg_ctx *dbg, IN uint8_t space, IN uint64_t addr, OUT void *buf,
                         IN uint32_t len, OPT_OUT uint32_t *done);
dbg_status  dbg_write_mem(IN OUT dbg_ctx *dbg, IN uint8_t space, IN uint64_t addr,
                          IN const void *buf, IN uint32_t len, OPT_OUT uint32_t *done);

dbg_status  dbg_continue(IN OUT dbg_ctx *dbg);
dbg_status  dbg_continue_wake(IN OUT dbg_ctx *dbg, IN uint16_t cpu);
dbg_status  dbg_step(IN OUT dbg_ctx *dbg);
/* A target that replays a recording (EM_FEAT_REVERSE): the whole machine goes back. */
dbg_status  dbg_step_back(IN OUT dbg_ctx *dbg);
dbg_status  dbg_continue_back(IN OUT dbg_ctx *dbg);
dbg_status  dbg_pause(IN OUT dbg_ctx *dbg);

typedef enum dbg_cpu_mode {
    DBG_MODE_REAL16,
    DBG_MODE_PROT16,
    DBG_MODE_PROT32,
    DBG_MODE_LONG64,
} dbg_cpu_mode;

typedef enum dbg_flow {
    DBG_FLOW_NONE,
    DBG_FLOW_JMP,
    DBG_FLOW_JCC,
    DBG_FLOW_CALL,
    DBG_FLOW_RET,
    DBG_FLOW_INT,
    DBG_FLOW_SYSCALL,
} dbg_flow;

#define DBG_INSN_TEXT 96
#define DBG_VALUE_TEXT 512

typedef struct dbg_insn {
    uint64_t addr;
    uint64_t target;
    uint8_t  len;
    uint8_t  bytes[15];
    uint8_t  flow;
    bool     valid;
    bool     has_target;
    char     text[DBG_INSN_TEXT];
} dbg_insn;

dbg_cpu_mode dbg_get_cpu_mode(IN const dbg_ctx *dbg);

uint64_t    dbg_pc(IN const dbg_ctx *dbg);

dbg_status  dbg_disasm(IN OUT dbg_ctx *dbg, IN uint64_t addr, OUT dbg_insn *insns, IN uint32_t max,
                       OUT uint32_t *count);
dbg_status  dbg_disasm_back(IN OUT dbg_ctx *dbg, IN uint64_t addr, OUT dbg_insn *insns,
                            IN uint32_t max, OUT uint32_t *count, OPT_OUT bool *exact);

/* JIT: the host code a translating target generated for a guest address (EM_CMD_JIT). The
 * rows are host instructions, each tagged with the guest instruction it came from. */
#define DBG_JIT_MAX_INSNS 512
#define DBG_JIT_MAX_MAP   256
#define DBG_JIT_MAX_CODE  8192

typedef enum dbg_jit_kind {
    DBG_JIT_PROLOG,      /* host code before the first guest instruction */
    DBG_JIT_INSN,        /* host code of one guest instruction */
    DBG_JIT_TAIL,        /* exit stubs and the block's other tail code */
} dbg_jit_kind;

typedef struct dbg_jit_insn {
    dbg_insn insn;       /* the host instruction, decoded for the host's own mode */
    uint64_t guest_addr; /* the guest instruction it belongs to, 0 outside DBG_JIT_INSN */
    uint64_t guest_last; /* the last one, when several share this host code (folded) */
    uint8_t  kind;       /* dbg_jit_kind */
    bool     first;      /* the first host instruction of that guest code */
} dbg_jit_insn;

typedef struct dbg_jit_block {
    uint64_t host_addr;
    uint64_t guest_addr;
    uint32_t host_size;
    uint32_t body_size;
    uint32_t guest_size;
    uint32_t insn_count;
    uint32_t xlate_flags;
    uint8_t  state;      /* em_jit_state */
    uint8_t  host_bits;
    bool     step;       /* the block holds one guest instruction, for stepping */
    bool     fresh;      /* the target translated it to answer this query */
} dbg_jit_block;

dbg_status  dbg_jit_query(IN OUT dbg_ctx *dbg, IN uint64_t addr, OUT dbg_jit_block *block,
                          OUT dbg_jit_insn *insns, IN uint32_t max, OUT uint32_t *count);

dbg_status  dbg_step_over(IN OUT dbg_ctx *dbg);
dbg_status  dbg_step_out(IN OUT dbg_ctx *dbg);
dbg_status  dbg_step_line(IN OUT dbg_ctx *dbg, IN bool into);
dbg_status  dbg_step_to_call(IN OUT dbg_ctx *dbg);
dbg_status  dbg_step_to_branch(IN OUT dbg_ctx *dbg);
void        dbg_set_source_step(IN OUT dbg_ctx *dbg, IN bool on);
bool        dbg_get_source_step(IN const dbg_ctx *dbg);
void        dbg_set_vm_follow(IN OUT dbg_ctx *dbg, IN bool on);
bool        dbg_get_vm_follow(IN const dbg_ctx *dbg);

typedef struct dbg_bp {
    uint32_t   id;
    uint64_t   addr;
    uint8_t    type;
    uint8_t    len;
    bool       enabled;
    bool       planted;
    uint16_t   cpu;
    uint32_t   hits;
    uint8_t    space;         /* dbg_space: host, or the current guest (vbp) */
    dbg_status plant_status;
    const char *condition;
    bool       on_return;     /* the condition uses $ret: it is checked when the call returns */
} dbg_bp;

dbg_status    dbg_bp_add_cpu(IN OUT dbg_ctx *dbg, IN uint8_t type, IN uint64_t addr,
                             IN uint8_t len, IN uint16_t cpu, OPT_OUT uint32_t *id);
dbg_status    dbg_bp_set_cpu(IN OUT dbg_ctx *dbg, IN uint32_t id, IN uint16_t cpu);
dbg_status    dbg_bp_remove(IN OUT dbg_ctx *dbg, IN uint32_t id);
dbg_status    dbg_bp_enable(IN OUT dbg_ctx *dbg, IN uint32_t id, IN bool enable);
dbg_status    dbg_bp_set_condition(IN OUT dbg_ctx *dbg, IN uint32_t id, OPT_IN const char *condition);

int           dbg_bp_count(IN const dbg_ctx *dbg);
const dbg_bp *dbg_bp_get(IN const dbg_ctx *dbg, IN int index);
const dbg_bp *dbg_bp_find(IN OUT dbg_ctx *dbg, IN uint64_t addr, IN uint8_t type);
const char   *dbg_bp_where(IN const dbg_ctx *dbg, IN uint32_t id);
const char   *dbg_bp_pending(IN const dbg_bp *bp);

dbg_status  dbg_translate(IN OUT dbg_ctx *dbg, IN uint64_t va, OUT uint64_t *pa,
                          OPT_OUT uint32_t *flags);
dbg_status  dbg_vmx_state(IN OUT dbg_ctx *dbg, OUT em_x86_vmx *vmx);

typedef enum dbg_space {
    DBG_SPACE_HOST,
    DBG_SPACE_GUEST,
    DBG_SPACE_ANY,       /* VMX is off: the breakpoint stops the host and a later guest */
} dbg_space;

void        dbg_set_space(IN OUT dbg_ctx *dbg, IN dbg_space space);
dbg_space   dbg_get_space(IN const dbg_ctx *dbg);
dbg_space   dbg_exec_space(IN OUT dbg_ctx *dbg);
dbg_status  dbg_vmx_guest(IN OUT dbg_ctx *dbg, OUT em_x86_guest *guest);
const char *dbg_vmx_exit_name(IN uint32_t exit_reason);

dbg_status  dbg_monitor(IN OUT dbg_ctx *dbg, IN const char *cmd);

#define DBG_SNAP_ID   (EM_SNAP_ID_MAX + 1)
#define DBG_SNAP_NAME (EM_SNAP_NAME_MAX + 1)

typedef struct dbg_snap {
    uint32_t id;
    char     vm_id[DBG_SNAP_ID];
    char     name[DBG_SNAP_NAME];
    uint64_t saved_at;
} dbg_snap;

int             dbg_snap_count(IN const dbg_ctx *dbg);
const dbg_snap *dbg_snap_get(IN const dbg_ctx *dbg, IN int index);
dbg_status      dbg_snap_list(IN OUT dbg_ctx *dbg);
dbg_status      dbg_snap_save(IN OUT dbg_ctx *dbg, OPT_IN const char *name, OPT_OUT uint32_t *id);
dbg_status      dbg_snap_load(IN OUT dbg_ctx *dbg, IN uint32_t id);
dbg_status      dbg_snap_delete(IN OUT dbg_ctx *dbg, IN uint32_t id);

dbg_status  dbg_exec(IN OUT dbg_ctx *dbg, IN const char *line);

typedef struct dbg_module {
    const char *name;
    const char *symbol_file;
    uint64_t    base;
    uint64_t    end;
    uint32_t    function_count;
    uint32_t    line_count;
    uint32_t    type_count;
    uint32_t    global_count;
} dbg_module;

typedef struct dbg_symbol {
    const char *module;
    const char *function;
    uint64_t    offset;
} dbg_symbol;

typedef struct dbg_source {
    const char *module;
    const char *function;
    const char *file;
    bool        file_found;
    uint32_t    line;
    uint64_t    start;
    uint64_t    end;
} dbg_source;

dbg_status        dbg_set_sym_path(IN OUT dbg_ctx *dbg, IN const char *dirs);
dbg_status        dbg_set_src_path(IN OUT dbg_ctx *dbg, IN const char *dirs);
const char       *dbg_get_sym_path(IN const dbg_ctx *dbg);
const char       *dbg_get_src_path(IN const dbg_ctx *dbg);
dbg_status        dbg_set_exe_path(IN OUT dbg_ctx *dbg, IN const char *dirs);
const char       *dbg_get_exe_path(IN const dbg_ctx *dbg);

dbg_status        dbg_sym_load(IN OUT dbg_ctx *dbg, IN const char *file, IN uint64_t base);
dbg_status        dbg_sym_scan(IN OUT dbg_ctx *dbg, IN const char *file, IN uint64_t start,
                               IN uint64_t end);
/* Drops module index (see dbg_module_get); later modules move down by one. */
dbg_status        dbg_sym_unload(IN OUT dbg_ctx *dbg, IN int index);

int               dbg_module_count(IN const dbg_ctx *dbg);
const dbg_module *dbg_module_get(IN const dbg_ctx *dbg, IN int index);

bool        dbg_sym_name(IN const dbg_ctx *dbg, IN uint64_t addr, OUT dbg_symbol *symbol);
bool        dbg_sym_format(IN const dbg_ctx *dbg, IN uint64_t addr, OUT char *buf, IN size_t cap);
bool        dbg_sym_addr(IN const dbg_ctx *dbg, IN const char *name, IN size_t len,
                         OUT uint64_t *addr);

typedef bool (*dbg_sym_fn)(IN void *user, IN const char *module, IN const char *name,
                           IN uint64_t addr);

int         dbg_sym_enum(IN const dbg_ctx *dbg, IN const char *pattern, IN dbg_sym_fn fn,
                         IN void *user);

#define DBG_FIND_PATH 512

typedef struct dbg_find_match {
    char     file[DBG_FIND_PATH];
    uint64_t offset;
    uint32_t rva;
    uint64_t vaddr;
    uint64_t base;
    bool     is_pe;
    bool     is_elf;
    bool     aligned;
} dbg_find_match;

dbg_status  dbg_find(IN OUT dbg_ctx *dbg, IN uint64_t addr, IN uint32_t len,
                     IN const char *extension, OPT_IN const char *dirs, OUT dbg_find_match *matches,
                     IN int max, OUT int *count, OUT int *files_searched);
dbg_status  dbg_find_symbols(IN OUT dbg_ctx *dbg, IN uint64_t addr, IN uint32_t len,
                             OPT_IN const char *dirs, OUT dbg_find_match *matches, IN int max,
                             OUT int *count, OUT int *files_searched);

typedef enum dbg_image_format {
    DBG_IMAGE_NONE,
    DBG_IMAGE_PE,
    DBG_IMAGE_TE,
    DBG_IMAGE_ELF,
} dbg_image_format;

typedef struct dbg_image {
    dbg_image_format format;
    bool             contains;
    bool             linked;
    uint64_t         base;
    uint64_t         bias;
    uint64_t         header;
    uint64_t         size;
    uint64_t         lowest;
    char             name[128];
    char             debug_path[DBG_FIND_PATH];
    char             file[DBG_FIND_PATH];
    char             pdb_file[DBG_FIND_PATH];
    char             dwarf_file[DBG_FIND_PATH];
    char             ids_file[DBG_FIND_PATH];
    char             load_name[DBG_FIND_PATH];
    uint8_t          build_id[32];
    uint32_t         build_id_len;
    uint64_t         fingerprint;
    bool             ids_match;
} dbg_image;

dbg_status  dbg_find_image(IN OUT dbg_ctx *dbg, IN uint64_t addr, OUT dbg_image *image);
const char *dbg_image_symbol_file(IN const dbg_image *image);
dbg_status  dbg_sym_load_found(IN OUT dbg_ctx *dbg, IN const char *file);

typedef struct dbg_local {
    bool        is_param;
    bool        expandable;
    const char *name;
    const char *type;
    const char *value;
} dbg_local;

typedef void (*dbg_local_fn)(IN void *user, IN const dbg_local *local);

dbg_status  dbg_locals(IN OUT dbg_ctx *dbg, IN dbg_local_fn fn, IN void *user);

typedef struct dbg_frame {
    uint32_t number;
    uint64_t pc;
    uint64_t sp;
    uint64_t caller_sp;
    uint64_t return_addr;
    bool     have_caller_sp;
    bool     have_return;
    bool     is_caller;
    bool     is_inline;
    uint32_t inline_level;
} dbg_frame;

typedef bool (*dbg_frame_fn)(IN void *user, IN const dbg_frame *frame);

dbg_status  dbg_stack_walk(IN OUT dbg_ctx *dbg, IN uint32_t max_frames, IN dbg_frame_fn fn,
                           IN void *user);

dbg_status  dbg_set_frame(IN OUT dbg_ctx *dbg, IN uint32_t number);
uint32_t    dbg_get_frame(IN const dbg_ctx *dbg);
dbg_status  dbg_frame_info(IN OUT dbg_ctx *dbg, OUT dbg_frame *stack_frame);
dbg_status  dbg_frame_params(IN OUT dbg_ctx *dbg, IN const dbg_frame *frame, IN dbg_local_fn fn,
                             IN void *user);

#define DBG_FRAME_REGS_MAX 20

typedef struct dbg_frame_reg {
    const char *name;
    uint64_t    value;
    bool        at_entry;
} dbg_frame_reg;

typedef struct dbg_frame_regs {
    uint32_t      number;
    uint64_t      pc;
    uint32_t      count;
    dbg_frame_reg regs[DBG_FRAME_REGS_MAX];
} dbg_frame_regs;

dbg_status  dbg_get_frame_regs(IN OUT dbg_ctx *dbg, OUT dbg_frame_regs *frame_regs);

typedef struct dbg_eval_result {
    char type[128];
    char value[DBG_VALUE_TEXT];
    bool expandable;
} dbg_eval_result;

typedef struct dbg_eval_child {
    const char            *name;
    const char            *expr;
    const dbg_eval_result *result;
} dbg_eval_child;

typedef void (*dbg_eval_child_fn)(IN void *user, IN const dbg_eval_child *child);

dbg_status  dbg_eval(IN OUT dbg_ctx *dbg, IN const char *expr, OUT dbg_eval_result *result);
dbg_status  dbg_eval_children(IN OUT dbg_ctx *dbg, IN const char *expr, IN dbg_eval_child_fn fn,
                              IN void *user);
dbg_status  dbg_eval_addr(IN OUT dbg_ctx *dbg, IN const char *expr, OUT uint64_t *addr,
                          OPT_OUT char *error, IN size_t error_size);

bool        dbg_source_at(IN dbg_ctx *dbg, IN uint64_t addr, OUT dbg_source *source);
bool        dbg_frame_source(IN dbg_ctx *dbg, IN const dbg_frame *frame, OUT dbg_source *source);
bool        dbg_pc_source(IN dbg_ctx *dbg, IN uint16_t cpu, IN uint64_t pc,
                          OUT dbg_source *source);
bool        dbg_frame_format(IN const dbg_ctx *dbg, IN const dbg_frame *frame, OUT char *buf,
                             IN size_t cap);
dbg_status  dbg_line_addr(IN OUT dbg_ctx *dbg, IN const char *file, IN uint32_t line,
                          IN uint64_t near_addr, OUT uint64_t *addr);

#ifdef __cplusplus
}
#endif

#endif
